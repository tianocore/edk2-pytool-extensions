##
# Copyright (c) 2026, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Decides which host tests of an index a set of changed files needs, or FULL when that cannot be proven."""

import logging
import os
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable

from edk2toollib.uefi.edk2.path_utilities import Edk2Path

from edk2toolext.host_test_selection.index import HostModule, HostTestIndex, InfInfo
from edk2toolext.host_test_selection.paths import PathFinder, path_key

FULL = "FULL"
SELECTED = "SELECTED"

SOURCE_SUFFIXES = (".c", ".cpp", ".cc")


class ChangeKind(Enum):
    """What kind of file a change is. It only matters when no host test reads the file."""

    SOURCE = "source"
    MODULE_META = "module-meta"
    BUILD_META = "build-meta"
    NOT_HOST = "not-host-compiled"
    DOCUMENT = "document"
    UNKNOWN = "unknown"


_KIND_SUFFIXES = (
    ((".dsc", ".dsc.inc", ".dec", ".yaml", ".yml"), ChangeKind.BUILD_META),
    ((".inf",), ChangeKind.MODULE_META),
    ((".c", ".h", ".cpp", ".hpp", ".cc", ".hh", ".inc", ".nasm", ".nasmb", ".asm", ".s"), ChangeKind.SOURCE),
    (
        (".asl", ".asi", ".aslc", ".vfr", ".hfr", ".vfi", ".uni", ".idf", ".fdf", ".fdf.inc", ".depex"),
        ChangeKind.NOT_HOST,
    ),
    # not .txt: pip-requirements.txt and similar set the tools that build and run the tests
    ((".md", ".rst", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".svg"), ChangeKind.DOCUMENT),
)


def classify(path: str) -> ChangeKind:
    """Return the kind of a changed file from its name."""
    lowered = path.lower()
    for suffixes, kind in _KIND_SUFFIXES:
        if lowered.endswith(suffixes):
            return kind
    return ChangeKind.UNKNOWN


@dataclass(frozen=True)
class ChangedFile:
    """A file changed by the pull request.

    Attributes:
        path (str): absolute path of the file
        status (str): A (added), M (modified) or D (deleted)
    """

    path: str
    status: str = "M"

    @property
    def key(self) -> str:
        """The comparison key of the path."""
        return path_key(self.path)

    @property
    def kind(self) -> ChangeKind:
        """The kind of file."""
        return classify(self.path)

    @property
    def is_header(self) -> bool:
        """True for a source file that is not compiled on its own (a header or an included fragment)."""
        return self.kind is ChangeKind.SOURCE and not self.path.lower().endswith(SOURCE_SUFFIXES)

    @property
    def name(self) -> str:
        """The lower-case file name."""
        return os.path.basename(self.path).lower()


@dataclass
class HostTestSelection:
    """The host tests a change needs, for one set of host DSCs.

    Attributes:
        decision (str): FULL (build and run every test) or SELECTED (only the tests listed)
        tests (dict[str, set[str]]): INF key of each selected test -> why it was selected
        full_reasons (list[str]): why the decision is FULL
        unresolved (dict[str, str]): changed file -> why it could not be resolved (each also makes it FULL)
        notes (list[str]): information for the report, such as changed files no host test reads
    """

    decision: str = SELECTED
    tests: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    full_reasons: list[str] = field(default_factory=list)
    unresolved: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


class HostTestSelector:
    """Decides which tests of a HostTestIndex a set of changed files needs.

    For each changed file:

    - a test that compiles it, directly or through a linked library, is selected;
    - an added or deleted source also selects every test that includes a file of that name;
    - a change in a test's folder (sources, helpers, data) selects that test;
    - a host DSC, a DEC a host module uses, a CI settings file, BaseTools, a file outside every package or a file
      of unknown type that no test reads makes the decision FULL;
    - ACPI, Setup forms, flash layout and documents no test reads are reported only.
    """

    def __init__(self, index: HostTestIndex, edk2path: Edk2Path) -> None:
        """Inits the selector with an index and the workspace it was built from."""
        self.index = index
        self.edk2path = edk2path
        self._base_tools = [path_key(os.path.join(root, "BaseTools")) + os.sep for root in PathFinder(edk2path).roots]

    def select(self, changes: Iterable[ChangedFile]) -> HostTestSelection:
        """Return the selection for the changed files."""
        selection = HostTestSelection(notes=list(self.index.notes))
        selection.full_reasons += self.index.issues
        for change in changes:
            self._change(change, selection)
        if selection.full_reasons or selection.unresolved:
            selection.decision = FULL
        return selection

    def tests_for_output(self, selection: HostTestSelection) -> list[dict]:
        """The selected tests as {dsc, inf, reasons} entries, one per DSC that builds each test."""
        entries = []
        for key in sorted(selection.tests, key=lambda k: (self.index.modules[k].base_name, k)):
            module = self.index.modules[key]
            for dsc in module.dscs:
                entries.append(
                    {
                        "dsc": self._shown(dsc),
                        "inf": self._shown(module.inf),
                        "reasons": sorted(selection.tests[key]),
                    }
                )
        return entries

    def _change(self, change: ChangedFile, selection: HostTestSelection) -> None:
        if any(change.key.startswith(folder) for folder in self._base_tools):
            self._full(change, "BaseTools changed", selection)
            return
        if change.key in self.index.dsc_files:
            selection.full_reasons.append(f"{self._shown(change.path)}: host test DSC changed")
            return
        if not self._in_package(change) and change.kind is not ChangeKind.DOCUMENT:
            self._full(change, "not in a package", selection)
            return
        if change.kind is ChangeKind.BUILD_META:
            self._build_description(change, selection)
            return
        reached = self._readers(change, selection)
        if change.kind is ChangeKind.MODULE_META:
            reached |= self._module_file(change, selection)
        reached |= self._test_folder(change, selection)
        if change.is_header:
            for module in self.index.uncertain_modules:
                for test in self._reaching(module, change, selection):
                    selection.tests[test.key].add(f"{module.base_name} has an include the scan cannot follow")
        if not reached:
            self._nothing_reads(change, selection)

    def _readers(self, change: ChangedFile, selection: HostTestSelection) -> bool:
        """Select tests that read the file, directly or through a linked library.

        An added or deleted file can change what a same-named include resolves to, so its includers by name
        count too.
        """
        readers = {module.key: module for module in self.index.readers_of(change.key)}
        if change.kind is ChangeKind.SOURCE and change.status in ("A", "D"):
            readers.update({module.key: module for module in self.index.includers_of(change.name)})
        reached = False
        for reader in readers.values():
            for test in self._reaching(reader, change, selection):
                shown = self._shown(change.path)
                why = f"reads {shown}" if test is reader else f"links {reader.base_name}, which reads {shown}"
                selection.tests[test.key].add(why)
                reached = True
        return reached

    def _module_file(self, change: ChangedFile, selection: HostTestSelection) -> bool:
        """Select tests that build or link the changed INF, or compile one of its sources directly."""
        reached = False
        module = self.index.built_from(change.key)
        if module is not None:
            for test in self._reaching(module, change, selection):
                selection.tests[test.key].add(f"{module.base_name}: module file changed")
                reached = True
        if os.path.isfile(change.path):
            try:
                sources = InfInfo.read(change.path).sources
            except Exception as error:
                self._full(change, f"cannot parse: {error}", selection)
                return True
            for source in sources:
                for reader in self.index.readers_of(path_key(source)):
                    for test in self._reaching(reader, change, selection):
                        selection.tests[test.key].add(f"compiles a source of {self._shown(change.path)}")
                        reached = True
        return reached

    def _reaching(self, module: HostModule, change: ChangedFile, selection: HostTestSelection) -> list[HostModule]:
        """Tests that build or link the module. A DSC component no test links is compiled only by a full build."""
        tests = self.index.tests_reaching(module)
        if not tests:
            self._full(change, f"{module.base_name} is built by a host DSC and no test links it", selection)
        return tests

    def _test_folder(self, change: ChangedFile, selection: HostTestSelection) -> bool:
        tests = self.index.tests_in_folder_of(change.key)
        for test in tests:
            selection.tests[test.key].add(f"{self._shown(change.path)} is in the test's folder")
        return bool(tests)

    def _build_description(self, change: ChangedFile, selection: HostTestSelection) -> None:
        shown = self._shown(change.path)
        lowered = change.path.lower()
        # a DSC or DSC include the host build reads was already made FULL in _change
        if lowered.endswith((".dsc", ".dsc.inc")):
            selection.notes.append(f"{shown}: DSC no host test build reads")
        elif lowered.endswith(".dec"):
            if change.key in self.index.dec_files:
                selection.full_reasons.append(f"{shown}: package declaration used by host tests changed")
            else:
                selection.notes.append(f"{shown}: package declaration no host test uses")
        else:
            selection.full_reasons.append(f"{shown}: CI or build settings changed")

    def _nothing_reads(self, change: ChangedFile, selection: HostTestSelection) -> None:
        shown = self._shown(change.path)
        if change.kind is ChangeKind.UNKNOWN:
            self._full(change, "file type not known to the selector and no host test reads it", selection)
        elif change.kind is ChangeKind.NOT_HOST:
            selection.notes.append(f"{shown}: not compiled by host tests")
        elif change.kind is ChangeKind.DOCUMENT:
            selection.notes.append(f"{shown}: document")
        elif change.kind is ChangeKind.MODULE_META:
            selection.notes.append(f"{shown}: no host test builds this module or compiles its sources")
        else:
            selection.notes.append(f"{shown}: no host test reads it")

    def _full(self, change: ChangedFile, reason: str, selection: HostTestSelection) -> None:
        shown = self._shown(change.path)
        selection.unresolved[shown] = reason
        selection.full_reasons.append(f"{shown}: {reason}")

    def _in_package(self, change: ChangedFile) -> bool:
        try:
            return bool(self.edk2path.GetContainingPackage(change.path))
        except Exception:
            return False

    def _shown(self, path: str) -> str:
        """The workspace / packages path relative form of a path, '/' separated, for reports."""
        relative = None
        try:
            relative = self.edk2path.GetEdk2RelativePathFromAbsolutePath(path)
        except Exception:
            logging.debug(f"no workspace relative path for {path}")
        return (relative or path).replace("\\", "/")
