##
# Copyright (c) 2026, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""The index of host test modules: what each one compiles and which libraries each test can link."""

import os
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Optional

from edk2toollib.uefi.edk2.parsers.dec_parser import DecParser
from edk2toollib.uefi.edk2.parsers.inf_parser import InfParser
from edk2toollib.uefi.edk2.path_utilities import Edk2Path

from edk2toolext.host_test_selection.dsc_reader import DscReader, in_section
from edk2toolext.host_test_selection.include_scan import CompilerFlags, IncludeScanner
from edk2toolext.host_test_selection.paths import PathFinder, path_key

# Fallback copy of gModuleTypeHeaderFile in BaseTools GenC.py, used only when the workspace has no BaseTools source
_DRIVER = ["Library/BaseLib.h", "Library/DebugLib.h", "Library/UefiBootServicesTableLib.h"]
_AUTOGEN_HEADERS = {
    "SEC": ["PiPei.h", "Library/DebugLib.h"],
    "PEI_CORE": ["PiPei.h", "Library/DebugLib.h", "Library/PeiCoreEntryPoint.h"],
    "PEIM": ["PiPei.h", "Library/DebugLib.h", "Library/PeimEntryPoint.h"],
    "DXE_CORE": ["PiDxe.h", "Library/DebugLib.h", "Library/DxeCoreEntryPoint.h"],
    "DXE_DRIVER": ["PiDxe.h", *_DRIVER, "Library/UefiDriverEntryPoint.h"],
    "DXE_SMM_DRIVER": ["PiDxe.h", *_DRIVER, "Library/UefiDriverEntryPoint.h"],
    "DXE_RUNTIME_DRIVER": ["PiDxe.h", *_DRIVER, "Library/UefiDriverEntryPoint.h"],
    "UEFI_DRIVER": ["Uefi.h", *_DRIVER, "Library/UefiDriverEntryPoint.h"],
    "UEFI_APPLICATION": ["Uefi.h", *_DRIVER, "Library/UefiApplicationEntryPoint.h"],
    "SMM_CORE": ["PiDxe.h", "Library/BaseLib.h", "Library/DebugLib.h", "Library/UefiDriverEntryPoint.h"],
    "MM_STANDALONE": ["PiMm.h", "Library/BaseLib.h", "Library/DebugLib.h", "Library/StandaloneMmDriverEntryPoint.h"],
    "MM_CORE_STANDALONE": ["PiMm.h", "Library/BaseLib.h", "Library/DebugLib.h", "Library/StandaloneMmCoreEntryPoint.h"],
}
_AUTOGEN_DEFAULT = ["Base.h", "Library/DebugLib.h"]
_INF_DEFINE = re.compile(r"^DEFINE\s+(\w+)\s*=(.*)$")
_AUTOGEN_SOURCE = os.path.join("BaseTools", "Source", "Python", "AutoGen", "GenC.py")


def read_autogen_headers(roots: Iterable[str]) -> tuple[dict[str, list[str]], Optional[str]]:
    """The headers AutoGen includes for each module type, read from the workspace's BaseTools GenC.py.

    Returns:
        (dict[str, list[str]], str): module type -> headers, and a note when the built-in copy had to be used
    """
    for root in roots:
        path = os.path.join(root, _AUTOGEN_SOURCE)
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        basic = re.search(r'^gBasicHeaderFile\s*=\s*"([^"]+)"', text, re.MULTILINE)
        block = re.search(r"^gModuleTypeHeaderFile\s*=\s*\{(.*?)^\}", text, re.MULTILINE | re.DOTALL)
        if basic and block:
            table = {}
            for module_type, names in re.findall(r"SUP_MODULE_(\w+)\s*:\s*\[([^\]]*)\]", block.group(1)):
                table[module_type] = [
                    basic.group(1) if name.strip() == "gBasicHeaderFile" else name.strip().strip("\"'")
                    for name in names.split(",")
                    if name.strip()
                ]
            if table:
                return table, None
        return dict(_AUTOGEN_HEADERS), f"{path}: AutoGen header table not recognized, using the built-in copy"
    return dict(_AUTOGEN_HEADERS), "BaseTools GenC.py not found, using the built-in AutoGen header table"


@dataclass
class InfInfo:
    """The parts of an INF the index needs.

    [BuildOptions] and every DEFINE value are read here: InfParser does not keep build options, and keeps only the
    last value of a macro, while BaseTools scopes a DEFINE to its section (such as [BuildOptions.X64]).
    """

    path: str
    base_name: str
    module_type: str
    library_class: str
    sources: list[str]
    packages: list[str]
    library_classes: list[str]
    options: list[str]
    macros: dict[str, str]
    ambiguous_macros: tuple[str, ...] = ()

    @property
    def is_test(self) -> bool:
        """A test executable: a HOST_APPLICATION that is not a library."""
        return self.module_type == "HOST_APPLICATION" and not self.library_class

    @classmethod
    def read(cls, path: str) -> "InfInfo":
        """Parse the INF at path."""
        parser = InfParser()
        parser.ParseFile(path)
        folder = os.path.dirname(path)
        options, defines = cls._read_raw(path)
        return cls(
            path=path,
            base_name=parser.Dict.get("BASE_NAME", os.path.splitext(os.path.basename(path))[0]),
            module_type=parser.Dict.get("MODULE_TYPE", "").upper(),
            library_class=parser.LibraryClass,
            sources=[os.path.normpath(os.path.join(folder, source)) for source in parser.Sources if source],
            packages=list(parser.PackagesUsed),
            library_classes=list(parser.LibrariesUsed),
            options=options,
            macros=dict(parser.LocalVars),
            ambiguous_macros=tuple(sorted(name for name, values in defines.items() if len(values) > 1)),
        )

    @staticmethod
    def _read_raw(path: str) -> tuple[list[str], dict[str, set[str]]]:
        """The [BuildOptions] values, and every value each DEFINE gives a macro, in any section."""
        options, defines, section = [], defaultdict(set), ""
        with open(path, encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = raw.split("#", 1)[0].strip()
                if line.startswith("[") and line.endswith("]"):
                    section = line[1:-1].strip().lower()
                elif match := _INF_DEFINE.match(line):
                    defines[match.group(1)].add(match.group(2).strip())
                elif line and in_section(section, "buildoptions") and "=" in line:
                    options.append(line.partition("=")[2])
        return options, defines


@dataclass(frozen=True)
class HostModule:
    """A module built by a host-based unit test DSC.

    Attributes:
        inf (str): absolute path of the module's INF
        base_name (str): BASE_NAME of the module, which is also the name of a test executable
        files (frozenset[str]): keys of every file the module reads to compile
        test (bool): a test executable rather than a library
        links (tuple[str, ...]): INF keys of every library a test executable can link
        dscs (tuple[str, ...]): absolute paths of the host DSCs that build it
        includes (frozenset[str]): lower-case names of the files its sources include, found or not
        uncertain (bool): a forced include could not be found, so not every file it reads is known
    """

    inf: str
    base_name: str
    files: frozenset
    test: bool = False
    links: tuple = ()
    dscs: tuple = ()
    includes: frozenset = frozenset()
    uncertain: bool = False

    @property
    def key(self) -> str:
        """The comparison key of the INF."""
        return path_key(self.inf)

    @property
    def folder_key(self) -> str:
        """The comparison key of the INF's folder."""
        return os.path.dirname(self.key)

    def merged(self, other: "HostModule") -> "HostModule":
        """Return the same module reached from another DSC: everything either one reads, links or names."""
        return HostModule(
            inf=self.inf,
            base_name=self.base_name,
            files=self.files | other.files,
            test=self.test or other.test,
            links=tuple(sorted(set(self.links) | set(other.links))),
            dscs=tuple(dict.fromkeys(self.dscs + other.dscs)),
            includes=self.includes | other.includes,
            uncertain=self.uncertain or other.uncertain,
        )


class HostTestIndex:
    """Which host modules read each file, which tests link each library, and what could not be resolved."""

    def __init__(
        self,
        modules: Iterable[HostModule],
        issues: Iterable[str] = (),
        notes: Iterable[str] = (),
        computed: Iterable[str] = (),
        dsc_files: Iterable[str] = (),
        dec_files: Iterable[str] = (),
    ) -> None:
        """Inits the index.

        Args:
            modules (Iterable[HostModule]): every module the host DSCs build or link
            issues (Iterable[str]): what could not be resolved; any issue makes the decision FULL
            notes (Iterable[str]): information for the report
            computed (Iterable[str]): keys of files with a computed #include
            dsc_files (Iterable[str]): keys of every DSC the host build reads
            dec_files (Iterable[str]): keys of every DEC a host module lists
        """
        self.modules = {module.key: module for module in modules}
        self.issues = list(dict.fromkeys(issues))
        self.notes = list(dict.fromkeys(notes))
        self.computed = frozenset(computed)
        self.dsc_files = frozenset(dsc_files)
        self.dec_files = frozenset(dec_files)
        self._readers: dict[str, set[str]] = defaultdict(set)
        self._linkers: dict[str, set[str]] = defaultdict(set)
        self._by_name: dict[str, set[str]] = defaultdict(set)
        for module in self.modules.values():
            for path in module.files:
                self._readers[path].add(module.key)
            for library in module.links:
                self._linkers[library].add(module.key)
            for name in module.includes:
                self._by_name[name].add(module.key)

    @property
    def tests(self) -> list[HostModule]:
        """Every test module, sorted by name."""
        return sorted((m for m in self.modules.values() if m.test), key=lambda m: (m.base_name, m.key))

    def readers_of(self, key: str) -> list[HostModule]:
        """Modules that read the file."""
        return [self.modules[k] for k in sorted(self._readers.get(key, ()))]

    def includers_of(self, name: str) -> list[HostModule]:
        """Modules whose sources include a file of this name, found or not."""
        return [self.modules[k] for k in sorted(self._by_name.get(name.lower(), ()))]

    def built_from(self, inf_key: str) -> Optional[HostModule]:
        """The module built from the INF, if a host DSC builds or links it."""
        return self.modules.get(inf_key)

    def tests_in_folder_of(self, key: str) -> list[HostModule]:
        """Tests whose INF folder holds this path: their own sources, helpers and data."""
        return [test for test in self.tests if key.startswith(test.folder_key + os.sep)]

    def tests_reaching(self, module: HostModule) -> list[HostModule]:
        """The module itself if it is a test, else every test that links it."""
        if module.test:
            return [module]
        return [self.modules[k] for k in sorted(self._linkers.get(module.key, ())) if self.modules[k].test]

    def non_test_linkers_of(self, module: HostModule) -> list[HostModule]:
        """Executables that link the module and are not tests: only a full build links them."""
        return [self.modules[k] for k in sorted(self._linkers.get(module.key, ())) if not self.modules[k].test]

    @property
    def uncertain_modules(self) -> list[HostModule]:
        """Modules that may read a header the scan cannot see."""
        return [m for m in self.modules.values() if m.uncertain or m.files & self.computed]


class HostTestIndexBuilder:
    """Builds a HostTestIndex from DSC, INF, DEC and source files.

    Each DSC is read on its own, as the build would; a module in several DSCs is merged. Parsed INF and DEC
    files and scanned sources are cached, so one builder can index several packages.
    """

    def __init__(self, edk2path: Edk2Path, defines: Optional[dict[str, str]] = None) -> None:
        """Inits the builder.

        Args:
            edk2path (Edk2Path): workspace and packages path
            defines (dict[str, str]): macro values for the DSCs, such as TARGET or TOOL_CHAIN_TAG
        """
        self.edk2path = edk2path
        self.finder = PathFinder(edk2path)
        self.defines = {"WORKSPACE": edk2path.WorkspacePath, **(defines or {})}
        self.scanner = IncludeScanner()
        self._autogen, self._autogen_note = read_autogen_headers(self.finder.roots)
        self._missing_submodules = self._submodules_not_checked_out()
        self._infs: dict[str, Optional[InfInfo]] = {}
        self._decs: dict[str, tuple[Optional[str], list[str]]] = {}
        self._reads: dict[tuple, tuple[frozenset, frozenset, bool, list[str]]] = {}
        # parse failures are cached with the result and reported again by every build() that reaches them
        self._failures: dict[str, str] = {}
        self._issues: list[str] = []
        self._notes: list[str] = []

    def build(self, dsc_files: Iterable[str], defines: Optional[dict[str, str]] = None) -> HostTestIndex:
        """Index the DSCs.

        Args:
            dsc_files (Iterable[str]): host DSCs, absolute or workspace / packages path relative
            defines (dict[str, str]): macro values for this build only, over the builder's own (such as the
                Defines of a package CI YAML)

        Returns:
            (HostTestIndex): the index; its issues list what could not be resolved
        """
        build_defines = {**self.defines, **(defines or {})}
        self._issues, self._notes = [], []
        if self._autogen_note:
            # a table this reader cannot read may list headers the built-in copy lacks
            (self._issues if "not recognized" in self._autogen_note else self._notes).append(self._autogen_note)
        modules: dict[str, HostModule] = {}
        dsc_keys: set[str] = set()
        for dsc in dsc_files:
            found = self.finder.find(dsc)
            if not found:
                self._issues.append(f"host DSC {dsc} not found")
                continue
            reader = DscReader(self.edk2path, self.finder, build_defines)
            reader.read(found)
            self._issues += reader.issues
            dsc_keys |= {path_key(path) for path in reader.files}
            self._add_dsc(modules, reader, found)
        # the scanner and DEC caches are shared by every build; keep only what this build's modules read
        read = {path for module in modules.values() for path in module.files}
        computed_paths = sorted(path for path in self.scanner.computed if path_key(path) in read)
        computed = {path_key(path) for path in computed_paths}
        notes = self._notes + [f"{path} has a computed #include" for path in computed_paths]
        dec_keys = set()
        for module in modules.values():
            info = self._inf(module.inf)
            for package in info.packages if info else ():
                dec = self._decs.get(package, (None,))[0]
                if dec:
                    dec_keys.add(path_key(dec))
        if not any(module.test for module in modules.values()):
            self._issues.append("no test module found in the host DSCs")
        return HostTestIndex(modules.values(), self._issues, notes, computed, dsc_keys, dec_keys)

    def _add_dsc(self, modules: dict[str, HostModule], reader: DscReader, dsc: str) -> None:
        for component, scope in reader.components.items():
            info = self._inf(component)
            if info is None:
                continue
            # every executable links; a library component is only compiled
            links = info.is_test or not info.library_class
            libraries = self._libraries(component, scope.libraries, reader.library_map) if links else set()
            for library in libraries:
                self._merge(modules, self._module(library, reader.options, reader.macros, set(), False, dsc))
            options = scope.options + reader.options
            self._merge(modules, self._module(component, options, reader.macros, libraries, info.is_test, dsc))

    @staticmethod
    def _merge(modules: dict[str, HostModule], module: Optional[HostModule]) -> None:
        if module is None:
            return
        modules[module.key] = modules[module.key].merged(module) if module.key in modules else module

    def _module(
        self, inf_path: str, options: list[str], macros: dict[str, str], libraries: set[str], test: bool, dsc: str
    ) -> Optional[HostModule]:
        info = self._inf(inf_path)
        if info is None:
            return None
        files, names, uncertain = self._read(info, tuple(info.options + options), macros)
        return HostModule(
            inf=inf_path,
            base_name=info.base_name,
            files=files,
            test=test,
            links=tuple(sorted(path_key(library) for library in libraries)),
            dscs=(dsc,),
            includes=names,
            uncertain=uncertain,
        )

    def _read(self, info: InfInfo, options: tuple, macros: dict[str, str]) -> tuple[frozenset, frozenset, bool]:
        """Every file the module reads to compile: its sources, what they include, and forced includes."""
        key = (info.path, options, tuple(sorted(macros.items())))
        if key in self._reads:
            self._issues += self._reads[key][3]
        else:
            first_issue = len(self._issues)
            folder = os.path.dirname(info.path)
            for name in info.ambiguous_macros:
                self._issues.append(f"{info.path}: macro {name} is defined with more than one value")
            # MODULE_DIR is a build macro (the INF folder) that build options can use
            flags = CompilerFlags(options, {**macros, "MODULE_DIR": folder, **info.macros})
            for name in [*info.sources, *flags.folders, *flags.forced]:
                if "$(" in name:
                    self._issues.append(f"{info.path}: unresolved macro in {name}")
            sources = [self._source(info, source) for source in info.sources]
            for source in sources:
                # in a submodule that is not checked out, what the source includes is unknown
                if not os.path.isfile(source) and (submodule := self._missing_submodule(source)):
                    self._issues.append(f"{info.path}: source {source} is in submodule {submodule}, not checked out")
            folder = os.path.dirname(info.path)
            # BaseTools puts the folder of every listed source on the include path
            dirs = list(dict.fromkeys(os.path.dirname(source) for source in sources))
            for name in flags.folders:
                found = self.finder.folders(name, folder)
                if not found and (submodule := self._missing_submodule(name, folder)):
                    self._issues.append(
                        f"{info.path}: include folder {name} is in submodule {submodule}, not checked out"
                    )
                dirs += found
            dirs += self._include_dirs(info)
            forced, uncertain = [], False
            for name in flags.forced:
                found = self.scanner.resolve(name, [folder, *dirs])
                if not found and (path := self.finder.find(name, folder)):
                    found = [path]
                if found:
                    forced += found
                else:
                    uncertain = True
                    self._notes.append(f"{info.path}: forced include {name} not found")
            # PcdLib.h only when the module uses PCDs; counting it always is a superset
            autogen = [*self._autogen.get(info.module_type, _AUTOGEN_DEFAULT), "Library/PcdLib.h"]
            for name in autogen:
                forced += self.scanner.resolve(name, dirs)
            # a listed source that is missing still belongs to the module: its deletion must select the module
            files = self.scanner.closure([*sources, *forced, info.path], dirs) | set(sources) | set(info.sources)
            names = self.scanner.names(files) | {
                os.path.basename(name.replace("\\", "/")).lower() for name in [*flags.forced, *autogen]
            }
            keys = frozenset(path_key(path) for path in files)
            self._reads[key] = (keys, frozenset(names), uncertain, self._issues[first_issue:])
        return self._reads[key][:3]

    def _libraries(self, component: str, overrides: dict[str, set[str]], mapping: dict[str, set[str]]) -> set[str]:
        """Every library instance the component could link.

        NULL libraries, then the component's library classes and each library's, recursively. Both the component's
        own <LibraryClasses> mapping and every instance the DSC maps the class to, in any scope, count: an override
        can sit in an !if branch the build does not take, or apply to only one listing of the component.
        """
        linked = set(overrides.get("NULL", ())) | set(mapping.get("NULL", ()))
        pending = list(self._inf(component).library_classes)
        for library in linked:
            info = self._inf(library)
            pending += info.library_classes if info else []
        visited: set[str] = set()
        while pending:
            library_class = pending.pop()
            if library_class in visited:
                continue
            visited.add(library_class)
            for instance in set(overrides.get(library_class, ())) | set(mapping.get(library_class, ())):
                if instance not in linked and instance != component:
                    linked.add(instance)
                    info = self._inf(instance)
                    pending += info.library_classes if info else []
        return linked

    def _submodules_not_checked_out(self) -> list[str]:
        """Keys of the submodule folders listed in .gitmodules of each root that are missing or empty."""
        missing = []
        for root in self.finder.roots:
            gitmodules = os.path.join(root, ".gitmodules")
            if not os.path.isfile(gitmodules):
                continue
            with open(gitmodules, encoding="utf-8", errors="replace") as handle:
                for relative in re.findall(r"^\s*path\s*=\s*(.+?)\s*$", handle.read(), re.MULTILINE):
                    folder = os.path.join(root, relative)
                    if not os.path.isdir(folder) or not os.listdir(folder):
                        missing.append(path_key(folder))
        return missing

    def _missing_submodule(self, name: str, near: Optional[str] = None) -> Optional[str]:
        """The submodule that is not checked out and would hold the path, or None."""
        for candidate in self.finder.candidates(name, near):
            key = path_key(candidate)
            for submodule in self._missing_submodules:
                if key == submodule or key.startswith(submodule + os.sep):
                    return submodule
        return None

    def _source(self, info: InfInfo, source: str) -> str:
        """A [Sources] entry is relative to the INF folder, or a workspace / packages path relative path."""
        if os.path.isfile(source):
            return source
        relative = os.path.relpath(source, os.path.dirname(info.path))
        return self.finder.find(relative) or source

    def _inf(self, path: str) -> Optional[InfInfo]:
        if path not in self._infs:
            try:
                self._infs[path] = InfInfo.read(path)
            except Exception as error:
                self._failures[path] = f"cannot parse {path}: {error}"
                self._infs[path] = None
        if path in self._failures:
            self._issues.append(self._failures[path])
        return self._infs[path]

    def _include_dirs(self, info: InfInfo) -> list[str]:
        """The module folder, then for each package its own folder and its DEC [Includes], as BaseTools does."""
        dirs = [os.path.dirname(info.path)]
        for package in info.packages:
            if package not in self._decs:
                dec = self.finder.find(package)
                includes: list[str] = []
                if dec is None:
                    self._failures[package] = f"{info.path}: package {package} not found"
                else:
                    try:
                        parser = DecParser()
                        parser.ParseFile(dec)
                        root = os.path.dirname(dec)
                        includes = [root] + [os.path.normpath(os.path.join(root, p)) for p in parser.IncludePaths]
                        missing = [p for p in includes if not os.path.isdir(p) and self._missing_submodule(p)]
                        if missing:
                            self._failures[package] = (
                                f"{dec}: include folder {missing[0]} is in a submodule not checked out"
                            )
                    except Exception as error:
                        self._failures[package] = f"cannot parse {dec}: {error}"
                self._decs[package] = (dec, includes)
            if package in self._failures:
                self._issues.append(self._failures[package])
            dirs += self._decs[package][1]
        return dirs
