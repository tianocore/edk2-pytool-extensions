##
# Copyright (c) 2026, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Components, library mappings and build options of a host test DSC, with every !if branch taken.

edk2toollib's DscParser does the reading (macros, !include, sections). It is told to treat every conditional block
as active, so the result is a superset of any one configuration. Its expanded lines are then walked here for the
per-component <LibraryClasses> and <BuildOptions> and the [BuildOptions] values, which DscParser does not keep.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from edk2toollib.uefi.edk2.parsers.dsc_parser import DscParser
from edk2toollib.uefi.edk2.path_utilities import Edk2Path

from edk2toolext.host_test_selection.paths import PathFinder

# !error and !message too: with every branch active, an !error meant for a rejected configuration is reached
_SKIPPED_DIRECTIVES = {"!if", "!ifdef", "!ifndef", "!elseif", "!else", "!endif", "!error", "!message"}
# DEFINE NAME = value, EDK_GLOBAL NAME = value, or NAME = value (a [Defines] keyword, which is also a macro)
_MACRO_ASSIGNMENT = re.compile(r"^(?:(DEFINE|EDK_GLOBAL)\s+)?([A-Za-z_]\w*)\s*=(.*)$")
_MACRO_REFERENCE = re.compile(r"\$\((\w+)\)")


def in_section(section: str, name: str) -> bool:
    """Return True for [Name], [Name.X64], [Name.common.HOST_APPLICATION, Name.IA32] and so on."""
    return any(part.strip().split(".")[0] == name for part in section.split(","))


class _AllBranchesDscParser(DscParser):
    """A DscParser that treats every !if, !ifdef, !elseif and !else block as active."""

    def ProcessConditional(self, text: str) -> bool:
        """Consume a conditional, !error or !message directive without evaluating it."""
        return text.split()[0].lower() in _SKIPPED_DIRECTIVES

    def InActiveCode(self) -> bool:
        """Every line is active."""
        return True

    def _parse_libraries(self) -> None:
        """Not needed: the library mappings are read from the expanded lines."""

    def _parse_components(self) -> None:
        """Not needed: the components are read from the expanded lines."""


@dataclass
class ComponentScope:
    """What a DSC sets for one component between its braces."""

    libraries: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    options: list[str] = field(default_factory=list)


class DscReader:
    """Reads one host test DSC. Anything that cannot be resolved is recorded in issues, which makes the decision FULL.

    Attributes:
        components (dict[str, ComponentScope]): INF path of every component -> what the DSC sets for it
        library_map (dict[str, set[str]]): library class -> every INF path the DSC maps it to, in any scope
        options (list[str]): [BuildOptions] values
        macros (dict[str, str]): macro values after reading
        files (list[str]): the DSC and every file it includes
        issues (list[str]): what could not be resolved
    """

    def __init__(self, edk2path: Edk2Path, finder: PathFinder, defines: dict[str, str]) -> None:
        """Inits the reader with the workspace, a path finder and the macros known before the DSC is read."""
        self._edk2path = edk2path
        self._finder = finder
        self._defines = dict(defines)
        self.components: dict[str, ComponentScope] = {}
        self.library_map: dict[str, set[str]] = defaultdict(set)
        self.options: list[str] = []
        self.macros: dict[str, str] = {}
        self.files: list[str] = []
        self.issues: list[str] = []

    def read(self, dsc: str) -> None:
        """Read the DSC and everything it includes."""
        parser = _AllBranchesDscParser()
        parser.SetEdk2Path(self._edk2path)
        parser.SetInputVars(self._defines)
        try:
            parser.ParseFile(dsc)
        except RecursionError:
            self.issues.append(f"{dsc}: !include cycle")
            return
        except Exception as error:
            self.issues.append(f"{dsc}: cannot read: {error!r}")
            return
        self.files = sorted(parser.GetAllDscPaths())
        self.macros = {**parser.LocalVars, **self._defines}
        self._check_defines(parser.Lines, dsc)
        self._walk(parser.Lines, dsc)

    def _check_defines(self, lines: list[str], dsc: str) -> None:
        """With every branch taken only a macro's last value is used, so a macro with several values is an issue.

        Macros are DEFINE and EDK_GLOBAL statements and [Defines] keywords. A macro given as an input define is
        not checked: the input value wins, in BaseTools and in DscParser. A macro the DSC files use only in
        conditionals is not checked either, as every branch is taken anyway; an EDK_GLOBAL macro always is, as
        INF files can use it.
        """
        values: dict[str, set[str]] = defaultdict(set)
        global_names: set[str] = set()
        section = ""
        for line in lines:
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip().lower()
                continue
            match = _MACRO_ASSIGNMENT.match(line)
            if match and (match.group(1) or in_section(section, "defines")):
                values[match.group(2)].add(match.group(3).strip())
                if match.group(1) == "EDK_GLOBAL":
                    global_names.add(match.group(2))
        used = self._used_outside_conditionals()
        for name in sorted(values):
            if len(values[name]) > 1 and name not in self._defines and (name in global_names or name in used):
                self.issues.append(f"{dsc}: macro {name} is defined with more than one value")

    def _used_outside_conditionals(self) -> set[str]:
        """Names of the macros the DSC files use in anything but a conditional, !error or !message directive."""
        used: set[str] = set()
        for path in self.files:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for raw in handle:
                    line = raw.split("#", 1)[0].strip()
                    words = line.split(maxsplit=1)
                    if words and words[0].lower() in _SKIPPED_DIRECTIVES:
                        continue
                    used.update(_MACRO_REFERENCE.findall(line))
        return used

    def _walk(self, lines: list[str], dsc: str) -> None:
        # components whose braces are open: more than one when !if/!else branches open components sharing a body
        section, component, scope = "", None, ""
        for line in lines:
            if line.startswith(("!", "DEFINE ")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section, component, scope = line[1:-1].strip().lower(), None, ""
            elif component is not None and not (in_section(section, "components") and line.endswith("{")):
                component, scope = self._component_body(line, component, scope, dsc)
            elif in_section(section, "components"):
                found = self._find(line.rstrip("{").strip(), dsc, "component")
                if found:
                    self.components.setdefault(found, ComponentScope())
                if line.endswith("{"):
                    component, scope = [*(component or []), *([found] if found else [])], ""
            elif in_section(section, "libraryclasses") and "|" in line:
                name, _, inf = line.partition("|")
                self._map_library(self.library_map, name.strip(), inf, dsc)
            elif in_section(section, "buildoptions") and "=" in line:
                self.options.append(line.partition("=")[2])

    def _component_body(self, line: str, components: list, scope: str, dsc: str) -> tuple[Optional[list], str]:
        """Apply one body line to every open component; an unresolved one is left out, and the body ends at '}'."""
        if line == "}":
            return None, ""
        if line.startswith("<"):
            return components, line.lower()
        for component in components:
            if scope == "<libraryclasses>" and "|" in line:
                name, _, inf = line.partition("|")
                self._map_library(self.components[component].libraries, name.strip(), inf, dsc)
            elif scope == "<buildoptions>" and "=" in line:
                self.components[component].options.append(line.partition("=")[2])
        return components, scope

    def _map_library(self, mapping: dict[str, set[str]], name: str, inf: str, dsc: str) -> None:
        found = self._find(inf.strip(), dsc, f"library {name}")
        if found:
            mapping[name].add(found)

    def _find(self, relative: str, dsc: str, what: str) -> Optional[str]:
        relative = relative.split()[0] if relative.split() else relative
        if "$(" in relative:
            self.issues.append(f"{dsc}: unresolved macro in {what} {relative}")
            return None
        found = self._finder.find(relative)
        if not found:
            self.issues.append(f"{dsc}: {what} {relative} not found")
        return found
