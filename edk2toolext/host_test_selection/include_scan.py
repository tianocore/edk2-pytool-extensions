##
# Copyright (c) 2026, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Include folders and forced includes from build options, and the files a set of sources reaches."""

import os
import re
from typing import Iterable


class CompilerFlags:
    """Include folders and forced includes in [BuildOptions] values.

    Folders: /I, -I, -isystem, -iquote, -idirafter, /external:I. Forced includes: /FI, -FI, -include, -imacros.
    Every tool chain's line counts, so the result is a superset of any one tool chain.
    """

    _FORCED = re.compile(r'(?:^|[\s"=])(?:[/-]FI|-include|-imacros)\s*(?:"([^"]+)"|([^\s"]+))')
    _FOLDER = re.compile(r'(?:^|[\s"=])(?:[/-]I|-isystem|-iquote|-idirafter|[/-]external:I)\s*(?:"([^"]+)"|([^\s"]+))')
    _MACRO = re.compile(r"\$\((\w+)\)")

    def __init__(self, values: Iterable[str], macros: dict[str, str]) -> None:
        """Inits the flags from [BuildOptions] values, expanding the given macros."""
        expanded = [self._expand(value, macros) for value in values]
        self.forced = ["".join(match) for value in expanded for match in self._FORCED.findall(value)]
        self.folders = ["".join(match) for value in expanded for match in self._FOLDER.findall(value)]

    @classmethod
    def _expand(cls, value: str, macros: dict[str, str]) -> str:
        """Expand macros, including macros inside macro values; a macro nothing defines is left as it is."""
        for _ in range(16):  # bounded: a macro that refers to itself must not loop
            expanded = cls._MACRO.sub(lambda m: macros.get(m.group(1), m.group(0)), value)
            if expanded == value:
                break
            value = expanded
        return value


class IncludeScanner:
    """The files a set of sources reaches through #include, and NASM / MASM include in assembly files.

    Every #if branch is taken and every same-named header on the include path is followed (a superset of any
    build). A file with a computed include (#include MACRO) is recorded, as a scan cannot follow it.
    """

    # a comment on the #include line is a space to the preprocessor; anything else after include is uncertain
    _SPACE = r"(?:[ \t]|/\*(?:[^*]|\*(?!/))*\*/)*"
    _INCLUDE = re.compile(
        rf'^{_SPACE}#{_SPACE}include{_SPACE}(?:<([^>]+)>|"([^"]+)"|([A-Za-z_]\w*)|(\S?))', re.MULTILINE
    )
    _CONTINUATION = re.compile(r"\\\r?\n")
    # Trim --asm-file turns these into #include before preprocessing, local folder first
    _ASM_OPERAND = r"(?:\"([^\"]+)\"|'([^']+)'|<([^>]+)>|([-\w./\\]+)(?=[ \t]*(?:;|$))|(\S*))"
    _NASM_INCLUDE = re.compile(rf"^[ \t]*%[ \t]*include[ \t]*{_ASM_OPERAND}", re.MULTILINE | re.IGNORECASE)
    _MASM_INCLUDE = re.compile(rf"^[ \t]*include[ \t]+{_ASM_OPERAND}", re.MULTILINE | re.IGNORECASE)
    _ASM_SUFFIXES = (".nasm", ".nasmb", ".asm", ".s", ".inc")

    def __init__(self) -> None:
        """Inits an empty scanner; results are cached across calls."""
        self._parsed: dict[str, list[tuple[str, bool]]] = {}
        self._exists: dict[str, bool] = {}
        self._targets: dict[tuple[str, tuple[str, ...]], list[str]] = {}
        self.computed: set[str] = set()

    def closure(self, sources: Iterable[str], include_dirs: Iterable[str]) -> set[str]:
        """Return the sources and every existing file they reach."""
        dirs = tuple(dict.fromkeys(os.path.normpath(folder) for folder in include_dirs))
        seen: set[str] = set()
        pending = [os.path.normpath(source) for source in sources]
        while pending:
            current = pending.pop()
            if current in seen or not self._is_file(current):
                continue
            seen.add(current)
            pending += self._targets_of(current, dirs)
        return seen

    def names(self, paths: Iterable[str]) -> set[str]:
        """Return the lower-case file names these files include, found or not."""
        return {name.rsplit("/", 1)[-1].lower() for path in paths for name, _ in self._parsed.get(path, ())}

    def resolve(self, name: str, folders: Iterable[str]) -> list[str]:
        """Return every existing file the name reaches in the folders."""
        return self._resolve(name.replace("\\", "/"), tuple(os.path.normpath(folder) for folder in folders))

    def _targets_of(self, path: str, dirs: tuple[str, ...]) -> list[str]:
        key = (path, dirs)
        if key not in self._targets:
            local = os.path.dirname(path)
            targets = []
            for name, quoted in self._includes(path):
                found = self._resolve(name, (local,)) if quoted else []
                targets += found or self._resolve(name, dirs)
            self._targets[key] = targets
        return self._targets[key]

    def _includes(self, path: str) -> list[tuple[str, bool]]:
        if path not in self._parsed:
            found = []
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                # what it includes is unknown, like a computed include
                self.computed.add(path)
                text = ""
            text = self._CONTINUATION.sub("", text)
            for angle, quote, macro, _ in self._INCLUDE.findall(text):
                if macro or not (angle or quote):
                    self.computed.add(path)
                else:
                    found.append(((angle or quote).replace("\\", "/"), bool(quote)))
            if path.lower().endswith(self._ASM_SUFFIXES):
                for pattern in (self._NASM_INCLUDE, self._MASM_INCLUDE):
                    for *names, other in pattern.findall(text):
                        name = "".join(names)
                        if name and "." in name:
                            found.append((name.replace("\\", "/"), True))
                        elif other or name:
                            self.computed.add(path)
            self._parsed[path] = found
        return self._parsed[path]

    def _resolve(self, name: str, folders: tuple[str, ...]) -> list[str]:
        found = []
        for folder in folders:
            candidate = os.path.normpath(os.path.join(folder, name))
            if self._is_file(candidate) and candidate not in found:
                found.append(candidate)
        return found

    def _is_file(self, path: str) -> bool:
        if path not in self._exists:
            self._exists[path] = os.path.isfile(path)
        return self._exists[path]
