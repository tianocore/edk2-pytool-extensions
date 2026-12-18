##
# Copyright (c) 2026, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Path keys and workspace / packages path lookup shared by the host test selection modules."""

import os
from typing import Optional

from edk2toollib.uefi.edk2.path_utilities import Edk2Path


def path_key(path: str) -> str:
    """Return the comparison key of a path: absolute, normalized, case-folded where the file system ignores case."""
    return os.path.normcase(os.path.normpath(os.path.abspath(path)))


class PathFinder:
    """Finds a workspace or package path relative file the way BaseTools does: the workspace, then PACKAGES_PATH."""

    def __init__(self, edk2path: Edk2Path) -> None:
        """Inits the finder with the roots of an Edk2Path."""
        roots = [edk2path.WorkspacePath, *edk2path.PackagePathList]
        self.roots = list(dict.fromkeys(os.path.normpath(root) for root in roots))

    def find(self, relative: str, near: Optional[str] = None) -> Optional[str]:
        """Return the first existing file the relative path names, near a folder first, or None."""
        for candidate in self.candidates(relative, near):
            if os.path.isfile(candidate):
                return candidate
        return None

    def folders(self, relative: str, near: Optional[str] = None) -> list[str]:
        """Return every existing folder the relative path names."""
        return [candidate for candidate in self.candidates(relative, near) if os.path.isdir(candidate)]

    def candidates(self, relative: str, near: Optional[str] = None) -> list[str]:
        """Every path the relative path can name: near a folder first, then each root."""
        relative = relative.strip().replace("\\", "/")
        if os.path.isabs(relative):
            return [os.path.normpath(relative)]
        bases = ([near] if near else []) + self.roots
        return [os.path.normpath(os.path.join(base, relative)) for base in bases]
