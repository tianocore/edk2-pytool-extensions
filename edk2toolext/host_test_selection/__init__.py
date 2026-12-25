##
# Copyright (c) 2026, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Select the host-based unit tests that a set of changed files can affect.

The selection is made from source files alone, before anything is built. For each host-based unit test DSC the
index maps every test module (a HOST_APPLICATION that is not a library) to:

- the libraries it can link: NULL libraries and every instance the DSC maps each library class to, in any
  section scope, or the component's own <LibraryClasses> override, followed recursively;
- every file each of those modules reads to compile: its [Sources], and every file they reach through #include
  (or NASM / MASM include), including forced includes (/FI, -include) and include folders (/I, -I) from
  [BuildOptions].

Every !if branch of a DSC and every #if branch of a source file is taken, and every same-named header on the
include path is followed, so the index is a superset of what any one build reads. The selection can therefore
contain more tests than needed, never fewer. Whenever the index cannot prove the selection is complete, the
decision is FULL: build and run every test, as without selection.

Modules:
    paths: path keys and workspace / packages path lookup
    dsc_reader: DSC components, library mappings and build options (edk2toollib DscParser, every branch)
    include_scan: compiler include flags and the include closure of source files
    index: the index of host modules (InfParser and DecParser for INF and DEC files)
    selector: the decision for a set of changed files
"""

from edk2toolext.host_test_selection.index import HostModule, HostTestIndex, HostTestIndexBuilder
from edk2toolext.host_test_selection.selector import (
    FULL,
    SELECTED,
    ChangedFile,
    ChangeKind,
    HostTestSelection,
    HostTestSelector,
    classify,
)

__all__ = [
    "FULL",
    "SELECTED",
    "ChangedFile",
    "ChangeKind",
    "HostModule",
    "HostTestIndex",
    "HostTestIndexBuilder",
    "HostTestSelection",
    "HostTestSelector",
    "classify",
]
