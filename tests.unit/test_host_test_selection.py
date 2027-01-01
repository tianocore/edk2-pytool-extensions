# @file test_host_test_selection.py
# Unit tests for host_test_selection and the host test selection mode of edk2_pr_eval.
##
# Copyright (c) 2026, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Unit tests for host_test_selection and the host test selection mode of edk2_pr_eval."""

import json
import os
from pathlib import Path
from unittest import mock

import pytest
from edk2toolext import host_test_selection as hts
from edk2toolext.environment import shell_environment
from edk2toolext.environment.var_dict import VarDict
from edk2toolext.invocables.edk2_pr_eval import Edk2PrEval, PrEvalSettingsManager
from edk2toollib.uefi.edk2.path_utilities import Edk2Path

TEST_INF = (
    "[Defines]\n  BASE_NAME = {name}\n  MODULE_TYPE = HOST_APPLICATION\n[Sources]\n{sources}[Packages]\n  Pkg/Pkg.dec\n"
)

FILES = {
    "Pkg/Pkg.dec": "[Defines]\n  PACKAGE_NAME = Pkg\n[Includes]\n  Include\n",
    "Pkg/Include/Shared.h": "#include <Deep.h>\n",
    "Pkg/Include/Deep.h": "// reached only through Shared.h\n",
    "Pkg/Include/Lonely.h": "// no host module includes it\n",
    "Pkg/Include/Library/FooLib.h": "// FooLib interface\n",
    "Pkg/Library/FooLib/Foo.c": "#include <Library/FooLib.h>\n",
    "Pkg/Library/FooLib/FooLib.inf": "[Defines]\n  BASE_NAME = FooLib\n  MODULE_TYPE = BASE\n  LIBRARY_CLASS = FooLib\n"
    "[Sources]\n  Foo.c\n[Packages]\n  Pkg/Pkg.dec\n",
    "Pkg/Test/FooTest/FooTest.cpp": "#include <Library/FooLib.h>\n",
    "Pkg/Test/FooTest/FooTest.inf": TEST_INF.format(name="FooTest", sources="  FooTest.cpp\n")
    + "[LibraryClasses]\n  FooLib\n",
    "Pkg/Bar/Bar.c": "#include <Shared.h>\n",
    "Pkg/Bar/Bar.inf": "[Defines]\n  BASE_NAME = Bar\n  MODULE_TYPE = DXE_DRIVER\n[Sources]\n  Bar.c\n",
    "Pkg/Test/BarTest/BarTest.cpp": '#include "../../Bar/Bar.c"\n',
    "Pkg/Test/BarTest/BarTest.inf": TEST_INF.format(name="BarTest", sources="  BarTest.cpp\n"),
    "Pkg/Test/PkgHostTest.dsc": "[Defines]\n  PLATFORM_NAME = PkgHostTest\n  DEFINE TESTS = Pkg/Test\n"
    "[LibraryClasses.common.HOST_APPLICATION]\n  FooLib|Pkg/Library/FooLib/FooLib.inf\n"
    "[Components]\n  $(TESTS)/FooTest/FooTest.inf\n!include Pkg/Test/More.dsc.inc\n",
    "Pkg/Test/More.dsc.inc": "!if $(SOME_FLAG) == TRUE\n  Pkg/Test/BarTest/BarTest.inf {\n    <BuildOptions>\n"
    "      *_*_*_CC_FLAGS = -D X\n  }\n!endif\n",
    "Pkg/Pkg.dsc": "[Defines]\n  PLATFORM_NAME = Pkg\n",
    "Pkg/Pkg.ci.yaml": '{"HostUnitTestCompilerPlugin": {"DscPath": "Test/PkgHostTest.dsc"}}\n',
    "Pkg/Readme.md": "# Pkg\n",
    "Pkg/Acpi/Table.asl": "DefinitionBlock () {}\n",
    "Pkg/Odd.xyz": "?\n",
    "Other/Other.dec": "[Defines]\n  PACKAGE_NAME = Other\n",
    "Other/Other.dsc": "[Defines]\n  PLATFORM_NAME = Other\n",
    "BaseTools/Source/Python/build/build.py": "# build\n",
    "OutsideFile.py": "# outside every package\n",
}


class Tree:
    """A small workspace with two host tests: FooTest links FooLib, BarTest compiles Bar.c directly."""

    def __init__(self, root: Path) -> None:
        """Write the files under root."""
        self.root = root
        for path, text in FILES.items():
            self.write(path, text)

    def write(self, relative: str, text: str) -> Path:
        """Write one file, creating its folder."""
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def edk2path(self) -> Edk2Path:
        """The Edk2Path of the workspace."""
        return Edk2Path(str(self.root), [])

    def index(self, *dscs: str) -> hts.HostTestIndex:
        """Index the host DSCs (default: Pkg/Test/PkgHostTest.dsc)."""
        builder = hts.HostTestIndexBuilder(self.edk2path())
        return builder.build(list(dscs) or ["Pkg/Test/PkgHostTest.dsc"])

    def select(self, *changes: object, index: hts.HostTestIndex = None) -> hts.HostTestSelection:
        """Select for changed files given as 'path' or ('path', status)."""
        changed = []
        for change in changes:
            path, status = (change, "M") if isinstance(change, str) else change
            changed.append(hts.ChangedFile(str(self.root / path), status))
        return hts.HostTestSelector(index or self.index(), self.edk2path()).select(changed)


def names(tree: Tree, selection: hts.HostTestSelection) -> list:
    """Base names of the selected tests."""
    index = tree.index()
    return sorted(index.modules[key].base_name for key in selection.tests)


@pytest.fixture
def tree(tmp_path: Path) -> Tree:
    """A fresh workspace for each test."""
    return Tree(tmp_path)


def test_index_reads_components_through_macros_includes_and_every_if_branch(tree: Tree) -> None:
    """BarTest sits in an !include, inside an !if that is false for any defines given: it is still indexed."""
    index = tree.index()
    assert index.issues == []
    assert [test.base_name for test in index.tests] == ["BarTest", "FooTest"]


def test_error_directive_in_an_inactive_branch_does_not_stop_the_index(tree: Tree) -> None:
    """With every branch taken, an !error meant for a rejected configuration is reached and must be skipped."""
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        "[Defines]\n  PLATFORM_NAME = PkgHostTest\n  DEFINE TESTS = Pkg/Test\n"
        "!if $(MODE) == GOOD\n!else\n  !error MODE must be GOOD\n!endif\n"
        + FILES["Pkg/Test/PkgHostTest.dsc"].split("DEFINE TESTS = Pkg/Test\n", 1)[1],
    )
    index = tree.index()
    assert index.issues == []
    assert [test.base_name for test in index.tests] == ["BarTest", "FooTest"]


def test_test_source_change_selects_that_test(tree: Tree) -> None:
    """A test's own source selects only that test."""
    selection = tree.select("Pkg/Test/FooTest/FooTest.cpp")
    assert selection.decision == hts.SELECTED
    assert names(tree, selection) == ["FooTest"]


def test_library_change_reaches_a_test_through_linking(tree: Tree) -> None:
    """A library source selects the tests that link the library, from the DSC's scoped [LibraryClasses]."""
    selection = tree.select("Pkg/Library/FooLib/Foo.c")
    assert (selection.decision, names(tree, selection)) == (hts.SELECTED, ["FooTest"])
    assert any("links FooLib" in why for why in next(iter(selection.tests.values())))


def test_source_compiled_directly_by_a_test_selects_it(tree: Tree) -> None:
    """A production file #included by a test source selects that test only."""
    assert names(tree, tree.select("Pkg/Bar/Bar.c")) == ["BarTest"]


def test_header_reached_through_another_header_is_followed(tree: Tree) -> None:
    """Deep.h is only reached through Shared.h, which Bar.c includes."""
    assert names(tree, tree.select("Pkg/Include/Deep.h")) == ["BarTest"]


def test_header_no_host_module_reads_is_a_note(tree: Tree) -> None:
    """A modified header no host module reads selects nothing and is reported."""
    selection = tree.select("Pkg/Include/Lonely.h")
    assert (selection.decision, dict(selection.tests)) == (hts.SELECTED, {})
    assert any("no host test reads it" in note for note in selection.notes)


def test_added_header_selects_tests_that_include_that_name(tree: Tree) -> None:
    """A new header can change what an existing #include resolves to."""
    tree.write("Pkg/Bar/Bar.c", "#include <Shared.h>\n#include <Future.h>\n")
    index = tree.index()
    tree.write("Pkg/Include/Future.h", "// added by the change\n")
    assert names(tree, tree.select(("Pkg/Include/Future.h", "A"), index=index)) == ["BarTest"]


def test_added_header_shadowing_an_existing_one_selects_its_includers(tree: Tree) -> None:
    """A new Shared.h in another include folder selects every test that includes Shared.h."""
    tree.write("Pkg/Pkg.dec", FILES["Pkg/Pkg.dec"] + "  Include2\n")
    tree.write("Pkg/Include2/Shared.h", "// added\n")
    assert names(tree, tree.select(("Pkg/Include2/Shared.h", "A"))) == ["BarTest"]


def test_deleted_header_selects_its_former_readers(tree: Tree) -> None:
    """The index is built from the change, where the header is gone: its includers by name still count."""
    (tree.root / "Pkg/Include/Deep.h").unlink()
    selection = tree.select(("Pkg/Include/Deep.h", "D"))
    assert (selection.decision, names(tree, selection)) == (hts.SELECTED, ["BarTest"])


def test_deleted_source_listed_by_a_test_selects_it(tree: Tree) -> None:
    """A source an INF still lists but that is gone belongs to that module."""
    tree.write("Pkg/Test/BarTest/BarTest.inf", TEST_INF.format(name="BarTest", sources="  BarTest.cpp\n  Gone.c\n"))
    assert names(tree, tree.select(("Pkg/Test/BarTest/Gone.c", "D"))) == ["BarTest"]


def test_source_in_a_submodule_not_checked_out_is_full(tree: Tree) -> None:
    """A listed source inside a submodule that is not checked out makes the index incomplete."""
    tree.write(".gitmodules", '[submodule "sub"]\n\tpath = Pkg/Submodule\n\turl = https://example.invalid/sub\n')
    tree.write(
        "Pkg/Test/BarTest/BarTest.inf",
        TEST_INF.format(name="BarTest", sources="  BarTest.cpp\n  ../../Submodule/S.c\n"),
    )
    selection = tree.select("Pkg/Submodule/include/S.h")
    assert selection.decision == hts.FULL
    assert any("S.c is in submodule" in reason for reason in selection.full_reasons)


def test_dec_include_folder_in_a_submodule_not_checked_out_is_full(tree: Tree) -> None:
    """A DEC [Includes] folder inside a submodule that is not checked out makes the index incomplete."""
    tree.write(".gitmodules", '[submodule "sub"]\n\tpath = Pkg/Submodule\n\turl = https://example.invalid/sub\n')
    tree.write("Pkg/Pkg.dec", FILES["Pkg/Pkg.dec"] + "  Submodule/include\n")
    selection = tree.select("Pkg/Bar/Bar.c")
    assert selection.decision == hts.FULL
    assert any("submodule not checked out" in reason for reason in selection.full_reasons)
    tree.write("Pkg/Submodule/include/Sub.h", "// checked out\n")
    assert tree.select("Pkg/Bar/Bar.c").decision == hts.SELECTED


def test_include_folder_flag_in_a_submodule_not_checked_out_is_full(tree: Tree) -> None:
    """An -I folder inside a submodule that is not checked out makes the index incomplete.

    Any other missing folder does not: upstream DSCs name some that do not exist.
    """
    tree.write(".gitmodules", '[submodule "sub"]\n\tpath = Pkg/Submodule\n\turl = https://example.invalid/sub\n')
    inf = FILES["Pkg/Test/BarTest/BarTest.inf"] + "[BuildOptions]\n  GCC:*_*_*_CC_FLAGS = -I{folder}\n"
    tree.write("Pkg/Test/BarTest/BarTest.inf", inf.format(folder="$(WORKSPACE)/Pkg/Submodule/include"))
    selection = tree.select("Pkg/Bar/Bar.c")
    assert selection.decision == hts.FULL
    assert any("not checked out" in reason for reason in selection.full_reasons)
    tree.write("Pkg/Test/BarTest/BarTest.inf", inf.format(folder="$(WORKSPACE)/Pkg/NoSuchFolder"))
    assert tree.select("Pkg/Bar/Bar.c").decision == hts.SELECTED


def test_test_data_file_selects_its_test(tree: Tree) -> None:
    """A helper or data file in a test's folder selects that test."""
    tree.write("Pkg/Test/BarTest/Data/Sample.bin", "data")
    assert names(tree, tree.select("Pkg/Test/BarTest/Data/Sample.bin")) == ["BarTest"]


def test_forced_include_and_include_folder_flags_are_followed(tree: Tree) -> None:
    """-include and -I in an INF [BuildOptions] put files on the module's read set."""
    tree.write("Pkg/Fixup/Fixup.h", "#include <Extra.h>\n")
    tree.write("Pkg/Fixup/Inc/Extra.h", "// via -I\n")
    tree.write(
        "Pkg/Test/BarTest/BarTest.inf",
        FILES["Pkg/Test/BarTest/BarTest.inf"] + "[BuildOptions]\n  GCC:*_*_*_CC_FLAGS = -include "
        "$(WORKSPACE)/Pkg/Fixup/Fixup.h -I$(WORKSPACE)/Pkg/Fixup/Inc\n",
    )
    assert names(tree, tree.select("Pkg/Fixup/Fixup.h")) == ["BarTest"]
    assert names(tree, tree.select("Pkg/Fixup/Inc/Extra.h")) == ["BarTest"]


def test_msvc_forced_include_in_component_build_options_is_followed(tree: Tree) -> None:
    """/FI in a component's <BuildOptions> in the DSC counts."""
    tree.write("Pkg/Fixup/Forced.h", "// forced\n")
    tree.write(
        "Pkg/Test/More.dsc.inc",
        "  Pkg/Test/BarTest/BarTest.inf {\n    <BuildOptions>\n"
        "      MSFT:*_*_*_CC_FLAGS = /FI$(WORKSPACE)/Pkg/Fixup/Forced.h\n  }\n",
    )
    assert names(tree, tree.select("Pkg/Fixup/Forced.h")) == ["BarTest"]


@pytest.mark.parametrize(
    "flags",
    [
        "-isystem $(WORKSPACE)/Pkg/Fixup/Inc",
        "-iquote$(WORKSPACE)/Pkg/Fixup/Inc",
        "-idirafter $(WORKSPACE)/Pkg/Fixup/Inc",
        "/external:I$(WORKSPACE)/Pkg/Fixup/Inc",
        "-imacros $(WORKSPACE)/Pkg/Fixup/Inc/Extra.h",
        "-FI$(WORKSPACE)/Pkg/Fixup/Inc/Extra.h",
        "-include$(WORKSPACE)/Pkg/Fixup/Inc/Extra.h",
    ],
)
def test_other_include_flag_forms_are_followed(tree: Tree, flags: str) -> None:
    """GCC, clang and MSVC include-folder and forced-include spellings all put the header on the read set."""
    tree.write("Pkg/Fixup/Inc/Extra.h", "// via a flag\n")
    tree.write("Pkg/Bar/Bar.c", "#include <Shared.h>\n#include <Extra.h>\n")
    tree.write(
        "Pkg/Test/BarTest/BarTest.inf",
        FILES["Pkg/Test/BarTest/BarTest.inf"] + f"[BuildOptions]\n  *_*_*_CC_FLAGS = {flags}\n",
    )
    assert names(tree, tree.select("Pkg/Fixup/Inc/Extra.h")) == ["BarTest"]


def test_autogen_headers_are_read_by_every_module(tree: Tree) -> None:
    """AutoGen.h and AutoGen.c include Base.h, DebugLib.h and PcdLib.h even when no source does."""
    tree.write("Pkg/Include/Base.h", "//\n")
    tree.write("Pkg/Include/Library/PcdLib.h", "//\n")
    assert names(tree, tree.select("Pkg/Include/Base.h")) == ["BarTest", "FooTest"]
    assert names(tree, tree.select("Pkg/Include/Library/PcdLib.h")) == ["BarTest", "FooTest"]


def test_inf_macro_in_an_include_flag_is_expanded(tree: Tree) -> None:
    """An INF DEFINE used in its own [BuildOptions] include flag is expanded like BaseTools does."""
    tree.write("Pkg/Fixup/Inc/Extra.h", "// via an INF macro\n")
    tree.write("Pkg/Bar/Bar.c", "#include <Shared.h>\n#include <Extra.h>\n")
    tree.write(
        "Pkg/Test/BarTest/BarTest.inf",
        FILES["Pkg/Test/BarTest/BarTest.inf"].replace("[Defines]\n", "[Defines]\n  DEFINE INC = Pkg/Fixup/Inc\n")
        + "[BuildOptions]\n  *_*_*_CC_FLAGS = -I$(WORKSPACE)/$(INC)\n",
    )
    assert names(tree, tree.select("Pkg/Fixup/Inc/Extra.h")) == ["BarTest"]


def test_unresolved_macro_in_an_include_flag_is_full(tree: Tree) -> None:
    """An include flag with a macro nothing defines makes the index incomplete."""
    tree.write(
        "Pkg/Test/BarTest/BarTest.inf",
        FILES["Pkg/Test/BarTest/BarTest.inf"] + "[BuildOptions]\n  *_*_*_CC_FLAGS = -I$(NOT_DEFINED)/Inc\n",
    )
    selection = tree.select("Pkg/Bar/Bar.c")
    assert selection.decision == hts.FULL
    assert any("unresolved macro in $(NOT_DEFINED)/Inc" in reason for reason in selection.full_reasons)


def test_autogen_headers_come_from_the_workspace_basetools(tree: Tree) -> None:
    """The AutoGen header table is read from BaseTools GenC.py, so a header BaseTools adds is followed."""
    tree.write("Pkg/Include/Library/NewAutoGen.h", "//\n")
    tree.write(
        "BaseTools/Source/Python/AutoGen/GenC.py",
        'gBasicHeaderFile = "Base.h"\n\ngModuleTypeHeaderFile = {\n'
        '    SUP_MODULE_BASE : [gBasicHeaderFile, "Library/DebugLib.h"],\n'
        '    SUP_MODULE_HOST_APPLICATION : [gBasicHeaderFile, "Library/NewAutoGen.h"]\n}\n',
    )
    index = tree.index()
    assert not any("built-in" in note for note in index.notes)
    assert names(tree, tree.select("Pkg/Include/Library/NewAutoGen.h", index=index)) == ["BarTest", "FooTest"]


def test_autogen_headers_fall_back_to_the_built_in_copy(tree: Tree) -> None:
    """Without BaseTools source the built-in copy is used; a GenC.py it cannot read is an issue."""
    assert any("GenC.py not found" in note for note in tree.index().notes)
    tree.write("BaseTools/Source/Python/AutoGen/GenC.py", "# no table here\n")
    assert any("not recognized" in issue for issue in tree.index().issues)


def test_dsc_include_with_any_name_is_full(tree: Tree) -> None:
    """A file a host DSC includes makes the package FULL whatever its extension."""
    tree.write("Pkg/Test/Libs.inc", "[LibraryClasses]\n  FooLib|Pkg/Library/FooLib/FooLib.inf\n")
    tree.write("Pkg/Test/PkgHostTest.dsc", FILES["Pkg/Test/PkgHostTest.dsc"] + "!include Pkg/Test/Libs.inc\n")
    selection = tree.select("Pkg/Test/Libs.inc")
    assert selection.decision == hts.FULL
    assert any("host test DSC changed" in reason for reason in selection.full_reasons)


@pytest.mark.parametrize("path", ["pip-requirements.txt", "Pkg/Notes.txt"])
def test_txt_file_no_test_reads_is_full(tree: Tree, path: str) -> None:
    """A .txt file can set tool versions (pip-requirements.txt), so it is not treated as a document."""
    tree.write(path, "edk2-pytool-extensions~=0.31\n")
    assert tree.select(path).decision == hts.FULL


def test_unresolved_macro_in_inf_sources_is_full(tree: Tree) -> None:
    """A [Sources] path the parser cannot expand makes the index incomplete."""
    tree.write("Pkg/Test/BarTest/BarTest.inf", TEST_INF.format(name="BarTest", sources="  $(UNKNOWN)/Bar.c\n"))
    selection = tree.select("Pkg/Bar/Bar.c")
    assert selection.decision == hts.FULL
    assert any("unresolved macro in" in reason and "$(UNKNOWN)" in reason for reason in selection.full_reasons)


def test_missing_forced_include_widens_every_header_change(tree: Tree) -> None:
    """A forced include that cannot be found: the module's tests run for any header change."""
    tree.write(
        "Pkg/Test/BarTest/BarTest.inf",
        FILES["Pkg/Test/BarTest/BarTest.inf"] + "[BuildOptions]\n  GCC:*_*_*_CC_FLAGS = -include NotThere.h\n",
    )
    assert names(tree, tree.select("Pkg/Include/Lonely.h")) == ["BarTest"]


def test_every_if_branch_of_a_source_is_followed(tree: Tree) -> None:
    """Both #if branches of a test source are scanned."""
    tree.write("Pkg/Include/OnlyIf.h", "//\n")
    tree.write("Pkg/Include/OnlyElse.h", "//\n")
    tree.write(
        "Pkg/Test/FooTest/FooTest.cpp",
        "#include <Library/FooLib.h>\n#if defined(NEVER)\n#include <OnlyIf.h>\n#else\n#include <OnlyElse.h>\n#endif\n",
    )
    assert names(tree, tree.select("Pkg/Include/OnlyIf.h")) == ["FooTest"]
    assert names(tree, tree.select("Pkg/Include/OnlyElse.h")) == ["FooTest"]


def test_assembly_include_reaching_a_library_selects_its_tests(tree: Tree) -> None:
    """NASM %include and MASM include lines are followed like #include (BaseTools Trim converts them)."""
    tree.write("Pkg/Include/X64/Nasm.inc", "; macros\n")
    tree.write("Pkg/Include/Masm.inc", "; macros\n")
    tree.write("Pkg/Library/FooLib/X64/Foo.nasm", '%include "Nasm.inc"\n')
    tree.write("Pkg/Library/FooLib/X64/Foo.asm", "  include Masm.inc\n")
    tree.write(
        "Pkg/Library/FooLib/FooLib.inf",
        FILES["Pkg/Library/FooLib/FooLib.inf"].replace("Foo.c\n", "Foo.c\n  X64/Foo.nasm\n  X64/Foo.asm\n")
        + "[BuildOptions]\n  *_*_*_NASM_FLAGS = -I$(WORKSPACE)/Pkg/Include/X64\n"
        + "  MSFT:*_*_*_ASM_FLAGS = /I$(WORKSPACE)/Pkg/Include\n",
    )
    assert names(tree, tree.select("Pkg/Include/X64/Nasm.inc")) == ["FooTest"]
    assert names(tree, tree.select("Pkg/Include/Masm.inc")) == ["FooTest"]


def test_computed_include_selects_its_tests_for_any_header(tree: Tree) -> None:
    """A computed #include cannot be followed, so its module's tests run for every header change."""
    tree.write("Pkg/Bar/Bar.c", "#include <Shared.h>\n#include PLATFORM_HEADER\n")
    selection = tree.select("Pkg/Include/Library/FooLib.h")
    assert names(tree, selection) == ["BarTest", "FooTest"]
    assert any("computed #include" in note for note in selection.notes)


def test_component_library_override_and_dsc_mapping_both_count(tree: Tree) -> None:
    """A component's own <LibraryClasses> mapping and the DSC-wide one both count: either can be linked."""
    tree.write("Pkg/Library/OtherFooLib/OtherFoo.c", "//\n")
    tree.write(
        "Pkg/Library/OtherFooLib/OtherFooLib.inf",
        "[Defines]\n  BASE_NAME = OtherFooLib\n  LIBRARY_CLASS = FooLib\n[Sources]\n  OtherFoo.c\n",
    )
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        "[Defines]\n  PLATFORM_NAME = PkgHostTest\n[LibraryClasses]\n  FooLib|Pkg/Library/FooLib/FooLib.inf\n"
        "[Components]\n  Pkg/Test/FooTest/FooTest.inf {\n    <LibraryClasses>\n"
        "      FooLib|Pkg/Library/OtherFooLib/OtherFooLib.inf\n  }\n",
    )
    assert names(tree, tree.select("Pkg/Library/OtherFooLib/OtherFoo.c")) == ["FooTest"]
    assert names(tree, tree.select("Pkg/Library/FooLib/Foo.c")) == ["FooTest"]


def test_conditional_library_override_keeps_the_default_mapping(tree: Tree) -> None:
    """An override in an !if branch the build may not take does not hide the DSC-wide mapping."""
    tree.write("Pkg/Library/OtherFooLib/OtherFoo.c", "//\n")
    tree.write(
        "Pkg/Library/OtherFooLib/OtherFooLib.inf",
        "[Defines]\n  BASE_NAME = OtherFooLib\n  LIBRARY_CLASS = FooLib\n[Sources]\n  OtherFoo.c\n",
    )
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        "[Defines]\n  PLATFORM_NAME = PkgHostTest\n[LibraryClasses]\n  FooLib|Pkg/Library/FooLib/FooLib.inf\n"
        "[Components]\n  Pkg/Test/FooTest/FooTest.inf {\n    <LibraryClasses>\n!if $(X) == 1\n"
        "      FooLib|Pkg/Library/OtherFooLib/OtherFooLib.inf\n!endif\n  }\n",
    )
    assert names(tree, tree.select("Pkg/Library/FooLib/Foo.c")) == ["FooTest"]
    assert names(tree, tree.select("Pkg/Library/OtherFooLib/OtherFoo.c")) == ["FooTest"]


def test_library_mapped_in_two_scopes_counts_both_instances(tree: Tree) -> None:
    """Every instance a class is mapped to, in any scope, may be linked."""
    tree.write("Pkg/Library/OtherFooLib/OtherFoo.c", "//\n")
    tree.write(
        "Pkg/Library/OtherFooLib/OtherFooLib.inf",
        "[Defines]\n  BASE_NAME = OtherFooLib\n  LIBRARY_CLASS = FooLib\n[Sources]\n  OtherFoo.c\n",
    )
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        FILES["Pkg/Test/PkgHostTest.dsc"] + "[LibraryClasses.X64]\n  FooLib|Pkg/Library/OtherFooLib/OtherFooLib.inf\n",
    )
    assert names(tree, tree.select("Pkg/Library/OtherFooLib/OtherFoo.c")) == ["FooTest"]
    assert names(tree, tree.select("Pkg/Library/FooLib/Foo.c")) == ["FooTest"]


LIB_INF = "[Defines]\n  BASE_NAME = {name}\n  MODULE_TYPE = BASE\n  LIBRARY_CLASS = FooLib\n[Sources]\n  {name}.c\n"


def _two_foo_libs(tree: Tree) -> None:
    """FooLib instances A and B, each in its own folder, for tests that choose one with a macro."""
    for name in ("A", "B"):
        tree.write(f"Pkg/Lib/{name}/{name}.c", "//\n")
        tree.write(f"Pkg/Lib/{name}/{name}.inf", LIB_INF.format(name=name))


def _dsc_with(defines: str, mapping: str = "  FooLib|Pkg/Lib/$(LB)/$(LB).inf\n") -> str:
    """A host DSC with the given [Defines] body, FooLib mapped by `mapping`, and FooTest."""
    return (
        "[Defines]\n  PLATFORM_NAME = PkgHostTest\n"
        + defines
        + "[LibraryClasses]\n"
        + mapping
        + "[Components]\n  Pkg/Test/FooTest/FooTest.inf\n"
    )


@pytest.mark.parametrize(
    "defines",
    [
        "!if $(X) == 1\n  DEFINE LB = B\n!else\n  DEFINE LB = A\n!endif\n",
        "!if $(X) == 1\n  EDK_GLOBAL LB = B\n!else\n  EDK_GLOBAL LB = A\n!endif\n",
        "!if $(X) == 1\n  LB = B\n!else\n  LB = A\n!endif\n",
        "!ifdef X\n  DEFINE LB = B\n!elseif $(Y) == 1\n  DEFINE LB = A\n!endif\n",
        "  DEFINE LB = A\n!if $(X) == 1\n  EDK_GLOBAL LB = B\n!endif\n",
    ],
    ids=["DEFINE", "EDK_GLOBAL", "Defines keyword", "ifdef-elseif", "DEFINE then EDK_GLOBAL"],
)
def test_macro_with_two_values_in_a_library_path_is_full(tree: Tree, defines: str) -> None:
    """Any macro kind (DEFINE, EDK_GLOBAL, a [Defines] keyword) with two values in a path makes the index incomplete.

    With every branch taken only the last value would be used, so the instance the other value names is missed.
    """
    _two_foo_libs(tree)
    tree.write("Pkg/Test/PkgHostTest.dsc", _dsc_with(defines))
    for path in ("Pkg/Lib/A/A.c", "Pkg/Lib/B/B.c"):
        selection = tree.select(path)
        assert selection.decision == hts.FULL, path
        assert any("macro LB is defined with more than one value" in r for r in selection.full_reasons)


def test_macro_with_two_values_used_only_in_conditionals_is_not_an_issue(tree: Tree) -> None:
    """A macro the DSC tests only in !if lines cannot pick a path: every branch is taken anyway."""
    _two_foo_libs(tree)
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        _dsc_with(
            "!if $(X) == 1\n  DEFINE MODE = ONE\n!else\n  DEFINE MODE = TWO\n!endif\n",
            "!if $(MODE) == ONE\n  FooLib|Pkg/Lib/B/B.inf\n!else\n  FooLib|Pkg/Lib/A/A.inf\n!endif\n",
        ),
    )
    index = tree.index()
    assert index.issues == []
    assert names(tree, tree.select("Pkg/Lib/A/A.c", index=index)) == ["FooTest"]
    assert names(tree, tree.select("Pkg/Lib/B/B.c", index=index)) == ["FooTest"]


def test_edk_global_with_two_values_is_full_even_when_the_dsc_does_not_use_it(tree: Tree) -> None:
    """An EDK_GLOBAL macro reaches INF files, so two values make the index incomplete wherever it is used."""
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        FILES["Pkg/Test/PkgHostTest.dsc"].replace(
            "  DEFINE TESTS = Pkg/Test\n",
            "  DEFINE TESTS = Pkg/Test\n!if $(X) == 1\n  EDK_GLOBAL G = 1\n!else\n  EDK_GLOBAL G = 2\n!endif\n",
        ),
    )
    selection = tree.select("Pkg/Bar/Bar.c")
    assert selection.decision == hts.FULL
    assert any("macro G is defined" in reason for reason in selection.full_reasons)


def test_macro_with_two_values_given_as_an_input_define_is_settled(tree: Tree) -> None:
    """An input define (command line, ci.yaml Defines) wins over the DSC values, so the path is known."""
    _two_foo_libs(tree)
    tree.write(
        "Pkg/Test/PkgHostTest.dsc", _dsc_with("!if $(X) == 1\n  DEFINE LB = B\n!else\n  DEFINE LB = A\n!endif\n")
    )
    builder = hts.HostTestIndexBuilder(tree.edk2path())
    index = builder.build(["Pkg/Test/PkgHostTest.dsc"], {"LB": "A"})
    assert index.issues == []
    selector = hts.HostTestSelector(index, tree.edk2path())
    assert len(selector.select([hts.ChangedFile(str(tree.root / "Pkg/Lib/A/A.c"))]).tests) == 1
    assert len(selector.select([hts.ChangedFile(str(tree.root / "Pkg/Lib/B/B.c"))]).tests) == 0


def test_same_value_in_every_branch_is_not_an_issue(tree: Tree) -> None:
    """A macro set to one value in every branch has one meaning."""
    _two_foo_libs(tree)
    tree.write(
        "Pkg/Test/PkgHostTest.dsc", _dsc_with("!if $(X) == 1\n  DEFINE LB = A\n!else\n  EDK_GLOBAL LB = A\n!endif\n")
    )
    index = tree.index()
    assert index.issues == []
    assert names(tree, tree.select("Pkg/Lib/A/A.c", index=index)) == ["FooTest"]


def test_build_defines_select_the_library_a_dsc_macro_names(tree: Tree) -> None:
    """Per-build defines (a package's ci.yaml Defines) override the DSC default macro value, as in the build."""
    _two_foo_libs(tree)
    tree.write("Pkg/Test/PkgHostTest.dsc", _dsc_with("!ifndef LB\n  DEFINE LB = A\n!endif\n"))
    builder = hts.HostTestIndexBuilder(tree.edk2path())
    for value, linked, other in (("A", "A", "B"), ("B", "B", "A")):
        index = builder.build(["Pkg/Test/PkgHostTest.dsc"], {"LB": value})
        selector = hts.HostTestSelector(index, tree.edk2path())
        assert len(selector.select([hts.ChangedFile(str(tree.root / f"Pkg/Lib/{linked}/{linked}.c"))]).tests) == 1
        assert len(selector.select([hts.ChangedFile(str(tree.root / f"Pkg/Lib/{other}/{other}.c"))]).tests) == 0
    assert builder.build(["Pkg/Test/PkgHostTest.dsc"]).issues == []


@pytest.mark.parametrize(
    "inf_tail",
    [
        "[BuildOptions.X64]\n  DEFINE INC = Pkg/Fixup/A\n  *_*_X64_CC_FLAGS = -I$(WORKSPACE)/$(INC)\n"
        "[BuildOptions.IA32]\n  DEFINE INC = Pkg/Fixup/B\n  *_*_IA32_CC_FLAGS = -I$(WORKSPACE)/$(INC)\n",
        "[Defines]\n  DEFINE INC = Pkg/Fixup/A\n[BuildOptions.IA32]\n  DEFINE INC = Pkg/Fixup/B\n"
        "  *_*_*_CC_FLAGS = -I$(WORKSPACE)/$(INC)\n",
    ],
    ids=["per-arch sections", "Defines then section"],
)
def test_inf_macro_with_two_values_is_full(tree: Tree, inf_tail: str) -> None:
    """An INF DEFINE with a different value per section: InfParser keeps only the last, so it is an issue."""
    tree.write("Pkg/Fixup/A/A.h", "//\n")
    tree.write("Pkg/Fixup/B/B.h", "//\n")
    tree.write("Pkg/Test/BarTest/BarTest.inf", FILES["Pkg/Test/BarTest/BarTest.inf"] + inf_tail)
    for path in ("Pkg/Fixup/A/A.h", "Pkg/Fixup/B/B.h", "Pkg/Bar/Bar.c"):
        selection = tree.select(path)
        assert selection.decision == hts.FULL, path
        assert any("macro INC is defined with more than one value" in r for r in selection.full_reasons)


def test_inf_macro_defined_twice_with_one_value_is_not_an_issue(tree: Tree) -> None:
    """The same INF DEFINE value in two sections has one meaning."""
    tree.write("Pkg/Fixup/A/A.h", "//\n")
    tree.write("Pkg/Bar/Bar.c", "#include <Shared.h>\n#include <A.h>\n")
    tree.write(
        "Pkg/Test/BarTest/BarTest.inf",
        FILES["Pkg/Test/BarTest/BarTest.inf"]
        + "[BuildOptions.X64]\n  DEFINE INC = Pkg/Fixup/A\n  *_*_X64_CC_FLAGS = -I$(WORKSPACE)/$(INC)\n"
        "[BuildOptions.IA32]\n  DEFINE INC = Pkg/Fixup/A\n  *_*_IA32_CC_FLAGS = -I$(WORKSPACE)/$(INC)\n",
    )
    index = tree.index()
    assert index.issues == []
    assert names(tree, tree.select("Pkg/Fixup/A/A.h", index=index)) == ["BarTest"]


@pytest.mark.parametrize(
    "flag, define",
    [
        ("-I$(MODULE_DIR)/../../Fixup/Inc", ""),
        ("-I$(WORKSPACE)/$(OUTER)", "  DEFINE INNER = Fixup/Inc\n  DEFINE OUTER = Pkg/$(INNER)\n"),
        ("-I$(INC)", "  DEFINE INC = ../../Fixup/Inc\n"),
    ],
    ids=["MODULE_DIR", "macro inside a macro", "relative to the INF folder"],
)
def test_include_flag_macro_forms_are_resolved(tree: Tree, flag: str, define: str) -> None:
    """$(MODULE_DIR), a macro whose value uses another macro, and a folder relative to the INF are all followed."""
    tree.write("Pkg/Fixup/Inc/Extra.h", "//\n")
    tree.write("Pkg/Bar/Bar.c", "#include <Shared.h>\n#include <Extra.h>\n")
    inf = FILES["Pkg/Test/BarTest/BarTest.inf"].replace("[Defines]\n", "[Defines]\n" + define)
    tree.write("Pkg/Test/BarTest/BarTest.inf", inf + f"[BuildOptions]\n  *_*_*_CC_FLAGS = {flag}\n")
    index = tree.index()
    assert index.issues == []
    assert names(tree, tree.select("Pkg/Fixup/Inc/Extra.h", index=index)) == ["BarTest"]


def test_macro_that_refers_to_itself_does_not_loop(tree: Tree) -> None:
    """A self-referencing macro stops expanding and is reported as unresolved, not a hang."""
    flags = hts.include_scan.CompilerFlags(["-I$(A)"], {"A": "x/$(A)"})
    assert flags.folders and "$(A)" in flags.folders[0]


def test_dsc_macro_in_a_component_build_option_is_expanded(tree: Tree) -> None:
    """A DSC macro used in a component's <BuildOptions> include flag is expanded with the DSC's values."""
    tree.write("Pkg/Fixup/Inc/Extra.h", "//\n")
    tree.write("Pkg/Bar/Bar.c", "#include <Shared.h>\n#include <Extra.h>\n")
    tree.write(
        "Pkg/Test/More.dsc.inc",
        "  Pkg/Test/BarTest/BarTest.inf {\n    <BuildOptions>\n      *_*_*_CC_FLAGS = -I$(WORKSPACE)/$(FIX)\n  }\n",
    )
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        FILES["Pkg/Test/PkgHostTest.dsc"].replace(
            "  DEFINE TESTS = Pkg/Test\n", "  DEFINE TESTS = Pkg/Test\n  DEFINE FIX = Pkg/Fixup/Inc\n"
        ),
    )
    index = tree.index()
    assert index.issues == []
    assert names(tree, tree.select("Pkg/Fixup/Inc/Extra.h", index=index)) == ["BarTest"]


def test_library_inf_change_selects_the_tests_that_link_it(tree: Tree) -> None:
    """A changed library INF selects every test that links the library."""
    assert names(tree, tree.select("Pkg/Library/FooLib/FooLib.inf")) == ["FooTest"]


def test_production_inf_selects_tests_that_compile_its_sources(tree: Tree) -> None:
    """A driver INF no host DSC builds still selects the tests that compile its sources."""
    assert names(tree, tree.select("Pkg/Bar/Bar.inf")) == ["BarTest"]


def test_production_inf_with_no_test_is_a_note(tree: Tree) -> None:
    """A module no host test builds or compiles is reported only."""
    tree.write("Pkg/Solo/Solo.c", "//\n")
    tree.write("Pkg/Solo/Solo.inf", "[Defines]\n  BASE_NAME = Solo\n[Sources]\n  Solo.c\n")
    selection = tree.select("Pkg/Solo/Solo.inf")
    assert (selection.decision, dict(selection.tests)) == (hts.SELECTED, {})
    assert any("no host test builds this module" in note for note in selection.notes)


@pytest.mark.parametrize("path", ["Pkg/Test/PkgHostTest.dsc", "Pkg/Test/More.dsc.inc"])
def test_host_dsc_change_is_full(tree: Tree, path: str) -> None:
    """A host DSC or a file it includes changes how every test builds."""
    selection = tree.select(path)
    assert selection.decision == hts.FULL
    assert any("host test DSC changed" in reason for reason in selection.full_reasons)


def test_production_dsc_change_is_a_note(tree: Tree) -> None:
    """A DSC no host build reads cannot change a host test."""
    selection = tree.select("Pkg/Pkg.dsc")
    assert selection.decision == hts.SELECTED
    assert any("no host test build reads" in note for note in selection.notes)


def test_used_dec_change_is_full_and_unused_dec_is_a_note(tree: Tree) -> None:
    """A DEC a host module lists changes include paths; another DEC does not."""
    assert tree.select("Pkg/Pkg.dec").decision == hts.FULL
    selection = tree.select("Other/Other.dec")
    assert selection.decision == hts.SELECTED
    assert any("no host test uses" in note for note in selection.notes)


def test_ci_settings_change_is_full(tree: Tree) -> None:
    """A package CI settings file can change how the host tests are built."""
    assert tree.select("Pkg/Pkg.ci.yaml").decision == hts.FULL


def test_base_tools_change_is_full(tree: Tree) -> None:
    """BaseTools builds every test."""
    selection = tree.select("BaseTools/Source/Python/build/build.py")
    assert selection.decision == hts.FULL
    assert list(selection.unresolved.values()) == ["BaseTools changed"]


def test_file_outside_every_package_is_full(tree: Tree) -> None:
    """A file in no package is unresolved."""
    selection = tree.select("OutsideFile.py")
    assert selection.decision == hts.FULL
    assert "OutsideFile.py" in selection.unresolved


def test_unknown_file_type_no_test_reads_is_full(tree: Tree) -> None:
    """An unknown file type no test reads cannot be proven harmless."""
    selection = tree.select("Pkg/Odd.xyz")
    assert (selection.decision, list(selection.unresolved)) == (hts.FULL, ["Pkg/Odd.xyz"])


@pytest.mark.parametrize("path", ["Pkg/Acpi/Table.asl", "Pkg/Board.fdf", "Pkg/Setup.vfr", "Pkg/Readme.md"])
def test_files_no_host_test_reads_are_reported_only(tree: Tree, path: str) -> None:
    """ASL, flash layout, Setup forms and documents select nothing and are noted."""
    tree.write(path, "x\n")
    selection = tree.select(path)
    assert (selection.decision, dict(selection.tests)) == (hts.SELECTED, {})
    assert selection.notes


def test_unresolved_macro_in_a_component_is_full(tree: Tree) -> None:
    """A component path the reader cannot expand makes the index incomplete."""
    tree.write("Pkg/Test/More.dsc.inc", "  $(NOT_DEFINED)/BarTest/BarTest.inf\n")
    selection = tree.select("Pkg/Bar/Bar.c")
    assert selection.decision == hts.FULL
    assert any("unresolved macro" in reason for reason in selection.full_reasons)


def test_missing_component_or_include_is_full(tree: Tree) -> None:
    """A component or !include that does not exist makes the index incomplete."""
    tree.write("Pkg/Test/More.dsc.inc", "  Pkg/Test/Gone/GoneTest.inf\n")
    selection = tree.select("Pkg/Test/FooTest/FooTest.cpp")
    assert selection.decision == hts.FULL
    assert any("GoneTest.inf not found" in reason for reason in selection.full_reasons)
    tree.write("Pkg/Test/More.dsc.inc", "!include Pkg/Test/Nowhere.dsc.inc\n")
    selection = tree.select("Pkg/Test/FooTest/FooTest.cpp")
    assert selection.decision == hts.FULL
    assert any("Nowhere.dsc.inc" in reason for reason in selection.full_reasons)


def test_missing_host_dsc_is_full(tree: Tree) -> None:
    """A host DSC that does not exist cannot be indexed."""
    index = tree.index("Pkg/Test/Nope.dsc")
    assert tree.select("Pkg/Bar/Bar.c", index=index).decision == hts.FULL


def test_unparsable_inf_is_full(tree: Tree) -> None:
    """An INF the parser rejects makes the index incomplete."""
    tree.write("Pkg/Test/FooTest/FooTest.inf", "[Defines]\n  DEFINE BROKEN\n")
    assert tree.select("Pkg/Bar/Bar.c").decision == hts.FULL


def test_cached_parse_failure_is_reported_by_every_build(tree: Tree) -> None:
    """One builder indexes several packages: an INF or DEC that failed once fails every index that reaches it."""
    tree.write("Pkg/Test/FooTest/FooTest.inf", "[Defines]\n  DEFINE BROKEN\n")
    tree.write("Pkg/Test/BarTest/BarTest.inf", FILES["Pkg/Test/BarTest/BarTest.inf"] + "  Missing/Missing.dec\n")
    builder = hts.HostTestIndexBuilder(tree.edk2path())
    first = builder.build(["Pkg/Test/PkgHostTest.dsc"])
    second = builder.build(["Pkg/Test/PkgHostTest.dsc"])
    for index in (first, second):
        assert any("cannot parse" in issue and "FooTest.inf" in issue for issue in index.issues)
        assert any("Missing/Missing.dec not found" in issue for issue in index.issues)


def test_change_read_only_by_a_component_no_test_links_is_full(tree: Tree) -> None:
    """A library the host DSC compiles as a component but no test links is only built by a full run."""
    tree.write("Pkg/Library/SoloLib/Solo.c", "#include <Lonely.h>\n")
    tree.write(
        "Pkg/Library/SoloLib/SoloLib.inf",
        "[Defines]\n  BASE_NAME = SoloLib\n  MODULE_TYPE = BASE\n  LIBRARY_CLASS = SoloLib\n"
        "[Sources]\n  Solo.c\n[Packages]\n  Pkg/Pkg.dec\n",
    )
    tree.write("Pkg/Test/More.dsc.inc", FILES["Pkg/Test/More.dsc.inc"] + "  Pkg/Library/SoloLib/SoloLib.inf\n")
    for path in ("Pkg/Library/SoloLib/Solo.c", "Pkg/Include/Lonely.h", "Pkg/Library/SoloLib/SoloLib.inf"):
        selection = tree.select(path)
        assert selection.decision == hts.FULL, path
        assert any("no test links it" in reason for reason in selection.full_reasons)


def test_macro_defined_with_two_values_across_branches_is_full(tree: Tree) -> None:
    """With every branch taken only the last DEFINE would be used, so the index is incomplete."""
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        FILES["Pkg/Test/PkgHostTest.dsc"].replace(
            "  DEFINE TESTS = Pkg/Test\n",
            "!if $(X)\n  DEFINE TESTS = Pkg/Test\n!else\n  DEFINE TESTS = Pkg/Other\n!endif\n",
        ),
    )
    selection = tree.select("Pkg/Test/FooTest/FooTest.cpp")
    assert selection.decision == hts.FULL
    assert any("macro TESTS is defined with more than one value" in reason for reason in selection.full_reasons)


def test_include_cycle_is_full(tree: Tree) -> None:
    """A DSC that includes itself is reported."""
    tree.write("Pkg/Test/More.dsc.inc", "!include Pkg/Test/More.dsc.inc\n")
    selection = tree.select("Pkg/Bar/Bar.c")
    assert selection.decision == hts.FULL
    assert any("cycle" in reason for reason in selection.full_reasons)


def test_dsc_without_tests_is_full(tree: Tree) -> None:
    """A host DSC with no test modules cannot select anything safely."""
    tree.write(
        "Pkg/Test/Empty.dsc", "[Defines]\n  PLATFORM_NAME = Empty\n[Components]\n  Pkg/Library/FooLib/FooLib.inf\n"
    )
    assert tree.select("Pkg/Bar/Bar.c", index=tree.index("Pkg/Test/Empty.dsc")).decision == hts.FULL


def test_one_full_reason_makes_the_whole_selection_full(tree: Tree) -> None:
    """Selected tests and a FULL reason together: FULL wins."""
    selection = tree.select("Pkg/Bar/Bar.c", "Pkg/Test/PkgHostTest.dsc")
    assert selection.decision == hts.FULL


def test_test_in_two_dscs_is_listed_for_each(tree: Tree) -> None:
    """Each DSC that builds a selected test gets an entry."""
    tree.write(
        "Pkg/Test/Second.dsc", "[Defines]\n  PLATFORM_NAME = Second\n[Components]\n  Pkg/Test/BarTest/BarTest.inf\n"
    )
    index = tree.index("Pkg/Test/PkgHostTest.dsc", "Pkg/Test/Second.dsc")
    selector = hts.HostTestSelector(index, tree.edk2path())
    selection = selector.select([hts.ChangedFile(str(tree.root / "Pkg/Bar/Bar.c"))])
    entries = selector.tests_for_output(selection)
    assert [(e["dsc"], e["inf"]) for e in entries] == [
        ("Pkg/Test/PkgHostTest.dsc", "Pkg/Test/BarTest/BarTest.inf"),
        ("Pkg/Test/Second.dsc", "Pkg/Test/BarTest/BarTest.inf"),
    ]


@pytest.mark.parametrize(
    "path,kind",
    [
        ("a/b.c", hts.ChangeKind.SOURCE),
        ("a/b.H", hts.ChangeKind.SOURCE),
        ("a/b.inf", hts.ChangeKind.MODULE_META),
        ("a/b.dsc.inc", hts.ChangeKind.BUILD_META),
        ("a/b.ASL", hts.ChangeKind.NOT_HOST),
        ("a/b.md", hts.ChangeKind.DOCUMENT),
        ("a/b.bin", hts.ChangeKind.UNKNOWN),
    ],
)
def test_classify(path: str, kind: hts.ChangeKind) -> None:
    """File kinds by suffix, case-insensitive."""
    assert hts.classify(path) is kind


class _Settings(PrEvalSettingsManager):
    """Settings with an optional host DSC override."""

    def __init__(self, dscs: object = None) -> None:
        self.dscs = dscs

    def GetHostTestDscs(self, packageName: str) -> object:
        return self.dscs


def _pr_eval(tree: Tree, changes: list, dscs: object = None, rc: int = 0) -> Edk2PrEval:
    """An Edk2PrEval set up as Go() would, with git output replaced by the given changes."""
    pr_eval = Edk2PrEval()
    pr_eval.pr_target = "origin/main"
    pr_eval.edk2_path_obj = tree.edk2path()
    pr_eval.PlatformSettings = _Settings(dscs)
    pr_eval.logger = mock.MagicMock()
    changed = [hts.ChangedFile(path, status) for path, status in changes]
    pr_eval._get_changed_files_with_status = mock.MagicMock(return_value=(rc, changed))
    pr_eval._get_git_root = mock.MagicMock(return_value=str(tree.root))
    return pr_eval


def test_pr_eval_selects_from_the_ci_yaml_dsc(tree: Tree) -> None:
    """Default: the host DSC comes from HostUnitTestCompilerPlugin DscPath in the package CI YAML."""
    result = _pr_eval(tree, [("Pkg/Library/FooLib/Foo.c", "M")]).get_host_test_selection(["Pkg"])
    entry = result["packages"]["Pkg"]
    assert entry["decision"] == hts.SELECTED
    assert entry["dscs"] == ["Pkg/Test/PkgHostTest.dsc"]
    assert [(t["dsc"], t["inf"]) for t in entry["tests"]] == [
        ("Pkg/Test/PkgHostTest.dsc", "Pkg/Test/FooTest/FooTest.inf")
    ]
    json.dumps(result)


def test_pr_eval_full_lists_reasons_and_unresolved_files(tree: Tree) -> None:
    """A FULL package lists why, and each unresolved file with its reason."""
    result = _pr_eval(tree, [("Pkg/Odd.xyz", "M"), ("Pkg/Test/PkgHostTest.dsc", "M")]).get_host_test_selection(["Pkg"])
    entry = result["packages"]["Pkg"]
    assert entry["decision"] == hts.FULL
    assert "tests" not in entry
    assert entry["unresolved"][0]["path"] == "Pkg/Odd.xyz"
    assert len(entry["full_reasons"]) == 2


def test_pr_eval_settings_override_and_no_host_dsc(tree: Tree) -> None:
    """GetHostTestDscs overrides the YAML; an empty list or a missing YAML means FULL."""
    result = _pr_eval(tree, [("Pkg/Bar/Bar.c", "M")], dscs=["Pkg/Test/PkgHostTest.dsc"]).get_host_test_selection(
        ["Pkg"]
    )
    assert result["packages"]["Pkg"]["decision"] == hts.SELECTED
    result = _pr_eval(tree, [("Pkg/Bar/Bar.c", "M")], dscs=[]).get_host_test_selection(["Pkg"])
    assert result["packages"]["Pkg"]["decision"] == hts.FULL
    result = _pr_eval(tree, [("Other/Other.dsc", "M")]).get_host_test_selection(["Other"])
    assert result["packages"]["Other"]["decision"] == hts.FULL
    assert "Other.ci.yaml" in result["packages"]["Other"]["full_reasons"][0]


def test_pr_eval_git_failure_is_full(tree: Tree) -> None:
    """Without the list of changed files every package is FULL."""
    result = _pr_eval(tree, [], rc=1).get_host_test_selection(["Pkg"])
    assert result["packages"]["Pkg"]["decision"] == hts.FULL


def test_pr_eval_selection_error_is_full_for_that_package(tree: Tree) -> None:
    """An unexpected error while selecting makes that package FULL instead of stopping pr_eval."""
    with mock.patch.object(hts.HostTestSelector, "select", side_effect=RuntimeError("boom")):
        result = _pr_eval(tree, [("Pkg/Bar/Bar.c", "M")]).get_host_test_selection(["Pkg"])
    entry = result["packages"]["Pkg"]
    assert entry["decision"] == hts.FULL
    assert "boom" in entry["full_reasons"][0]


def test_pr_eval_option_is_off_by_default() -> None:
    """Without --host-test-selection nothing changes."""
    import argparse

    parser = argparse.ArgumentParser()
    pr_eval = Edk2PrEval()
    with mock.patch(
        "edk2toolext.invocables.edk2_multipkg_aware_invocable.Edk2MultiPkgAwareInvocable.AddCommandLineOptions"
    ):
        pr_eval.AddCommandLineOptions(parser)
    args = parser.parse_args(["--pr-target", "origin/main"])
    assert args.host_test_selection is None
    args = parser.parse_args(["--pr-target", "origin/main", "--host-test-selection", "out.json"])
    assert args.host_test_selection == "out.json"


def test_pr_eval_reads_git_name_status(tree: Tree) -> None:
    """The output of git diff --name-status becomes changed files with their status."""
    pr_eval = Edk2PrEval()
    pr_eval.logger = mock.MagicMock()

    def fake_run(cmd: str, params: str, outstream: object = None, **kwargs: object) -> int:
        outstream.write("M\tPkg/Bar/Bar.c\nA\tPkg/Include/New.h\nD\tPkg/Old.c\n")
        return 0

    with mock.patch("edk2toolext.invocables.edk2_pr_eval.RunCmd", side_effect=fake_run):
        rc, changes = pr_eval._get_changed_files_with_status("origin/main")
    assert rc == 0
    assert [(c.path, c.status) for c in changes] == [
        ("Pkg/Bar/Bar.c", "M"),
        ("Pkg/Include/New.h", "A"),
        ("Pkg/Old.c", "D"),
    ]
    assert os.path.basename(changes[1].path) == "New.h"


def test_pr_eval_git_diff_error_returns_its_code() -> None:
    """A failing git diff returns its code and no files."""
    pr_eval = Edk2PrEval()
    pr_eval.logger = mock.MagicMock()
    with mock.patch("edk2toolext.invocables.edk2_pr_eval.RunCmd", return_value=128):
        assert pr_eval._get_changed_files_with_status("origin/main") == (128, [])


def test_pr_eval_git_root_from_git_or_cwd() -> None:
    """The git root comes from git rev-parse, or the current folder when git fails."""
    pr_eval = Edk2PrEval()

    def fake_run(cmd: str, params: str, outstream: object = None, **kwargs: object) -> int:
        outstream.write("/repo/root\n")
        return 0

    with mock.patch("edk2toolext.invocables.edk2_pr_eval.RunCmd", side_effect=fake_run):
        assert pr_eval._get_git_root() == os.path.normpath("/repo/root")
    with mock.patch("edk2toolext.invocables.edk2_pr_eval.RunCmd", return_value=1):
        assert pr_eval._get_git_root() == os.path.abspath(os.getcwd())


def _ci_yaml_defines_tree(tree: Tree, ci_defines: dict) -> None:
    """FooLib chosen by the macro LB (DSC default A), and the package CI YAML Defines given."""
    _two_foo_libs(tree)
    tree.write("Pkg/Test/PkgHostTest.dsc", _dsc_with("!ifndef LB\n  DEFINE LB = A\n!endif\n"))
    tree.write(
        "Pkg/Pkg.ci.yaml",
        json.dumps({"HostUnitTestCompilerPlugin": {"DscPath": "Test/PkgHostTest.dsc"}, "Defines": ci_defines}),
    )


def _tests_for(tree: Tree, changed: str, build_vars: object) -> list:
    """Test INFs pr_eval selects for one changed file, with the given build variables."""
    with mock.patch.object(shell_environment.ShellEnvironment(), "active_buildvars", build_vars):
        entry = _pr_eval(tree, [(changed, "M")]).get_host_test_selection(["Pkg"])["packages"]["Pkg"]
    assert entry["decision"] == hts.SELECTED, entry
    return [test["inf"] for test in entry["tests"]]


def test_pr_eval_applies_the_package_ci_yaml_defines(tree: Tree) -> None:
    """The ci.yaml Defines reach the selection as they reach stuart_ci_build, so the linked library is found."""
    _ci_yaml_defines_tree(tree, {"BLD_*_LB": "B"})
    assert _tests_for(tree, "Pkg/Lib/B/B.c", VarDict()) == ["Pkg/Test/FooTest/FooTest.inf"]
    assert _tests_for(tree, "Pkg/Lib/A/A.c", VarDict()) == []
    _ci_yaml_defines_tree(tree, {"BLD_NOOPT_LB": "B"})
    assert _tests_for(tree, "Pkg/Lib/B/B.c", VarDict()) == ["Pkg/Test/FooTest/FooTest.inf"]


def test_pr_eval_without_ci_yaml_defines_uses_the_dsc_default(tree: Tree) -> None:
    """Without Defines the DSC default applies, as in the build."""
    _ci_yaml_defines_tree(tree, {})
    assert _tests_for(tree, "Pkg/Lib/A/A.c", VarDict()) == ["Pkg/Test/FooTest/FooTest.inf"]
    assert _tests_for(tree, "Pkg/Lib/B/B.c", VarDict()) == []


def test_pr_eval_command_line_value_wins_over_the_ci_yaml_define(tree: Tree) -> None:
    """stuart_ci_build keeps a value set on the command line, so the selection does too."""
    _ci_yaml_defines_tree(tree, {"BLD_*_LB": "B"})
    build_vars = VarDict()
    build_vars.SetValue("BLD_*_LB", "A", "From CmdLine")
    assert _tests_for(tree, "Pkg/Lib/A/A.c", build_vars) == ["Pkg/Test/FooTest/FooTest.inf"]
    assert _tests_for(tree, "Pkg/Lib/B/B.c", build_vars) == []


def test_pr_eval_ignores_values_basetools_does_not_get(tree: Tree) -> None:
    """A NAME=VALUE without BLD_, a BLD_ value of another target or a non-BLD ci.yaml define is not a -D."""
    for ci_defines, command_line in (({"LB": "B"}, None), ({}, ("LB", "B")), ({"BLD_DEBUG_LB": "B"}, None)):
        _ci_yaml_defines_tree(tree, ci_defines)
        build_vars = VarDict()
        if command_line:
            build_vars.SetValue(*command_line, "From CmdLine")
        assert _tests_for(tree, "Pkg/Lib/A/A.c", build_vars) == ["Pkg/Test/FooTest/FooTest.inf"]


def test_pr_eval_ci_yaml_defines_stay_with_their_package(tree: Tree) -> None:
    """One package's Defines do not change another package's macros or the shared build variables."""
    _ci_yaml_defines_tree(tree, {"BLD_*_LB": "B"})
    build_vars = VarDict()
    with mock.patch.object(shell_environment.ShellEnvironment(), "active_buildvars", build_vars):
        pr_eval = _pr_eval(tree, [])
        assert pr_eval._get_host_test_defines("Pkg") == {"LB": "B"}
        assert pr_eval._get_host_test_defines("Other") == {}
    assert build_vars.GetValue("BLD_*_LB") is None


def test_pr_eval_empty_dsc_path_is_full(tree: Tree) -> None:
    """An empty DscPath in the CI YAML means no host DSC, not a crash."""
    tree.write("Pkg/Pkg.ci.yaml", "HostUnitTestCompilerPlugin:\n  DscPath:\n")
    result = _pr_eval(tree, [("Pkg/Bar/Bar.c", "M")]).get_host_test_selection(["Pkg"])
    assert result["packages"]["Pkg"]["decision"] == hts.FULL
    assert "no host-based unit test DSC" in result["packages"]["Pkg"]["full_reasons"][0]


def test_pr_eval_unreadable_ci_yaml_is_full(tree: Tree) -> None:
    """A CI YAML that is not valid YAML gives no host DSC, so the package is FULL."""
    tree.write("Pkg/Pkg.ci.yaml", "HostUnitTestCompilerPlugin: [unclosed\n")
    result = _pr_eval(tree, [("Pkg/Bar/Bar.c", "M")]).get_host_test_selection(["Pkg"])
    assert result["packages"]["Pkg"]["decision"] == hts.FULL
    assert "cannot read Pkg.ci.yaml" in result["packages"]["Pkg"]["full_reasons"][0]


def test_pr_eval_go_writes_the_selection_file_and_reports_it(tree: Tree, tmp_path: Path) -> None:
    """Go() writes the selection to the requested file and logs every package's decision."""
    out = tmp_path / "selection.json"
    pr_eval = _pr_eval(tree, [("Pkg/Library/FooLib/Foo.c", "M")])
    pr_eval.requested_package_list = ["Pkg", "Other"]
    pr_eval.output_csv_format_string = None
    pr_eval.output_count_format_string = None
    pr_eval.host_test_selection = str(out)
    pr_eval.GetWorkspaceRoot = mock.MagicMock(return_value=str(tree.root))
    pr_eval.GetPackagesPath = mock.MagicMock(return_value=[])
    pr_eval.get_packages_to_build = mock.MagicMock(return_value={"Pkg": "Policy 1", "Other": "Policy 1"})
    with mock.patch("logging.getLogger", return_value=pr_eval.logger):
        assert pr_eval.Go() == 0
    data = json.loads(out.read_text())
    assert data["packages"]["Pkg"]["decision"] == hts.SELECTED
    assert data["packages"]["Other"]["decision"] == hts.FULL
    logged = " ".join(str(call.args[0]) for call in pr_eval.logger.critical.call_args_list)
    assert "Pkg: SELECTED 1 host test(s)" in logged
    assert "Other: FULL" in logged


def test_pr_eval_retrieves_the_option() -> None:
    """The parsed option is kept for Go()."""
    import argparse

    pr_eval = Edk2PrEval()
    args = argparse.Namespace(
        pr_target="origin/main",
        output_csv_format_string=None,
        output_count_format_string=None,
        host_test_selection="out.json",
    )
    with mock.patch(
        "edk2toolext.invocables.edk2_multipkg_aware_invocable.Edk2MultiPkgAwareInvocable.RetrieveCommandLineOptions"
    ):
        pr_eval.RetrieveCommandLineOptions(args)
    assert pr_eval.host_test_selection == "out.json"


def test_default_settings_use_the_ci_yaml() -> None:
    """GetHostTestDscs() returns None by default: use the CI YAML DscPath."""
    assert PrEvalSettingsManager().GetHostTestDscs("Pkg") is None


def test_unparsable_dec_and_changed_inf_are_full(tree: Tree) -> None:
    """A DEC or a changed INF the parsers reject makes the package FULL."""
    with mock.patch.object(hts.index.DecParser, "ParseFile", side_effect=ValueError("bad dec")):
        selection = tree.select("Pkg/Bar/Bar.c")
    assert selection.decision == hts.FULL
    assert any("cannot parse" in reason and "bad dec" in reason for reason in selection.full_reasons)
    with mock.patch.object(hts.selector.InfInfo, "read", side_effect=ValueError("bad inf")):
        selection = tree.select("Pkg/Bar/Bar.inf", index=tree.index())
    assert any("bad inf" in reason for reason in selection.full_reasons)


def test_library_mapping_in_a_dsc_include_and_null_library(tree: Tree) -> None:
    """A [LibraryClasses] block in a .dsc.inc and a NULL library both reach the test that links them."""
    tree.write("Pkg/Library/NullLib/Null.c", "//\n")
    tree.write(
        "Pkg/Library/NullLib/NullLib.inf",
        "[Defines]\n  BASE_NAME = NullLib\n  LIBRARY_CLASS = NULL\n[Sources]\n  Null.c\n[LibraryClasses]\n  FooLib\n",
    )
    tree.write(
        "Pkg/Test/More.dsc.inc",
        "[LibraryClasses]\n  NULL|Pkg/Library/NullLib/NullLib.inf\n[Components]\n  Pkg/Test/BarTest/BarTest.inf\n",
    )
    assert names(tree, tree.select("Pkg/Library/NullLib/Null.c")) == ["BarTest", "FooTest"]
    assert names(tree, tree.select("Pkg/Library/FooLib/Foo.c")) == ["BarTest", "FooTest"]


def test_forced_include_found_by_workspace_path_and_unreadable_source(tree: Tree) -> None:
    """A forced include given as a workspace relative path is followed; a source that cannot be read is skipped."""
    tree.write("Pkg/Fixup/Forced.h", "//\n")
    tree.write(
        "Pkg/Test/BarTest/BarTest.inf",
        FILES["Pkg/Test/BarTest/BarTest.inf"] + "[BuildOptions]\n  *_*_*_CC_FLAGS = /FI Pkg/Fixup/Forced.h\n",
    )
    assert names(tree, tree.select("Pkg/Fixup/Forced.h")) == ["BarTest"]
    with mock.patch("builtins.open", side_effect=OSError("locked")):
        assert hts.include_scan.IncludeScanner()._includes(str(tree.root / "Pkg/Bar/Bar.c")) == []


def test_dsc_build_options_section_is_followed(tree: Tree) -> None:
    """A forced include in the DSC [BuildOptions] section counts for every module."""
    tree.write("Pkg/Fixup/Forced.h", "//\n")
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        FILES["Pkg/Test/PkgHostTest.dsc"]
        + "[BuildOptions]\n  MSFT:*_*_*_CC_FLAGS = /FI$(WORKSPACE)/Pkg/Fixup/Forced.h\n",
    )
    assert names(tree, tree.select("Pkg/Fixup/Forced.h")) == ["BarTest", "FooTest"]


def test_unparsable_library_inf_is_full(tree: Tree) -> None:
    """A library INF the parser rejects makes the index incomplete."""
    tree.write("Pkg/Library/FooLib/FooLib.inf", "[Defines]\n  DEFINE BROKEN\n")
    selection = tree.select("Pkg/Test/FooTest/FooTest.cpp")
    assert selection.decision == hts.FULL
    assert any("FooLib.inf" in reason for reason in selection.full_reasons)


def test_pr_eval_report_logs_notes(tree: Tree) -> None:
    """Notes of a package are logged with its decision."""
    pr_eval = _pr_eval(tree, [("Pkg/Readme.md", "M")])
    pr_eval._report_host_test_selection(pr_eval.get_host_test_selection(["Pkg"]))
    assert any("Note:" in str(call.args[0]) for call in pr_eval.logger.info.call_args_list)


def test_reports_survive_path_lookup_errors(tree: Tree) -> None:
    """A path the workspace cannot place is shown as given and counts as outside every package."""
    selector = hts.HostTestSelector(tree.index(), tree.edk2path())
    with (
        mock.patch.object(selector.edk2path, "GetContainingPackage", side_effect=ValueError("x")),
        mock.patch.object(selector.edk2path, "GetEdk2RelativePathFromAbsolutePath", side_effect=ValueError("y")),
    ):
        selection = selector.select([hts.ChangedFile(str(tree.root / "Pkg/Bar/Bar.c"), "M")])
    assert selection.decision == hts.FULL
    assert any("not in a package" in reason for reason in selection.full_reasons)


def test_components_opened_in_two_branches_are_both_indexed(tree: Tree) -> None:
    """Two !if branches can open different components that share one body; both are built by some configuration."""
    tree.write(
        "Pkg/Test/More.dsc.inc",
        "!if $(SOME_FLAG) == TRUE\n  Pkg/Test/BarTest/BarTest.inf {\n!else\n  Pkg/Test/FooTest/FooTest.inf {\n!endif\n"
        "    <BuildOptions>\n      *_*_*_CC_FLAGS = -D X\n  }\n",
    )
    tree.write(
        "Pkg/Test/PkgHostTest.dsc", FILES["Pkg/Test/PkgHostTest.dsc"].replace("  $(TESTS)/FooTest/FooTest.inf\n", "")
    )
    index = tree.index()
    assert sorted(test.base_name for test in index.tests) == ["BarTest", "FooTest"]
    assert names(tree, tree.select("Pkg/Library/FooLib/Foo.c", index=index)) == ["FooTest"]


def test_dsc_paths_are_workspace_relative_not_dsc_relative(tree: Tree) -> None:
    """A component path resolves against the workspace, as in BaseTools, even if the DSC folder has the same path."""
    tree.write("Pkg/Test/Pkg/Test/FooTest/FooTest.inf", TEST_INF.format(name="Decoy", sources="  Decoy.cpp\n"))
    tree.write("Pkg/Test/Pkg/Test/FooTest/Decoy.cpp", "//\n")
    index = tree.index()
    assert "Decoy" not in [test.base_name for test in index.tests]
    assert names(tree, tree.select("Pkg/Test/FooTest/FooTest.cpp", index=index)) == ["FooTest"]


@pytest.mark.parametrize("flag", ['-I"{root}/Pkg/Fixup Inc"', '/FI"{root}/Pkg/Fixup Inc/Forced.h"'])
def test_quoted_flag_with_a_space_is_kept_whole(tree: Tree, flag: str) -> None:
    """A quoted include folder or forced include with a space in its path is not cut at the space."""
    tree.write("Pkg/Fixup Inc/Forced.h", "//\n")
    tree.write("Pkg/Test/BarTest/BarTest.cpp", FILES["Pkg/Test/BarTest/BarTest.cpp"] + "#include <Forced.h>\n")
    tree.write(
        "Pkg/Test/BarTest/BarTest.inf",
        FILES["Pkg/Test/BarTest/BarTest.inf"]
        + f"[BuildOptions]\n  *_*_*_CC_FLAGS = {flag.format(root=tree.root.as_posix())}\n",
    )
    assert names(tree, tree.select("Pkg/Fixup Inc/Forced.h")) == ["BarTest"]


def test_unreadable_source_makes_its_module_uncertain(tree: Tree) -> None:
    """A source that cannot be read may include anything: its tests run for any header change."""
    real_open = open

    def locked(path: object, *args: object, **kwargs: object) -> object:
        if str(path).endswith("Bar.c"):
            raise OSError("locked")
        return real_open(path, *args, **kwargs)

    with mock.patch("builtins.open", side_effect=locked):
        index = tree.index()
    assert names(tree, tree.select("Pkg/Include/Lonely.h", index=index)) == ["BarTest"]


@pytest.mark.parametrize(
    "text",
    ["#include \\\n  <Lonely.h>\n", "#include /* note */ <Lonely.h>\n", "# /* c */ include <Lonely.h>\n"],
    ids=["continued-line", "comment-before-name", "comment-before-include"],
)
def test_include_split_by_a_continuation_or_a_comment_is_followed(tree: Tree, text: str) -> None:
    """Line continuations and comments inside an #include line still give the included file."""
    tree.write("Pkg/Bar/Bar.c", text)
    assert names(tree, tree.select("Pkg/Include/Lonely.h")) == ["BarTest"]


def test_include_the_scan_cannot_read_makes_its_module_uncertain(tree: Tree) -> None:
    """An #include directive in a form the scan does not know is an uncertain include, not no include."""
    tree.write("Pkg/Bar/Bar.c", "#include __FILE_FROM_SOMEWHERE__(x)\n")
    assert names(tree, tree.select("Pkg/Include/Lonely.h")) == ["BarTest"]


def test_library_linked_only_by_a_non_test_component_is_full(tree: Tree) -> None:
    """A library only a non-test application links is compiled only by a full build."""
    tree.write("Pkg/Library/AppLib/App.c", "//\n")
    tree.write(
        "Pkg/Library/AppLib/AppLib.inf",
        "[Defines]\n  BASE_NAME = AppLib\n  MODULE_TYPE = BASE\n  LIBRARY_CLASS = AppLib\n[Sources]\n  App.c\n",
    )
    tree.write("Pkg/App/App.c", "//\n")
    tree.write(
        "Pkg/App/App.inf",
        "[Defines]\n  BASE_NAME = App\n  MODULE_TYPE = UEFI_APPLICATION\n[Sources]\n  App.c\n"
        "[LibraryClasses]\n  AppLib\n",
    )
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        FILES["Pkg/Test/PkgHostTest.dsc"].replace(
            "[Components]\n", "  AppLib|Pkg/Library/AppLib/AppLib.inf\n[Components]\n  Pkg/App/App.inf\n"
        ),
    )
    selection = tree.select("Pkg/Library/AppLib/App.c")
    assert selection.decision == hts.FULL
    assert any("AppLib is built by a host DSC and no test links it" in r for r in selection.full_reasons)


def test_computed_include_of_a_source_selects_its_tests(tree: Tree) -> None:
    """A computed include can name a .c file: a change to any source runs the tests of the uncertain module."""
    tree.write("Pkg/Bar/Bar.c", '#define DEP "Dep.c"\n#include DEP\n')
    tree.write("Pkg/Bar/Dep.c", "//\n")
    assert names(tree, tree.select("Pkg/Bar/Dep.c")) == ["BarTest"]


def test_dec_of_an_earlier_package_does_not_make_a_later_one_full(tree: Tree) -> None:
    """A builder reused across packages keeps only this build's DEC files and computed includes."""
    tree.write("Other/Other.dec", "[Defines]\n  PACKAGE_NAME = Other\n[Includes]\n  Include\n")
    tree.write("Other/Include/Computed.h", "#include MACRO\n")
    tree.write("Other/Test/OtherTest/OtherTest.cpp", "#include <Computed.h>\n")
    tree.write(
        "Other/Test/OtherTest/OtherTest.inf",
        "[Defines]\n  BASE_NAME = OtherTest\n  MODULE_TYPE = HOST_APPLICATION\n[Sources]\n  OtherTest.cpp\n"
        "[Packages]\n  Other/Other.dec\n",
    )
    tree.write(
        "Other/Test/OtherHostTest.dsc",
        "[Defines]\n  PLATFORM_NAME = OtherHostTest\n[Components]\n  Other/Test/OtherTest/OtherTest.inf\n",
    )
    builder = hts.HostTestIndexBuilder(tree.edk2path())
    builder.build(["Other/Test/OtherHostTest.dsc"])
    index = builder.build(["Pkg/Test/PkgHostTest.dsc"])
    assert index.dec_files == frozenset({hts.paths.path_key(str(tree.root / "Pkg/Pkg.dec"))})
    assert not any("Computed.h" in note for note in index.notes)
    selection = hts.HostTestSelector(index, tree.edk2path()).select(
        [hts.ChangedFile(str(tree.root / "Other/Other.dec"), "M")]
    )
    assert selection.decision == hts.SELECTED


def test_pr_eval_shared_setup_error_is_full_for_every_package(tree: Tree) -> None:
    """An error before any package is indexed makes every package FULL and pr_eval still writes its file."""
    with mock.patch.object(hts.HostTestIndexBuilder, "__init__", side_effect=OSError("GenC.py locked")):
        result = _pr_eval(tree, [("Pkg/Bar/Bar.c", "M")]).get_host_test_selection(["Pkg", "Other"])
    for package in ("Pkg", "Other"):
        assert result["packages"][package]["decision"] == hts.FULL
        assert "GenC.py locked" in result["packages"][package]["full_reasons"][0]


def test_pr_eval_dsc_discovery_error_is_full_for_that_package_only(tree: Tree) -> None:
    """A settings hook or CI YAML that fails for one package does not stop the others."""
    tree.write("Other/Other.ci.yaml", "HostUnitTestCompilerPlugin:\n  DscPath: 7\n")
    result = _pr_eval(tree, [("Pkg/Library/FooLib/Foo.c", "M")]).get_host_test_selection(["Other", "Pkg"])
    assert result["packages"]["Other"]["decision"] == hts.FULL
    assert result["packages"]["Pkg"]["decision"] == hts.SELECTED


def test_shared_body_of_two_branch_components_applies_to_both(tree: Tree) -> None:
    """A forced include in a body shared by an !if/!else pair of components selects both tests."""
    tree.write("Pkg/Fixup/Forced.h", "//\n")
    tree.write(
        "Pkg/Test/More.dsc.inc",
        "!if $(SOME_FLAG) == TRUE\n  Pkg/Test/BarTest/BarTest.inf {\n!else\n  Pkg/Test/FooTest/FooTest.inf {\n!endif\n"
        "    <BuildOptions>\n      *_*_*_CC_FLAGS = /FI$(WORKSPACE)/Pkg/Fixup/Forced.h\n  }\n",
    )
    assert names(tree, tree.select("Pkg/Fixup/Forced.h")) == ["BarTest", "FooTest"]


def test_include_after_a_multiline_comment_is_followed(tree: Tree) -> None:
    """A block comment that spans lines before #include is still read as a space."""
    tree.write("Pkg/Bar/Bar.c", "/* first\n   second */ #include <Lonely.h>\n")
    assert names(tree, tree.select("Pkg/Include/Lonely.h")) == ["BarTest"]


@pytest.mark.parametrize(
    "line, header",
    [
        ("%include 'Single.inc'\n", "Single.inc"),
        ('%include "With Space.inc"\n', "With Space.inc"),
        ('include "With Space.inc"\n', "With Space.inc"),
    ],
    ids=["nasm-single-quote", "nasm-space", "masm-space"],
)
def test_assembly_include_quoted_forms_are_followed(tree: Tree, line: str, header: str) -> None:
    """NASM single quotes and quoted names with spaces in NASM and MASM includes are followed."""
    tree.write(f"Pkg/Library/FooLib/{header}", "; included\n")
    tree.write("Pkg/Library/FooLib/Foo.nasm", line)
    tree.write(
        "Pkg/Library/FooLib/FooLib.inf",
        FILES["Pkg/Library/FooLib/FooLib.inf"].replace("Foo.c\n", "Foo.c\n  Foo.nasm\n"),
    )
    assert names(tree, tree.select(f"Pkg/Library/FooLib/{header}")) == ["FooTest"]


def test_assembly_include_the_scan_cannot_read_makes_its_module_uncertain(tree: Tree) -> None:
    """An assembly include with an operand the scan does not know is uncertain, not ignored."""
    tree.write("Pkg/Library/FooLib/Foo.nasm", "%include FILE_NAME\n")
    tree.write(
        "Pkg/Library/FooLib/FooLib.inf",
        FILES["Pkg/Library/FooLib/FooLib.inf"].replace("Foo.c\n", "Foo.c\n  Foo.nasm\n"),
    )
    assert names(tree, tree.select("Pkg/Include/Lonely.h")) == ["FooTest"]


def test_unrecognized_autogen_table_is_full(tree: Tree) -> None:
    """A GenC.py whose table cannot be read may add headers the built-in copy lacks: the index is incomplete."""
    tree.write("BaseTools/Source/Python/AutoGen/GenC.py", "# no table here\n")
    selection = tree.select("Pkg/Bar/Bar.c")
    assert selection.decision == hts.FULL
    assert any("not recognized" in reason for reason in selection.full_reasons)


def test_deleted_source_is_read_even_if_a_same_named_file_is_at_the_root(tree: Tree) -> None:
    """A deleted INF-relative source keeps its own path, not a same-named workspace-relative file."""
    tree.write("Foo.c", "// unrelated, at the workspace root\n")
    (tree.root / "Pkg/Library/FooLib/Foo.c").unlink()
    assert names(tree, tree.select(("Pkg/Library/FooLib/Foo.c", "D"))) == ["FooTest"]


@pytest.mark.parametrize("changed", ["Pkg/Test/FooTest/Data.dec", "Pkg/Test/FooTest/Fixture.dsc"])
def test_build_file_in_a_test_folder_selects_the_test(tree: Tree, changed: str) -> None:
    """A .dec or .dsc test fixture in a test's folder selects that test, like any other file there."""
    tree.write(changed, "[Defines]\n")
    selection = tree.select(changed)
    assert selection.decision == hts.SELECTED
    assert names(tree, selection) == ["FooTest"]


def test_computed_include_selects_its_tests_for_a_file_of_any_kind(tree: Tree) -> None:
    """A computed include can name a file of any type; a change no module reads selects the uncertain module."""
    tree.write("Pkg/Bar/Bar.c", '#define DEP "Table.asi"\n#include DEP\n')
    tree.write("Pkg/Bar/Table.asi", "//\n")
    assert names(tree, tree.select("Pkg/Bar/Table.asi")) == ["BarTest"]


def test_library_also_linked_by_a_non_test_component_is_full(tree: Tree) -> None:
    """A changed library that a non-test component links too is linked only by a full build."""
    tree.write("Pkg/App/App.c", "//\n")
    tree.write(
        "Pkg/App/App.inf",
        "[Defines]\n  BASE_NAME = App\n  MODULE_TYPE = UEFI_APPLICATION\n[Sources]\n  App.c\n"
        "[LibraryClasses]\n  FooLib\n",
    )
    tree.write(
        "Pkg/Test/PkgHostTest.dsc",
        FILES["Pkg/Test/PkgHostTest.dsc"].replace("[Components]\n", "[Components]\n  Pkg/App/App.inf\n"),
    )
    selection = tree.select("Pkg/Library/FooLib/Foo.c")
    assert selection.decision == hts.FULL
    assert any("App" in reason and "not a test" in reason for reason in selection.full_reasons)


def test_pr_eval_defines_do_not_need_a_pr_eval_dsc_path(tree: Tree) -> None:
    """A CI YAML with an empty PrEval section still gives its Defines and keeps selection working."""
    tree.write(
        "Pkg/Pkg.ci.yaml",
        "PrEval: {}\nHostUnitTestCompilerPlugin:\n  DscPath: Test/PkgHostTest.dsc\nDefines:\n  BLD_*_X: 'Y'\n",
    )
    pr_eval = _pr_eval(tree, [("Pkg/Library/FooLib/Foo.c", "M")])
    assert pr_eval.get_host_test_selection(["Pkg"])["packages"]["Pkg"]["decision"] == hts.SELECTED
    assert pr_eval._get_host_test_defines("Pkg")["X"] == "Y"
