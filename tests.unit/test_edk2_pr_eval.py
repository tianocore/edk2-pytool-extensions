# @file test_edk2_pr_eval.py
# Unit tests for the Edk2PrEval helpers that decide which packages a PR tests.
##
# Copyright (c) 2026, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Unit tests for the Edk2PrEval package selection helpers."""

import os
from pathlib import Path
from unittest import mock

import pytest
from edk2toolext.invocables.edk2_pr_eval import Edk2PrEval, PrEvalSettingsManager
from edk2toollib.uefi.edk2.path_utilities import Edk2Path

FILES = {
    "APkg/APkg.dec": "[Defines]\n  PACKAGE_NAME = APkg\n[Includes]\n  Include\n",
    "APkg/Include/Public.h": "//\n",
    "APkg/Library/Lib/Lib.c": "//\n",
    "APkg/Library/Lib/Lib.inf": "[Defines]\n  BASE_NAME = Lib\n[Sources]\n  Lib.c\n[Packages]\n  APkg/APkg.dec\n",
    "APkg/APkg.ci.yaml": "PrEval:\n  DscPath: APkg.dsc\nDefines:\n  BLD_*_FLAG: 'TRUE'\n",
    "BPkg/BPkg.dec": "[Defines]\n  PACKAGE_NAME = BPkg\n",
    "BPkg/Mod/Mod.c": "//\n",
    "BPkg/Mod/Mod.inf": "[Defines]\n  BASE_NAME = Mod\n[Sources]\n  Mod.c\n[Packages]\n  APkg/APkg.dec\n",
    "NoDecPkg/Readme.md": "#\n",
}


@pytest.fixture
def pr_eval(tmp_path: Path) -> Edk2PrEval:
    """An Edk2PrEval over a workspace with APkg and BPkg, where BPkg uses APkg."""
    for relative, text in FILES.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    evaluator = Edk2PrEval()
    evaluator.edk2_path_obj = Edk2Path(str(tmp_path), [])
    evaluator.logger = mock.MagicMock()
    evaluator.parsed_dec_cache = {}
    evaluator.root = tmp_path
    return evaluator


def test_default_settings_have_no_filter_and_no_platform_dsc() -> None:
    """The default settings keep every package and name no platform DSC."""
    settings = PrEvalSettingsManager()
    assert settings.FilterPackagesToTest(["a.c"], ["APkg", "BPkg"]) == ["APkg", "BPkg"]
    assert settings.GetPlatformDscAndConfig() is None


def test_walk_dir_rejects_bad_arguments(pr_eval: Edk2PrEval) -> None:
    """The extension list must be a list and the folder an existing absolute path."""
    with pytest.raises(ValueError):
        pr_eval._walk_dir_for_filetypes(".inf", str(pr_eval.root))
    with pytest.raises(ValueError):
        pr_eval._walk_dir_for_filetypes([".inf"], None)
    with pytest.raises(ValueError):
        pr_eval._walk_dir_for_filetypes([".inf"], "APkg")
    with pytest.raises(ValueError):
        pr_eval._walk_dir_for_filetypes([".inf"], str(pr_eval.root / "Missing"))


def test_walk_dir_matches_extensions_in_any_case_and_skips_ignored_names(pr_eval: Edk2PrEval) -> None:
    """Extensions match without case; names starting with an ignored prefix are skipped."""
    found = pr_eval._walk_dir_for_filetypes([".INF"], str(pr_eval.root))
    assert sorted(os.path.basename(f) for f in found) == ["Lib.inf", "Mod.inf"]
    found = pr_eval._walk_dir_for_filetypes([".inf"], str(pr_eval.root), ignorelist=["MOD"])
    assert [os.path.basename(f) for f in found] == ["Lib.inf"]


def test_dependency_on_a_package_comes_from_the_inf_packages(pr_eval: Edk2PrEval) -> None:
    """A package depends on another when one of its INFs lists that package's DEC."""
    assert pr_eval._does_pkg_depend_on_package("BPkg", "APkg")
    assert not pr_eval._does_pkg_depend_on_package("APkg", "BPkg")


def test_parse_dec_for_package(pr_eval: Edk2PrEval) -> None:
    """The package DEC is parsed; a folder without a DEC or that cannot be listed gives None."""
    dec = pr_eval._parse_dec_for_package(str(pr_eval.root / "APkg"))
    assert dec.IncludePaths == ["Include"]
    assert pr_eval._parse_dec_for_package(str(pr_eval.root / "NoDecPkg")) is None
    assert pr_eval._parse_dec_for_package(str(pr_eval.root / "Missing")) is None
    with mock.patch.object(pr_eval.edk2_path_obj, "GetEdk2RelativePathFromAbsolutePath", return_value=""):
        assert pr_eval._parse_dec_for_package(str(pr_eval.root / "APkg")) is None


def test_public_files(pr_eval: Edk2PrEval) -> None:
    """A DEC or a file under a DEC include folder is public; other files and unplaced files are not."""
    root = pr_eval.root
    assert pr_eval._is_public_file(str(root / "BPkg/BPkg.dec"))
    assert not pr_eval._is_public_file(str(root / "APkg/Library/Lib/Lib.c"))
    with mock.patch.object(pr_eval.edk2_path_obj, "GetContainingPackage", return_value="APkg"):
        assert pr_eval._is_public_file("APkg/Include/Public.h")
    assert "APkg" in pr_eval.parsed_dec_cache
    with mock.patch.object(pr_eval.edk2_path_obj, "GetContainingPackage", side_effect=ValueError("x")):
        assert not pr_eval._is_public_file(str(root / "APkg/Include/Public.h"))
    with mock.patch.object(pr_eval, "_parse_dec_for_package", return_value=None):
        assert not pr_eval._is_public_file(str(root / "BPkg/Mod/Mod.c"))


def test_changed_modules_are_the_infs_that_list_the_file(pr_eval: Edk2PrEval) -> None:
    """Each changed file maps to the INFs that contain it; a file that cannot be placed is skipped."""
    root = pr_eval.root
    modules = pr_eval._get_unique_module_infs_changed([str(root / "BPkg/Mod/Mod.c"), str(root / "APkg/APkg.dec")])
    assert modules == ["BPkg/Mod/Mod.inf"]
    with mock.patch.object(pr_eval.edk2_path_obj, "GetContainingModules", side_effect=ValueError("gone")):
        assert pr_eval._get_unique_module_infs_changed([str(root / "BPkg/Mod/Mod.c")]) == []


def test_files_changed_in_the_pr_come_from_git_diff(pr_eval: Edk2PrEval) -> None:
    """The changed files come from git diff --name-only; a failing diff returns its code."""

    def fake_run(cmd: str, params: str, outstream: object = None, **kwargs: object) -> int:
        outstream.write("APkg/APkg.dec\nBPkg/Mod/Mod.c\n")
        return 0

    with mock.patch("edk2toolext.invocables.edk2_pr_eval.RunCmd", side_effect=fake_run):
        assert pr_eval._get_files_that_changed_in_this_pr("origin/main") == (0, ["APkg/APkg.dec", "BPkg/Mod/Mod.c"])
    with mock.patch("edk2toolext.invocables.edk2_pr_eval.RunCmd", return_value=128):
        assert pr_eval._get_files_that_changed_in_this_pr("origin/main") == (128, [])


def test_package_ci_information(pr_eval: Edk2PrEval) -> None:
    """The CI YAML gives the PrEval DSC and the Defines; a package without one gives neither."""
    dsc, defines = pr_eval._get_package_ci_information("APkg")
    assert dsc == str(pr_eval.root / "APkg" / "APkg.dsc")
    assert defines == {"BLD_*_FLAG": "TRUE"}
    assert pr_eval._get_package_ci_information("BPkg") == (None, None)
    (pr_eval.root / "BPkg/BPkg.ci.yaml").write_text("Other: 1\n")
    assert pr_eval._get_package_ci_information("BPkg") == (None, {})
