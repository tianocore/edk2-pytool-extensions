# @file test_edk2_pr_eval_policy5.py
# Unit tests for Policy 5 of edk2_pr_eval: a changed library INF used by a package DSC.
##
# Copyright (c) 2027, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Unit tests for Policy 5 of edk2_pr_eval."""

from pathlib import Path
from unittest import mock

import pytest
from edk2toolext.invocables.edk2_pr_eval import Edk2PrEval, PrEvalSettingsManager
from edk2toollib.uefi.edk2.path_utilities import Edk2Path

FILES = {
    "LibPkg/LibPkg.dec": "[Defines]\n  PACKAGE_NAME = LibPkg\n",
    "LibPkg/Library/FooLib/FooLib.inf": "[Defines]\n  BASE_NAME = FooLib\n  LIBRARY_CLASS = FooLib\n",
    "UserPkg/UserPkg.dec": "[Defines]\n  PACKAGE_NAME = UserPkg\n",
    "UserPkg/UserPkg.dsc": "[Defines]\n  PLATFORM_NAME = UserPkg\n  SUPPORTED_ARCHITECTURES = X64\n"
    "  BUILD_TARGETS = DEBUG\n[LibraryClasses]\n  FooLib|LibPkg/Library/FooLib/FooLib.inf\n",
}


class _Settings(PrEvalSettingsManager):
    """No package filter and no platform DSC, so Policies 1 and 4 select nothing."""

    def FilterPackagesToTest(self, changedFilesList: list, potentialPackagesList: list) -> list:
        return []


@pytest.fixture
def pr_eval(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Edk2PrEval:
    """An Edk2PrEval where UserPkg.dsc maps FooLib from LibPkg."""
    for relative, text in FILES.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    monkeypatch.chdir(tmp_path)
    evaluator = Edk2PrEval()
    evaluator.pr_target = "origin/master"
    evaluator.edk2_path_obj = Edk2Path(str(tmp_path), [])
    evaluator.PlatformSettings = _Settings()
    evaluator.logger = mock.MagicMock()
    evaluator.root = tmp_path
    return evaluator


def _write_ci_yaml(pr_eval: Edk2PrEval, text: str) -> None:
    (pr_eval.root / "UserPkg/UserPkg.ci.yaml").write_text(text)


def _packages_for_library_change(pr_eval: Edk2PrEval) -> dict:
    changed = ["LibPkg/Library/FooLib/FooLib.inf"]
    pr_eval._get_files_that_changed_in_this_pr = mock.MagicMock(return_value=(0, changed))
    return pr_eval.get_packages_to_build(["UserPkg"])


def test_library_used_by_the_package_dsc_builds_the_package(pr_eval: Edk2PrEval) -> None:
    """A changed library INF that the package's PrEval DSC maps builds that package."""
    _write_ci_yaml(pr_eval, "PrEval:\n  DscPath: UserPkg.dsc\n")
    assert _packages_for_library_change(pr_eval) == {
        "UserPkg": "Policy 5 - Package depends on Library LibPkg/Library/FooLib/FooLib.inf"
    }


@pytest.mark.parametrize(
    "ci_yaml",
    [
        "PrEval:\n  OtherSetting: 1\n",
        "PrEval: {}\n",
        "PrEval:\n",
        "PrEval:\n  DscPath: ''\n",
        "Other: 1\n",
    ],
    ids=["no-dsc-path", "empty-mapping", "null-section", "empty-dsc-path", "no-pr-eval-section"],
)
def test_pr_eval_section_without_a_dsc_path_skips_the_package(pr_eval: Edk2PrEval, ci_yaml: str) -> None:
    """A package whose CI YAML gives no PrEval DscPath is skipped by Policy 5, as documented, instead of raising."""
    _write_ci_yaml(pr_eval, ci_yaml)
    assert _packages_for_library_change(pr_eval) == {}


def test_package_ci_information_without_a_dsc_path(pr_eval: Edk2PrEval) -> None:
    """_get_package_ci_information returns no DSC and keeps the Defines when DscPath is missing."""
    _write_ci_yaml(pr_eval, "PrEval:\n  OtherSetting: 1\nDefines:\n  BLD_*_X: 'TRUE'\n")
    assert pr_eval._get_package_ci_information("UserPkg") == (None, {"BLD_*_X": "TRUE"})
