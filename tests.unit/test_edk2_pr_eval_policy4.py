# @file test_edk2_pr_eval_policy4.py
# Unit tests for Policy 4 of edk2_pr_eval: a changed module used by the platform DSC.
##
# Copyright (c) 2027, Intel Corporation. All rights reserved.<BR>
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Unit tests for Policy 4 of edk2_pr_eval."""

from pathlib import Path
from unittest import mock

import pytest
from edk2toolext.invocables.edk2_pr_eval import Edk2PrEval, PrEvalSettingsManager
from edk2toollib.uefi.edk2.path_utilities import Edk2Path

FILES = {
    "CommonPkg/CommonPkg.dec": "[Defines]\n  PACKAGE_NAME = CommonPkg\n",
    "CommonPkg/Mod/Mod.inf": "[Defines]\n  BASE_NAME = Mod\n  MODULE_TYPE = DXE_DRIVER\n[Sources]\n  Mod.c\n",
    "CommonPkg/Mod/Mod.c": "//\n",
    "CommonPkg/Mod/Readme.md": "# Mod\n",
    "CommonPkg/Mod/README.MD": "# Mod\n",
    "CommonPkg/Mod/Notes.txt": "notes\n",
    "PlatformPkg/PlatformPkg.dec": "[Defines]\n  PACKAGE_NAME = PlatformPkg\n",
    "PlatformPkg/PlatformPkg.dsc": "[Defines]\n  PLATFORM_NAME = PlatformPkg\n  SUPPORTED_ARCHITECTURES = X64\n"
    "  BUILD_TARGETS = DEBUG\n[Components]\n  CommonPkg/Mod/Mod.inf\n",
}


class _PlatformSettings(PrEvalSettingsManager):
    """A platform build: no package filter, a platform DSC for Policy 4."""

    def FilterPackagesToTest(self, changedFilesList: list, potentialPackagesList: list) -> list:
        return []

    def GetPlatformDscAndConfig(self) -> tuple:
        return ("PlatformPkg/PlatformPkg.dsc", {})

    def GetTargetsSupported(self) -> list:
        return ["DEBUG"]


@pytest.fixture
def pr_eval(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Edk2PrEval:
    """An Edk2PrEval for PlatformPkg, whose DSC builds CommonPkg/Mod/Mod.inf."""
    for relative, text in FILES.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    monkeypatch.chdir(tmp_path)
    evaluator = Edk2PrEval()
    evaluator.pr_target = "origin/master"
    evaluator.requested_target_list = ["DEBUG"]
    evaluator.edk2_path_obj = Edk2Path(str(tmp_path), [])
    evaluator.PlatformSettings = _PlatformSettings()
    evaluator.logger = mock.MagicMock()
    return evaluator


def _packages_for(pr_eval: Edk2PrEval, files: list) -> dict:
    pr_eval._get_files_that_changed_in_this_pr = mock.MagicMock(return_value=(0, files))
    return pr_eval.get_packages_to_build(["PlatformPkg"])


def test_changed_source_in_a_dsc_module_builds_the_platform(pr_eval: Edk2PrEval) -> None:
    """A source file of a module the platform DSC uses builds the platform package."""
    packages = _packages_for(pr_eval, ["CommonPkg/Mod/Mod.c"])
    assert list(packages) == ["PlatformPkg"]
    assert packages["PlatformPkg"].startswith("Policy 4 - Package Dsc depends on")


@pytest.mark.parametrize("changed", ["CommonPkg/Mod/Readme.md", "CommonPkg/Mod/README.MD", "CommonPkg/Mod/Notes.txt"])
def test_changed_markdown_or_text_in_a_dsc_module_does_not_build_the_platform(
    pr_eval: Edk2PrEval, changed: str
) -> None:
    """Markdown and text files next to a module INF are ignored, as the code intends."""
    assert _packages_for(pr_eval, [changed]) == {}


def test_unique_module_infs_skip_markdown_and_text(pr_eval: Edk2PrEval) -> None:
    """Only files that are not .md or .txt map to their module INF."""
    assert pr_eval._get_unique_module_infs_changed(["CommonPkg/Mod/Readme.md", "CommonPkg/Mod/Notes.txt"]) == []
    assert pr_eval._get_unique_module_infs_changed(["CommonPkg/Mod/Mod.c"]) == ["CommonPkg/Mod/Mod.inf"]
