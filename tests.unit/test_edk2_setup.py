# @file test_edk2_setup.py
# This contains unit tests for the edk2_ci_setup
##
# Copyright (c) Microsoft Corporation
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Unit test for the edk2_setup module."""

import logging
import pathlib
import sys
from typing import Optional
from unittest.mock import patch

import git
import pytest
from edk2toolext.environment import repo_resolver, shell_environment
from edk2toolext.invocables import edk2_setup

MIN_BUILD_FILE = r"""
from edk2toolext.invocables.edk2_setup import SetupSettingsManager, RequiredSubmodule
import pathlib

class Settings(SetupSettingsManager):
    # MIN BUILD FILE
    def GetWorkspaceRoot(self) -> str:
        return str(pathlib.Path(__file__).parent)

    def GetRequiredSubmodules(self) -> list[RequiredSubmodule]:
        return [
            RequiredSubmodule('Common/MU', True)
        ]

    def GetPackagesSupported(self) -> list[str]:
        return []

    def GetArchitecturesSupported(self) -> list[str]:
        return []

    def GetTargetsSupported(self) -> list[str]:
        return []
"""

MIN_BUILD_FILE_BACKSLASH = r"""
from edk2toolext.invocables.edk2_setup import SetupSettingsManager, RequiredSubmodule
import pathlib

class Settings(SetupSettingsManager):
    # MIN BUILD FILE with backslashes
    def GetWorkspaceRoot(self) -> str:
        return str(pathlib.Path(__file__).parent)

    def GetRequiredSubmodules(self) -> list[RequiredSubmodule]:
        return [
            RequiredSubmodule('Common\\MU', True)
        ]

    def GetPackagesSupported(self) -> list[str]:
        return []

    def GetArchitecturesSupported(self) -> list[str]:
        return []

    def GetTargetsSupported(self) -> list[str]:
        return []
"""


EMPTY_BUILD_FILE = r"""
from edk2toolext.invocables.edk2_setup import SetupSettingsManager, RequiredSubmodule
import pathlib

class Settings(SetupSettingsManager):
    # EMPTY BUILD FILE
    def GetWorkspaceRoot(self) -> str:
        return str(pathlib.Path(__file__).parent)

    def GetRequiredSubmodules(self) -> list[RequiredSubmodule]:
        return []

    def GetPackagesSupported(self) -> list[str]:
        return []

    def GetArchitecturesSupported(self) -> list[str]:
        return []

    def GetTargetsSupported(self) -> list[str]:
        return []
"""


INVALID_REPO_BUILD_FILE = r"""
from edk2toolext.invocables.edk2_setup import SetupSettingsManager, RequiredSubmodule
import pathlib

class Settings(SetupSettingsManager):
    # INVALID REPO BUILD FILE
    def GetWorkspaceRoot(self) -> str:
        return str(pathlib.Path(__file__).parent.parent)

    def GetRequiredSubmodules(self) -> list[RequiredSubmodule]:
        return []

    def GetPackagesSupported(self) -> list[str]:
        return []

    def GetArchitecturesSupported(self) -> list[str]:
        return []

    def GetTargetsSupported(self) -> list[str]:
        return []
"""


INVALID_SUBMODULE_BUILD_FILE = r"""
from edk2toolext.invocables.edk2_setup import SetupSettingsManager, RequiredSubmodule
import pathlib

class Settings(SetupSettingsManager):
    # INVALID SUBMODULE BUILD FILE
    def GetWorkspaceRoot(self) -> str:
        return str(pathlib.Path(__file__).parent)

    def GetRequiredSubmodules(self) -> list[RequiredSubmodule]:
        return [
            RequiredSubmodule('Common\\BAD_REPO', True)
        ]

    def GetPackagesSupported(self) -> list[str]:
        return []

    def GetArchitecturesSupported(self) -> list[str]:
        return []

    def GetTargetsSupported(self) -> list[str]:
        return []
"""


@pytest.fixture(scope="function")
def tree(tmpdir: pytest.TempPathFactory) -> pathlib.Path:
    """A fixture that provides a temporary directory containing the mu_tiano_platforms repo."""
    git.Repo.clone_from("https://github.com/microsoft/mu_tiano_platforms.git", tmpdir)
    tmpdir = pathlib.Path(tmpdir)
    return pathlib.Path(tmpdir)


def write_build_file(tree: pathlib.Path, file: str) -> pathlib.Path:
    """Writes the requested build file to the base of the tree."""
    build_file = tree / "BuildFile.py"
    with open(build_file, "x") as f:
        f.write(file)
    return build_file


def test_setup_simple_repo(tree: pathlib.Path) -> None:
    """Tests that edk2_setup can successfuly clone a submodule."""
    #############################################
    # Perform Initial Setup and verify it works #
    #############################################
    min_build_file = write_build_file(tree, MIN_BUILD_FILE)
    sys.argv = ["stuart_setup", "-c", str(min_build_file), "-v"]
    mu_submodule = tree / "Common" / "MU"

    assert len(list(mu_submodule.iterdir())) == 0  # The MU submodule should not exist
    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == 0
    assert len(list(mu_submodule.iterdir())) > 0  # The MU submodule should exist

    #######################################################################
    # Force mu_tiano_platforms clean (The build file we wrote dirtied it) #
    #######################################################################
    with git.Repo(tree) as repo:
        assert repo.is_dirty(untracked_files=True) is True

    sys.argv = ["stuart_setup", "-c", str(min_build_file), "-v", "--FORCE"]
    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == 0

    with git.Repo(tree) as repo:
        assert repo.is_dirty(untracked_files=True) is False

    #############################################################
    # Dirty a submodule file and verify we skip without --FORCE #
    #############################################################
    min_build_file = write_build_file(tree, MIN_BUILD_FILE)
    with open(mu_submodule / "License.txt", "a") as f:
        f.write("TEST")

    with git.Repo(mu_submodule) as repo:
        assert repo.is_dirty(untracked_files=True) is True

    sys.argv = ["stuart_setup", "-c", str(min_build_file), "-v"]
    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == 0

    with git.Repo(mu_submodule) as repo:
        assert repo.is_dirty(untracked_files=True) is True

    #############################################################
    # Verify we can clean the dirty submodule with --FORCE      #
    #############################################################
    with git.Repo(mu_submodule) as repo:
        assert repo.is_dirty(untracked_files=True) is True

    sys.argv = ["stuart_setup", "-c", str(min_build_file), "-v", "--FORCE"]
    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == 0

    with git.Repo(mu_submodule) as repo:
        assert repo.is_dirty(untracked_files=True) is False


def test_setup_bad_omnicache(caplog: pytest.LogCaptureFixture, tree: pathlib.Path) -> None:
    """Tests that edk2_setup catches a bad omnicache path."""
    caplog.at_level(logging.WARNING)  # Capture only warnings
    empty_build_file = write_build_file(tree, EMPTY_BUILD_FILE)
    sys.argv = ["stuart_setup", "-c", str(empty_build_file), "-v", "--omnicache", "does_not_exist"]

    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == 0

    # Verify we output a warning about the omnicache path being invalid
    for record in caplog.records:
        if "Omnicache path set to invalid path" in record.msg:
            break
    else:
        pytest.fail("Did not find a warning about the omnicache path being invalid.")


def test_setup_invalid_repo(tree: pathlib.Path) -> None:
    """Tests that edk2_setup catches a bad omnicache path."""
    invalid_build_file = write_build_file(tree, INVALID_REPO_BUILD_FILE)
    sys.argv = ["stuart_setup", "-c", str(invalid_build_file), "-v", "--FORCE"]
    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == -1


def test_setup_invalid_submodule(tree: pathlib.Path) -> None:
    """Tests that edk2_setup catches a bad submodule path."""
    invalid_build_file = write_build_file(tree, INVALID_SUBMODULE_BUILD_FILE)
    sys.argv = ["stuart_setup", "-c", str(invalid_build_file), "-v"]
    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == -1

    sys.argv = ["stuart_setup", "-c", str(invalid_build_file), "-v", "--FORCE"]
    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == -1


def test_parse_command_line_options(tree: pathlib.Path) -> None:
    """Tests that the command line parser works correctly."""
    # Test valid command line options
    empty_build_file = write_build_file(tree, EMPTY_BUILD_FILE)
    sys.argv = [
        "stuart_setup",
        "-c",
        str(empty_build_file),
        "BLD_*_VAR",
        "VAR",
        "BLD_DEBUG_VAR2",
        "BLD_RELEASE_VAR2",
        "TEST_VAR=TEST",
        "BLD_*_TEST_VAR2=TEST",
    ]
    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == 0

    env = shell_environment.GetBuildVars()
    assert env.GetValue("BLD_*_VAR") is not None
    assert env.GetValue("VAR") is not None
    assert env.GetValue("BLD_DEBUG_VAR2") is not None
    assert env.GetValue("BLD_RELEASE_VAR2") is not None
    assert env.GetValue("TEST_VAR") == "TEST"
    assert env.GetValue("BLD_*_TEST_VAR2") == "TEST"

    # Test invalid command line options
    for arg in ["BLD_*_VAR=5=10", "BLD_DEBUG_VAR2=5=5", "BLD_RELEASE_VAR3=5=5", "VAR=10=10", "--UnexpectdArg"]:
        sys.argv = ["stuart_setup", "-c", str(empty_build_file), arg]
        try:
            edk2_setup.main()
        except SystemExit as e:
            assert e.code == -1


def test_conf_file(tree: pathlib.Path) -> None:
    """Tests that the config file parser works correctly."""
    empty_build_file = write_build_file(tree, EMPTY_BUILD_FILE)
    build_conf = tree / "BuildConfig.conf"
    with open(build_conf, "x") as f:
        f.writelines(
            [
                "BLD_*_VAR",
                "\nVAR",
                "\nBLD_DEBUG_VAR2",
                "\nBLD_RELEASE_VAR2",
                "\nTEST_VAR=TEST",
                "\nBLD_*_TEST_VAR2=TEST",
            ]
        )
    sys.argv = ["stuart_setup", "-c", str(empty_build_file)]

    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == 0

    env = shell_environment.GetBuildVars()
    assert env.GetValue("BLD_*_VAR") is not None
    assert env.GetValue("VAR") is not None
    assert env.GetValue("BLD_DEBUG_VAR2") is not None
    assert env.GetValue("BLD_RELEASE_VAR2") is not None
    assert env.GetValue("TEST_VAR") == "TEST"
    assert env.GetValue("BLD_*_TEST_VAR2") == "TEST"

    # Test invalid build config
    for arg in ["BLD_*_VAR=5=10", "BLD_DEBUG_VAR2=5=5", "BLD_RELEASE_VAR3=5=5", "VAR=10=10"]:
        build_conf.unlink()
        with open(build_conf, "x") as f:
            f.writelines([arg])

        sys.argv = ["stuart_setup", "-c", str(empty_build_file), arg]
        try:
            edk2_setup.main()
        except SystemExit as e:
            assert e.code == -1


@pytest.mark.skipif(sys.platform.startswith("win"), reason="Linux only")
def test_backslash_linux(tree: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    """Test setup with force flag before submodules are initialized."""
    caplog.at_level(logging.ERROR)  # Capture only warnings

    build_file = write_build_file(tree, MIN_BUILD_FILE_BACKSLASH)
    sys.argv = [
        "stuart_setup",
        "-c",
        str(build_file),
        "--FORCE",
    ]

    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == -1

    for record in caplog.records:
        if "Windows Path format" in record.msg:
            break
    else:
        pytest.fail("Did not find an error about the Windows path format.")


@pytest.mark.skipif(not sys.platform.startswith("win"), reason="Windows only")
def test_backslash_windows(tree: pathlib.Path) -> None:
    """Test setup with force flag before submodules are initialized."""
    build_file = write_build_file(tree, MIN_BUILD_FILE_BACKSLASH)
    sys.argv = [
        "stuart_setup",
        "-c",
        str(build_file),
        "--FORCE",
    ]
    mu_submodule = tree / "Common" / "MU"

    assert len(list(mu_submodule.iterdir())) == 0  # The MU submodule should not exist
    try:
        edk2_setup.main()
    except SystemExit as e:
        assert e.code == 0
    assert len(list(mu_submodule.iterdir())) > 0  # The MU submodule should not exist


@pytest.mark.parametrize(
    ("args", "jobs", "expected_batches"),
    [([], None, [["Common/A"], ["Common/B"]]), (["--jobs", "3"], 3, [["Common/A", "Common/B"]])],
)
def test_setup_jobs(tmp_path: pathlib.Path, args: list[str], jobs: Optional[int], expected_batches: list) -> None:
    """Tests that submodules are resolved together only when --jobs is used."""
    with git.Repo.init(tmp_path) as repo:
        repo.index.commit("Initial commit")
    required = "RequiredSubmodule('Common/A', True), RequiredSubmodule('Common/B', True)"
    build_file = write_build_file(tmp_path, MIN_BUILD_FILE.replace("RequiredSubmodule('Common/MU', True)", required))
    sys.argv = ["stuart_setup", "-c", str(build_file), *args]

    with patch.object(edk2_setup, "submodule_resolve") as resolve, pytest.raises(SystemExit) as e:
        edk2_setup.main()

    assert e.value.code == 0
    assert [[submodule.path for submodule in call.args[1]] for call in resolve.call_args_list] == expected_batches
    assert all(call.kwargs["jobs"] == jobs for call in resolve.call_args_list)


@pytest.mark.parametrize("value", ["0", "-1", "four"])
def test_setup_invalid_jobs(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture, value: str) -> None:
    """Tests that a job count that Git cannot use is rejected."""
    build_file = write_build_file(tmp_path, EMPTY_BUILD_FILE)
    sys.argv = ["stuart_setup", "-c", str(build_file), f"--jobs={value}"]

    with pytest.raises(SystemExit) as e:
        edk2_setup.main()

    assert e.value.code == 2
    assert "is not an integer greater than zero" in capsys.readouterr().err


def test_setup_checks_each_submodule_before_resolving_it(tmp_path: pathlib.Path) -> None:
    """Tests that each submodule is resolved before the next one is examined when --jobs is not used."""
    with git.Repo.init(tmp_path) as repo:
        repo.index.commit("Initial commit")
    required = "RequiredSubmodule('Common/A', True), RequiredSubmodule('Common/B', True)"
    build_file = write_build_file(tmp_path, MIN_BUILD_FILE.replace("RequiredSubmodule('Common/MU', True)", required))
    sys.argv = ["stuart_setup", "-c", str(build_file)]
    events = []
    repo_details = edk2_setup.repo_details

    def details(path: str) -> dict:
        events.append(("check", pathlib.Path(path).name))
        return repo_details(path)

    def resolve(_: str, submodule: object, **__: object) -> None:
        submodules = submodule if isinstance(submodule, list) else [submodule]
        events.extend(("resolve", pathlib.Path(entry.path).name) for entry in submodules)

    with patch.object(edk2_setup, "repo_details", details), patch.object(edk2_setup, "submodule_resolve", resolve):
        with pytest.raises(SystemExit) as e:
            edk2_setup.main()

    assert e.value.code == 0
    assert events[1:] == [("check", "A"), ("resolve", "A"), ("check", "B"), ("resolve", "B")]


def test_setup_workspace_is_not_a_repo(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    """Tests that a workspace that is not a Git repository gives a clear error."""
    build_file = write_build_file(tmp_path, MIN_BUILD_FILE)
    sys.argv = ["stuart_setup", "-c", str(build_file)]

    with pytest.raises(SystemExit) as e:
        edk2_setup.main()

    assert e.value.code != 0
    assert any(record.getMessage().startswith("Invalid Git Repository at") for record in caplog.records)


def create_incomplete_checkout(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, path: str) -> pathlib.Path:
    """Creates a workspace where the submodule at path is cloned, but its files are not checked out."""
    for i, (key, value) in enumerate([("protocol.file.allow", "always"), ("user.name", "t"), ("user.email", "t@t")]):
        monkeypatch.setenv(f"GIT_CONFIG_KEY_{i}", key)
        monkeypatch.setenv(f"GIT_CONFIG_VALUE_{i}", value)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "3")
    workspace = tmp_path / "workspace"
    for repo_path, submodule, source in [
        (tmp_path / "nested", None, None),
        (tmp_path / "mu", "nested", tmp_path / "nested"),
        (workspace, "Common/MU", tmp_path / "mu"),
    ]:
        with git.Repo.init(repo_path) as repo:
            (repo_path / "file.txt").write_text("tracked")
            repo.git.add("file.txt")
            if submodule:
                repo.git.submodule("add", source.as_posix(), submodule)
            repo.git.commit("-m", "Initial commit")
    with git.Repo(workspace) as repo:
        repo.git.submodule("update", "--init", *(["--recursive"] if path.endswith("nested") else []))

    # Reproduce the state that an interrupted clone leaves.
    with git.Repo(workspace / path) as repo:
        repo.git.rm("-r", "-f", ".")
        pathlib.Path(repo.git_dir, "index").unlink()
    return workspace


@pytest.mark.parametrize("conflict", [False, True])
@pytest.mark.parametrize("path", ["Common/MU", "Common/MU/nested"])
def test_setup_incomplete_checkout(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, path: str, conflict: bool
) -> None:
    """Tests that missing files are restored, or reported if a local file blocks them, but not skipped."""
    workspace = create_incomplete_checkout(tmp_path, monkeypatch, path)
    build_file = write_build_file(workspace, MIN_BUILD_FILE)
    tracked_file = workspace / path / "file.txt"
    if conflict:
        tracked_file.write_text("local data")

    sys.argv = ["stuart_setup", "-c", str(build_file), "--jobs", "2"]
    with pytest.raises(SystemExit) as e:
        edk2_setup.main()

    assert (e.value.code != 0) == conflict
    assert tracked_file.read_text() == ("local data" if conflict else "tracked")


def test_setup_force_overwrites_interrupted_nested_checkout(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tests that --force completes a nested checkout that was interrupted after Git wrote a file."""
    workspace = create_incomplete_checkout(tmp_path, monkeypatch, "Common/MU/nested")
    build_file = write_build_file(workspace, MIN_BUILD_FILE)
    nested_file = workspace / "Common" / "MU" / "nested" / "file.txt"
    nested_file.write_text("partial")

    sys.argv = ["stuart_setup", "-c", str(build_file), "--force"]
    with pytest.raises(SystemExit) as e:
        edk2_setup.main()

    assert e.value.code == 0
    assert nested_file.read_text() == "tracked"


@pytest.mark.parametrize("nested_is_at_corrected_commit", [False, True])
def test_setup_corrected_nested_commit(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    nested_is_at_corrected_commit: bool,
) -> None:
    """Tests that a nested commit that is not available does not block an update to a parent that corrects it."""
    workspace = create_incomplete_checkout(tmp_path, monkeypatch, "Common/MU/nested")
    submodule_path = workspace / "Common" / "MU"
    unavailable = "1234567890" * 4
    if not nested_is_at_corrected_commit:
        with git.Repo(tmp_path / "nested") as repo:
            (tmp_path / "nested" / "file.txt").write_text("corrected")
            repo.git.commit("-a", "-m", "Add a commit that is not in the nested clone")
    with git.Repo(tmp_path / "nested") as repo:
        corrected = repo.head.commit.hexsha

    with git.Repo(tmp_path / "mu") as repo:
        repo.git.update_index("--cacheinfo", f"160000,{unavailable},nested")
        repo.git.commit("-m", "Select a commit that is not available")
        with git.Repo(submodule_path) as submodule:
            submodule.git.fetch("--no-recurse-submodules", "origin")
            submodule.git.checkout(repo.head.commit.hexsha)
        repo.git.update_index("--cacheinfo", f"160000,{corrected},nested")
        repo.git.commit("-m", "Correct the commit")
        parent_commit = repo.head.commit.hexsha
    with git.Repo(workspace) as repo:
        repo.git.update_index("--cacheinfo", f"160000,{parent_commit},Common/MU")
        repo.git.commit("-m", "Use the corrected submodule")

    build_file = write_build_file(workspace, MIN_BUILD_FILE)
    # Without --force, setup does not update a submodule that has changes, so it must report how to continue.
    for args in [[], ["--force"]]:
        sys.argv = ["stuart_setup", "-c", str(build_file), *args]
        # Other tests reload the logging module, and then caplog does not receive records from this logger.
        with patch.object(repo_resolver.logger, "error") as error, pytest.raises(SystemExit) as e:
            edk2_setup.main()
        assert (e.value.code == 0) == bool(args)
        if not args:
            assert any("run setup again with --force" in call.args[0] for call in error.call_args_list)

    with git.Repo(submodule_path) as submodule:
        assert submodule.head.commit.hexsha == parent_commit
    assert (submodule_path / "nested" / "file.txt").read_text() == (
        "tracked" if nested_is_at_corrected_commit else "corrected"
    )
    assert not edk2_setup.repo_details(submodule_path)["Dirty"]


def test_setup_incomplete_checkout_uses_corrected_url(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests that files are restored from the URL in .gitmodules, if it changed after the failed setup."""
    workspace = create_incomplete_checkout(tmp_path, monkeypatch, "Common/MU")
    corrected = tmp_path / "corrected"
    with git.Repo.clone_from((tmp_path / "mu").as_posix(), corrected) as repo:
        (corrected / "file.txt").write_text("corrected")
        repo.git.commit("-a", "-m", "Add a commit that is not at the first URL")
        commit = repo.head.commit.hexsha
    with git.Repo(workspace) as repo:
        repo.git.config("-f", ".gitmodules", "submodule.Common/MU.url", corrected.as_posix())
        repo.git.update_index("--cacheinfo", f"160000,{commit},Common/MU")
    build_file = write_build_file(workspace, MIN_BUILD_FILE)

    sys.argv = ["stuart_setup", "-c", str(build_file)]
    with pytest.raises(SystemExit) as e:
        edk2_setup.main()

    assert e.value.code == 0
    assert (workspace / "Common" / "MU" / "file.txt").read_text() == "corrected"


@pytest.mark.parametrize("conflict", [False, True])
@pytest.mark.parametrize("arguments", ["False", "True, '.pytool/CISettings.py'"])
def test_setup_ignores_excluded_nested_submodule(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, arguments: str, conflict: bool
) -> None:
    """Tests that nested submodules are not changed, and cannot fail setup, if they are not selected."""
    workspace = create_incomplete_checkout(tmp_path, monkeypatch, "Common/MU/nested")
    build_file = write_build_file(workspace, MIN_BUILD_FILE.replace("'Common/MU', True", f"'Common/MU', {arguments}"))
    nested_file = workspace / "Common" / "MU" / "nested" / "file.txt"
    if conflict:
        nested_file.write_text("local data")

    sys.argv = ["stuart_setup", "-c", str(build_file)]
    with pytest.raises(SystemExit) as e:
        edk2_setup.main()

    assert e.value.code == 0
    assert nested_file.exists() == conflict
    if conflict:
        assert nested_file.read_text() == "local data"


@pytest.mark.parametrize("args", [[], ["--jobs", "2"]])
def test_setup_reports_unavailable_submodule(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, args: list[str]
) -> None:
    """Tests that setup fails with a clear error if a submodule cannot be cloned."""
    workspace = tmp_path / "clone"
    source = create_incomplete_checkout(tmp_path, monkeypatch, "Common/MU")
    git.Repo.clone_from(source.as_posix(), workspace).close()
    (tmp_path / "mu").rename(tmp_path / "hidden")
    build_file = write_build_file(workspace, MIN_BUILD_FILE)

    sys.argv = ["stuart_setup", "-c", str(build_file), *args]
    with pytest.raises(SystemExit) as e:
        edk2_setup.main()

    assert e.value.code != 0
    assert "Error when trying to resolve Common/MU" in [record.getMessage() for record in caplog.records]
