# @file test_repo_resolver.py
# This contains unit tests for repo resolver
#
##
# Copyright (c) Microsoft Corporation
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Unit test for the repo_resolver class."""

import logging
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from typing import Optional
from unittest.mock import MagicMock, patch

import pytest
from edk2toolext.environment import repo_resolver
from edk2toollib.utility_functions import RemoveTree

branch_dependency = {
    "Url": "https://github.com/microsoft/mu",
    "Path": "test_repo",
    "Branch": "master",
    "Recurse": True,
}

sub_branch_dependency = {
    "Url": "https://github.com/microsoft/mu",
    "Path": "test_repo",
    "Branch": "gh-pages",
    "Recurse": True,
}

commit_dependency = {
    "Url": "https://github.com/microsoft/mu",
    "Path": "test_repo",
    "Commit": "b1e35a5d2bf05fb7f58f5b641a702c70d6b32a98",
    "Recurse": True,
}

short_commit_dependency = {
    "Url": "https://github.com/microsoft/mu",
    "Path": "test_repo",
    "Commit": "b1e35a5",
    "Recurse": True,
}

commit_later_dependency = {
    "Url": "https://github.com/microsoft/mu",
    "Path": "test_repo",
    "Commit": "e28910950c52256eb620e35d111945cdf5d002d1",
    "Recurse": True,
}

microsoft_commit_dependency = {
    "Url": "https://github.com/Microsoft/microsoft.github.io",
    "Path": "test_repo",
    "Commit": "e9153e69c82068b45609359f86554a93569d76f1",
    "Recurse": True,
}
microsoft_branch_dependency = {
    "Url": "https://github.com/Microsoft/microsoft.github.io",
    "Path": "test_repo",
    "Commit": "e9153e69c82068b45609359f86554a93569d76f1",
    "Recurse": True,
}

test_dir = None


def prep_workspace() -> None:
    """Prepare the workspace."""
    global test_dir
    # if test temp dir doesn't exist
    if test_dir is None or not os.path.isdir(test_dir):
        test_dir = tempfile.mkdtemp()
        logging.debug("temp dir is: %s" % test_dir)
    else:
        repo_resolver.clear_folder(test_dir)
        test_dir = tempfile.mkdtemp()


def clean_workspace() -> None:
    """Clean up the workspace."""
    global test_dir
    if test_dir is None:
        return

    if os.path.isdir(test_dir):
        repo_resolver.clear_folder(test_dir)
        test_dir = None


def get_first_file(folder: str) -> Optional[str]:
    """Get the first file in a folder."""
    folder_list = os.listdir(folder)
    for file_path in folder_list:
        path = os.path.join(folder, file_path)
        if os.path.isfile(path):
            return path
    return None


class test_repo_resolver(unittest.TestCase):
    """Unit test for the repo_resolver class."""

    def setUp(self) -> None:
        """Set up the workspace."""
        prep_workspace()

    @classmethod
    def setUpClass(cls) -> None:
        """Set up the workspace."""
        logger = logging.getLogger("")
        logger.setLevel(logging.DEBUG)
        logger.addHandler(logging.NullHandler())
        unittest.installHandler()

    @classmethod
    def tearDown(cls) -> None:
        """Clean up the workspace."""
        clean_workspace()

    # check to make sure that we can clone a branch correctly
    def test_clone_branch_repo(self) -> None:
        """Test that we can clone a branch."""
        # create an empty directory- and set that as the workspace
        repo_resolver.resolve(test_dir, branch_dependency)
        folder_path = os.path.join(test_dir, branch_dependency["Path"])
        details = repo_resolver.repo_details(folder_path)
        self.assertEqual(details["Url"], branch_dependency["Url"])
        self.assertEqual(details["Branch"], branch_dependency["Branch"])

    def test_clone_branch_existing_folder(self) -> None:
        """Test that we can clone a branch into an existing folder."""
        # Resolve when folder exists but is empty
        folder_path = os.path.join(test_dir, branch_dependency["Path"])
        os.makedirs(folder_path)
        repo_resolver.resolve(test_dir, branch_dependency)
        details = repo_resolver.repo_details(folder_path)
        self.assertEqual(details["Url"], branch_dependency["Url"])
        self.assertEqual(details["Branch"], branch_dependency["Branch"])

    # don't create a git repo, create the folder, add a file, try to clone in the folder, it should throw an exception
    def test_wont_delete_files(self) -> None:
        """Test that we can't delete files."""
        folder_path = os.path.join(test_dir, commit_dependency["Path"])
        os.makedirs(folder_path)
        file_path = os.path.join(folder_path, "test.txt")
        file_path = os.path.join(test_dir, branch_dependency["Path"], "test.txt")
        out_file = open(file_path, "w+")
        out_file.write("Make sure we don't delete this")
        out_file.close()
        self.assertTrue(os.path.isfile(file_path))
        with self.assertRaises(Exception):
            repo_resolver.resolve(test_dir, branch_dependency)
            self.fail("We shouldn't make it here")
        self.assertTrue(os.path.isfile(file_path))

    # don't create a git repo, create the folder, add a file, try to clone in the folder, will force it to happen
    def test_will_delete_files(self) -> None:
        """Test that we can delete files."""
        folder_path = os.path.join(test_dir, commit_dependency["Path"])
        os.makedirs(folder_path)
        file_path = os.path.join(folder_path, "test.txt")
        out_file = open(file_path, "w+")
        out_file.write("Make sure we don't delete this")
        out_file.close()
        self.assertTrue(os.path.exists(file_path))
        try:
            repo_resolver.resolve(test_dir, commit_dependency, force=True)
        except Exception:
            self.fail("We shouldn't fail when we are forcing")
        details = repo_resolver.repo_details(folder_path)
        self.assertEqual(details["Url"], commit_dependency["Url"])

    # don't create a git repo, create the folder, add a file, try to clone in the folder, will ignore it.
    def test_will_ignore_files(self) -> None:
        """Test that we can ignore files."""
        folder_path = os.path.join(test_dir, commit_dependency["Path"])
        os.makedirs(folder_path)
        file_path = os.path.join(folder_path, "test.txt")
        out_file = open(file_path, "w+")
        out_file.write("Make sure we don't delete this")
        out_file.close()
        self.assertTrue(os.path.exists(file_path))
        repo_resolver.resolve(test_dir, commit_dependency, ignore=True)

    def test_wont_delete_dirty_repo(self) -> None:
        """Test that we can't delete a dirty repo."""
        repo_resolver.resolve(test_dir, commit_dependency)

        folder_path = os.path.join(test_dir, commit_dependency["Path"])
        file_path = get_first_file(folder_path)
        # make sure the file already exists
        self.assertTrue(os.path.isfile(file_path))
        out_file = open(file_path, "a+")
        out_file.write("Make sure we don't delete this")
        out_file.close()
        self.assertTrue(os.path.exists(file_path))

        with self.assertRaises(Exception):
            repo_resolver.resolve(test_dir, commit_dependency, update_ok=True)

        # Get passed this with ignore=true
        repo_resolver.resolve(test_dir, commit_dependency, ignore=True)

    def test_will_delete_dirty_repo(self) -> None:
        """Test that we can delete a dirty repo."""
        repo_resolver.resolve(test_dir, commit_dependency)
        folder_path = os.path.join(test_dir, commit_dependency["Path"])
        file_path = get_first_file(folder_path)
        # make sure the file already exists
        self.assertTrue(os.path.isfile(file_path))
        out_file = open(file_path, "a+")
        out_file.write("Make sure we don't delete this")
        out_file.close()
        self.assertTrue(os.path.exists(file_path))

        try:
            repo_resolver.resolve(test_dir, commit_later_dependency, force=True)
        except Exception:
            self.fail("We shouldn't fail when we are forcing")

    # check to make sure we can clone a commit correctly
    def test_clone_commit_repo(self) -> None:
        """Test that we can clone a commit."""
        # create an empty directory- and set that as the workspace
        repo_resolver.resolve(test_dir, commit_dependency)
        folder_path = os.path.join(test_dir, commit_dependency["Path"])
        details = repo_resolver.repo_details(folder_path)

        self.assertEqual(details["Url"], commit_dependency["Url"])
        self.assertEqual(details["Head"]["HexSha"], commit_dependency["Commit"])

    # check to make sure we support short commits
    def test_clone_short_commit_repo(self) -> None:
        """Test that we can clone a short commit."""
        repo_resolver.resolve(test_dir, short_commit_dependency)
        folder_path = os.path.join(test_dir, short_commit_dependency["Path"])
        details = repo_resolver.repo_details(folder_path)

        self.assertEqual(details["Url"], short_commit_dependency["Url"])
        self.assertEqual(details["Head"]["HexShaShort"], short_commit_dependency["Commit"])
        # Resolve again, making sure we don't fail if repo already exists.
        repo_resolver.resolve(test_dir, short_commit_dependency)

    # check to make sure we can clone a commit correctly
    def test_fail_update(self) -> None:
        """Test that we can't update a repo."""
        # create an empty directory- and set that as the workspace
        repo_resolver.resolve(test_dir, commit_dependency)
        folder_path = os.path.join(test_dir, commit_dependency["Path"])
        details = repo_resolver.repo_details(folder_path)

        self.assertEqual(details["Url"], commit_dependency["Url"])
        self.assertEqual(details["Head"]["HexSha"], commit_dependency["Commit"])
        # first we checkout
        with self.assertRaises(Exception):
            repo_resolver.resolve(test_dir, commit_later_dependency)

        details = repo_resolver.repo_details(folder_path)
        self.assertEqual(details["Url"], commit_dependency["Url"])
        self.assertEqual(details["Head"]["HexSha"], commit_dependency["Commit"])

    def test_does_update(self) -> None:
        """Test that we can update a repo."""
        # create an empty directory- and set that as the workspace
        logging.info(f"Resolving at {test_dir}")
        repo_resolver.resolve(test_dir, commit_dependency)
        folder_path = os.path.join(test_dir, commit_dependency["Path"])
        logging.info(f"Getting details at {folder_path}")
        details = repo_resolver.repo_details(folder_path)

        self.assertEqual(details["Url"], commit_dependency["Url"])
        self.assertEqual(details["Head"]["HexSha"], commit_dependency["Commit"])
        # next we checkout and go to the later commit
        try:
            repo_resolver.resolve(test_dir, commit_later_dependency, update_ok=True)
        except Exception:
            self.fail("We are not supposed to throw an exception")
        details = repo_resolver.repo_details(folder_path)
        logging.info(f"Checking {folder_path} for current git commit")

        self.assertEqual(details["Url"], commit_later_dependency["Url"])
        self.assertEqual(details["Head"]["HexSha"], commit_later_dependency["Commit"])

    def test_cant_switch_urls(self) -> None:
        """Test that we can't switch urls."""
        # create an empty directory- and set that as the workspace
        repo_resolver.resolve(test_dir, branch_dependency)
        folder_path = os.path.join(test_dir, branch_dependency["Path"])

        details = repo_resolver.repo_details(folder_path)

        self.assertEqual(details["Url"], branch_dependency["Url"])
        # first we checkout
        with self.assertRaises(Exception):
            repo_resolver.resolve(test_dir, microsoft_branch_dependency)

        details = repo_resolver.repo_details(folder_path)
        self.assertEqual(details["Url"], branch_dependency["Url"])

    def test_ignore(self) -> None:
        """Test that we can ignore a repo."""
        # create an empty directory- and set that as the workspace
        repo_resolver.resolve(test_dir, branch_dependency)
        folder_path = os.path.join(test_dir, branch_dependency["Path"])

        details = repo_resolver.repo_details(folder_path)

        self.assertEqual(details["Url"], branch_dependency["Url"])
        # first we checkout

        repo_resolver.resolve(test_dir, microsoft_branch_dependency, ignore=True)

        details = repo_resolver.repo_details(folder_path)
        self.assertEqual(details["Url"], branch_dependency["Url"])

    def test_will_switch_urls(self) -> None:
        """Test that we can switch urls."""
        # create an empty directory- and set that as the workspace
        repo_resolver.resolve(test_dir, branch_dependency)

        folder_path = os.path.join(test_dir, branch_dependency["Path"])

        details = repo_resolver.repo_details(folder_path)

        self.assertEqual(details["Url"], branch_dependency["Url"])
        # first we checkout
        try:
            repo_resolver.resolve(test_dir, microsoft_branch_dependency, force=True)
        except Exception:
            self.fail("We shouldn't fail when we are forcing")

        details = repo_resolver.repo_details(folder_path)
        self.assertEqual(details["Url"], microsoft_branch_dependency["Url"])

    def test_will_switch_branches(self) -> None:
        """Test that we can switch branches."""
        repo_resolver.resolve(test_dir, branch_dependency)
        folder_path = os.path.join(test_dir, branch_dependency["Path"])
        repo_resolver.resolve(test_dir, sub_branch_dependency, force=True)
        details = repo_resolver.repo_details(folder_path)
        self.assertEqual(details["Url"], branch_dependency["Url"])
        self.assertEqual(details["Branch"], sub_branch_dependency["Branch"])

    @patch("git.Repo.is_dirty")
    def test_repo_details_is_dirty(self, mock_is_dirty: MagicMock) -> None:
        """Test that we can get details from a dirty repo that fails then succeeds."""
        _RAISE_GIT_EXCEPTION_COUNT = 3
        _side_effect_call_count = 0

        def _side_effect(*_args: str, **_kwargs: dict[str, any]) -> bool:
            nonlocal _side_effect_call_count
            if _side_effect_call_count < _RAISE_GIT_EXCEPTION_COUNT:
                _side_effect_call_count += 1
                raise repo_resolver.GitCommandError("mock_cmd", 128, "stderr_value", "stdout_value")
            else:
                return False

        mock_is_dirty.side_effect = _side_effect

        repo_resolver.resolve(test_dir, branch_dependency)
        folder_path = os.path.join(test_dir, branch_dependency["Path"])
        try:
            details = repo_resolver.repo_details(folder_path)
            self.assertEqual(details["Url"], branch_dependency["Url"])
            self.assertEqual(details["Branch"], branch_dependency["Branch"])
        except repo_resolver.GitCommandError:
            self.fail("GitCommandError was raised")

    def test_submodule(self) -> None:
        """Test that we can resolve a submodule."""

        class Submodule:
            def __init__(self, path: str, recursive: bool) -> None:
                """Inits Submodule.

                Mimics RequiredSubmodule from edk2_setup.py.
                """
                self.path = path
                self.recursive = recursive
                self.configuration_file = None

        temp_folder = tempfile.mkdtemp()
        submodule_path = "Common/MU"
        deps = {
            "Url": "https://github.com/microsoft/mu_tiano_platforms",
            "Recurse": True,
        }
        repo_resolver.clone_repo(temp_folder, deps)

        os.mkdir(os.path.join(temp_folder, "Build"))
        tmp_file = os.path.join(temp_folder, "Build", "tempfile.txt")
        with open(tmp_file, "x") as f:
            f.write("Temp edit")
            self.assertTrue(os.path.isfile(tmp_file))

            repo_resolver.clean(temp_folder, ignore_files=["Build/tempfile.txt"])
            self.assertTrue(os.path.isfile(tmp_file))

        repo_resolver.clean(temp_folder)
        self.assertFalse(os.path.isfile(tmp_file))

        repo_resolver.submodule_resolve(temp_folder, Submodule(submodule_path, True))

        RemoveTree(temp_folder)


def test_resolve_all(tmpdir: pathlib.Path) -> None:
    """Test that we can resolve multiple dependencies."""
    deps = [
        {
            "Url": "https://github.com/octocat/Spoon-Knife",
            "Path": "repo1",
            "Commit": "a30c19e3f13765a3b48829788bc1cb8b4e95cee4",
            "Recurse": True,
        },
        {
            "Url": "https://github.com/octocat/Spoon-Knife",
            "Path": "repo2",
            "Commit": "bb4cc8d3b2e14b3af5df699876dd4ff3acd00b7f",
            "Recurse": True,
        },
        {
            "Url": "https://github.com/octocat/Spoon-Knife",
            "Path": "repo3",
            "Commit": "d0dd1f61b33d64e29d8bc1372a94ef6a2fee76a9",
            "Recurse": False,
        },
    ]

    repos = repo_resolver.resolve_all(tmpdir, deps, force=True)

    for repo in repos:
        assert len(list(pathlib.Path(repo).iterdir())) > 0


def test_clone_from_with_reference(tmpdir: pathlib.Path) -> None:
    """Test that we can clone a repo from a reference repo."""
    # Clone the reference repo
    ref_path = pathlib.Path(tmpdir / "ref")
    dep = {
        "Url": "https://github.com/octocat/Spoon-Knife",
        "Recurse": True,
    }
    repo_resolver.clone_repo(ref_path, dep)
    assert len(list(ref_path.iterdir())) > 0

    # Clone the repo from the reference
    repo_path1 = pathlib.Path(tmpdir / "repo1")
    dep = {
        "Url": "https://github.com/octocat/Spoon-Knife",
        "ReferencePath": ref_path,
        "Recurse": True,
    }
    repo_resolver.clone_repo(repo_path1, dep)
    assert len(list(repo_path1.iterdir())) > 0

    # Clone the repo from a bad reference
    repo_path2 = pathlib.Path(tmpdir / "repo2")
    bad_repo_path = pathlib.Path(tmpdir / "bad_repo")
    dep = {
        "Url": "https://github.com/octocat/Spoon-Knife",
        "ReferencePath": bad_repo_path,
        "Recurse": True,
    }
    repo_resolver.clone_repo(repo_path2, dep)
    assert len(list(repo_path2.iterdir())) > 0


def test_checkout_branch(tmpdir: pathlib.Path) -> None:
    """Test that we can checkout a branch."""
    # Clone the repo
    dep = {
        "Url": "https://github.com/octocat/Spoon-Knife",
        "Path": tmpdir,
        "Branch": "main",
        "Recurse": True,
    }
    repo_resolver.clone_repo(tmpdir, dep)
    details = repo_resolver.repo_details(tmpdir)
    assert details["Branch"] == "main"

    # Checkout same branch
    repo_resolver.checkout(tmpdir, dep)
    details = repo_resolver.repo_details(tmpdir)
    assert details["Branch"] == "main"

    # Dep for the rest of the tests
    dep = {
        "Url": "https://github.com/octocat/Spoon-Knife",
        "Path": tmpdir,
        "Branch": "test-branch",
        "Recurse": True,
    }

    # Checkout different branch with ignore_dep_state_mismatch
    repo_resolver.checkout(tmpdir, dep, ignore_dep_state_mismatch=True)
    details = repo_resolver.repo_details(tmpdir)
    assert details["Branch"] == "main"

    # Checkout different branch without force
    with pytest.raises(Exception):
        repo_resolver.checkout(tmpdir, dep)

    # Checkout different branch with force
    repo_resolver.checkout(tmpdir, dep, force=True)
    details = repo_resolver.repo_details(tmpdir)
    assert details["Branch"] == "test-branch"


def test_checkout_bad_branch(tmpdir: pathlib.Path) -> None:
    """Test that the checkout function works with bad branches."""
    # Clone the repo
    dep = {
        "Url": "https://github.com/octocat/Spoon-Knife",
        "Path": tmpdir,
        "Branch": "main",
        "Recurse": True,
    }
    repo_resolver.clone_repo(tmpdir, dep)
    details = repo_resolver.repo_details(tmpdir)
    assert details["Branch"] == "main"

    # Checkout bad branch without forcing
    dep = {
        "Url": "https://github.com/octocat/Spoon-Knife",
        "Path": tmpdir,
        "Branch": "does not exist",
        "Recurse": True,
    }
    with pytest.raises(Exception):
        repo_resolver.checkout(tmpdir, dep)

    # Checkout bad branch with forcing
    with pytest.raises(repo_resolver.GitCommandError):
        repo_resolver.checkout(tmpdir, dep, force=True)


@pytest.fixture
def git_workspace(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    """Isolate Git settings and allow clones from local test repositories."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    config = [("protocol.file.allow", "always"), ("user.name", "test"), ("user.email", "test@example.com")]
    monkeypatch.setenv("GIT_CONFIG_COUNT", str(len(config)))
    for i, (key, value) in enumerate(config):
        monkeypatch.setenv(f"GIT_CONFIG_KEY_{i}", key)
        monkeypatch.setenv(f"GIT_CONFIG_VALUE_{i}", value)
    return tmp_path


@pytest.fixture
def ci_clone(git_workspace: pathlib.Path) -> pathlib.Path:
    """Create a clone with uninitialized submodules and CI settings for both update groups."""
    root = git_workspace
    submodules = {"non_recursive": False, "recursive": True, "non_recursive_peer": False}

    for name in ["nested", "nested_peer"]:
        with repo_resolver.Repo.init(root / name) as nested:
            (root / name / "child.txt").write_text(name)
            nested.git.add("child.txt")
            nested.git.commit("-m", "Add child")

    with repo_resolver.Repo.init(root / "parent") as parent:
        for name in submodules:
            with repo_resolver.Repo.init(root / name) as repo:
                (root / name / "file.txt").write_text(name)
                repo.git.add("file.txt")
                for nested_name in ["nested", "nested_peer"]:
                    repo.git.submodule("add", (root / nested_name).as_posix(), nested_name)
                repo.git.commit("-m", name)
            parent.git.submodule("add", (root / name).as_posix(), name)

        (root / "parent" / "CISettings.py").write_text(
            "import os\n"
            "from edk2toolext.invocables.edk2_setup import RequiredSubmodule\n"
            "class Settings:\n"
            "    def GetWorkspaceRoot(self):\n"
            "        return os.path.dirname(os.path.abspath(__file__))\n"
            "    def GetRequiredSubmodules(self):\n"
            f"        submodules = {submodules!r}\n"
            "        return [RequiredSubmodule(path, recursive) for path, recursive in submodules.items()]\n"
        )
        parent.git.add(".")
        parent.git.commit("-m", "Add submodules")

    repo_resolver.Repo.clone_from((root / "parent").as_posix(), root / "clone").close()
    return root / "clone"


@pytest.mark.parametrize("jobs", [None, 2])
def test_process_submodules_from_ci_file_jobs(ci_clone: pathlib.Path, jobs: Optional[int]) -> None:
    """Submodules are resolved together only when jobs is set, with the same result."""
    with patch.object(repo_resolver, "submodule_resolve", wraps=repo_resolver.submodule_resolve) as resolve:
        repo_resolver.process_submodules_from_ci_file(ci_clone, "CISettings.py", jobs=jobs)

    assert resolve.call_count == (3 if jobs is None else 1)
    for name in ["non_recursive", "recursive", "non_recursive_peer"]:
        assert (ci_clone / name / "file.txt").read_text() == name
    for nested_name in ["nested", "nested_peer"]:
        assert (ci_clone / "recursive" / nested_name / "child.txt").read_text() == nested_name
        for name in ["non_recursive", "non_recursive_peer"]:
            assert not (ci_clone / name / nested_name / "child.txt").exists()


@pytest.mark.parametrize("jobs", [None, 2])
@pytest.mark.parametrize("recurse", [True, {"CIFile": "CISettings.py"}])
def test_resolve_all_passes_jobs_to_git(
    ci_clone: pathlib.Path, monkeypatch: pytest.MonkeyPatch, recurse: object, jobs: Optional[int]
) -> None:
    """The job count reaches Git for both types of recursion, and is absent by default."""
    root = ci_clone.parent
    with repo_resolver.Repo(root / "parent") as parent:
        commit = parent.head.commit.hexsha
    dependency = {"Url": (root / "parent").as_posix(), "Path": "dependency", "Commit": commit, "Recurse": recurse}
    trace = root / "trace.txt"
    monkeypatch.setenv("GIT_TRACE", str(trace))

    repo_resolver.resolve_all(root / "workspace", [dependency], jobs=jobs)

    assert (root / "workspace" / "dependency" / "recursive" / "nested" / "child.txt").read_text() == "nested"
    assert ("--jobs 2" in trace.read_text()) == (jobs is not None)


def test_submodule_resolve_list_with_configuration_file(ci_clone: pathlib.Path) -> None:
    """All submodules are cloned together, but a configuration file selects its own nested submodules."""
    submodules = [
        SimpleNamespace(path="non_recursive", recursive=True, configuration_file="CISettings.py"),
        SimpleNamespace(path="recursive", recursive=True, configuration_file=None),
    ]
    with (
        patch.object(repo_resolver, "process_submodules_from_ci_file") as process,
        patch.object(repo_resolver, "_update_submodules", wraps=repo_resolver._update_submodules) as update,
    ):
        repo_resolver.submodule_resolve(ci_clone, submodules, jobs=2)

    assert [(call.kwargs["recursive"], call.kwargs["paths"]) for call in update.call_args_list] == [
        (False, ["non_recursive", "recursive"]),
        (True, ["recursive"]),
    ]
    process.assert_called_once_with(
        ci_clone / "non_recursive", "CISettings.py", omnicache_path=None, jobs=2, force=False
    )
    assert (ci_clone / "non_recursive" / "file.txt").exists()
    assert not (ci_clone / "non_recursive" / "nested" / "child.txt").exists()
    assert (ci_clone / "recursive" / "nested" / "child.txt").exists()


def test_process_submodules_from_ci_file_batch_failure(ci_clone: pathlib.Path) -> None:
    """Individual retries resolve available submodules and preserve local Git settings."""
    RemoveTree(str(ci_clone.parent / "non_recursive"))

    with repo_resolver.Repo(ci_clone) as repo:
        repo.git.submodule("init", "--", "non_recursive_peer")
        repo.git.config("submodule.non_recursive_peer.ignore", "dirty")
        repo_resolver.process_submodules_from_ci_file(ci_clone, "CISettings.py", jobs=2)
        assert repo.git.config("--get", "submodule.non_recursive_peer.ignore") == "dirty"

    assert not (ci_clone / "non_recursive" / "file.txt").exists()
    for name in ["recursive", "non_recursive_peer"]:
        assert (ci_clone / name / "file.txt").read_text() == name


@pytest.mark.parametrize("unavailable", ["recursive", "non_recursive_peer"])
def test_process_submodules_from_ci_file_preserves_local_files(ci_clone: pathlib.Path, unavailable: str) -> None:
    """A failure in the same or a later batch must not delete local files added after submodule deinit."""
    RemoveTree(str(ci_clone.parent / unavailable))

    with repo_resolver.Repo(ci_clone) as repo:
        repo.git.submodule("update", "--init", "--", "non_recursive")
        repo.git.submodule("deinit", "--", "non_recursive")
    local_file = ci_clone / "non_recursive" / "local.txt"
    local_file.write_text("local data")

    repo_resolver.process_submodules_from_ci_file(ci_clone, "CISettings.py", jobs=2)

    assert local_file.read_text() == "local data"
    assert (ci_clone / "non_recursive" / "file.txt").read_text() == "non_recursive"


@pytest.mark.parametrize("initialized", [False, True])
def test_process_submodules_from_ci_file_completes_nested_checkouts(
    ci_clone: pathlib.Path, monkeypatch: pytest.MonkeyPatch, initialized: bool
) -> None:
    """A retry after a temporary clone failure must not leave another nested submodule empty."""
    if initialized:
        with repo_resolver.Repo(ci_clone) as repo:
            repo.git.submodule("update", "--init", "--", "recursive")

    nested = ci_clone.parent / "nested"
    unavailable = nested.rename(ci_clone.parent / "unavailable")
    submodule_resolve = repo_resolver.submodule_resolve

    def resolve_and_restore(*args: object, **kwargs: object) -> None:
        try:
            submodule_resolve(*args, **kwargs)
        finally:
            if unavailable.exists():
                unavailable.rename(nested)

    monkeypatch.setattr(repo_resolver, "submodule_resolve", resolve_and_restore)
    repo_resolver.process_submodules_from_ci_file(ci_clone, "CISettings.py", jobs=2)

    assert not unavailable.exists()
    for name in ["nested", "nested_peer"]:
        assert (ci_clone / "recursive" / name / "child.txt").read_text() == name


@pytest.mark.parametrize("jobs", [None, 2])
def test_submodule_checkout_conflict_is_reported(
    ci_clone: pathlib.Path, caplog: pytest.LogCaptureFixture, jobs: Optional[int]
) -> None:
    """A local file that blocks checkout is preserved, and its submodule is not reported as resolved."""
    RemoveTree(str(ci_clone.parent / "non_recursive_peer"))
    with repo_resolver.Repo(ci_clone) as repo:
        repo.git.submodule("update", "--init", "--", "non_recursive")
        repo.git.submodule("deinit", "--", "non_recursive")
        local_file = ci_clone / "non_recursive" / "file.txt"
        local_file.write_text("local data")
        # The unavailable peer stops this command before it checks out any files.
        with pytest.raises(repo_resolver.GitCommandError):
            repo.git.submodule("update", "--init", "--", "non_recursive", "non_recursive_peer")

    repo_resolver.process_submodules_from_ci_file(ci_clone, "CISettings.py", jobs=jobs)

    assert "Error when trying to resolve non_recursive" in [record.getMessage() for record in caplog.records]
    assert local_file.read_text() == "local data"
    assert (ci_clone / "recursive" / "nested" / "child.txt").read_text() == "nested"

    submodule = SimpleNamespace(path="non_recursive", recursive=False, configuration_file=None)
    with pytest.raises(repo_resolver.GitCommandError):
        repo_resolver.submodule_resolve(ci_clone, submodule, jobs=jobs)

    # The submodule resolves normally after the user moves the file.
    local_file.unlink()
    repo_resolver.submodule_resolve(ci_clone, submodule, jobs=jobs)
    assert local_file.read_text() == "non_recursive"


@pytest.mark.parametrize("jobs", [None, 3])
@pytest.mark.parametrize("unavailable", ["non_recursive", "nested"])
def test_resolve_completes_recursive_clone(
    ci_clone: pathlib.Path, monkeypatch: pytest.MonkeyPatch, unavailable: str, jobs: Optional[int]
) -> None:
    """A temporary failure during a recursive clone must not leave other submodules without files."""
    root = ci_clone.parent
    with repo_resolver.Repo(root / "parent") as parent:
        commit = parent.head.commit.hexsha
    dependency = {"Url": (root / "parent").as_posix(), "Path": "dependency", "Commit": commit, "Recurse": True}
    source = root / unavailable
    hidden = source.rename(root / "hidden")
    clone_repo = repo_resolver.clone_repo

    def clone_and_restore(*args: object, **kwargs: object) -> tuple:
        result = clone_repo(*args, **kwargs)
        hidden.rename(source)
        return result

    monkeypatch.setattr(repo_resolver, "clone_repo", clone_and_restore)
    repo_resolver.resolve(root / "dependency", dependency, jobs=jobs)

    for name in ["non_recursive", "recursive", "non_recursive_peer"]:
        assert (root / "dependency" / name / "file.txt").read_text() == name
        for nested_name in ["nested", "nested_peer"]:
            assert (root / "dependency" / name / nested_name / "child.txt").read_text() == nested_name


def test_process_submodules_from_ci_file_is_lazy_by_default(ci_clone: pathlib.Path) -> None:
    """Settings can use the files of one submodule to select the next submodule."""
    with (ci_clone / "CISettings.py").open("a") as f:
        f.write(
            "    def GetRequiredSubmodules(self):\n"
            "        yield RequiredSubmodule('non_recursive', False)\n"
            "        with open(os.path.join(self.GetWorkspaceRoot(), 'non_recursive', 'file.txt')) as manifest:\n"
            "            yield RequiredSubmodule(manifest.read() + '_peer', False)\n"
        )

    repo_resolver.process_submodules_from_ci_file(ci_clone, "CISettings.py")

    for name in ["non_recursive", "non_recursive_peer"]:
        assert (ci_clone / name / "file.txt").read_text() == name


def test_failed_update_checks_out_recorded_commit(ci_clone: pathlib.Path) -> None:
    """After a failure, a completed submodule must not look like a local change in its parent."""
    root = ci_clone.parent
    with repo_resolver.Repo(root / "nested_peer") as source:
        (root / "nested_peer" / "child.txt").write_text("newer commit")
        source.git.commit("-a", "-m", "Update child")
    (root / "nested").rename(root / "hidden")

    submodule = SimpleNamespace(path="recursive", recursive=True, configuration_file=None)
    with (
        patch.object(repo_resolver.logger, "warning") as warning,
        pytest.raises(repo_resolver.GitCommandError),
    ):
        repo_resolver.submodule_resolve(ci_clone, submodule, jobs=2)

    assert (ci_clone / "recursive" / "nested_peer" / "child.txt").read_text() == "nested_peer"
    assert not repo_resolver.repo_details(ci_clone / "recursive")["Dirty"]
    restored = f"Restored the files of {ci_clone / 'recursive' / 'nested_peer'}"
    assert any(call.args[0].startswith(restored) for call in warning.call_args_list)


@pytest.mark.parametrize("remote_name", ["origin", "upstream"])
def test_complete_checkout_fetches_recorded_commit(
    ci_clone: pathlib.Path, monkeypatch: pytest.MonkeyPatch, remote_name: str
) -> None:
    """The recorded commit is fetched if it is no longer on a branch, because the clone does not contain it."""
    root = ci_clone.parent
    monkeypatch.setenv("GIT_CONFIG_KEY_3", "clone.defaultRemoteName")
    monkeypatch.setenv("GIT_CONFIG_VALUE_3", remote_name)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "4")
    with repo_resolver.Repo(root / "non_recursive") as source:
        (root / "non_recursive" / "file.txt").write_text("amended")
        source.git.commit("-a", "--amend", "-m", "Replace commit")
    with repo_resolver.Repo(ci_clone) as repo:
        repo.git.submodule("init", "--", "non_recursive", "non_recursive_peer")
        # A clone from a path copies all commits, but a clone from a URL gets only the commits on branches.
        repo.git.config("submodule.non_recursive.url", (root / "non_recursive").as_uri())
        (root / "non_recursive_peer").rename(root / "hidden")
        # The unavailable peer stops this command before it checks out any files.
        with pytest.raises(repo_resolver.GitCommandError):
            repo.git.submodule("update", "--", "non_recursive", "non_recursive_peer")

    assert repo_resolver.complete_submodule_checkouts(ci_clone, ["non_recursive"], recursive=False) == []

    assert (ci_clone / "non_recursive" / "file.txt").read_text() == "non_recursive"


def interrupt_checkout(ci_clone: pathlib.Path) -> pathlib.Path:
    """Leaves a submodule in the state of a checkout that was interrupted before Git wrote the index."""
    with repo_resolver.Repo(ci_clone) as repo:
        repo.git.submodule("update", "--init", "--", "non_recursive")
    submodule_path = ci_clone / "non_recursive"
    with repo_resolver.Repo(submodule_path) as submodule:
        submodule.git.rm("-r", "-f", ".")
        pathlib.Path(submodule.git_dir, "index").unlink()
    return submodule_path


def test_complete_checkout_without_fetch_by_commit(ci_clone: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A commit on a branch is restored if the server does not allow a fetch by commit."""
    submodule_path = interrupt_checkout(ci_clone)
    source_path = ci_clone.parent / "non_recursive"
    with repo_resolver.Repo(source_path) as source:
        for text in ["recorded", "newer"]:
            (source_path / "file.txt").write_text(text)
            source.git.commit("-a", "-m", text)
        recorded = source.commit("HEAD~1").hexsha
    with repo_resolver.Repo(ci_clone) as repo:
        repo.git.update_index("--cacheinfo", f"160000,{recorded},non_recursive")
    with repo_resolver.Repo(submodule_path) as submodule:
        submodule.git.remote("set-url", "origin", source_path.as_uri())
    # Protocol version 0 rejects a fetch of a commit that is not the tip of a branch.
    monkeypatch.setenv("GIT_CONFIG_KEY_3", "protocol.version")
    monkeypatch.setenv("GIT_CONFIG_VALUE_3", "0")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "4")

    assert repo_resolver.complete_submodule_checkouts(ci_clone, ["non_recursive"], recursive=False) == []

    assert (submodule_path / "file.txt").read_text() == "recorded"


def test_complete_checkout_skips_merge_conflict(ci_clone: pathlib.Path) -> None:
    """A submodule with a merge conflict is not restored, because it has no single recorded commit."""
    submodule_path = interrupt_checkout(ci_clone)
    with repo_resolver.Repo(ci_clone) as repo:
        commit = repo.git.rev_parse(":non_recursive")
    entries = [f"0 {'0' * len(commit)}\tnon_recursive"]
    entries += [f"160000 {commit} {stage}\tnon_recursive" for stage in (1, 2, 3)]
    index_info = "\n".join([*entries, ""]).encode()
    subprocess.run(["git", "update-index", "--index-info"], cwd=ci_clone, input=index_info, check=True)

    assert repo_resolver.complete_submodule_checkouts(ci_clone, ["non_recursive"], recursive=False) == []

    assert not (submodule_path / "file.txt").exists()


def test_blocked_checkout_reports_recovery_command(ci_clone: pathlib.Path) -> None:
    """The command in the error message completes a checkout that was interrupted after Git wrote a file."""
    submodule_path = interrupt_checkout(ci_clone)
    submodule_path.mkdir(exist_ok=True)
    (submodule_path / "file.txt").write_text("partial")
    submodule = SimpleNamespace(path="non_recursive", recursive=False, configuration_file=None)

    with patch.object(repo_resolver.logger, "error") as error, pytest.raises(repo_resolver.GitCommandError):
        repo_resolver.submodule_resolve(ci_clone, submodule)
    command = re.search(r"git -C .*", error.call_args.args[0]).group()
    subprocess.run(command, shell=True, check=True)
    repo_resolver.submodule_resolve(ci_clone, submodule)

    assert (submodule_path / "file.txt").read_text() == "non_recursive"
    assert not repo_resolver.repo_details(ci_clone)["Dirty"]


@pytest.mark.parametrize("jobs", [None, 2])
def test_process_submodules_from_ci_file_force(ci_clone: pathlib.Path, jobs: Optional[int]) -> None:
    """With force, the files of an interrupted checkout are overwritten."""
    submodule_path = interrupt_checkout(ci_clone)
    submodule_path.mkdir(exist_ok=True)
    (submodule_path / "file.txt").write_text("partial")

    repo_resolver.process_submodules_from_ci_file(ci_clone, "CISettings.py", jobs=jobs, force=True)

    assert (submodule_path / "file.txt").read_text() == "non_recursive"


@pytest.mark.parametrize("jobs", [None, 2])
def test_blocked_submodule_is_not_updated(
    ci_clone: pathlib.Path, caplog: pytest.LogCaptureFixture, jobs: Optional[int]
) -> None:
    """Git must not overwrite an ignored local file when HEAD is not at the recorded commit."""
    root = ci_clone.parent
    with repo_resolver.Repo(root / "non_recursive") as source:
        source.git.rm("file.txt")
        source.git.commit("-m", "Remove file")
    hidden = (root / "non_recursive_peer").rename(root / "hidden")
    with repo_resolver.Repo(ci_clone) as repo:
        # The unavailable peer stops this command before it checks out any files.
        with pytest.raises(repo_resolver.GitCommandError):
            repo.git.submodule("update", "--init", "--", "non_recursive", "non_recursive_peer")
    hidden.rename(root / "non_recursive_peer")

    with repo_resolver.Repo(ci_clone / "non_recursive") as blocked:
        exclude = pathlib.Path(blocked.git_dir, "info", "exclude")
        exclude.parent.mkdir(exist_ok=True)
        exclude.write_text("file.txt\n")
    local_file = ci_clone / "non_recursive" / "file.txt"
    local_file.write_text("local data")

    submodule = SimpleNamespace(path="non_recursive", recursive=False, configuration_file=None)
    with pytest.raises(repo_resolver.GitCommandError):
        repo_resolver.submodule_resolve(ci_clone, submodule, jobs=jobs)
    assert local_file.read_text() == "local data"

    repo_resolver.process_submodules_from_ci_file(ci_clone, "CISettings.py", jobs=jobs)
    assert "Error when trying to resolve non_recursive" in [record.getMessage() for record in caplog.records]
    assert local_file.read_text() == "local data"
    for name in ["recursive", "non_recursive_peer"]:
        assert (ci_clone / name / "file.txt").read_text() == name


@pytest.mark.parametrize("update_ok", [True, False])
@pytest.mark.parametrize("use_reference", [True, False])
@pytest.mark.parametrize("pin", ["Commit", "Branch"])
def test_resolve_retry_after_failed_recursive_update(
    ci_clone: pathlib.Path, pin: str, use_reference: bool, update_ok: bool
) -> None:
    """After the source is available again, a retry without force must complete the dependency."""
    root = ci_clone.parent
    with repo_resolver.Repo(root / "parent") as parent:
        value = parent.head.commit.hexsha if pin == "Commit" else parent.active_branch.name
    dependency = {"Url": (root / "parent").as_posix(), "Path": "dependency", pin: value, "Recurse": True}
    if use_reference:
        dependency["ReferencePath"] = str(ci_clone)
    workspace = root / "dependency"
    hidden = (root / "non_recursive").rename(root / "hidden")

    with pytest.raises(repo_resolver.GitCommandError, match="clone of .*non_recursive"):
        repo_resolver.resolve(workspace, dependency, jobs=2)

    assert (workspace / "non_recursive_peer" / "file.txt").read_text() == "non_recursive_peer"
    assert not repo_resolver.repo_details(workspace)["Dirty"]

    hidden.rename(root / "non_recursive")
    repo_resolver.resolve(workspace, dependency, update_ok=update_ok, jobs=2)

    for name in ["non_recursive", "recursive", "non_recursive_peer"]:
        assert (workspace / name / "file.txt").read_text() == name
        for nested_name in ["nested", "nested_peer"]:
            assert (workspace / name / nested_name / "child.txt").read_text() == nested_name


def matching_dependency(ci_clone: pathlib.Path) -> dict:
    """Describes a dependency that ci_clone already matches, so that it does not need an update."""
    with repo_resolver.Repo(ci_clone) as repo:
        commit = repo.head.commit.hexsha
        return {"Url": repo.remotes.origin.url, "Path": "clone", "Commit": commit, "Recurse": True}


def test_resolve_does_not_add_submodules_without_update(ci_clone: pathlib.Path) -> None:
    """A repo that was cloned without submodules does not get them unless an update is requested."""
    repo_resolver.resolve(ci_clone, matching_dependency(ci_clone))

    assert not (ci_clone / "recursive" / ".git").exists()


@pytest.mark.parametrize("nested", [False, True])
def test_resolve_recovers_only_registered_submodules(ci_clone: pathlib.Path, nested: bool) -> None:
    """Without an update, only the missing submodules that the user registered are cloned."""
    parent, registered, excluded = ci_clone, "recursive", "non_recursive"
    if nested:
        with repo_resolver.Repo(ci_clone) as repo:
            repo.git.submodule("update", "--init", "--", "recursive")
        parent, registered, excluded = ci_clone / "recursive", "nested", "nested_peer"
    with repo_resolver.Repo(parent) as repo:
        repo.git.submodule("init", "--", registered)

    with patch.object(repo_resolver.logger, "warning") as warning:
        repo_resolver.resolve(ci_clone, matching_dependency(ci_clone))

    assert (ci_clone / "recursive" / "nested" / "child.txt").read_text() == "nested"
    assert not (ci_clone / "non_recursive" / ".git").exists()
    assert not (parent / excluded / ".git").exists()
    message = warning.call_args.args[0]
    assert message.startswith("Cloning missing submodules") and message.endswith(f": ['{registered}']")
    with repo_resolver.Repo(parent) as repo:
        assert not repo.config_reader().has_option(f'submodule "{excluded}"', "url")


@pytest.mark.parametrize(
    ("settings", "cloned_parent", "recovered"),
    [
        ({"submodule.recursive.active": "off"}, False, False),
        ({"submodule.active": "non_recursive"}, False, False),
        ({"submodule.active": "recursive"}, False, True),
        ({"submodule.active": "non_recursive", "submodule.recursive.active": "true"}, False, True),
        ({"submodule.active": ".", "submodule.recursive.active": "false"}, False, False),
        ({"submodule.recursive.active": "off"}, True, False),
        ({"submodule.active": "recursive"}, True, True),
    ],
)
def test_resolve_recovers_only_active_submodules(
    ci_clone: pathlib.Path, settings: dict[str, str], cloned_parent: bool, recovered: bool
) -> None:
    """Without an update, an inactive submodule and its nested submodules do not change."""
    root = ci_clone.parent
    with repo_resolver.Repo(ci_clone) as repo:
        if cloned_parent:
            repo.git.submodule("update", "--init", "--", "recursive")
            with repo_resolver.Repo(ci_clone / "recursive") as parent:
                parent.git.config("submodule.nested.url", (root / "nested").as_posix())
        # Set the URL directly, because git submodule init can also activate the submodule.
        repo.git.config("submodule.recursive.url", (root / "recursive").as_posix())
        for key, value in settings.items():
            repo.git.config(key, value)
        if "submodule.recursive.active" not in settings and "submodule.recursive.active" in repo.git.config("--list"):
            repo.git.config("--unset-all", "submodule.recursive.active")
        config = repo.git.config("--local", "--list")

        repo_resolver.resolve(ci_clone, matching_dependency(ci_clone))

        assert repo.git.config("--local", "--list") == config
    assert (ci_clone / "recursive" / ".git").exists() == (cloned_parent or recovered)
    assert (ci_clone / "recursive" / "nested" / "child.txt").exists() == recovered
    assert not (ci_clone / "non_recursive" / ".git").exists()


def deinit_submodule(ci_clone: pathlib.Path, path: str) -> pathlib.Path:
    """Leaves a submodule registered and missing. Git keeps its repository, so it can restore it without a clone."""
    with repo_resolver.Repo(ci_clone) as repo:
        repo.git.submodule("update", "--init", "--recursive", "--", "recursive")
    submodule_path = ci_clone / path
    with repo_resolver.Repo(submodule_path.parent) as parent:
        parent.git.submodule("deinit", "--", submodule_path.name)
        parent.git.submodule("init", "--", submodule_path.name)
    return submodule_path


@pytest.mark.parametrize(("path", "tracked_name"), [("recursive", "file.txt"), ("recursive/nested", "child.txt")])
def test_resolve_recovers_empty_directory(ci_clone: pathlib.Path, path: str, tracked_name: str) -> None:
    """Without an update, a missing submodule is recovered if its directory is empty."""
    submodule_path = deinit_submodule(ci_clone, path)

    repo_resolver.resolve(ci_clone, matching_dependency(ci_clone))

    assert (submodule_path / tracked_name).read_text() == submodule_path.name


@pytest.mark.parametrize(
    ("path", "local_name"),
    [
        ("recursive", "file.txt"),
        ("recursive", "untracked.txt"),
        ("recursive/nested", "child.txt"),
        ("recursive/nested", "untracked.txt"),
    ],
)
def test_resolve_does_not_recover_over_local_files(ci_clone: pathlib.Path, path: str, local_name: str) -> None:
    """Without an update, local files in the directory of a missing submodule are preserved and reported."""
    submodule_path = deinit_submodule(ci_clone, path)
    (submodule_path / local_name).write_text("local data")

    with pytest.raises(Exception, match="contains local files"):
        repo_resolver.resolve(ci_clone, matching_dependency(ci_clone))

    assert (submodule_path / local_name).read_text() == "local data"
    assert [entry.name for entry in submodule_path.iterdir()] == [local_name]


@pytest.mark.parametrize("pin", ["Commit", "Branch"])
@pytest.mark.parametrize("local_file", [False, True])
def test_resolve_ignores_recovery_errors(ci_clone: pathlib.Path, pin: str, local_file: bool) -> None:
    """A missing submodule that cannot be recovered is an error only if errors are not ignored."""
    submodule_path = deinit_submodule(ci_clone, "recursive")
    dependency = matching_dependency(ci_clone)
    if pin == "Branch":
        del dependency["Commit"]
        with repo_resolver.Repo(ci_clone) as repo:
            dependency["Branch"] = repo.active_branch.name
    if local_file:
        (submodule_path / "local.txt").write_text("local data")
    else:
        RemoveTree(str(ci_clone / ".git" / "modules" / "recursive"))
        RemoveTree(str(ci_clone.parent / "recursive"))

    with pytest.raises(Exception, match="contains local files" if local_file else "clone of .*recursive"):
        repo_resolver.resolve(ci_clone, dependency)
    with patch.object(repo_resolver.logger, "warning") as warning:
        repo_resolver.resolve(ci_clone, dependency, ignore=True)

    assert "Ignore state allowed" in warning.call_args.args[0]
    assert not (submodule_path / ".git").exists()


def test_resolve_does_not_recover_submodule_without_update(ci_clone: pathlib.Path) -> None:
    """A missing submodule with the update setting none is not cloned, and its local files are not an error."""
    submodule_path = deinit_submodule(ci_clone, "recursive")
    (submodule_path / "local.txt").write_text("local data")
    with repo_resolver.Repo(ci_clone) as repo:
        repo.git.config("submodule.recursive.update", "none")

    with patch.object(repo_resolver.logger, "warning") as warning:
        repo_resolver.resolve(ci_clone, matching_dependency(ci_clone))

    warning.assert_not_called()
    assert [entry.name for entry in submodule_path.iterdir()] == ["local.txt"]
