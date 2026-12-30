# @file repo_resolver.py
# This module supports git operations (git repos).
##
# Copyright (c) Microsoft Corporation
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""This module supports all git operations for edk2-pytool-extensions.

edk2-pytool-extensions has consolidated all git functionality within the repo_resolver module, which relies
on the GitPython PyPi module.  This module provides functionality to clone, checkout, and clean repos and
submodules along with providing common information about the repo or submodule.

The intent is to keep all git functionality consolidated in this module. Currently edk2_ci_setup.py,
edk2_setup.py, and git_dependency.py use this module to perform git operations.
"""

import importlib
import logging
import os
import time
import timeit
from pathlib import Path
from typing import Callable, Optional

from edk2toollib.utility_functions import version_compare
from git import GitCommandError, InvalidGitRepositoryError, NoSuchPathError, Repo
from git.cmd import Git
from git.util import rmtree

from edk2toolext import edk2_logging

logger = logging.getLogger(__name__)
MIN_GIT_VERSION = "2.11.0"


def resolve(
    file_system_path: os.PathLike,
    dependency: dict,
    force: bool = False,
    ignore: bool = False,
    update_ok: bool = False,
    jobs: Optional[int] = None,
) -> None:
    """Resolves a particular repo.

    Args:
        file_system_path (os.Pathlike): path to repo
        dependency (dict): contains Path, Commit, Branch
        force (bool): If it is OK to update the commit or branch
        ignore (bool): If it is OK to ignore errors or not.
        update_ok (bool): If it is OK to update the commit or branch
        jobs (int | None): number of submodules to clone in parallel, if set

    Raises:
        (Exception): An error resolving a repo and ignore=False
    """
    logger.info("Checking for dependency {0}".format(dependency["Path"]))
    git_path = os.path.abspath(file_system_path)

    # check if we have a path in our dependency
    if "Path" in dependency and not git_path.endswith(os.path.relpath(dependency["Path"])):
        # if we don't already the the path from the dependency at the end of the path we've been giving
        git_path = os.path.join(git_path, dependency["Path"])
    logger.info(f"Resolving at {git_path}")

    ##########################################################################
    #         Determine if we can, and how to checkout the repo              #
    ##########################################################################

    details = repo_details(git_path)

    ##########################################################################
    # 1. The directory does not exist, we can clone into it                  #
    ##########################################################################
    if not details["Path"].is_dir():
        logger.info(f"Cloning at {git_path}")
        clone_repo(git_path, dependency, jobs=jobs)
        checkout(git_path, dependency, True, False, jobs=jobs)
        return

    ##########################################################################
    # 2. The directory is empty, we can clone and checkout.                  #
    ##########################################################################
    if not any(details["Path"].iterdir()):
        clone_repo(git_path, dependency, jobs=jobs)
        checkout(git_path, dependency, True, False, jobs=jobs)
        return

    ##########################################################################
    # 3. Files are present, but it is not a git repo. Only clone and         #
    #    checkout if force is True.                                          #
    ##########################################################################
    if not details["Initialized"]:
        if force:
            clear_folder(git_path)
            logger.warning(f"Folder {git_path} is not a git repo and is being overwritten!")
            clone_repo(git_path, dependency, jobs=jobs)
            checkout(git_path, dependency, True, False, jobs=jobs)
            return
        else:
            if ignore:
                logger.warning(
                    f"Folder {git_path} is not a git repo but Force parameter not used.  Ignore State Allowed."
                )
                return
            else:
                logger.critical(f"Folder {git_path} is not a git repo and it is not empty.")
                raise Exception(f"Folder {git_path} is not a git repo and it is not empty")

    ##########################################################################
    # 4. A git repo exists, but it is dirty. Only re-clone and checkout if   #
    #    force is True.                                                      #
    ##########################################################################
    if details["Dirty"]:
        if force:
            clear_folder(git_path)
            logger.warning(f"Folder {git_path} is a git repo but is dirty and is being overwritten as requested!")
            clone_repo(git_path, dependency, jobs=jobs)
            checkout(git_path, dependency, True, False, jobs=jobs)
            return
        else:
            if ignore:
                logger.warning(
                    f"Folder {git_path} is a git repo but is dirty and Force parameter not used.  Ignore State Allowed."
                )
                return
            else:
                logger.critical(f"Folder {git_path} is a git repo and is dirty.")
                raise Exception(f"Folder {git_path} is a git repo and is dirty.")

    ##########################################################################
    # 5. The origin of the repo does not match. Only re-clone from the       #
    #    correct origin and checkout if force is True.                       #
    ##########################################################################
    if details["Url"] != dependency["Url"]:
        if force:
            clear_folder(git_path)
            logger.warning(
                f"Folder {git_path} is a git repo but it is at a different repo and is being overwritten as requested!"
            )
            clone_repo(git_path, dependency, jobs=jobs)
            checkout(git_path, dependency, True, False, jobs=jobs)
            return
        else:
            if ignore:
                logger.warning(
                    f"Folder {git_path} is a git repo pointed at a different remote.  Can't checkout or sync state"
                )
                return
            else:
                logger.critical(
                    "The URL of the git Repo {2} in the folder {0} does not match {1}".format(
                        git_path, dependency["Url"], details["Url"]
                    )
                )
                raise Exception(
                    "The URL of the git Repo {2} in the folder {0} does not match {1}".format(
                        git_path, dependency["Url"], details["Url"]
                    )
                )

    ##########################################################################
    # 6. The repo is normal, Perform a regular checkout.                     #
    ##########################################################################
    checkout(git_path, dependency, update_ok, ignore, force, jobs=jobs)
    return


def resolve_all(
    workspace_path: os.PathLike,
    dependencies: list[dict],
    force: bool = False,
    ignore: bool = False,
    update_ok: bool = False,
    omnicache_dir: str = None,
    jobs: Optional[int] = None,
) -> list[str]:
    """Resolves all repos.

    Args:
        workspace_path (osPathlike): workspace root
        dependencies (list[dict]): Dict contains Path, Commit, Branch
        force (bool): If it is OK to update the commit or branch
        ignore (bool): If it is OK to ignore errors or not.
        update_ok (bool): If it is OK to update the commit or branch
        omnicache_dir (str): Omnicache path, if used
        jobs (int | None): number of submodules to clone in parallel, if set

    Returns:
        (list[str]): list of paths to repos resolved

    Raises:
        (Exception): An error resolving a repo and ignore=False
    """
    repos = []
    if force:
        logger.info("Resolving dependencies by force")
    if update_ok:
        logger.info("Resolving dependencies with updates as needed")
    for dependency in dependencies:
        dep_path = dependency["Path"]
        logger.log(edk2_logging.PROGRESS, f"Syncing {dep_path}")
        if "ReferencePath" not in dependency and omnicache_dir:
            dependency["ReferencePath"] = omnicache_dir
        if "ReferencePath" in dependency:  # make sure that the omnicache dir is relative to the working directory
            dependency["ReferencePath"] = os.path.join(workspace_path, dependency["ReferencePath"])
        git_path = os.path.join(workspace_path, dep_path)
        repos.append(git_path)
        resolve(git_path, dependency, force, ignore, update_ok, jobs=jobs)

    # print out the details- this is optional
    for dependency in dependencies:
        git_path = os.path.join(workspace_path, dependency["Path"])
        details = repo_details(git_path)
        # print out details
        logger.info(
            "{3} = Git Details: Url: {0} Branch {1} Commit {2}".format(
                details["Url"], details["Branch"], details["Head"]["HexSha"], dependency["Path"]
            )
        )

    return repos


def repo_details(abs_file_system_path: os.PathLike) -> dict:
    """Return information about the repo.

    if self.valid is False, all other return members are set to default values
    and should not be expected to be correct.

    Args:
        abs_file_system_path (os.PathLike): repo directory

    Returns:
        (dict): dict containing details about the repository
    """
    start_time = timeit.default_timer()
    git_version = ".".join(map(str, Git().version_info))
    edk2_logging.perf_measurement("Get Git Version", timeit.default_timer() - start_time)
    if version_compare(git_version, MIN_GIT_VERSION) < 0:
        e = f"Upgrade Git! Current version is {git_version}. Minimum is {MIN_GIT_VERSION}"
        logging.error(e)
        raise RuntimeError(e)

    details = {
        "Path": Path(abs_file_system_path),
        "Valid": False,
        "GitVersion": git_version,
        "Initialized": False,
        "Bare": False,
        "Dirty": False,
        "Url": None,
        "Head": None,
        "Branch": None,
        "Submodules": [],
        "Remotes": [],
        "Worktrees": [],
    }

    try:
        with Repo(abs_file_system_path) as repo:
            # Active Branch
            details["Branch"] = "HEAD" if repo.head.is_detached else repo.active_branch.name

            # Worktrees
            worktree_list = []
            worktrees = repo.git.worktree("list", "--porcelain")
            for worktree in filter(lambda worktree: worktree.startswith("worktree"), worktrees.split("\n")):
                worktree_list.append(Path(worktree.split(" ")[1]))
                details["Worktrees"] = worktree_list

            # head information
            details["Head"] = {"HexSha": str(repo.head.commit.hexsha), "HexShaShort": str(repo.head.commit.hexsha[:7])}
            details["Valid"] = True
            details["Bare"] = repo.bare
            start_time = timeit.default_timer()
            details["Dirty"] = git_retry(5, repo.is_dirty, untracked_files=True)
            edk2_logging.perf_measurement("Validate if Repo is Dirty", timeit.default_timer() - start_time)
            details["Initialized"] = True
            details["Submodules"] = [submodule.name for submodule in repo.submodules]
            details["Remotes"] = [remote.name for remote in repo.remotes]

            # 1. Use the remote associated with the branch if on a branch and it exists
            if not repo.head.is_detached:
                tracking_branch = repo.branches[repo.head.ref.name].tracking_branch()
                if tracking_branch:
                    remote_name = tracking_branch.remote_name
                    if remote_name in repo.remotes:
                        details["Url"] = repo.remotes[remote_name].url
                    else:
                        details["Url"] = str(tracking_branch).removesuffix("/" + details["Branch"])
            # 2. Use the origin url if it exists
            elif "origin" in repo.remotes:
                details["Url"] = repo.remotes.origin.url
            # 3. Use whatever the first remote is
            elif len(repo.remotes) > 0:
                details["Url"] = repo.remotes[0].url

    except (InvalidGitRepositoryError, NoSuchPathError):
        pass
    return details


def clear_folder(abs_file_system_path: os.PathLike) -> None:
    """Cleans the folder.

    Args:
        abs_file_system_path (os.PathLike): Directory to delete.
    """
    logger.warning("WARNING: Deleting contents of folder {0} to make way for Git repo".format(abs_file_system_path))
    rmtree(abs_file_system_path)


def process_submodules_from_ci_file(
    abs_file_system_path: os.PathLike,
    ci_file: str,
    omnicache_path: Optional[os.PathLike] = None,
    jobs: Optional[int] = None,
    force: bool = False,
) -> None:
    """Processes the submodules of the repo.

    Args:
        abs_file_system_path (os.PathLike): Directory toplevel repo cloned in.
        ci_file (str): str of path to the CI file relative to repo.
        omnicache_path (PathLike | None): Git reference for submodules selected by the CI file.
        jobs (int | None): Number of submodules to clone in parallel. If not set, resolve them one at a time.
        force (bool): If local files in a submodule that was never checked out can be overwritten.
    """
    CISettingFile = Path(abs_file_system_path, ci_file)
    if CISettingFile.is_file():
        try:
            module_name = "Settings"
            CiSettingsInstance = importlib.util.spec_from_file_location(module_name, CISettingFile)
            Settings = importlib.util.module_from_spec(CiSettingsInstance)
            CiSettingsInstance.loader.exec_module(Settings)

            workspace_path = Settings.Settings().GetWorkspaceRoot()
            submodule_list = Settings.Settings().GetRequiredSubmodules()

            if jobs is not None:
                # Only a batch needs the full list. Otherwise, settings can use the files of one submodule
                # to select the next submodule.
                submodule_list = list(submodule_list)
                try:
                    submodule_resolve(
                        workspace_path, submodule_list, omnicache_path=omnicache_path, jobs=jobs, force=force
                    )
                    return
                except (GitCommandError, InvalidGitRepositoryError, NoSuchPathError) as e:
                    logging.warning("Failed to resolve the submodules together. Resolving them one at a time.")
                    logging.warning(e)

            for submodule in submodule_list:
                try:
                    submodule_resolve(workspace_path, submodule, omnicache_path=omnicache_path, jobs=jobs, force=force)
                except InvalidGitRepositoryError:
                    logging.error(f"Error when trying to resolve {submodule.path}")
                    logging.error(f"Invalid Git Repository at {submodule.path}")
                except GitCommandError as e:
                    logging.error(f"Error when trying to resolve {submodule.path}")
                    logging.error(e)

        except NameError:
            logging.error(f"Failed to find {CISettingFile.as_posix()}")
        except ImportError:
            logging.error(f"Failed to load {CISettingFile.as_posix()}, missing import")
        except ReferenceError:
            logging.error(f"Failed to load {CISettingFile.as_posix()}, missing reference")
        except Exception as e:
            logging.warning(f"Failed to load {CISettingFile.as_posix()}, unknown exception {e}")
    else:
        logging.error(f"Failed to find {CISettingFile.as_posix()} in the repo. Skipping submodule processing.")


def clone_repo(abs_file_system_path: os.PathLike, DepObj: dict, jobs: Optional[int] = None) -> tuple:
    """Clones the repo in the folder using the dependency object.

    Args:
        abs_file_system_path (os.PathLike): destination to clone
        DepObj (dict): dict containing Commit, Full, Branch, etc
        jobs (int | None): number of submodules to clone in parallel, if set

    Returns:
        ((PathLike, Bool)): (destination, result)
    """
    logger.info("Cloning repo: {0}".format(DepObj["Url"]))
    dest = abs_file_system_path

    if not os.path.isdir(dest):
        os.makedirs(dest, exist_ok=True)

    # Generate the clone flags
    shallow = False
    branch = None
    reference = None
    recurse = True

    if "Commit" in DepObj:
        shallow = False
    if "Full" in DepObj and DepObj["Full"] is True:
        shallow = False
    if "Branch" in DepObj:
        shallow = True
        branch = DepObj["Branch"]
    if "ReferencePath" in DepObj and os.path.exists(DepObj["ReferencePath"]):
        reference = Path(DepObj["ReferencePath"])
    if type(DepObj["Recurse"]) is not dict:
        recurse = DepObj["Recurse"]
    else:
        recurse = False

    # Used to generate clone params from flags
    def _build_params_list(
        branch: Optional[str],
        shallow: bool,
        reference: Optional[Path] = None,
        recurse: Optional[bool] = None,
    ) -> list[str]:
        params = []
        if branch:
            shallow = True
            params.append("--branch")
            params.append(branch)
            params.append("--single-branch")
        if shallow:
            params.append("--depth=5")
        if reference:
            params.append("--reference")
            params.append(reference.as_posix())
        elif recurse:
            params.append("--recurse-submodules")
            params.extend(_job_args(jobs))

        return params

    # Run the command
    try:
        repo = Repo.clone_from(
            DepObj["Url"], dest, multi_options=_build_params_list(branch, shallow, reference, recurse)
        )
    except GitCommandError:
        repo = None

    if repo is None:
        if "ReferencePath" not in DepObj:
            return (dest, False)

        # attempt a retry without the reference
        logger.warning("Reattempting to clone without a reference. {0}".format(DepObj["Url"]))

        try:
            repo = Repo.clone_from(DepObj["Url"], dest, multi_options=_build_params_list(branch, shallow))
        except GitCommandError:
            return (dest, False)

    # Repo cloned, perform submodule update if necessary
    if reference and recurse:
        _update_submodules(repo, recursive=True, reference=reference, jobs=jobs)
    repo.close()
    return (dest, True)


def checkout(
    abs_file_system_path: str,
    dep: dict,
    update_ok: bool = False,
    ignore_dep_state_mismatch: bool = False,
    force: bool = False,
    jobs: Optional[int] = None,
) -> None:
    """Checks out a commit or branch.

    Args:
        abs_file_system_path (os.PathLike): The path to the repo
        dep (dict): A dictionary containing a either a Commit or Branch, and also a Path
        update_ok (bool): If it is OK to update the commit or branch
        ignore_dep_state_mismatch (bool): Whether a mismatch will result in an exception or not.
        force (bool): If it is OK to update the commit or branch
        jobs (int | None): number of submodules to clone in parallel, if set

    Raises:
        (Exception): dependency state mismatch if ignore_dep_state_mismatch = False
        (GitCommandError): If the commit or branch does not exist locally and on the remote
    """
    details = repo_details(abs_file_system_path)
    with Repo(abs_file_system_path) as repo:
        reference = None
        ci_file = None
        if "ReferencePath" in dep and os.path.exists(dep["ReferencePath"]):
            reference = Path(dep["ReferencePath"])
        if type(dep["Recurse"]) is not dict:
            recurse = dep["Recurse"]
        else:
            recurse = False
            try:
                ci_file = dep["Recurse"]["CIFile"]
            except KeyError:
                logging.error(f"Failed to find 'CIFile' 'Recurse' section {dep['Recurse']}")

        def recover_missing_submodules() -> None:
            try:
                _recover_missing_submodules(repo, reference=reference, jobs=jobs)
            except Exception as e:
                if not ignore_dep_state_mismatch:
                    raise
                logger.warning(f"Dependency {dep['Path']} has missing submodules.  Ignore state allowed. {e}")

        if "Commit" in dep:
            commit = dep["Commit"]
            if update_ok or force:
                repo.git.fetch()
                try:
                    repo.git.checkout(commit)
                except GitCommandError:
                    repo.git.fetch()
                    repo.git.checkout(commit)
                if recurse:
                    _update_submodules(repo, recursive=True, reference=reference, jobs=jobs)
            else:
                head = details["Head"]
                if commit in [head["HexSha"], head["HexShaShort"]]:
                    if recurse:
                        recover_missing_submodules()
                    logger.debug(f"Dependency {dep['Path']} state ok without update")
                elif ignore_dep_state_mismatch:
                    logger.warning(
                        f"Dependency {dep['Path']} is not in sync with requested commit.  Ignore state allowed"
                    )
                else:
                    logger.critical(f"Dependency {dep['Path']} is not in sync with requested commit.  Fail.")
                    raise Exception(f"Dependency {dep['Path']} is not in sync with requested commit.  Fail.")

            if ci_file:
                process_submodules_from_ci_file(abs_file_system_path, ci_file, omnicache_path=reference, jobs=jobs)
            return

        elif "Branch" in dep:
            branch = dep["Branch"]
            if update_ok or force:
                repo.git.fetch()
                try:
                    repo.git.checkout(branch)
                except GitCommandError:
                    # try to fetch it and try to checkout again
                    logger.info("We failed to checkout this branch, we'll try to fetch")
                    # since the repo may have been cloned with --single-branch, add a refspec for the target branch.
                    refspec = "refs/heads/{0}:refs/remotes/origin/{0}".format(branch)
                    repo.remotes.origin.config_writer.set_value("fetch", refspec).release()
                    repo.git.fetch()
                    repo.git.checkout(branch)
                if recurse:
                    _update_submodules(repo, recursive=True, reference=reference, jobs=jobs)
            else:
                if details["Branch"] == dep["Branch"]:
                    if recurse:
                        recover_missing_submodules()
                    logger.debug(f"Dependency {dep['Path']} state ok without update")
                elif ignore_dep_state_mismatch:
                    logger.warning(
                        f"Dependency {dep['Path']} is not in sync with requested branch.  Ignore state allowed"
                    )
                else:
                    error = "Dependency {0} is not in sync with requested branch. Expected: {1}. Got {2} Fail.".format(
                        dep["Path"], dep["Branch"], details["Branch"]
                    )
                    logger.critical(error)
                    raise Exception(error)

            if ci_file:
                process_submodules_from_ci_file(abs_file_system_path, ci_file, omnicache_path=reference, jobs=jobs)
            return

        else:
            raise Exception("Branch or Commit must be specified for {0}".format(dep["Path"]))


def clean(abs_file_system_path: os.PathLike, ignore_files: Optional[list] = []) -> None:
    """Resets and cleans the repo.

    Args:
        abs_file_system_path (os.PathLike): repo directory
        ignore_files (list): list of files to ignore when performing a clean

    Raises:
        (GitCommandError): The command is invalid
        (InvalidGitRepositoryError): The repo is in an invalid format
        (NoSuchPathError): The path does not exist
    """
    with Repo(abs_file_system_path) as repo:
        repo.git.reset("--hard")
        params = ["-xffd"]
        for file in ignore_files:
            params.append("-e")
            params.append(file)
        repo.git.clean(*params)


def submodule_clean(abs_file_system_path: os.PathLike, submodule: dict) -> None:
    """Resets and cleans a submodule of the repo.

    Args:
        abs_file_system_path (os.PathLike): repo directory
        submodule (dict): object containing path (relative) attribute

    Raises:
        (GitCommandError): The command is invalid
        (InvalidGitRepositoryError): The repo is in an invalid format
        (NoSuchPathError): The path does not exist
        (ValueError): submodule's path was invalid
    """
    with Repo(abs_file_system_path) as repo:
        submodule_match = next(filter(lambda s: Path(s.path) == Path(submodule.path), repo.submodules), None)

        if submodule_match is None:
            raise ValueError(f"Submodule {submodule.path} does not exist")

        if submodule_match.module_exists():
            clean(os.path.join(abs_file_system_path, submodule.path))


def _job_args(jobs: Optional[int]) -> list[str]:
    """Returns the Git arguments that set the number of parallel submodule clones."""
    return [] if jobs is None else ["--jobs", str(jobs)]


def _submodule_commits(repo: Repo, paths: Optional[list[str]] = None) -> dict[str, str]:
    """Returns the path and the recorded commit of each submodule. If paths is not set, returns all submodules.

    A submodule with a merge conflict has no single recorded commit, so it is not included. Git also does not update it.
    """
    commits = {}
    for entry in filter(None, repo.git.ls_files("--stage", "-z", "--", *(paths or [])).split("\0")):
        # The format is "<mode> <commit> <stage>\t<path>". Git uses mode 160000 for submodules, and stages 1 to 3 for
        # merge conflicts.
        details, path = entry.split("\t", 1)
        mode, commit, stage = details.split(" ")
        if mode == "160000" and stage == "0":
            commits[path] = commit
    return commits


def _has_commit(repo: Repo, commit: str) -> bool:
    """Returns if the commit is in the local repository."""
    try:
        repo.git.cat_file("-e", f"{commit}^{{commit}}")
        return True
    except GitCommandError:
        return False


def _fetch_commit(submodule: Repo, commit: str) -> None:
    """Fetches the commit if it is not in the local repository."""
    if _has_commit(submodule, commit):
        return

    # The remote has a different name if clone.defaultRemoteName is set.
    remotes = [remote.name for remote in submodule.remotes]
    remote = remotes[0] if remotes and "origin" not in remotes else "origin"

    submodule.git.fetch(remote)
    # Not all servers allow a fetch by commit, so use it only for a commit that is not on a branch.
    if not _has_commit(submodule, commit):
        submodule.git.fetch(remote, commit)


def _restore_files(submodule: Repo, commit: str, force: bool = False) -> None:
    """Checks out the recorded commit. Does not overwrite local files, unless force is set."""
    directory = submodule.working_tree_dir
    try:
        submodule.git.checkout("--detach", "--force" if force else "--no-overwrite-ignore", commit)
    except GitCommandError:
        # An interrupted checkout can leave files, and Git cannot tell them from local files.
        logger.error(
            f"Failed to restore the files of {directory}. If an interrupted setup left files there, run this command, "
            f'and then run setup again: git -C "{directory}" checkout --force --detach {commit}\n'
            "The command overwrites local files that are also in the commit."
        )
        raise
    logger.warning(f"Restored the files of {directory}, which an earlier failure left incomplete.")


def complete_submodule_checkouts(
    abs_file_system_path: os.PathLike,
    paths: Optional[list[str]] = None,
    recursive: bool = True,
    sync: bool = False,
    force: bool = False,
    ignore_unavailable: bool = False,
    _is_current: bool = True,
) -> list[Exception]:
    """Checks out the files of submodules that were cloned but never checked out.

    One failed clone can leave the other submodules in this state. Local files are not overwritten, unless force is set.

    Args:
        abs_file_system_path (os.PathLike): repo directory
        paths (list[str] | None): submodules to examine. If not set, examine all submodules.
        recursive (bool): if nested submodules are also examined, and registered after a checkout
        sync (bool): if the URL of an incomplete submodule is first updated from .gitmodules. This does not apply to
            nested submodules.
        force (bool): if local files in an incomplete submodule can be overwritten
        ignore_unavailable (bool): if an unavailable commit of a nested submodule is not an error when its parent is not
            at the recorded commit. An update of the parent can select a different commit, so examine the submodules
            again after the update.
        _is_current (bool): if this repo and its parents are at their recorded commits. Only for nested submodules.

    Returns:
        (list[Exception]): the error for each submodule that is still incomplete
    """
    try:
        with Repo(abs_file_system_path) as repo:
            commits = _submodule_commits(repo, paths)
    except (GitCommandError, InvalidGitRepositoryError, NoSuchPathError) as e:
        return [e]

    errors = []
    for path, commit in commits.items():
        submodule_path = Path(abs_file_system_path, path)
        if not (submodule_path / ".git").exists():
            continue

        try:
            with Repo(submodule_path) as submodule:
                # Git creates the index during the first checkout.
                if not Path(submodule.git_dir, "index").exists():
                    if sync:
                        with Repo(abs_file_system_path) as repo:
                            repo.git.submodule("sync", "--", path)
                    try:
                        _fetch_commit(submodule, commit)
                    except GitCommandError:
                        if _is_current:
                            raise
                        message = (
                            f"Commit {commit} of {submodule_path} is not available. "
                            f"{abs_file_system_path} selects this commit, but is not at its own recorded commit."
                        )
                        if not ignore_unavailable:
                            logger.error(
                                f"{message} To update it, run setup again with --force. This deletes local changes."
                            )
                            raise
                        logger.warning(message)
                        continue
                    _restore_files(submodule, commit, force)
                    if recursive:
                        # Record that the nested submodules were requested, so that a later run can clone them.
                        submodule.git.submodule("init")

                is_current = _is_current and recursive and submodule.git.rev_parse("HEAD") == commit

            if recursive:
                errors += complete_submodule_checkouts(
                    submodule_path, force=force, ignore_unavailable=ignore_unavailable, _is_current=is_current
                )
        except (GitCommandError, InvalidGitRepositoryError, NoSuchPathError) as e:
            errors.append(e)

    return errors


def _update_submodules(
    repo: Repo,
    recursive: bool,
    paths: Optional[list[str]] = None,
    reference: Optional[os.PathLike] = None,
    jobs: Optional[int] = None,
    force: bool = False,
) -> None:
    """Runs git submodule update --init. Raises an error if local files block the checkout of a submodule.

    If force is set, local files in a submodule that was never checked out are overwritten.
    """
    params = ["update", "--init", *_job_args(jobs)]
    if recursive:
        params.append("--recursive")
    if reference:
        params += ["--reference", Path(reference).as_posix()]
    if paths:
        params += ["--", *paths]

    # Complete earlier checkouts first. Git reports success without checking out missing files if HEAD is already
    # at the correct commit. If it is not, Git can overwrite ignored local files, so do not update a blocked path.
    def complete_checkouts() -> list[Exception]:
        return complete_submodule_checkouts(
            repo.working_tree_dir, paths, recursive, force=force, ignore_unavailable=True
        )

    errors = complete_checkouts()
    if errors:
        raise errors[0]

    logger.debug(f"Updating submodules {params}")
    try:
        repo.git.submodule(*params)
    except GitCommandError:
        for e in complete_checkouts():
            logger.warning(f"Failed to complete a submodule checkout: {e}")
        raise

    # The update can move a parent to a commit that selects the current HEAD of an incomplete nested submodule.
    errors = complete_checkouts()
    if errors:
        raise errors[0]


def _active_submodules(repo: Repo) -> list[tuple[str, bool]]:
    """Returns the path of each active submodule, and if git submodule update clones the submodule when it is missing.

    Git clones a submodule that is registered in the Git configuration, unless its update setting is none.

    This uses the same order as Git: submodule.<name>.active, then submodule.active, then submodule.<name>.url.
    """
    config = {}
    for entry in repo.git.config("--null", "--list").split("\0"):
        key, _, value = entry.partition("\n")
        config.setdefault(key, []).append(value)

    pathspecs = config.get("submodule.active")
    matching_paths = repo.git.ls_files("-z", "--", *pathspecs).split("\0") if pathspecs else []

    submodules = []
    for submodule in repo.submodules:
        active_key = f"submodule.{submodule.name}.active"
        registered = f"submodule.{submodule.name}.url" in config

        if active_key in config:
            active = repo.git.config("--bool", "--get", active_key) == "true"
        elif pathspecs:
            active = submodule.path in matching_paths
        else:
            active = registered

        if active:
            update = config.get(f"submodule.{submodule.name}.update", [""])[-1]
            submodules.append((submodule.path, registered and update != "none"))

    return submodules


def _raise_if_not_empty(directory: Path) -> None:
    """Raises an error if the directory of a missing submodule contains local files, because Git can overwrite them."""
    if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
        error = f"Submodule {directory} is not cloned, but its directory contains local files. Move or remove them."
        logger.critical(error)
        raise Exception(error)


def _recover_missing_submodules(
    repo: Repo, reference: Optional[os.PathLike] = None, jobs: Optional[int] = None
) -> None:
    """Clones submodules that are registered and active in Git, but missing, usually after a failed update.

    Other submodules were not requested, or were excluded by the user, so they do not change.
    """
    cloned = []
    missing = []

    # Do not use inactive submodules, because update --init activates each submodule that it gets as a path.
    for path, can_clone in _active_submodules(repo):
        directory = Path(repo.working_tree_dir, path)
        if (directory / ".git").exists():
            cloned.append(directory)
        elif can_clone:
            _raise_if_not_empty(directory)
            missing.append(path)

    if missing:
        logger.warning(f"Cloning missing submodules of {repo.working_tree_dir}: {missing}")
        _update_submodules(repo, recursive=True, paths=missing, reference=reference, jobs=jobs)

    for directory in cloned:
        with Repo(directory) as submodule:
            _recover_missing_submodules(submodule, reference=reference, jobs=jobs)


def updates_nested_submodules(submodule: object) -> bool:
    """Returns if all nested submodules are updated. A configuration file selects its own nested submodules."""
    return bool(submodule.recursive and not submodule.configuration_file)


def submodule_resolve(
    abs_file_system_path: os.PathLike,
    submodule: object,
    omnicache_path: Optional[os.PathLike] = None,
    jobs: Optional[int] = None,
    force: bool = False,
) -> None:
    """Resolves one or more submodules to the specified branch and commit in .gitmodules.

    On the submodules, first performs a submodule sync followed by a submodule update --init.

    Args:
        abs_file_system_path (os.PathLike): repo directory
        submodule (RequiredSubmodule | list[RequiredSubmodule]): object containing attributes: path (relative) and
            recursive and configuration_file. Submodules in a list are cloned in parallel if jobs is set.
        omnicache_path (PathLike | None): absolute path to the omnicache, if used
        jobs (int | None): number of submodules to clone in parallel. If not set, Git selects the number.
        force (bool): if local files in a submodule that was never checked out can be overwritten

    Raises:
        (GitCommandError): The command is invalid
        (InvalidGitRepositoryError): The repo is in an invalid format
        (NoSuchPathError): The path does not exist
    """
    submodules = submodule if isinstance(submodule, list) else [submodule]
    if not submodules:
        return

    if omnicache_path:
        # Git runs in a different working directory for each nested repository.
        omnicache_path = os.path.abspath(omnicache_path)

    all_paths = [entry.path for entry in submodules]
    recursive_paths = [entry.path for entry in submodules if updates_nested_submodules(entry)]

    with Repo(abs_file_system_path) as repo:
        logger.debug(f"Syncing {all_paths}")
        repo.git.submodule("sync", "--", *all_paths)

        # Git applies --recursive to every submodule in a command. If only some submodules need it, first clone all of
        # them together, so that they are cloned in parallel, and then update the nested submodules.
        if len(recursive_paths) < len(all_paths):
            _update_submodules(repo, recursive=False, paths=all_paths, reference=omnicache_path, jobs=jobs, force=force)
        if recursive_paths:
            _update_submodules(
                repo, recursive=True, paths=recursive_paths, reference=omnicache_path, jobs=jobs, force=force
            )

    for entry in submodules:
        if entry.configuration_file:
            process_submodules_from_ci_file(
                Path(abs_file_system_path, entry.path),
                entry.configuration_file,
                omnicache_path=omnicache_path,
                jobs=jobs,
                force=force,
            )

    for entry in submodules:
        with Repo(Path(abs_file_system_path, entry.path)) as _:
            logger.debug(f"{entry.path} is valid and resolved.")


def git_retry(attempts: int, func: Callable, *args: str, **kwargs: dict[str, any]) -> any:
    """Retry a function a given number of times before failing.

    Args:
        attempts (int): The number of times to retry the function
        func (Callable): The function to call
        *args (str): Arguments to pass to the function
        **kwargs (dict[str, any]): Keyword arguments to pass to the function

    Returns:
        The result of the function

    Raises:
        (Exception): If the function fails after multiple retries
    """
    for attempt in range(attempts):
        try:
            return func(*args, **kwargs)
        except GitCommandError as gce:
            if attempt < attempts - 1:
                logger.warning(
                    f"WARNING: An error occurred ({gce.status}) when running a git operation ({str(func)}). "
                    f"Retrying {attempts - attempt - 1} more times."
                )
                time.sleep(1)
            else:
                raise
