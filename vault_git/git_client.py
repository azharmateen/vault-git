"""Git operations: clone, pull, push via subprocess git."""

import os
import subprocess
from pathlib import Path
from typing import Optional


class GitClient:
    """Wrapper around git CLI for repo operations."""

    def __init__(self, work_dir: Optional[str] = None):
        self.work_dir = work_dir

    def _run(self, args: list, cwd: Optional[str] = None, capture: bool = True) -> dict:
        """Run a git command and return result."""
        cmd = ["git"] + args
        try:
            result = subprocess.run(
                cmd,
                cwd=cwd or self.work_dir,
                capture_output=capture,
                text=True,
                timeout=300,  # 5 minute timeout
            )
            return {
                "returncode": result.returncode,
                "stdout": result.stdout.strip() if capture else "",
                "stderr": result.stderr.strip() if capture else "",
                "success": result.returncode == 0,
            }
        except subprocess.TimeoutExpired:
            return {"returncode": -1, "stdout": "", "stderr": "Timeout", "success": False}
        except FileNotFoundError:
            return {"returncode": -1, "stdout": "", "stderr": "git not found", "success": False}

    def clone(self, url: str, dest_path: str, mirror: bool = False,
              all_branches: bool = True) -> dict:
        """Clone a repository.

        Args:
            url: Repository URL
            dest_path: Destination directory
            mirror: If True, create a bare mirror (all refs)
            all_branches: If True and not mirror, clone all branches
        """
        if mirror:
            return self._run(["clone", "--mirror", url, dest_path])

        result = self._run(["clone", url, dest_path])
        if not result["success"]:
            return result

        if all_branches:
            # Fetch all remote branches and create local tracking
            self.work_dir = dest_path
            branches_result = self._run(["branch", "-r"])
            if branches_result["success"]:
                for line in branches_result["stdout"].split("\n"):
                    branch = line.strip()
                    if branch and "->" not in branch and branch.startswith("origin/"):
                        local_name = branch.replace("origin/", "")
                        if local_name != "HEAD":
                            self._run(["branch", "--track", local_name, branch])

        return result

    def pull(self, repo_path: str) -> dict:
        """Pull latest changes."""
        return self._run(["pull", "--all"], cwd=repo_path)

    def fetch_all(self, repo_path: str) -> dict:
        """Fetch all remotes and branches."""
        return self._run(["fetch", "--all", "--prune"], cwd=repo_path)

    def get_branches(self, repo_path: str) -> list:
        """List all branches (local and remote)."""
        result = self._run(["branch", "-a"], cwd=repo_path)
        if not result["success"]:
            return []
        branches = []
        for line in result["stdout"].split("\n"):
            branch = line.strip().lstrip("* ")
            if branch and "HEAD" not in branch:
                branches.append(branch)
        return branches

    def get_log(self, repo_path: str, count: int = 20) -> list:
        """Get recent commit log."""
        result = self._run(
            ["log", f"--max-count={count}", "--pretty=format:%H|%an|%ai|%s"],
            cwd=repo_path
        )
        if not result["success"]:
            return []
        commits = []
        for line in result["stdout"].split("\n"):
            parts = line.split("|", 3)
            if len(parts) == 4:
                commits.append({
                    "hash": parts[0],
                    "author": parts[1],
                    "date": parts[2],
                    "message": parts[3],
                })
        return commits

    def get_file_list(self, repo_path: str) -> list:
        """List all tracked files in the repo."""
        result = self._run(["ls-files"], cwd=repo_path)
        if not result["success"]:
            return []
        return [f for f in result["stdout"].split("\n") if f.strip()]

    def get_remote_url(self, repo_path: str) -> str:
        """Get the remote origin URL."""
        result = self._run(["remote", "get-url", "origin"], cwd=repo_path)
        return result["stdout"] if result["success"] else ""

    def is_repo(self, path: str) -> bool:
        """Check if a path is a git repository."""
        result = self._run(["rev-parse", "--is-inside-work-tree"], cwd=path)
        return result["success"]

    def get_current_branch(self, repo_path: str) -> str:
        """Get the current branch name."""
        result = self._run(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_path)
        return result["stdout"] if result["success"] else ""

    def get_status(self, repo_path: str) -> dict:
        """Get repo status summary."""
        result = self._run(["status", "--porcelain"], cwd=repo_path)
        modified = 0
        added = 0
        deleted = 0
        if result["success"]:
            for line in result["stdout"].split("\n"):
                if line.startswith(" M") or line.startswith("M"):
                    modified += 1
                elif line.startswith("A") or line.startswith("??"):
                    added += 1
                elif line.startswith("D"):
                    deleted += 1
        return {"modified": modified, "added": added, "deleted": deleted}
