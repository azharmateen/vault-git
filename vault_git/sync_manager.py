"""Sync: pull latest, encrypt new/changed files into vault, track status."""

import os
import time
from pathlib import Path
from typing import Optional

from vault_git.vault import Vault
from vault_git.crypto import VaultCrypto
from vault_git.git_client import GitClient


class SyncManager:
    """Manages syncing repos between git remotes and the encrypted vault."""

    def __init__(self, vault: Vault):
        self.vault = vault
        self.git = GitClient()

    def clone_and_encrypt(self, repo_url: str, name: Optional[str] = None) -> dict:
        """Clone a repo and encrypt all files into the vault.

        Args:
            repo_url: Git repository URL
            name: Name for the repo in the vault (default: derived from URL)

        Returns:
            dict with stats: files_encrypted, total_size, etc.
        """
        if not name:
            name = self._name_from_url(repo_url)

        # Check if already exists
        if self.vault.get_repo(name):
            return {"error": f"Repo '{name}' already exists in vault. Use sync to update."}

        # Create temp clone directory
        import tempfile
        clone_dir = tempfile.mkdtemp(prefix=f"vault-git-{name}-")

        try:
            # Clone the repo
            result = self.git.clone(repo_url, clone_dir, all_branches=True)
            if not result["success"]:
                return {"error": f"Clone failed: {result['stderr']}"}

            # Encrypt all files
            encrypted_path = self.vault.get_encrypted_repo_path(name)
            stats = self._encrypt_repo_files(clone_dir, str(encrypted_path))

            # Register in vault
            self.vault.add_repo(name, repo_url, clone_dir)
            self.vault.update_repo_sync(name, stats["file_count"], stats["total_size"])

            return {
                "name": name,
                "url": repo_url,
                "files_encrypted": stats["file_count"],
                "total_size_mb": round(stats["total_size"] / (1024 * 1024), 2),
                "clone_path": clone_dir,
            }

        except Exception as e:
            return {"error": str(e)}

    def sync_repo(self, name: str) -> dict:
        """Pull latest changes and re-encrypt modified files.

        Args:
            name: Repo name in the vault

        Returns:
            dict with stats: updated, added, unchanged
        """
        repo_info = self.vault.get_repo(name)
        if not repo_info:
            return {"error": f"Repo '{name}' not found in vault"}

        clone_path = repo_info.get("local_clone_path", "")
        if not clone_path or not os.path.isdir(clone_path):
            return {"error": f"Local clone not found at {clone_path}. Try re-cloning."}

        # Pull latest
        pull_result = self.git.fetch_all(clone_path)
        if not pull_result["success"]:
            # Try pull instead
            pull_result = self.git.pull(clone_path)

        # Get current file hashes from vault
        encrypted_path = self.vault.get_encrypted_repo_path(name)
        hash_file = encrypted_path / ".file_hashes.json"
        old_hashes = {}
        if hash_file.exists():
            import json
            with open(hash_file) as f:
                old_hashes = json.load(f)

        # Re-encrypt changed files
        stats = self._encrypt_repo_files(
            clone_path, str(encrypted_path), old_hashes=old_hashes
        )

        self.vault.update_repo_sync(name, stats["file_count"], stats["total_size"])

        return {
            "name": name,
            "updated": stats.get("updated", 0),
            "added": stats.get("added", 0),
            "unchanged": stats.get("unchanged", 0),
            "total_files": stats["file_count"],
        }

    def sync_all(self) -> dict:
        """Sync all repos in the vault."""
        results = {}
        for name in self.vault.list_repos():
            results[name] = self.sync_repo(name)
        return results

    def export_repo(self, name: str, export_path: str) -> dict:
        """Decrypt and export a repo to a directory.

        Args:
            name: Repo name in vault
            export_path: Where to write decrypted files
        """
        repo_info = self.vault.get_repo(name)
        if not repo_info:
            return {"error": f"Repo '{name}' not found"}

        encrypted_path = self.vault.get_encrypted_repo_path(name)
        if not encrypted_path.exists():
            return {"error": "Encrypted repo not found"}

        crypto = self.vault.crypto
        if not crypto:
            return {"error": "Vault not unlocked"}

        export = Path(export_path)
        export.mkdir(parents=True, exist_ok=True)

        decrypted = 0
        errors = 0

        for enc_file in encrypted_path.rglob("*"):
            if not enc_file.is_file():
                continue
            if enc_file.name.startswith("."):
                continue

            rel_path = enc_file.relative_to(encrypted_path)
            # Remove .enc extension
            out_name = str(rel_path)
            if out_name.endswith(".enc"):
                out_name = out_name[:-4]

            dest = export / out_name
            try:
                crypto.decrypt_file(str(enc_file), str(dest))
                decrypted += 1
            except Exception as e:
                errors += 1

        return {
            "name": name,
            "exported_to": str(export),
            "files_decrypted": decrypted,
            "errors": errors,
        }

    def _encrypt_repo_files(self, source_dir: str, dest_dir: str,
                            old_hashes: dict = None) -> dict:
        """Encrypt all files from source_dir into dest_dir."""
        crypto = self.vault.crypto
        if not crypto:
            return {"error": "Vault not unlocked", "file_count": 0, "total_size": 0}

        source = Path(source_dir)
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)

        new_hashes = {}
        stats = {
            "file_count": 0, "total_size": 0,
            "added": 0, "updated": 0, "unchanged": 0
        }

        for filepath in source.rglob("*"):
            if not filepath.is_file():
                continue

            rel_path = str(filepath.relative_to(source))

            # Skip .git internals
            if rel_path.startswith(".git/") or rel_path.startswith(".git\\"):
                continue

            file_hash = crypto.file_hash(str(filepath))
            new_hashes[rel_path] = file_hash
            file_size = filepath.stat().st_size
            stats["total_size"] += file_size
            stats["file_count"] += 1

            # Check if file changed
            if old_hashes and rel_path in old_hashes:
                if old_hashes[rel_path] == file_hash:
                    stats["unchanged"] += 1
                    continue
                stats["updated"] += 1
            else:
                stats["added"] += 1

            # Encrypt the file
            enc_path = dest / (rel_path + ".enc")
            crypto.encrypt_file(str(filepath), str(enc_path))

        # Save hash manifest
        import json
        hash_file = dest / ".file_hashes.json"
        with open(hash_file, "w") as f:
            json.dump(new_hashes, f, indent=2)

        return stats

    def _name_from_url(self, url: str) -> str:
        """Derive a repo name from URL."""
        name = url.rstrip("/").split("/")[-1]
        if name.endswith(".git"):
            name = name[:-4]
        return name
