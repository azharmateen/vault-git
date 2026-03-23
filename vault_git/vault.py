"""Vault manager: create encrypted vault directory, manage metadata."""

import os
import json
import time
from pathlib import Path
from typing import Optional

from vault_git.crypto import VaultCrypto, create_key_check, verify_passphrase


VAULT_DIR_NAME = ".vault"
VAULT_META_FILE = "vault.json"
REPOS_DIR = "repos"


class Vault:
    """Manages an encrypted vault directory containing mirrored repos."""

    def __init__(self, vault_path: str, crypto: Optional[VaultCrypto] = None):
        self.vault_path = Path(vault_path)
        self.meta_path = self.vault_path / VAULT_META_FILE
        self.repos_path = self.vault_path / REPOS_DIR
        self.crypto = crypto
        self.meta = {}

        if self.meta_path.exists():
            self._load_meta()

    @classmethod
    def create(cls, vault_path: str, passphrase: str) -> "Vault":
        """Create a new vault with encryption."""
        path = Path(vault_path)
        if path.exists() and any(path.iterdir()):
            raise ValueError(f"Directory not empty: {vault_path}")

        path.mkdir(parents=True, exist_ok=True)
        repos_dir = path / REPOS_DIR
        repos_dir.mkdir(exist_ok=True)

        crypto = VaultCrypto.from_passphrase(passphrase)
        key_check = create_key_check(crypto)

        meta = {
            "version": 1,
            "created_at": time.time(),
            "salt": crypto.get_salt_hex(),
            "key_check": key_check,
            "repos": {},
        }

        meta_path = path / VAULT_META_FILE
        with open(meta_path, "w") as f:
            json.dump(meta, f, indent=2)

        vault = cls(vault_path, crypto)
        vault.meta = meta
        return vault

    @classmethod
    def open(cls, vault_path: str, passphrase: str) -> "Vault":
        """Open an existing vault with passphrase."""
        path = Path(vault_path)
        meta_path = path / VAULT_META_FILE

        if not meta_path.exists():
            raise FileNotFoundError(f"No vault found at {vault_path}")

        with open(meta_path) as f:
            meta = json.load(f)

        salt_hex = meta["salt"]
        key_check = meta["key_check"]

        if not verify_passphrase(passphrase, salt_hex, key_check):
            raise ValueError("Invalid passphrase")

        crypto = VaultCrypto.from_salt_hex(passphrase, salt_hex)
        vault = cls(vault_path, crypto)
        vault.meta = meta
        return vault

    def _load_meta(self):
        """Load vault metadata (unencrypted — only contains salt and repo list)."""
        with open(self.meta_path) as f:
            self.meta = json.load(f)

    def _save_meta(self):
        """Save vault metadata."""
        with open(self.meta_path, "w") as f:
            json.dump(self.meta, f, indent=2)

    def add_repo(self, name: str, remote_url: str, local_clone_path: str):
        """Register a repo in the vault."""
        self.meta.setdefault("repos", {})[name] = {
            "remote_url": remote_url,
            "local_clone_path": local_clone_path,
            "encrypted_path": str(self.repos_path / name),
            "added_at": time.time(),
            "last_sync": 0,
            "file_count": 0,
            "total_size": 0,
        }
        self._save_meta()

    def update_repo_sync(self, name: str, file_count: int, total_size: int):
        """Update sync metadata for a repo."""
        if name in self.meta.get("repos", {}):
            self.meta["repos"][name]["last_sync"] = time.time()
            self.meta["repos"][name]["file_count"] = file_count
            self.meta["repos"][name]["total_size"] = total_size
            self._save_meta()

    def get_repo(self, name: str) -> Optional[dict]:
        """Get repo metadata."""
        return self.meta.get("repos", {}).get(name)

    def list_repos(self) -> dict:
        """List all repos in the vault."""
        return self.meta.get("repos", {})

    def remove_repo(self, name: str):
        """Remove a repo from the vault (metadata only, doesn't delete files)."""
        repos = self.meta.get("repos", {})
        if name in repos:
            del repos[name]
            self._save_meta()

    def get_encrypted_repo_path(self, name: str) -> Path:
        """Get the path where encrypted repo files are stored."""
        return self.repos_path / name

    def get_vault_info(self) -> dict:
        """Get vault summary information."""
        repos = self.meta.get("repos", {})
        total_files = sum(r.get("file_count", 0) for r in repos.values())
        total_size = sum(r.get("total_size", 0) for r in repos.values())
        return {
            "path": str(self.vault_path),
            "version": self.meta.get("version", 1),
            "created_at": self.meta.get("created_at", 0),
            "repo_count": len(repos),
            "total_files": total_files,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
        }


class VaultManager:
    """Convenience wrapper around Vault with a simpler init/open API.

    Usage:
        v = VaultManager("/path/to/vault")
        v.init("passphrase")
        repos = v.list_repos()
    """

    def __init__(self, vault_path: str):
        self.vault_path = vault_path
        self._vault: Optional[Vault] = None
        # Try to load existing vault metadata
        meta_path = Path(vault_path) / VAULT_META_FILE
        if meta_path.exists():
            self._vault = Vault(vault_path)

    def init(self, passphrase: str) -> "Vault":
        """Create a new vault."""
        self._vault = Vault.create(self.vault_path, passphrase)
        return self._vault

    def open(self, passphrase: str) -> "Vault":
        """Open an existing vault with passphrase."""
        self._vault = Vault.open(self.vault_path, passphrase)
        return self._vault

    def list_repos(self) -> dict:
        """List all repos in the vault."""
        if self._vault:
            return self._vault.list_repos()
        return {}

    def get_vault_info(self) -> dict:
        """Get vault summary information."""
        if self._vault:
            return self._vault.get_vault_info()
        return {}

    @property
    def vault(self) -> Optional[Vault]:
        return self._vault
