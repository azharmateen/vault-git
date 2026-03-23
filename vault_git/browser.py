"""Terminal repo browser: list files, view content, search."""

import os
import json
from pathlib import Path
from typing import Optional

from vault_git.vault import Vault
from vault_git.crypto import VaultCrypto


class RepoBrowser:
    """Browse encrypted repo contents in the terminal."""

    def __init__(self, vault: Vault):
        self.vault = vault

    def list_files(self, repo_name: str, path: str = "") -> list:
        """List files and directories in a repo at a given path.

        Returns list of dicts with name, type (file/dir), size.
        """
        encrypted_path = self.vault.get_encrypted_repo_path(repo_name)
        hash_file = encrypted_path / ".file_hashes.json"

        if not hash_file.exists():
            return []

        with open(hash_file) as f:
            file_hashes = json.load(f)

        # Build directory listing
        entries = {}
        for filepath in file_hashes:
            if path:
                if not filepath.startswith(path + "/") and filepath != path:
                    continue
                rel = filepath[len(path):].lstrip("/")
            else:
                rel = filepath

            parts = rel.split("/")
            if len(parts) == 1:
                # Direct file
                enc_file = encrypted_path / (filepath + ".enc")
                size = enc_file.stat().st_size if enc_file.exists() else 0
                entries[parts[0]] = {
                    "name": parts[0],
                    "type": "file",
                    "path": filepath,
                    "size": size,
                }
            else:
                # Directory entry
                dir_name = parts[0]
                if dir_name not in entries:
                    entries[dir_name] = {
                        "name": dir_name,
                        "type": "dir",
                        "path": (path + "/" + dir_name).lstrip("/"),
                        "size": 0,
                    }

        # Sort: directories first, then files
        items = sorted(entries.values(), key=lambda x: (x["type"] != "dir", x["name"]))
        return items

    def view_file(self, repo_name: str, filepath: str) -> Optional[str]:
        """Decrypt and return file content as string.

        Returns None if file not found or not decryptable as text.
        """
        crypto = self.vault.crypto
        if not crypto:
            return None

        encrypted_path = self.vault.get_encrypted_repo_path(repo_name)
        enc_file = encrypted_path / (filepath + ".enc")

        if not enc_file.exists():
            return None

        try:
            plaintext = crypto.decrypt_file(str(enc_file))
            return plaintext.decode("utf-8")
        except UnicodeDecodeError:
            return f"[Binary file: {len(plaintext)} bytes]"
        except Exception as e:
            return f"[Error decrypting: {e}]"

    def search_files(self, repo_name: str, query: str) -> list:
        """Search file names in a repo."""
        encrypted_path = self.vault.get_encrypted_repo_path(repo_name)
        hash_file = encrypted_path / ".file_hashes.json"

        if not hash_file.exists():
            return []

        with open(hash_file) as f:
            file_hashes = json.load(f)

        query_lower = query.lower()
        matches = []
        for filepath in file_hashes:
            if query_lower in filepath.lower():
                matches.append(filepath)

        return sorted(matches)

    def search_content(self, repo_name: str, query: str,
                       max_results: int = 20) -> list:
        """Search file contents (decrypts files to search)."""
        crypto = self.vault.crypto
        if not crypto:
            return []

        encrypted_path = self.vault.get_encrypted_repo_path(repo_name)
        hash_file = encrypted_path / ".file_hashes.json"

        if not hash_file.exists():
            return []

        with open(hash_file) as f:
            file_hashes = json.load(f)

        query_lower = query.lower()
        results = []

        # Only search text-like files
        text_extensions = {
            ".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".css",
            ".json", ".yaml", ".yml", ".toml", ".md", ".txt", ".rst",
            ".sh", ".bash", ".zsh", ".rb", ".go", ".rs", ".java",
            ".c", ".cpp", ".h", ".hpp", ".xml", ".sql", ".env",
            ".gitignore", ".dockerfile", ".cfg", ".ini", ".conf",
        }

        for filepath in file_hashes:
            ext = os.path.splitext(filepath)[1].lower()
            # Also include files without extension (like Makefile, Dockerfile)
            basename = os.path.basename(filepath).lower()
            if ext not in text_extensions and "." in basename:
                continue

            enc_file = encrypted_path / (filepath + ".enc")
            if not enc_file.exists():
                continue

            try:
                plaintext = crypto.decrypt_file(str(enc_file))
                text = plaintext.decode("utf-8", errors="ignore")
                if query_lower in text.lower():
                    # Find matching lines
                    matches = []
                    for i, line in enumerate(text.split("\n"), 1):
                        if query_lower in line.lower():
                            matches.append({"line": i, "text": line.strip()[:120]})
                            if len(matches) >= 3:
                                break

                    results.append({
                        "path": filepath,
                        "matches": matches,
                    })

                    if len(results) >= max_results:
                        break
            except Exception:
                continue

        return results

    def get_file_tree(self, repo_name: str) -> dict:
        """Build a complete file tree for the repo."""
        encrypted_path = self.vault.get_encrypted_repo_path(repo_name)
        hash_file = encrypted_path / ".file_hashes.json"

        if not hash_file.exists():
            return {"name": repo_name, "children": []}

        with open(hash_file) as f:
            file_hashes = json.load(f)

        root = {"name": repo_name, "type": "dir", "children": []}

        for filepath in sorted(file_hashes):
            parts = filepath.split("/")
            current = root
            for i, part in enumerate(parts):
                if i == len(parts) - 1:
                    # File
                    current["children"].append({
                        "name": part, "type": "file", "path": filepath
                    })
                else:
                    # Directory
                    existing = None
                    for child in current["children"]:
                        if child["name"] == part and child["type"] == "dir":
                            existing = child
                            break
                    if not existing:
                        existing = {"name": part, "type": "dir", "children": []}
                        current["children"].append(existing)
                    current = existing

        return root
