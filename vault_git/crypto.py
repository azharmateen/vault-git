"""Encryption: AES-256-GCM for files at rest, key derivation from passphrase."""

import os
import json
import base64
import hashlib
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


class VaultCrypto:
    """AES-256-GCM encryption for vault files.

    Can be initialized with either raw key + salt, or a passphrase string:
        crypto = VaultCrypto("my-passphrase")  # derives key from passphrase
        crypto = VaultCrypto(master_key=key_bytes, salt=salt_bytes)  # raw key
    """

    def __init__(self, master_key_or_passphrase=None, salt: Optional[bytes] = None,
                 *, master_key: Optional[bytes] = None):
        if master_key is not None and salt is not None:
            # Called with explicit keyword args: VaultCrypto(master_key=..., salt=...)
            self.master_key = master_key
            self.salt = salt
        elif isinstance(master_key_or_passphrase, str):
            # Called with passphrase string: VaultCrypto("my-passphrase")
            self.salt = salt or os.urandom(32)
            self.master_key = self._derive_key(master_key_or_passphrase, self.salt)
        elif isinstance(master_key_or_passphrase, bytes) and salt is not None:
            # Called with raw bytes: VaultCrypto(key_bytes, salt_bytes)
            self.master_key = master_key_or_passphrase
            self.salt = salt
        elif master_key_or_passphrase is not None:
            raise TypeError(
                "VaultCrypto() requires either a passphrase string, or master_key (bytes) + salt (bytes)"
            )
        else:
            raise TypeError(
                "VaultCrypto() requires either a passphrase string, or master_key (bytes) + salt (bytes)"
            )

    @staticmethod
    def _derive_key(passphrase: str, salt: bytes) -> bytes:
        """Derive a 256-bit key from a passphrase using PBKDF2."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=600000,
        )
        return kdf.derive(passphrase.encode("utf-8"))

    @classmethod
    def from_passphrase(cls, passphrase: str, salt: Optional[bytes] = None) -> "VaultCrypto":
        """Derive master key from passphrase using PBKDF2."""
        if salt is None:
            salt = os.urandom(32)
        master_key = cls._derive_key(passphrase, salt)
        return cls(master_key, salt)

    def encrypt_bytes(self, plaintext: bytes) -> bytes:
        """Encrypt bytes with AES-256-GCM. Returns nonce(12) + ciphertext + tag."""
        nonce = os.urandom(12)
        aesgcm = AESGCM(self.master_key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext

    # Convenience alias
    encrypt = encrypt_bytes

    def decrypt_bytes(self, data: bytes) -> bytes:
        """Decrypt bytes. Expects nonce(12) + ciphertext + tag."""
        if len(data) < 28:  # 12 nonce + 16 tag minimum
            raise ValueError("Data too short to be encrypted")
        nonce = data[:12]
        ciphertext = data[12:]
        aesgcm = AESGCM(self.master_key)
        return aesgcm.decrypt(nonce, ciphertext, None)

    # Convenience alias
    decrypt = decrypt_bytes

    def encrypt_file(self, source_path: str, dest_path: str):
        """Encrypt a file and write to destination."""
        with open(source_path, "rb") as f:
            plaintext = f.read()
        encrypted = self.encrypt_bytes(plaintext)
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        with open(dest_path, "wb") as f:
            f.write(encrypted)

    def decrypt_file(self, source_path: str, dest_path: Optional[str] = None) -> bytes:
        """Decrypt a file. If dest_path given, write there. Returns plaintext."""
        with open(source_path, "rb") as f:
            data = f.read()
        plaintext = self.decrypt_bytes(data)
        if dest_path:
            os.makedirs(os.path.dirname(dest_path), exist_ok=True)
            with open(dest_path, "wb") as f:
                f.write(plaintext)
        return plaintext

    def encrypt_string(self, text: str) -> str:
        """Encrypt a string to base64."""
        encrypted = self.encrypt_bytes(text.encode("utf-8"))
        return base64.b64encode(encrypted).decode("ascii")

    def decrypt_string(self, encoded: str) -> str:
        """Decrypt a base64 string."""
        data = base64.b64decode(encoded)
        return self.decrypt_bytes(data).decode("utf-8")

    def get_salt_hex(self) -> str:
        return self.salt.hex()

    @classmethod
    def from_salt_hex(cls, passphrase: str, salt_hex: str) -> "VaultCrypto":
        salt = bytes.fromhex(salt_hex)
        return cls.from_passphrase(passphrase, salt)

    def file_hash(self, filepath: str) -> str:
        """Get SHA-256 hash of a file for change detection."""
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(8192)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()


def verify_passphrase(passphrase: str, salt_hex: str, check_hash: str) -> bool:
    """Verify a passphrase against a stored hash."""
    crypto = VaultCrypto.from_salt_hex(passphrase, salt_hex)
    test_hash = hashlib.sha256(crypto.master_key).hexdigest()
    return test_hash == check_hash


def create_key_check(crypto: VaultCrypto) -> str:
    """Create a hash of the master key for passphrase verification."""
    return hashlib.sha256(crypto.master_key).hexdigest()
