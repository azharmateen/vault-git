"""vault-git: Mirror GitHub repos locally with end-to-end encryption."""

from vault_git.crypto import VaultCrypto
from vault_git.vault import Vault, VaultManager
from vault_git.audit import PrivacyAuditor

__version__ = "0.1.0"
__all__ = ["VaultCrypto", "Vault", "VaultManager", "PrivacyAuditor"]
