# vault-git

[![Built with Claude Code](https://img.shields.io/badge/Built%20with-Claude%20Code-blue?logo=anthropic&logoColor=white)](https://claude.ai/code)


**Mirror GitHub repos locally with end-to-end encryption.**

Clone any Git repository into an encrypted local vault. Every file is encrypted with AES-256-GCM using a passphrase-derived key. Browse, search, and export repos without ever storing plaintext on disk. Includes a privacy auditor that scans repos for telemetry, analytics, and tracking code.

## Quickstart

```bash
pip install -e .

# Create a vault
vault-git init

# Clone a repo into the vault (encrypted)
vault-git clone https://github.com/user/repo

# Browse encrypted files
vault-git browse repo
vault-git browse repo --file src/main.py
vault-git browse repo --grep "api_key"

# Sync latest changes
vault-git sync

# Export decrypted
vault-git export repo ./decrypted-output

# Privacy audit
vault-git audit repo
```

## Features

- **AES-256-GCM encryption** -- Every file encrypted at rest with PBKDF2-derived keys (600K iterations)
- **Full repo mirror** -- Clones all branches, encrypts all tracked files
- **Incremental sync** -- Only re-encrypts changed files (SHA-256 hash tracking)
- **Terminal browser** -- List files, view content (decrypted on-the-fly), search names and content
- **Privacy auditor** -- Detects Google Analytics, Facebook Pixel, Sentry, telemetry, API key leaks, fingerprinting
- **Export** -- Decrypt entire repo to a directory
- **No plaintext residue** -- Files are decrypted only in memory for viewing

## Commands

| Command | Description |
|---------|-------------|
| `vault-git init` | Create a new encrypted vault |
| `vault-git clone <url>` | Clone and encrypt a repo |
| `vault-git sync [--repo name]` | Pull and re-encrypt changed files |
| `vault-git list` | List all repos in vault |
| `vault-git browse <repo>` | Terminal file browser |
| `vault-git browse <repo> -f <path>` | View a file (decrypted) |
| `vault-git browse <repo> -s <query>` | Search file names |
| `vault-git browse <repo> -g <query>` | Search file contents (grep) |
| `vault-git export <repo> <path>` | Decrypt and export repo |
| `vault-git audit <repo>` | Run privacy/tracking audit |

## Architecture

```
vault-git clone https://github.com/user/repo
    |
    v
git clone (temp dir) --> encrypt each file (AES-256-GCM) --> ~/.vault-git/repos/repo/
    |                                                              |
    +-- all branches fetched                            *.enc files + hash manifest
    +-- local clone kept for sync                       vault.json (metadata)
```

## Privacy Audit Categories

| Category | What It Detects |
|----------|----------------|
| google_analytics | GA tracking codes, gtag calls |
| facebook_pixel | FB pixel, fbq calls |
| mixpanel | Mixpanel SDK usage |
| segment | Segment analytics |
| hotjar | Hotjar session recording |
| sentry | Sentry error reporting |
| telemetry_general | Generic telemetry, phone-home, usage reporting |
| cookies | Cookie manipulation, consent |
| fingerprinting | Canvas fingerprinting, navigator probing |
| api_keys_leaked | Hardcoded API keys, AWS keys |

## Security

- Master key derived from passphrase via PBKDF2-HMAC-SHA256 (600,000 iterations)
- Each file encrypted independently with AES-256-GCM (random 12-byte nonce)
- Key verification hash stored to validate passphrase without exposing key
- No plaintext stored on disk -- vault browse decrypts to memory only

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `VAULT_GIT_PATH` | `~/.vault-git` | Vault directory path |

## License

MIT
