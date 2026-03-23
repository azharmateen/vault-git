"""Privacy audit: check for telemetry, analytics, tracking in cloned repos."""

import os
import re
from pathlib import Path
from typing import Optional

from vault_git.vault import Vault


# Patterns that indicate tracking/telemetry/analytics
TRACKING_PATTERNS = {
    "google_analytics": [
        r"UA-\d{4,10}-\d{1,4}",
        r"G-[A-Z0-9]{10}",
        r"google[-_]?analytics",
        r"gtag\s*\(",
        r"GoogleAnalyticsObject",
        r"ga\(\s*['\"]create['\"]",
    ],
    "facebook_pixel": [
        r"fbq\s*\(",
        r"facebook[-_]?pixel",
        r"connect\.facebook\.net/en_US/fbevents",
    ],
    "mixpanel": [
        r"mixpanel\.(init|track|identify)",
        r"cdn\.mxpnl\.com",
    ],
    "segment": [
        r"analytics\.(track|identify|page)\s*\(",
        r"cdn\.segment\.com",
    ],
    "hotjar": [
        r"hotjar\.(com|io)",
        r"_hjSettings",
    ],
    "sentry": [
        r"sentry\.io",
        r"Sentry\.init",
        r"@sentry/",
        r"SENTRY_DSN",
    ],
    "telemetry_general": [
        r"telemetry",
        r"analytics[-_]?key",
        r"tracking[-_]?id",
        r"ANALYTICS_",
        r"TELEMETRY_",
        r"phone[-_]?home",
        r"usage[-_]?reporting",
        r"crash[-_]?report",
    ],
    "third_party_scripts": [
        r"cdn\.jsdelivr\.net",
        r"unpkg\.com",
        r"cdnjs\.cloudflare\.com",
    ],
    "cookies": [
        r"document\.cookie",
        r"setCookie",
        r"getCookie",
        r"cookie[-_]?consent",
    ],
    "fingerprinting": [
        r"fingerprintjs",
        r"canvas\.toDataURL",
        r"navigator\.userAgent",
        r"navigator\.plugins",
        r"screen\.width.*screen\.height",
    ],
    "api_keys_leaked": [
        r"(?:api[_-]?key|apikey|secret[_-]?key)\s*[:=]\s*['\"][a-zA-Z0-9]{16,}['\"]",
        r"sk[-_]live[-_][a-zA-Z0-9]{20,}",
        r"AKIA[A-Z0-9]{16}",
    ],
}

# Files to skip during audit
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2",
    ".ttf", ".eot", ".mp3", ".mp4", ".zip", ".tar", ".gz", ".bz2",
    ".exe", ".dll", ".so", ".dylib", ".pyc", ".pyo", ".class",
}

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".tox", ".mypy_cache",
    "venv", ".venv", "dist", "build", ".next",
}


class PrivacyAuditor:
    """Audit repos for tracking, telemetry, and privacy concerns."""

    def __init__(self, vault: Optional[Vault] = None):
        self.vault = vault

    def audit_file(self, filepath: str) -> list:
        """Audit a single file for privacy concerns.

        Returns a list of finding dicts with category, file, line, match, context.
        """
        ext = os.path.splitext(filepath)[1].lower()
        if ext in SKIP_EXTENSIONS:
            return []

        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except (OSError, PermissionError):
            return []

        findings = {cat: [] for cat in TRACKING_PATTERNS}
        self._check_content(content, filepath, findings)

        # Flatten into a single list
        result = []
        for category, items in findings.items():
            for item in items:
                item["category"] = category
                result.append(item)
        return result

    def audit_directory(self, directory: str) -> dict:
        """Audit a directory (unencrypted) for privacy concerns."""
        findings = {cat: [] for cat in TRACKING_PATTERNS}
        files_scanned = 0
        files_skipped = 0

        for root, dirs, files in os.walk(directory):
            # Skip blacklisted directories
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

            for filename in files:
                ext = os.path.splitext(filename)[1].lower()
                if ext in SKIP_EXTENSIONS:
                    files_skipped += 1
                    continue

                filepath = os.path.join(root, filename)
                rel_path = os.path.relpath(filepath, directory)

                try:
                    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                except (OSError, PermissionError):
                    files_skipped += 1
                    continue

                files_scanned += 1
                self._check_content(content, rel_path, findings)

        return self._build_report(findings, files_scanned, files_skipped)

    def audit_vault_repo(self, repo_name: str) -> dict:
        """Audit an encrypted repo in the vault (decrypts on-the-fly)."""
        if not self.vault or not self.vault.crypto:
            return {"error": "Vault not opened"}

        from vault_git.browser import RepoBrowser
        browser = RepoBrowser(self.vault)

        encrypted_path = self.vault.get_encrypted_repo_path(repo_name)
        hash_file = encrypted_path / ".file_hashes.json"

        if not hash_file.exists():
            return {"error": f"Repo '{repo_name}' not found"}

        import json
        with open(hash_file) as f:
            file_hashes = json.load(f)

        findings = {cat: [] for cat in TRACKING_PATTERNS}
        files_scanned = 0
        files_skipped = 0

        for filepath in file_hashes:
            ext = os.path.splitext(filepath)[1].lower()
            if ext in SKIP_EXTENSIONS:
                files_skipped += 1
                continue

            content = browser.view_file(repo_name, filepath)
            if content is None or content.startswith("["):
                files_skipped += 1
                continue

            files_scanned += 1
            self._check_content(content, filepath, findings)

        return self._build_report(findings, files_scanned, files_skipped)

    def _check_content(self, content: str, filepath: str, findings: dict):
        """Check file content against all tracking patterns."""
        for category, patterns in TRACKING_PATTERNS.items():
            for pattern in patterns:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    # Find line number
                    line_num = content[:match.start()].count("\n") + 1
                    context = content[max(0, match.start()-30):match.end()+30].strip()

                    findings[category].append({
                        "file": filepath,
                        "line": line_num,
                        "match": match.group(),
                        "context": context[:120],
                        "pattern": pattern,
                    })

    def _build_report(self, findings: dict, files_scanned: int,
                      files_skipped: int) -> dict:
        """Build a structured audit report."""
        total_findings = sum(len(v) for v in findings.values())
        non_empty = {k: v for k, v in findings.items() if v}

        # Determine risk level
        risk = "low"
        if total_findings > 20:
            risk = "high"
        elif total_findings > 5:
            risk = "medium"

        # Critical categories
        critical_cats = {"api_keys_leaked", "fingerprinting"}
        for cat in critical_cats:
            if findings.get(cat):
                risk = "critical"
                break

        return {
            "risk_level": risk,
            "files_scanned": files_scanned,
            "files_skipped": files_skipped,
            "total_findings": total_findings,
            "categories": {
                cat: {
                    "count": len(items),
                    "findings": items[:10],  # Limit per category
                }
                for cat, items in non_empty.items()
            },
            "summary": self._generate_summary(non_empty, risk),
        }

    def _generate_summary(self, findings: dict, risk: str) -> list:
        """Generate human-readable summary lines."""
        lines = []
        if "api_keys_leaked" in findings:
            lines.append(f"CRITICAL: Found {len(findings['api_keys_leaked'])} potential API key leaks")
        if "google_analytics" in findings:
            lines.append(f"Google Analytics tracking detected in {len(findings['google_analytics'])} locations")
        if "facebook_pixel" in findings:
            lines.append(f"Facebook Pixel tracking detected")
        if "telemetry_general" in findings:
            lines.append(f"Telemetry/analytics code found in {len(findings['telemetry_general'])} locations")
        if "fingerprinting" in findings:
            lines.append(f"Browser fingerprinting detected in {len(findings['fingerprinting'])} locations")
        if "cookies" in findings:
            lines.append(f"Cookie manipulation found in {len(findings['cookies'])} locations")
        if not lines:
            lines.append("No significant privacy concerns found")
        return lines
