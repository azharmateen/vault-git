"""Click CLI for vault-git."""

import os
import sys
import json

import click
from rich.console import Console
from rich.table import Table
from rich.tree import Tree

from vault_git.vault import Vault
from vault_git.sync_manager import SyncManager
from vault_git.browser import RepoBrowser
from vault_git.audit import PrivacyAuditor

console = Console()

DEFAULT_VAULT = os.path.expanduser("~/.vault-git")


def get_passphrase(confirm: bool = False) -> str:
    """Prompt for vault passphrase."""
    passphrase = click.prompt("Vault passphrase", hide_input=True)
    if confirm:
        confirm_pass = click.prompt("Confirm passphrase", hide_input=True)
        if passphrase != confirm_pass:
            console.print("[red]Passphrases do not match.[/red]")
            sys.exit(1)
    return passphrase


def open_vault(vault_path: str) -> Vault:
    """Open vault with passphrase prompt."""
    passphrase = get_passphrase()
    try:
        return Vault.open(vault_path, passphrase)
    except FileNotFoundError:
        console.print(f"[red]No vault found at {vault_path}. Run 'vault-git init' first.[/red]")
        sys.exit(1)
    except ValueError:
        console.print("[red]Invalid passphrase.[/red]")
        sys.exit(1)


@click.group()
@click.version_option(version="0.1.0")
@click.option("--vault-path", "-v", default=DEFAULT_VAULT, envvar="VAULT_GIT_PATH",
              help="Path to vault directory")
@click.pass_context
def main(ctx, vault_path):
    """vault-git: Mirror GitHub repos locally with end-to-end encryption."""
    ctx.ensure_object(dict)
    ctx.obj["vault_path"] = vault_path


@main.command()
@click.pass_context
def init(ctx):
    """Create a new encrypted vault."""
    vault_path = ctx.obj["vault_path"]

    if os.path.exists(os.path.join(vault_path, "vault.json")):
        console.print(f"[yellow]Vault already exists at {vault_path}[/yellow]")
        if not click.confirm("Reinitialize?"):
            return

    passphrase = get_passphrase(confirm=True)

    vault = Vault.create(vault_path, passphrase)
    info = vault.get_vault_info()

    console.print(f"\n[green]Vault created at {vault_path}[/green]")
    console.print(f"  Remember your passphrase -- there is no recovery mechanism.")


@main.command()
@click.argument("repo_url")
@click.option("--name", "-n", default=None, help="Name for the repo in vault")
@click.pass_context
def clone(ctx, repo_url, name):
    """Clone a repo and encrypt it into the vault."""
    vault = open_vault(ctx.obj["vault_path"])
    sync = SyncManager(vault)

    console.print(f"\n  Cloning {repo_url}...")

    result = sync.clone_and_encrypt(repo_url, name)

    if "error" in result:
        console.print(f"[red]  Error: {result['error']}[/red]")
        sys.exit(1)

    console.print(f"[green]  Cloned and encrypted '{result['name']}'[/green]")
    console.print(f"  Files: {result['files_encrypted']}")
    console.print(f"  Size: {result['total_size_mb']} MB (encrypted)")


@main.command()
@click.option("--repo", "-r", default=None, help="Sync specific repo (default: all)")
@click.pass_context
def sync(ctx, repo):
    """Pull latest changes and update encrypted vault."""
    vault = open_vault(ctx.obj["vault_path"])
    sync_mgr = SyncManager(vault)

    if repo:
        console.print(f"\n  Syncing {repo}...")
        result = sync_mgr.sync_repo(repo)
        if "error" in result:
            console.print(f"[red]  Error: {result['error']}[/red]")
            sys.exit(1)
        console.print(f"[green]  Synced: +{result['added']} updated:{result['updated']} unchanged:{result['unchanged']}[/green]")
    else:
        console.print("\n  Syncing all repos...")
        results = sync_mgr.sync_all()
        for name, result in results.items():
            if "error" in result:
                console.print(f"  [red]{name}: {result['error']}[/red]")
            else:
                console.print(f"  [green]{name}: +{result['added']} updated:{result['updated']}[/green]")


@main.command(name="list")
@click.pass_context
def list_repos(ctx):
    """List all repos in the vault."""
    vault = open_vault(ctx.obj["vault_path"])
    repos = vault.list_repos()

    if not repos:
        console.print("\n  No repos in vault. Use 'vault-git clone <url>' to add one.")
        return

    table = Table(title="Vault Repos")
    table.add_column("Name", style="cyan")
    table.add_column("URL", style="dim")
    table.add_column("Files", justify="right")
    table.add_column("Size (MB)", justify="right")
    table.add_column("Last Sync", style="green")

    import datetime
    for name, info in repos.items():
        last_sync = info.get("last_sync", 0)
        if last_sync:
            sync_str = datetime.datetime.fromtimestamp(last_sync).strftime("%Y-%m-%d %H:%M")
        else:
            sync_str = "never"
        size_mb = round(info.get("total_size", 0) / (1024 * 1024), 2)
        table.add_row(
            name, info.get("remote_url", ""), str(info.get("file_count", 0)),
            str(size_mb), sync_str
        )

    console.print()
    console.print(table)

    info = vault.get_vault_info()
    console.print(f"\n  Total: {info['repo_count']} repos, {info['total_files']} files, {info['total_size_mb']} MB")


@main.command()
@click.argument("repo_name")
@click.option("--path", "-p", default="", help="Directory path within repo")
@click.option("--file", "-f", "filepath", default=None, help="View a specific file")
@click.option("--search", "-s", default=None, help="Search file names")
@click.option("--grep", "-g", default=None, help="Search file contents")
@click.pass_context
def browse(ctx, repo_name, path, filepath, search, grep):
    """Browse an encrypted repo in the terminal."""
    vault = open_vault(ctx.obj["vault_path"])
    browser = RepoBrowser(vault)

    if filepath:
        content = browser.view_file(repo_name, filepath)
        if content is None:
            console.print(f"[red]  File not found: {filepath}[/red]")
            sys.exit(1)
        console.print(content)
        return

    if search:
        matches = browser.search_files(repo_name, search)
        console.print(f"\n  Found {len(matches)} files matching '{search}':\n")
        for m in matches:
            console.print(f"    {m}")
        return

    if grep:
        results = browser.search_content(repo_name, grep)
        console.print(f"\n  Found {len(results)} files containing '{grep}':\n")
        for r in results:
            console.print(f"  [cyan]{r['path']}[/cyan]")
            for m in r["matches"]:
                console.print(f"    L{m['line']}: {m['text']}")
        return

    # Default: list files
    items = browser.list_files(repo_name, path)
    if not items:
        console.print(f"[yellow]  No files found in {repo_name}/{path}[/yellow]")
        return

    console.print(f"\n  {repo_name}/{path}\n")
    for item in items:
        if item["type"] == "dir":
            console.print(f"    [cyan]{item['name']}/[/cyan]")
        else:
            size = item.get("size", 0)
            size_str = f"{size:,} B" if size < 1024 else f"{size/1024:.1f} KB"
            console.print(f"    {item['name']}  [dim]({size_str})[/dim]")


@main.command()
@click.argument("repo_name")
@click.argument("export_path")
@click.pass_context
def export(ctx, repo_name, export_path):
    """Decrypt and export a repo to a directory."""
    vault = open_vault(ctx.obj["vault_path"])
    sync_mgr = SyncManager(vault)

    console.print(f"\n  Exporting {repo_name} to {export_path}...")
    result = sync_mgr.export_repo(repo_name, export_path)

    if "error" in result:
        console.print(f"[red]  Error: {result['error']}[/red]")
        sys.exit(1)

    console.print(f"[green]  Exported {result['files_decrypted']} files to {export_path}[/green]")
    if result.get("errors"):
        console.print(f"[yellow]  {result['errors']} files had errors[/yellow]")


@main.command()
@click.argument("repo_name")
@click.pass_context
def audit(ctx, repo_name):
    """Run a privacy audit on an encrypted repo."""
    vault = open_vault(ctx.obj["vault_path"])
    auditor = PrivacyAuditor(vault)

    console.print(f"\n  Auditing {repo_name} for privacy concerns...\n")
    report = auditor.audit_vault_repo(repo_name)

    if "error" in report:
        console.print(f"[red]  Error: {report['error']}[/red]")
        sys.exit(1)

    # Risk level coloring
    risk_colors = {"low": "green", "medium": "yellow", "high": "red", "critical": "bold red"}
    risk_color = risk_colors.get(report["risk_level"], "white")
    console.print(f"  Risk Level: [{risk_color}]{report['risk_level'].upper()}[/{risk_color}]")
    console.print(f"  Files scanned: {report['files_scanned']}")
    console.print(f"  Total findings: {report['total_findings']}")

    if report.get("summary"):
        console.print("\n  Summary:")
        for line in report["summary"]:
            console.print(f"    - {line}")

    if report.get("categories"):
        console.print("\n  Findings by category:")
        for cat, info in report["categories"].items():
            console.print(f"\n  [yellow]{cat}[/yellow] ({info['count']} findings):")
            for finding in info["findings"][:5]:
                console.print(f"    {finding['file']}:L{finding['line']}  {finding['match']}")


if __name__ == "__main__":
    main()
