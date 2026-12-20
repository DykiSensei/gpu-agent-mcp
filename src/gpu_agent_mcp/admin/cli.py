"""Local owner administration CLI (`gpu-agent`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import typer

from gpu_agent_mcp.budget.service import BudgetService
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.security.authz import IdentityService
from gpu_agent_mcp.security.oauth import OAuthService
from gpu_agent_mcp.security.passkey import OwnerApprovalService
from gpu_agent_mcp.storage.db import Database

app = typer.Typer(name="gpu-agent", help="Local owner administration CLI for GPU Agent MCP")
bot_app = typer.Typer(help="Manage bot principals")
key_app = typer.Typer(help="Manage long-lived API keys")
ws_app = typer.Typer(help="Manage workspaces and project grants")
kernel_app = typer.Typer(help="Manage time-limited kernel grants")
passkey_app = typer.Typer(help="Owner local Passkey bootstrap and recovery")
oauth_app = typer.Typer(help="Manage OAuth 2.1 clients and bindings")

app.add_typer(bot_app, name="bot")
app.add_typer(key_app, name="key")
app.add_typer(ws_app, name="workspace")
app.add_typer(kernel_app, name="kernel")
app.add_typer(passkey_app, name="passkey")
app.add_typer(oauth_app, name="oauth")


def _load_service(policy: Optional[Path] = None) -> tuple[AppConfig, Database, IdentityService]:
    if os.name != "nt":
        os.umask(0o007)
    cfg = AppConfig.load(policy or os.environ.get("GPU_AGENT_POLICY_TOML"))
    db = Database(cfg.paths.db_path)
    db.migrate()
    return cfg, db, IdentityService(db, hmac_secret=cfg.security.key_hmac_secret)


@app.command("init-db")
def init_db(policy: Optional[Path] = typer.Option(None, "--policy")) -> None:
    """Initialize or migrate the SQLite WAL database."""
    _, db, _ = _load_service(policy)
    typer.echo(json.dumps({"db_path": str(db.db_path), "schema_version": db.schema_version()}))


@bot_app.command("create")
def bot_create(
    name: str = typer.Option(..., "--name"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    res = svc.create_principal(name=name)
    typer.echo(json.dumps(res, ensure_ascii=False))


@bot_app.command("list")
def bot_list(policy: Optional[Path] = typer.Option(None, "--policy")) -> None:
    _, _, svc = _load_service(policy)
    typer.echo(json.dumps(svc.list_principals(), ensure_ascii=False))


@bot_app.command("disable")
def bot_disable(
    principal_id: str = typer.Option(..., "--id"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    svc.disable_principal(principal_id)
    typer.echo(json.dumps({"disabled": principal_id}))


@key_app.command("create")
def key_create(
    name: str = typer.Option(..., "--name", help="Bot principal name (auto-created if absent)"),
    label: str = typer.Option("default", "--label"),
    no_expiry: bool = typer.Option(True, "--no-expiry/--expiring"),
    expires_days: Optional[int] = typer.Option(None, "--expires-days"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    p = svc.get_principal_by_name(name)
    if p is None:
        created = svc.create_principal(name=name)
        pid = created["principal_id"]
    else:
        pid = p["principal_id"]
    exp = None if (no_expiry and expires_days is None) else (expires_days or 90)
    res = svc.create_api_key(principal_id=pid, label=label, expires_in_days=exp)
    typer.echo(json.dumps(res, ensure_ascii=False))


@key_app.command("list")
def key_list(policy: Optional[Path] = typer.Option(None, "--policy")) -> None:
    _, _, svc = _load_service(policy)
    typer.echo(json.dumps(svc.list_api_keys(), ensure_ascii=False))


@key_app.command("rotate")
def key_rotate(
    name: str = typer.Argument(..., help="Bot principal name"),
    label: str = typer.Option("rotated", "--label"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    p = svc.get_principal_by_name(name)
    if p is None:
        raise typer.BadParameter(f"Principal not found: {name}")
    res = svc.create_api_key(principal_id=p["principal_id"], label=label)
    typer.echo(json.dumps(res, ensure_ascii=False))


@key_app.command("revoke")
def key_revoke(
    key_id: str = typer.Option(..., "--id"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    svc.revoke_api_key(key_id)
    typer.echo(json.dumps({"revoked": key_id}))


@ws_app.command("create-project")
def ws_create_project(
    slug: str = typer.Option(..., "--slug"),
    owner: str = typer.Option(..., "--owner", help="Owner principal name"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    p = svc.get_principal_by_name(owner)
    if p is None:
        raise typer.BadParameter(f"Principal not found: {owner}")
    res = svc.create_project_workspace(project_slug=slug, owner_principal_id=p["principal_id"])
    typer.echo(json.dumps(res, ensure_ascii=False))


@ws_app.command("grant")
def ws_grant(
    workspace_id: str = typer.Option(..., "--workspace"),
    bot: str = typer.Option(..., "--bot"),
    role: str = typer.Option("reader", "--role"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    p = svc.get_principal_by_name(bot)
    if p is None:
        raise typer.BadParameter(f"Principal not found: {bot}")
    res = svc.grant_workspace_role(
        workspace_id=workspace_id, principal_id=p["principal_id"], role=role
    )
    typer.echo(json.dumps(res, ensure_ascii=False))


@ws_app.command("revoke")
def ws_revoke(
    workspace_id: str = typer.Option(..., "--workspace"),
    bot: str = typer.Option(..., "--bot"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    p = svc.get_principal_by_name(bot)
    if p is None:
        raise typer.BadParameter(f"Principal not found: {bot}")
    cnt = svc.revoke_workspace_grants(workspace_id=workspace_id, principal_id=p["principal_id"])
    typer.echo(json.dumps({"revoked_grants": cnt}))


@kernel_app.command("grant")
def kernel_grant(
    session_id: str = typer.Option(..., "--session"),
    bot: str = typer.Option(..., "--bot"),
    ttl_s: int = typer.Option(900, "--ttl-s"),
    allow_stop: bool = typer.Option(False, "--allow-stop"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    p = svc.get_principal_by_name(bot)
    if p is None:
        raise typer.BadParameter(f"Principal not found: {bot}")
    res = svc.grant_kernel_control(
        session_id=session_id, principal_id=p["principal_id"], ttl_s=ttl_s, allow_stop=allow_stop
    )
    typer.echo(json.dumps(res, ensure_ascii=False))


@kernel_app.command("revoke")
def kernel_revoke(
    session_id: str = typer.Option(..., "--session"),
    bot: str = typer.Option(..., "--bot"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    _, _, svc = _load_service(policy)
    p = svc.get_principal_by_name(bot)
    if p is None:
        raise typer.BadParameter(f"Principal not found: {bot}")
    cnt = svc.revoke_kernel_grants(session_id=session_id, principal_id=p["principal_id"])
    typer.echo(json.dumps({"revoked_grants": cnt}))


@passkey_app.command("bootstrap")
def passkey_bootstrap(policy: Optional[Path] = typer.Option(None, "--policy")) -> None:
    """Issue a one-time local bootstrap token to register the owner's first Passkey."""
    cfg, db, _ = _load_service(policy)
    bs = BudgetService(config=cfg, db=db)
    ap = OwnerApprovalService(config=cfg, db=db, budget_service=bs)
    tok = ap.issue_passkey_bootstrap()
    typer.echo(json.dumps({"bootstrap_token": tok, "expires_in_s": 600}))


@passkey_app.command("recover")
def passkey_recover(policy: Optional[Path] = typer.Option(None, "--policy")) -> None:
    """Revoke all old owner Passkeys, web sessions, and pending approvals; issue fresh bootstrap."""
    cfg, db, _ = _load_service(policy)
    bs = BudgetService(config=cfg, db=db)
    ap = OwnerApprovalService(config=cfg, db=db, budget_service=bs)
    res = ap.local_recover_all_passkeys()
    typer.echo(json.dumps(res, ensure_ascii=False))


@oauth_app.command("register-client")
def oauth_register_client(
    name: str = typer.Option(..., "--name"),
    redirect_uri: str = typer.Option(..., "--redirect-uri"),
    bot: Optional[str] = typer.Option(None, "--bot", help="Optional pre-bound bot principal name"),
    auth_method: str = typer.Option("none", "--auth-method"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    """Register an OAuth 2.1 client for MCP connectors."""
    cfg, db, svc = _load_service(policy)
    bound_pid: str | None = None
    if bot:
        p = svc.get_principal_by_name(bot)
        if p is None:
            raise typer.BadParameter(f"Principal not found: {bot}")
        bound_pid = p["principal_id"]
    oa = OAuthService(config=cfg, db=db)
    res = oa.register_client(
        client_name=name,
        redirect_uris=[redirect_uri],
        token_endpoint_auth_method=auth_method,
        bound_principal_id=bound_pid,
    )
    typer.echo(json.dumps(res, ensure_ascii=False))


@oauth_app.command("revoke-client")
def oauth_revoke_client(
    client_id: str = typer.Option(..., "--id"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    """Revoke an OAuth 2.1 client and all of its active token families."""
    cfg, db, _ = _load_service(policy)
    oa = OAuthService(config=cfg, db=db)
    oa.revoke_client(client_id)
    typer.echo(json.dumps({"revoked_client": client_id}))


@app.command("backup")
def backup_db(
    out: Path = typer.Option(..., "--out", help="Destination path for consistent SQLite online backup"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    """Create a consistent SQLite WAL snapshot using the native online backup API."""
    _, db, _ = _load_service(policy)
    dst = db.backup_to(out)
    typer.echo(json.dumps({"backup_path": str(dst), "size_bytes": dst.stat().st_size}))


@app.command("reconcile")
def reconcile(
    dry_run: bool = typer.Option(True, "--dry-run/--apply"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
) -> None:
    """Inspect active local sessions against provider state (P1 read-only stub)."""
    _, db, _ = _load_service(policy)
    with db.read_conn() as conn:
        active = conn.execute(
            "SELECT session_id, colab_name, endpoint_id, state, cleanup_state FROM sessions WHERE released_at IS NULL"
        ).fetchall()
    typer.echo(
        json.dumps(
            {"dry_run": dry_run, "local_unreleased_sessions": [dict(r) for r in active]},
            ensure_ascii=False,
        )
    )
