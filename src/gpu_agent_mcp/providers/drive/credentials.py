"""Independent VPS Drive OAuth credential service with serialized refresh and one-time bootstrap exchange."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Awaitable, Callable

from gpu_agent_mcp.clock import Clock, SystemClock, format_rfc3339, parse_rfc3339
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.storage.db import Database


@dataclass
class DriveTokenState:
    access_token: str
    expires_at: datetime
    refresh_count: int = 0


def _parse_go_rfc3339(ts: str) -> datetime:
    s = ts.replace("Z", "+00:00")
    if "." in s:
        head, rest = s.split(".", 1)
        if "+" in rest:
            frac, tz = rest.split("+", 1)
            s = f"{head}.{frac[:6]}+{tz}"
        elif "-" in rest:
            frac, tz = rest.split("-", 1)
            s = f"{head}.{frac[:6]}-{tz}"
    return parse_rfc3339(s)


class DriveCredentialService:
    """Manages VPS-only Drive refresh tokens and issues short-lived access tokens to bound VMs."""

    def __init__(
        self,
        *,
        db: Database,
        clock: Clock | None = None,
        refresh_margin_s: int = 300,
        token_file: Path | None = None,
        gwscli_bin: str = "gwscli",
        gws_home: Path | None = None,
        refresher: Callable[[], Awaitable[DriveTokenState]] | None = None,
        audit: AuditLogger | None = None,
    ) -> None:
        self.db = db
        self.clock: Clock = clock or SystemClock()
        self.refresh_margin_s = refresh_margin_s
        self.token_file = token_file
        self.gwscli_bin = gwscli_bin
        self.gws_home = gws_home
        self._refresher = refresher
        self.audit = audit or AuditLogger(db)
        self._lock = asyncio.Lock()
        self._state: DriveTokenState | None = None
        self.reauth_required: bool = False

    def _load_from_token_file(self) -> DriveTokenState:
        if not self.token_file or not self.token_file.is_file():
            raise AppError(
                ErrorCode.GOOGLE_AUTH_REQUIRED,
                "Drive OAuth token file not found on VPS",
                http_status=503,
            )
        doc = json.loads(self.token_file.read_text(encoding="utf-8"))
        tok = doc.get("token") or {}
        access = tok.get("access_token")
        expiry_raw = tok.get("expiry")
        if not access or not expiry_raw:
            raise AppError(
                ErrorCode.GOOGLE_AUTH_REQUIRED,
                "Drive OAuth token file is incomplete",
                http_status=503,
            )
        return DriveTokenState(
            access_token=str(access),
            expires_at=_parse_go_rfc3339(str(expiry_raw)),
            refresh_count=self._state.refresh_count if self._state else 0,
        )

    async def _do_subprocess_refresh(self) -> DriveTokenState:
        env = {
            "HOME": str(self.gws_home or (self.token_file.parent.parent.parent if self.token_file else Path("/root"))),
            "PATH": "/root/.local/bin:/usr/local/bin:/usr/bin:/bin",
        }
        proc = await asyncio.create_subprocess_exec(
            self.gwscli_bin,
            "auth",
            "refresh",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=30.0)
        combined = (out_b + err_b).decode("utf-8", errors="replace").lower()
        if proc.returncode != 0:
            if "invalid_grant" in combined or "revoked" in combined:
                self.reauth_required = True
            raise AppError(
                ErrorCode.GOOGLE_AUTH_REQUIRED,
                "Drive OAuth refresh failed; owner re-authorization required",
                http_status=503,
            )
        new_state = self._load_from_token_file()
        new_state.refresh_count = (self._state.refresh_count if self._state else 0) + 1
        return new_state

    async def get_valid_access_token(self, *, force_refresh: bool = False) -> tuple[str, int]:
        """Return (short_lived_access_token, remaining_seconds), refreshing serially when needed."""
        async with self._lock:
            if self.reauth_required:
                raise AppError(
                    ErrorCode.GOOGLE_AUTH_REQUIRED,
                    "Drive OAuth requires owner re-authorization",
                    http_status=503,
                )
            now = self.clock.now()
            if self._state is None and self.token_file is not None and self.token_file.is_file():
                self._state = self._load_from_token_file()

            needs_refresh = (
                force_refresh
                or self._state is None
                or (self._state.expires_at - now).total_seconds() <= self.refresh_margin_s
            )
            if needs_refresh:
                try:
                    if self._refresher is not None:
                        next_state = await self._refresher()
                        next_state.refresh_count = (self._state.refresh_count if self._state else 0) + 1
                        self._state = next_state
                    else:
                        self._state = await self._do_subprocess_refresh()
                except AppError:
                    self.reauth_required = True
                    raise
                except Exception as exc:
                    self.reauth_required = True
                    raise AppError(
                        ErrorCode.GOOGLE_AUTH_REQUIRED,
                        "Drive OAuth refresh failed",
                        http_status=503,
                    ) from exc

            assert self._state is not None
            remaining = max(0, int((self._state.expires_at - now).total_seconds()))
            if remaining <= 0:
                raise AppError(
                    ErrorCode.GOOGLE_AUTH_REQUIRED,
                    "Refreshed Drive token is already expired",
                    http_status=503,
                )
            return self._state.access_token, remaining

    @property
    def refresh_count(self) -> int:
        return self._state.refresh_count if self._state else 0

    def issue_bootstrap(
        self,
        *,
        job_id: str,
        endpoint_id: str,
        attempt_no: int,
        principal_id: str,
        ttl_s: int = 120,
    ) -> str:
        raw = secrets.token_urlsafe(32)
        b_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        now = self.clock.now()
        expires_iso = format_rfc3339(now + timedelta(seconds=ttl_s))
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO drive_bootstraps(
                    bootstrap_hash, job_id, endpoint_id, attempt_no,
                    principal_id, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (b_hash, job_id, endpoint_id, attempt_no, principal_id, expires_iso, format_rfc3339(now)),
            )
        return raw

    def revoke_job_bootstraps(self, job_id: str) -> None:
        now_iso = self.clock.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE drive_bootstraps SET revoked_at = COALESCE(revoked_at, ?) WHERE job_id = ?",
                (now_iso, job_id),
            )

    async def exchange_bootstrap(
        self,
        *,
        raw_bootstrap: str,
        job_id: str,
        endpoint_id: str,
        attempt_no: int,
        trace_id: str = "drive-broker",
    ) -> dict[str, Any]:
        if not raw_bootstrap:
            raise AppError(ErrorCode.AUTH_REQUIRED, "Missing bootstrap credential", http_status=401)
        b_hash = hashlib.sha256(raw_bootstrap.encode("utf-8")).hexdigest()
        now = self.clock.now()
        now_iso = format_rfc3339(now)

        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM drive_bootstraps WHERE bootstrap_hash = ?", (b_hash,)
            ).fetchone()
            if row is None:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid bootstrap credential", http_status=401)
            if row["used_at"] is not None:
                raise AppError(ErrorCode.FORBIDDEN, "Bootstrap credential already consumed", http_status=403)
            if row["revoked_at"] is not None:
                raise AppError(ErrorCode.FORBIDDEN, "Bootstrap credential revoked", http_status=403)
            if parse_rfc3339(row["expires_at"]) <= now:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Bootstrap credential expired", http_status=401)
            if (
                row["job_id"] != job_id
                or row["endpoint_id"] != endpoint_id
                or int(row["attempt_no"]) != int(attempt_no)
            ):
                raise AppError(ErrorCode.FORBIDDEN, "Bootstrap binding mismatch", http_status=403)

            # Check job is still active
            job = conn.execute("SELECT state FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if job is None or job["state"] in ("CANCELLED", "FAILED", "SUCCEEDED", "REJECTED", "EXPIRED"):
                raise AppError(ErrorCode.FORBIDDEN, "Job is not eligible for Drive token exchange", http_status=403)

            conn.execute(
                "UPDATE drive_bootstraps SET used_at = ? WHERE bootstrap_hash = ?",
                (now_iso, b_hash),
            )
            self.audit.record(
                trace_id=trace_id,
                principal_id=row["principal_id"],
                action="drive.token_exchange",
                resource_type="job",
                resource_id=job_id,
                outcome="ok",
                detail={"endpoint_id": endpoint_id, "attempt_no": attempt_no},
                conn=conn,
            )

        access_token, remaining_s = await self.get_valid_access_token()
        return {
            "access_token": access_token,
            "expires_in": remaining_s,
            "token_type": "Bearer",
        }
