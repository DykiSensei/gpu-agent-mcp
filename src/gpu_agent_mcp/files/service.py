"""Local file storage, path safety, atomic publish, quotas, active-reader guards, and download tickets."""

from __future__ import annotations

import hashlib
import hmac
import os
import posixpath
import secrets
import shutil
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from threading import Lock
from typing import Any, AsyncIterator, Iterator

from gpu_agent_mcp.clock import format_rfc3339, parse_rfc3339
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.security.authz import AuthContext, Authorizer
from gpu_agent_mcp.storage.db import Database

ACTIVE_JOB_STATES = frozenset(
    {"AWAITING_APPROVAL", "QUEUED", "PREFLIGHT", "PROVISIONING", "PREPARING", "RUNNING", "COLLECTING", "CLEANING"}
)


def normalize_relative_path(raw: str) -> str:
    """Validate and normalize a logical relative path; reject traversal, absolute, drive, and control chars."""
    if not raw or not isinstance(raw, str):
        raise AppError(ErrorCode.INVALID_INPUT, "Path must be a non-empty string", http_status=400)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise AppError(ErrorCode.INVALID_INPUT, "Path contains control characters", http_status=400)
    if "\\" in raw or raw.startswith("/") or raw.startswith("~"):
        raise AppError(ErrorCode.INVALID_INPUT, "Absolute or backslash paths are forbidden", http_status=400)
    if ":" in raw.split("/", 1)[0]:
        raise AppError(ErrorCode.INVALID_INPUT, "Drive-letter paths are forbidden", http_status=400)

    segments = raw.split("/")
    for seg in segments:
        if seg in ("", ".", ".."):
            raise AppError(ErrorCode.INVALID_INPUT, f"Illegal path segment in '{raw}'", http_status=400)
    normalized = posixpath.normpath(raw)
    if normalized in ("", ".", "..") or normalized.startswith("../") or normalized.startswith("/"):
        raise AppError(ErrorCode.INVALID_INPUT, f"Path traversal rejected: '{raw}'", http_status=400)
    if len(normalized) > 256:
        raise AppError(ErrorCode.INVALID_INPUT, "Path exceeds 256 characters", http_status=400)
    return normalized


class FileService:
    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        authorizer: Authorizer,
        audit: AuditLogger | None = None,
        service_soft_cap_bytes: int = 6 * 1024 * 1024 * 1024,
        host_free_floor_bytes: int = 5 * 1024 * 1024 * 1024,
        ticket_ttl_s: int = 900,
    ) -> None:
        self.config = config
        self.db = db
        self.authorizer = authorizer
        self.audit = audit or AuditLogger(db)
        self.service_soft_cap_bytes = service_soft_cap_bytes
        self.host_free_floor_bytes = host_free_floor_bytes
        self.ticket_ttl_s = ticket_ttl_s
        self._reader_lock = Lock()
        self._active_readers: dict[str, int] = {}

        for sub in ("staging", "inputs", "artifacts"):
            (self.config.paths.files_dir / sub).mkdir(parents=True, exist_ok=True)

    @contextmanager
    def reader_guard(self, file_id: str) -> Iterator[None]:
        with self._reader_lock:
            self._active_readers[file_id] = self._active_readers.get(file_id, 0) + 1
        try:
            yield
        finally:
            with self._reader_lock:
                cur = self._active_readers.get(file_id, 1) - 1
                if cur <= 0:
                    self._active_readers.pop(file_id, None)
                else:
                    self._active_readers[file_id] = cur

    def has_active_readers(self, file_id: str) -> bool:
        with self._reader_lock:
            return self._active_readers.get(file_id, 0) > 0

    def _check_disk_capacity(self, incoming_bytes: int) -> None:
        usage = shutil.disk_usage(self.config.paths.files_dir)
        if usage.free - incoming_bytes < self.host_free_floor_bytes:
            raise AppError(
                ErrorCode.STORAGE_FULL,
                "Host disk free space below safety floor",
                http_status=507,
            )
        with self.db.read_conn() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM files WHERE deleted_at IS NULL AND storage_backend = 'local'"
            ).fetchone()
            used = int(row[0]) if row else 0
        if used + incoming_bytes > self.service_soft_cap_bytes:
            raise AppError(
                ErrorCode.STORAGE_FULL,
                "Service storage soft quota exceeded",
                http_status=507,
            )

    def _safe_resolve(self, relpath: str) -> Path:
        root = self.config.paths.files_dir.resolve()
        candidate = (root / relpath).resolve()
        if root not in candidate.parents:
            raise AppError(ErrorCode.FORBIDDEN, "Path escapes storage root", http_status=403)
        if candidate.is_symlink():
            raise AppError(ErrorCode.FORBIDDEN, "Symlinks are forbidden in storage", http_status=403)
        return candidate

    def cleanup_stale_staging(self) -> int:
        staging = self.config.paths.files_dir / "staging"
        removed = 0
        for p in staging.glob("*.part"):
            try:
                p.unlink()
                removed += 1
            except OSError:
                pass
        return removed

    def write_text_file(
        self,
        auth: AuthContext,
        *,
        workspace_id: str,
        path: str,
        text: str,
        request_id: str,
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "file:write")
        self.authorizer.check_workspace_access(auth, workspace_id, need_write=True)
        norm_path = normalize_relative_path(path)
        raw = text.encode("utf-8")
        if len(raw) > self.config.limits.max_text_bytes:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"Text exceeds {self.config.limits.max_text_bytes} bytes; use HTTP POST /api/v1/files",
                http_status=400,
            )
        sha = hashlib.sha256(raw).hexdigest()

        def creator(conn) -> tuple[str, dict[str, Any]]:
            self._check_disk_capacity(len(raw))
            file_id = f"file_{secrets.token_hex(8)}"
            part_path = self.config.paths.files_dir / "staging" / f"{file_id}.part"
            relpath = f"inputs/{file_id}.bin"
            final_path = self._safe_resolve(relpath)
            try:
                with open(part_path, "wb") as fp:
                    fp.write(raw)
                    fp.flush()
                    os.fsync(fp.fileno())
                os.replace(part_path, final_path)
            except BaseException:
                part_path.unlink(missing_ok=True)
                raise

            now_iso = self.db.clock.now_iso()
            expires_iso = format_rfc3339(self.db.clock.now() + timedelta(days=7))
            conn.execute(
                """
                INSERT INTO files(
                    file_id, workspace_id, owner_principal_id, storage_backend,
                    logical_path, size_bytes, sha256, disk_relpath, published, expires_at, created_at
                ) VALUES (?, ?, ?, 'local', ?, ?, ?, ?, 1, ?, ?)
                """,
                (file_id, workspace_id, auth.principal_id, norm_path, len(raw), sha, relpath, expires_iso, now_iso),
            )
            self.audit.record(
                trace_id=auth.trace_id,
                principal_id=auth.principal_id,
                key_id=auth.key_id,
                action="file.write",
                resource_type="file",
                resource_id=file_id,
                outcome="ok",
                detail={"workspace_id": workspace_id, "path": norm_path, "size": len(raw)},
                conn=conn,
            )
            return file_id, {
                "file_id": file_id,
                "workspace_id": workspace_id,
                "path": norm_path,
                "size": len(raw),
                "sha256": sha,
            }

        resp, _ = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="write_file",
            request_id=request_id,
            params={"workspace_id": workspace_id, "path": norm_path, "sha256": sha, "size": len(raw)},
            creator=creator,
        )
        return resp

    async def upload_stream(
        self,
        auth: AuthContext,
        *,
        workspace_id: str,
        path: str,
        chunks: AsyncIterator[bytes],
        idempotency_key: str,
    ) -> dict[str, Any]:
        """Stream bytes to staging .part, compute SHA-256, enforce limits, and atomically publish."""
        self.authorizer.require_scope(auth, "file:write")
        self.authorizer.check_workspace_access(auth, workspace_id, need_write=True)
        norm_path = normalize_relative_path(path)
        if not idempotency_key:
            raise AppError(ErrorCode.INVALID_INPUT, "Idempotency-Key header is required", http_status=400)

        max_bytes = self.config.limits.max_local_file_bytes
        file_id = f"file_{secrets.token_hex(8)}"
        part_path = self.config.paths.files_dir / "staging" / f"{file_id}.part"
        hasher = hashlib.sha256()
        total = 0

        try:
            with open(part_path, "wb") as fp:
                async for chunk in chunks:
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise AppError(
                            ErrorCode.INVALID_INPUT,
                            f"File exceeds local single-file limit ({max_bytes} bytes)",
                            http_status=413,
                        )
                    hasher.update(chunk)
                    fp.write(chunk)
                fp.flush()
                os.fsync(fp.fileno())

            self._check_disk_capacity(total)
            sha = hasher.hexdigest()

            def creator(conn) -> tuple[str, dict[str, Any]]:
                relpath = f"inputs/{file_id}.bin"
                final_path = self._safe_resolve(relpath)
                os.replace(part_path, final_path)
                now_iso = self.db.clock.now_iso()
                expires_iso = format_rfc3339(self.db.clock.now() + timedelta(days=7))
                conn.execute(
                    """
                    INSERT INTO files(
                        file_id, workspace_id, owner_principal_id, storage_backend,
                        logical_path, size_bytes, sha256, disk_relpath, published, expires_at, created_at
                    ) VALUES (?, ?, ?, 'local', ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (file_id, workspace_id, auth.principal_id, norm_path, total, sha, relpath, expires_iso, now_iso),
                )
                self.audit.record(
                    trace_id=auth.trace_id,
                    principal_id=auth.principal_id,
                    key_id=auth.key_id,
                    action="file.upload",
                    resource_type="file",
                    resource_id=file_id,
                    outcome="ok",
                    detail={"workspace_id": workspace_id, "path": norm_path, "size": total},
                    conn=conn,
                )
                return file_id, {
                    "file_id": file_id,
                    "workspace_id": workspace_id,
                    "path": norm_path,
                    "size": total,
                    "sha256": sha,
                    "expires_at": expires_iso,
                }

            resp, replayed = self.db.idempotent_execute(
                principal_id=auth.principal_id,
                tool="http_upload_file",
                request_id=idempotency_key,
                params={"workspace_id": workspace_id, "path": norm_path, "sha256": sha, "size": total},
                creator=creator,
            )
            if replayed:
                part_path.unlink(missing_ok=True)
            return resp
        except BaseException:
            part_path.unlink(missing_ok=True)
            raise

    def publish_local_artifact(
        self,
        *,
        workspace_id: str,
        owner_principal_id: str,
        job_id: str,
        logical_path: str,
        staged_part_path: Path,
        expected_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Verify staged .part file against expected SHA-256 and atomically publish as job artifact."""
        norm_path = normalize_relative_path(logical_path)
        if staged_part_path.is_symlink() or not staged_part_path.is_file():
            raise AppError(ErrorCode.OUTPUT_MISSING, f"Staged artifact missing: {norm_path}", http_status=404)
        hasher = hashlib.sha256()
        total = 0
        with open(staged_part_path, "rb") as fp:
            while buf := fp.read(65536):
                total += len(buf)
                hasher.update(buf)
        sha = hasher.hexdigest()
        if expected_sha256 is not None and sha != expected_sha256:
            raise AppError(
                ErrorCode.TRANSFER_FAILED,
                f"Artifact SHA-256 mismatch for {norm_path}",
                http_status=500,
            )

        file_id = f"file_{secrets.token_hex(8)}"
        relpath = f"artifacts/{file_id}.bin"
        final_path = self._safe_resolve(relpath)
        os.replace(staged_part_path, final_path)
        if os.name != "nt":
            try:
                os.chmod(final_path, 0o660)
            except OSError:
                pass

        now_iso = self.db.clock.now_iso()
        expires_iso = format_rfc3339(self.db.clock.now() + timedelta(days=7))
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO files(
                    file_id, workspace_id, owner_principal_id, storage_backend,
                    logical_path, size_bytes, sha256, disk_relpath, published, expires_at, created_at
                ) VALUES (?, ?, ?, 'local', ?, ?, ?, ?, 1, ?, ?)
                """,
                (file_id, workspace_id, owner_principal_id, norm_path, total, sha, relpath, expires_iso, now_iso),
            )
            conn.execute(
                """
                INSERT INTO job_files(job_id, file_id, role, logical_path, verified, created_at)
                VALUES (?, ?, 'artifact', ?, 1, ?)
                """,
                (job_id, file_id, norm_path, now_iso),
            )
        return {"file_id": file_id, "path": norm_path, "size": total, "sha256": sha}

    def publish_drive_artifact(
        self,
        *,
        workspace_id: str,
        owner_principal_id: str,
        job_id: str,
        logical_path: str,
        drive_file_id: str,
        drive_revision_id: str | None,
        size_bytes: int,
        sha256: str,
    ) -> dict[str, Any]:
        """Atomically publish a VPS-verified Google Drive artifact (zero large bytes through VPS)."""
        norm_path = normalize_relative_path(logical_path)
        file_id = f"file_{secrets.token_hex(8)}"
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO files(
                    file_id, workspace_id, owner_principal_id, storage_backend,
                    logical_path, size_bytes, sha256, drive_file_id, drive_revision_id,
                    disk_relpath, published, expires_at, created_at
                ) VALUES (?, ?, ?, 'google_drive', ?, ?, ?, ?, ?, NULL, 1, NULL, ?)
                """,
                (
                    file_id,
                    workspace_id,
                    owner_principal_id,
                    norm_path,
                    size_bytes,
                    sha256,
                    drive_file_id,
                    drive_revision_id,
                    now_iso,
                ),
            )
            conn.execute(
                """
                INSERT INTO job_files(job_id, file_id, role, logical_path, verified, created_at)
                VALUES (?, ?, 'artifact', ?, 1, ?)
                """,
                (job_id, file_id, norm_path, now_iso),
            )
        return {
            "file_id": file_id,
            "path": norm_path,
            "size": size_bytes,
            "sha256": sha256,
            "storage_backend": "google_drive",
            "drive_file_id": drive_file_id,
            "drive_revision_id": drive_revision_id,
        }

    def get_file_metadata(self, auth: AuthContext, file_id: str) -> dict[str, Any]:
        f = self.authorizer.check_file_access(auth, file_id)
        return {
            "file_id": f["file_id"],
            "workspace_id": f["workspace_id"],
            "path": f["logical_path"],
            "size": f["size_bytes"],
            "sha256": f["sha256"],
            "storage_backend": f["storage_backend"],
            "expires_at": f["expires_at"],
            "created_at": f["created_at"],
        }

    def resolve_local_file_path(self, file_record: dict[str, Any]) -> Path:
        if not file_record.get("disk_relpath"):
            raise AppError(ErrorCode.NOT_FOUND, "No local disk content for file", http_status=404)
        p = self._safe_resolve(file_record["disk_relpath"])
        if not p.is_file():
            raise AppError(ErrorCode.NOT_FOUND, "File content missing from disk", http_status=404)
        return p

    def delete_file(self, auth: AuthContext, *, file_id: str, idempotency_key: str) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "file:delete")
        f = self.authorizer.check_file_access(auth, file_id)
        self.authorizer.check_workspace_access(auth, f["workspace_id"], need_write=True)
        if not idempotency_key:
            raise AppError(ErrorCode.INVALID_INPUT, "Idempotency-Key header is required", http_status=400)

        def creator(conn) -> tuple[str, dict[str, Any]]:
            if self.has_active_readers(file_id):
                raise AppError(
                    ErrorCode.CONFLICT,
                    "File is currently being downloaded and cannot be deleted",
                    http_status=409,
                )
            placeholders = ",".join("?" for _ in ACTIVE_JOB_STATES)
            ref = conn.execute(
                f"""
                SELECT 1 FROM job_files jf
                JOIN jobs j ON j.job_id = jf.job_id
                WHERE jf.file_id = ? AND j.state IN ({placeholders})
                LIMIT 1
                """,
                [file_id, *ACTIVE_JOB_STATES],
            ).fetchone()
            if ref is not None:
                raise AppError(
                    ErrorCode.CONFLICT,
                    "File is referenced by an active job",
                    http_status=409,
                )
            now_iso = self.db.clock.now_iso()
            conn.execute("UPDATE files SET deleted_at = ? WHERE file_id = ?", (now_iso, file_id))
            conn.execute(
                "UPDATE download_tickets SET revoked_at = COALESCE(revoked_at, ?) WHERE file_id = ?",
                (now_iso, file_id),
            )
            self.audit.record(
                trace_id=auth.trace_id,
                principal_id=auth.principal_id,
                key_id=auth.key_id,
                action="file.delete",
                resource_type="file",
                resource_id=file_id,
                outcome="ok",
                conn=conn,
            )
            return file_id, {"file_id": file_id, "deleted": True}

        resp, _ = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="http_delete_file",
            request_id=idempotency_key,
            params={"file_id": file_id},
            creator=creator,
        )
        return resp

    def _hash_ticket(self, raw_ticket: str) -> str:
        return hmac.new(
            self.config.security.key_hmac_secret.encode("utf-8"),
            raw_ticket.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def issue_download_ticket(self, auth: AuthContext, file_id: str) -> dict[str, Any]:
        f = self.authorizer.check_file_access(auth, file_id)
        ticket_id = f"tkt_{secrets.token_hex(6)}"
        raw_ticket = secrets.token_urlsafe(32)
        t_hash = self._hash_ticket(raw_ticket)
        now = self.db.clock.now()
        expires_iso = format_rfc3339(now + timedelta(seconds=self.ticket_ttl_s))
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO download_tickets(
                    ticket_id, ticket_hash, file_id, workspace_id, principal_id,
                    key_id, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ticket_id,
                    t_hash,
                    file_id,
                    f["workspace_id"],
                    auth.principal_id,
                    auth.key_id,
                    expires_iso,
                    format_rfc3339(now),
                ),
            )
        return {"ticket_id": ticket_id, "ticket": raw_ticket, "url": f"/d/{raw_ticket}", "expires_at": expires_iso}

    def validate_download_ticket(self, raw_ticket: str) -> dict[str, Any]:
        """Validate ticket digest, expiry, revocation, AND live principal/key/oauth/workspace ACL (A02/A12)."""
        t_hash = self._hash_ticket(raw_ticket)
        now = self.db.clock.now()
        with self.db.read_conn() as conn:
            row = conn.execute(
                """
                SELECT dt.*, f.logical_path, f.size_bytes, f.sha256, f.disk_relpath,
                       f.published, f.deleted_at,
                       p.status AS principal_status,
                       k.key_id AS api_key_id, k.revoked_at AS key_revoked_at, k.expires_at AS key_expires_at,
                       ot.token_id AS oauth_token_id, ot.revoked_at AS oauth_revoked_at, ot.expires_at AS oauth_expires_at,
                       ofam.revoked_at AS oauth_family_revoked_at, oc.revoked_at AS oauth_client_revoked_at
                FROM download_tickets dt
                JOIN files f ON f.file_id = dt.file_id
                JOIN principals p ON p.principal_id = dt.principal_id
                LEFT JOIN api_keys k ON k.key_id = dt.key_id
                LEFT JOIN oauth_tokens ot ON ot.token_id = dt.key_id
                LEFT JOIN oauth_token_families ofam ON ofam.family_id = ot.family_id
                LEFT JOIN oauth_clients oc ON oc.client_id = ot.client_id
                WHERE dt.ticket_hash = ?
                """,
                (t_hash,),
            ).fetchone()
            if row is None:
                raise AppError(ErrorCode.NOT_FOUND, "Download ticket not found", http_status=404)
            if row["revoked_at"] is not None or parse_rfc3339(row["expires_at"]) <= now:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Download ticket expired or revoked", http_status=401)
            if row["principal_status"] != "active":
                raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing principal is no longer active", http_status=401)
            if row["api_key_id"] is not None:
                if row["key_revoked_at"] is not None:
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing credential is no longer active", http_status=401)
                if row["key_expires_at"] is not None and parse_rfc3339(row["key_expires_at"]) <= now:
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing credential expired", http_status=401)
            elif row["oauth_token_id"] is not None:
                if (
                    row["oauth_revoked_at"] is not None
                    or row["oauth_family_revoked_at"] is not None
                    or row["oauth_client_revoked_at"] is not None
                ):
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing OAuth credential revoked", http_status=401)
                if parse_rfc3339(row["oauth_expires_at"]) <= now:
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing OAuth credential expired", http_status=401)
            else:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing credential not found", http_status=401)
            if not row["published"] or row["deleted_at"] is not None:
                raise AppError(ErrorCode.NOT_FOUND, "File no longer available", http_status=404)

            # Live workspace ACL re-check (revoking project grant immediately breaks old links!)
            grants = conn.execute(
                """
                SELECT expires_at FROM workspace_grants
                WHERE workspace_id = ? AND principal_id = ? AND revoked_at IS NULL
                """,
                (row["workspace_id"], row["principal_id"]),
            ).fetchall()
            active_grant = any(
                g["expires_at"] is None or parse_rfc3339(g["expires_at"]) > now for g in grants
            )
            if not active_grant:
                raise AppError(ErrorCode.FORBIDDEN, "Workspace access was revoked", http_status=403)
            return dict(row)

    # --- P5.2 Single-use Upload Tickets (`create_upload_ticket` + `POST /u/{ticket}`) ---

    def create_upload_ticket(
        self,
        auth: AuthContext,
        *,
        workspace_id: str,
        path: str,
        size: int,
        sha256: str,
        request_id: str,
        ttl_s: int = 600,
    ) -> dict[str, Any]:
        """Pre-reserve an immutable file_id and mint a single-use 10-minute /u/{ticket} URL."""
        self.authorizer.require_scope(auth, "file:write")
        self.authorizer.check_workspace_access(auth, workspace_id, need_write=True)
        norm_path = normalize_relative_path(path)
        if not isinstance(size, int) or size < 0 or size > self.config.limits.max_local_file_bytes:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"size must be an integer between 0 and {self.config.limits.max_local_file_bytes}",
                http_status=400,
            )
        clean_sha = sha256.strip().lower()
        if len(clean_sha) != 64 or any(c not in "0123456789abcdef" for c in clean_sha):
            raise AppError(ErrorCode.INVALID_INPUT, "sha256 must be a 64-character lowercase hex digest", http_status=400)

        self._check_disk_capacity(size)
        fresh_raw: list[str] = []

        def creator(conn) -> tuple[str, dict[str, Any]]:
            file_id = f"file_{secrets.token_hex(8)}"
            ticket_id = f"utkt_{secrets.token_hex(6)}"
            raw_ticket = secrets.token_urlsafe(32)
            t_hash = self._hash_ticket(raw_ticket)
            now = self.db.clock.now()
            now_iso = format_rfc3339(now)
            expires_iso = format_rfc3339(now + timedelta(seconds=ttl_s))
            conn.execute(
                """
                INSERT INTO upload_tickets(
                    ticket_id, ticket_hash, file_id, workspace_id, principal_id,
                    credential_id, auth_method, logical_path, expected_size_bytes,
                    expected_sha256, request_id, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ticket_id,
                    t_hash,
                    file_id,
                    workspace_id,
                    auth.principal_id,
                    auth.key_id,
                    auth.auth_method,
                    norm_path,
                    size,
                    clean_sha,
                    request_id,
                    expires_iso,
                    now_iso,
                ),
            )
            self.audit.record(
                trace_id=auth.trace_id,
                principal_id=auth.principal_id,
                key_id=auth.key_id,
                action="file.upload_ticket_issued",
                resource_type="file",
                resource_id=file_id,
                outcome="ok",
                detail={"workspace_id": workspace_id, "path": norm_path, "size": size},
                conn=conn,
            )
            fresh_raw.append(raw_ticket)
            return file_id, {
                "file_id": file_id,
                "ticket_id": ticket_id,
                "workspace_id": workspace_id,
                "path": norm_path,
                "size": size,
                "sha256": clean_sha,
                "expires_in_s": ttl_s,
                "expires_at": expires_iso,
            }

        resp, replayed = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="create_upload_ticket",
            request_id=request_id,
            params={"workspace_id": workspace_id, "path": norm_path, "size": size, "sha256": clean_sha},
            creator=creator,
        )
        out = dict(resp)
        if not replayed and fresh_raw:
            out["upload_url"] = f"/u/{fresh_raw[0]}"
        else:
            out["already_issued"] = True
        return out

    async def consume_upload_ticket(
        self,
        raw_ticket: str,
        *,
        chunks: AsyncIterator[bytes],
    ) -> dict[str, Any]:
        """Single-use POST /u/{ticket}: re-check ACL & credential, verify exact size+SHA-256, atomically publish."""
        t_hash = self._hash_ticket(raw_ticket)
        now = self.db.clock.now()

        with self.db.read_conn() as conn:
            row = conn.execute(
                """
                SELECT ut.*, p.status AS principal_status,
                       k.key_id AS api_key_id, k.revoked_at AS key_revoked_at, k.expires_at AS key_expires_at,
                       ot.token_id AS oauth_token_id, ot.revoked_at AS oauth_revoked_at, ot.expires_at AS oauth_expires_at,
                       ofam.revoked_at AS oauth_family_revoked_at, oc.revoked_at AS oauth_client_revoked_at
                FROM upload_tickets ut
                JOIN principals p ON p.principal_id = ut.principal_id
                LEFT JOIN api_keys k ON k.key_id = ut.credential_id
                LEFT JOIN oauth_tokens ot ON ot.token_id = ut.credential_id
                LEFT JOIN oauth_token_families ofam ON ofam.family_id = ot.family_id
                LEFT JOIN oauth_clients oc ON oc.client_id = ot.client_id
                WHERE ut.ticket_hash = ?
                """,
                (t_hash,),
            ).fetchone()
            if row is None:
                raise AppError(ErrorCode.NOT_FOUND, "Upload ticket not found", http_status=404)
            if row["consumed_at"] is not None:
                raise AppError(ErrorCode.CONFLICT, "Upload ticket already used", http_status=409)
            if row["revoked_at"] is not None or parse_rfc3339(row["expires_at"]) <= now:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Upload ticket expired or revoked", http_status=401)
            if row["principal_status"] != "active":
                raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing principal is disabled", http_status=401)
            if row["api_key_id"] is not None:
                if row["key_revoked_at"] is not None or (
                    row["key_expires_at"] is not None and parse_rfc3339(row["key_expires_at"]) <= now
                ):
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing API key is no longer active", http_status=401)
            elif row["oauth_token_id"] is not None:
                if (
                    row["oauth_revoked_at"] is not None
                    or row["oauth_family_revoked_at"] is not None
                    or row["oauth_client_revoked_at"] is not None
                    or parse_rfc3339(row["oauth_expires_at"]) <= now
                ):
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing OAuth token is no longer active", http_status=401)
            else:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Issuing credential not found", http_status=401)

            grants = conn.execute(
                """
                SELECT role, expires_at FROM workspace_grants
                WHERE workspace_id = ? AND principal_id = ? AND revoked_at IS NULL
                """,
                (row["workspace_id"], row["principal_id"]),
            ).fetchall()
            can_write = any(
                g["role"] in ("owner", "contributor")
                and (g["expires_at"] is None or parse_rfc3339(g["expires_at"]) > now)
                for g in grants
            )
            if not can_write:
                raise AppError(ErrorCode.FORBIDDEN, "Workspace write permission revoked", http_status=403)
            ticket = dict(row)

        expected_size = int(ticket["expected_size_bytes"])
        expected_sha = ticket["expected_sha256"]
        self._check_disk_capacity(expected_size)

        part_path = self.config.paths.files_dir / "staging" / f"{secrets.token_hex(12)}.part"
        hasher = hashlib.sha256()
        total = 0
        try:
            with open(part_path, "wb") as fp:
                async for chunk in chunks:
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > expected_size:
                        raise AppError(
                            ErrorCode.INVALID_INPUT,
                            f"Uploaded bytes exceed ticket size ({expected_size})",
                            http_status=400,
                        )
                    hasher.update(chunk)
                    fp.write(chunk)

            if total != expected_size:
                raise AppError(
                    ErrorCode.INVALID_INPUT,
                    f"Uploaded byte count ({total}) does not match expected size ({expected_size})",
                    http_status=400,
                )
            actual_sha = hasher.hexdigest()
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise AppError(
                    ErrorCode.INVALID_INPUT,
                    "Uploaded SHA-256 does not match ticket digest",
                    http_status=400,
                )

            file_id = ticket["file_id"]
            relpath = f"inputs/{file_id}.bin"
            final_path = self._safe_resolve(relpath)

            now_iso = self.db.clock.now_iso()
            expires_iso = format_rfc3339(self.db.clock.now() + timedelta(days=7))
            with self.db.transaction() as conn:
                cur = conn.execute(
                    """
                    UPDATE upload_tickets SET consumed_at = ?
                    WHERE ticket_hash = ? AND consumed_at IS NULL AND revoked_at IS NULL
                    """,
                    (now_iso, t_hash),
                )
                if cur.rowcount != 1:
                    raise AppError(ErrorCode.CONFLICT, "Upload ticket already consumed or revoked", http_status=409)

                os.replace(part_path, final_path)
                if os.name != "nt":
                    try:
                        os.chmod(final_path, 0o660)
                    except OSError:
                        pass

                conn.execute(
                    """
                    INSERT INTO files(
                        file_id, workspace_id, owner_principal_id, storage_backend,
                        logical_path, size_bytes, sha256, disk_relpath, published, expires_at, created_at
                    ) VALUES (?, ?, ?, 'local', ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        file_id,
                        ticket["workspace_id"],
                        ticket["principal_id"],
                        ticket["logical_path"],
                        total,
                        actual_sha,
                        relpath,
                        expires_iso,
                        now_iso,
                    ),
                )
                self.audit.record(
                    trace_id=f"utkt_{ticket['ticket_id'][-6:]}",
                    principal_id=ticket["principal_id"],
                    key_id=ticket["credential_id"],
                    action="file.upload_ticket_published",
                    resource_type="file",
                    resource_id=file_id,
                    outcome="ok",
                    detail={"workspace_id": ticket["workspace_id"], "path": ticket["logical_path"], "size": total},
                    conn=conn,
                )
        except BaseException:
            if part_path.exists():
                part_path.unlink(missing_ok=True)
            raise

        return {
            "file_id": ticket["file_id"],
            "workspace_id": ticket["workspace_id"],
            "path": ticket["logical_path"],
            "size": total,
            "sha256": actual_sha,
            "published": True,
            "expires_at": expires_iso,
        }
