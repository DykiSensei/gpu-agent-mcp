"""Single-worker async job scheduler: fair queue, preflight, protected collection, verified stop, recovery."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Awaitable, TypeVar
from urllib.parse import urlparse

from gpu_agent_mcp.budget.service import BudgetService
from gpu_agent_mcp.clock import format_rfc3339, parse_rfc3339
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.files.service import FileService
from gpu_agent_mcp.providers.colab.cli import SubprocessColabProvider
from gpu_agent_mcp.providers.colab.protocol import ColabProvider, RemoteSessionInfo
from gpu_agent_mcp.providers.drive.client import DriveFileMetadata, DriveVerifier, FakeDriveVerifier
from gpu_agent_mcp.providers.drive.credentials import DriveCredentialService
from gpu_agent_mcp.security.audit import AuditLogger, redact_text
from gpu_agent_mcp.storage.db import Database

_T = TypeVar("_T")


class _JobCancelled(Exception):
    """Internal control-flow sentinel raised when CANCEL_REQUESTED is observed mid-job."""


class _BudgetExhausted(Exception):
    """Internal control-flow sentinel raised when rolling CU check hits daily/reserve cap."""

# Remote launcher executed inside Colab VM: chdir into /content/jobs/{job_id}, invoke entrypoint, write manifest.
_REMOTE_LAUNCHER_TEMPLATE = """import hashlib, json, os, pathlib, subprocess, sys

spec = json.loads(pathlib.Path({spec_path!r}).read_text(encoding="utf-8"))
job_dir = pathlib.Path(spec["job_dir"])
job_dir.mkdir(parents=True, exist_ok=True)
os.chdir(job_dir)

cmd = [sys.executable, "-u", spec["entrypoint"], *spec.get("args", [])]
proc = subprocess.Popen(
    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
)
assert proc.stdout is not None
for line in proc.stdout:
    sys.stdout.write(line)
    sys.stdout.flush()
rc = int(proc.wait())

entries = []
missing = []
for rel in spec.get("outputs", []):
    p = (job_dir / rel).resolve()
    if job_dir.resolve() not in p.parents or p.is_symlink() or not p.is_file():
        missing.append(rel)
        continue
    h = hashlib.sha256()
    sz = 0
    with open(p, "rb") as fp:
        while chunk := fp.read(65536):
            sz += len(chunk)
            h.update(chunk)
    entries.append({{"path": rel, "size": sz, "sha256": h.hexdigest()}})

manifest = {{"exit_code": rc, "outputs": entries, "missing": missing}}
(job_dir / "_gpu_agent_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
sys.exit(rc)
"""

# Shared VM-side HTTPS broker exchange with retry + Google DoH + TLS-SNI-verified IP fallback
# (resilient against cross-border authoritative DNS flakiness while enforcing strict TLS cert & hostname checks).
_VM_BROKER_EXCHANGE_FN = """import http.client, socket, ssl, urllib.error, urllib.parse

def _exchange_broker_token(url, payload_dict, boot_tok, fallback_ip=""):
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    port = parsed.port or 443
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    body = json.dumps(payload_dict).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "X-Bootstrap-Token": boot_tok, "Host": host}

    def _https_via_ip(ip_addr):
        ctx = ssl.create_default_context()
        raw = socket.create_connection((ip_addr, port), timeout=20)
        tls = ctx.wrap_socket(raw, server_hostname=host)
        conn = http.client.HTTPSConnection(host, port, timeout=20, context=ctx)
        conn.sock = tls
        try:
            conn.request("POST", path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", errors="replace")
            if resp.status != 200:
                raise RuntimeError(f"Broker HTTP {resp.status}: {data[:200]}")
            return json.loads(data)["access_token"]
        finally:
            conn.close()

    last_err = None
    for attempt in range(2):
        try:
            req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))["access_token"]
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:200]
            raise RuntimeError(f"Broker HTTP {exc.code}: {detail}") from exc
        except Exception as exc:
            last_err = exc
            time.sleep(1.0)

    # DNS fallback 1: Google Public DoH (local anycast inside GCP/Colab)
    candidate_ips = []
    try:
        doh_url = f"https://dns.google/resolve?name={urllib.parse.quote(host)}&type=A"
        with urllib.request.urlopen(doh_url, timeout=8) as dr:
            ans = json.loads(dr.read().decode("utf-8")).get("Answer") or []
            for a in ans:
                if a.get("type") == 1 and a.get("data"):
                    candidate_ips.append(str(a["data"]))
    except Exception:
        pass
    if fallback_ip and fallback_ip not in candidate_ips:
        candidate_ips.append(fallback_ip)

    for ip_addr in candidate_ips:
        try:
            print(f"[drive-auth] system DNS failed for {host}; using TLS-verified fallback IP", flush=True)
            return _https_via_ip(ip_addr)
        except Exception as exc:
            last_err = exc

    raise RuntimeError(f"Drive token exchange failed for {host}: {last_err}")
"""

# Remote helper: pulls locked Google Drive inputs directly into VM via gwscli (zero large bytes through VPS).
_VM_DRIVE_PULL_TEMPLATE = """import hashlib, json, os, pathlib, subprocess, sys, tempfile, time, urllib.request
{broker_fn}

boot_p = pathlib.Path({boot_path!r})
try:
    boot_tok = boot_p.read_text(encoding="utf-8").strip()
finally:
    boot_p.unlink(missing_ok=True)

gws = "/usr/local/bin/gwscli"
if not pathlib.Path(gws).exists():
    print("[drive-pull] installing gwscli...", flush=True)
    urllib.request.urlretrieve("https://dl.google.com/workspace-cli/linux/gwscli", gws)
    os.chmod(gws, 0o755)

print("[drive-pull] authenticating with Drive broker...", flush=True)
tok = _exchange_broker_token(
    {broker_url!r},
    {{"job_id": {job_id!r}, "endpoint": {endpoint!r}, "attempt": {attempt_no!r}}},
    boot_tok,
    fallback_ip={broker_ip!r},
)

job_dir = pathlib.Path({job_dir!r})
items = json.loads({items_json!r})
for item in items:
    dst = (job_dir / item["path"]).resolve()
    if job_dir.resolve() not in dst.parents:
        raise RuntimeError("Drive input path escapes job_dir")
    dst.parent.mkdir(parents=True, exist_ok=True)
    cmd = [gws, "drive", "download_file_content", "--fileId", item["drive_file_id"], "-o", str(dst)]
    if item.get("revision_id"):
        cmd.extend(["--revisionId", item["revision_id"]])
    t0 = time.monotonic()
    last_hb = t0
    print(f"[drive-pull] downloading {{item['path']}} ...", flush=True)
    with tempfile.TemporaryDirectory() as eh:
        proc = subprocess.Popen(
            cmd,
            env={{"HOME": eh, "PATH": "/usr/local/bin:/usr/bin:/bin", "GWSCLI_OAUTH_TOKEN": tok}},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        while proc.poll() is None:
            time.sleep(1.0)
            now_m = time.monotonic()
            if now_m - last_hb >= 15.0:
                cur_mb = (dst.stat().st_size / 1048576.0) if dst.exists() else 0.0
                print(f"[drive-pull] downloading {{item['path']}} ({{cur_mb:.1f}} MiB, {{int(now_m - t0)}}s)...", flush=True)
                last_hb = now_m
        out_s, err_s = proc.communicate()
    if proc.returncode != 0:
        detail = ((err_s or out_s) or "")[-240:].strip()
        print(f"[drive-pull] FAILED {{item['path']}} (rc={{proc.returncode}}): {{detail}}", flush=True)
        raise RuntimeError(f"gwscli download failed for {{item['path']}}: rc={{proc.returncode}}")
    dt = max(0.01, time.monotonic() - t0)
    sz = dst.stat().st_size if dst.exists() else 0
    if item.get("sha256"):
        h = hashlib.sha256()
        with open(dst, "rb") as fp:
            while chunk := fp.read(1048576):
                h.update(chunk)
        if h.hexdigest() != item["sha256"]:
            dst.unlink(missing_ok=True)
            raise RuntimeError(f"SHA-256 mismatch for Drive input {{item['path']}}")
    mb = sz / 1048576.0
    print(f"[drive-pull] OK {{item['path']}} ({{mb:.2f}} MiB in {{dt:.1f}}s, {{mb/dt:.1f}} MiB/s)", flush=True)
print("GPU_AGENT_DRIVE_PULL_OK", flush=True)
"""

# Remote helper: uploads declared job outputs directly from VM -> Google Drive folder via gwscli.
_VM_DRIVE_PUSH_TEMPLATE = """import hashlib, json, mimetypes, os, pathlib, subprocess, sys, tempfile, time, urllib.request
{broker_fn}

boot_p = pathlib.Path({boot_path!r})
try:
    boot_tok = boot_p.read_text(encoding="utf-8").strip()
finally:
    boot_p.unlink(missing_ok=True)

gws = "/usr/local/bin/gwscli"
if not pathlib.Path(gws).exists():
    print("[drive-push] installing gwscli...", flush=True)
    urllib.request.urlretrieve("https://dl.google.com/workspace-cli/linux/gwscli", gws)
    os.chmod(gws, 0o755)

tok = _exchange_broker_token(
    {broker_url!r},
    {{"job_id": {job_id!r}, "endpoint": {endpoint!r}, "attempt": {attempt_no!r}}},
    boot_tok,
    fallback_ip={broker_ip!r},
)

job_dir = pathlib.Path({job_dir!r}).resolve()
outputs = json.loads({outputs_json!r})
folder_id = {folder_id!r}
uploaded = []
missing = []
errors = []
for rel in outputs:
    p = (job_dir / rel).resolve()
    if job_dir not in p.parents or p.is_symlink() or not p.is_file():
        missing.append(rel)
        continue
    h = hashlib.sha256()
    sz = 0
    with open(p, "rb") as fp:
        while chunk := fp.read(1048576):
            sz += len(chunk)
            h.update(chunk)
    mime = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
    title = rel.replace("/", "__") if "/" in rel else p.name
    t0 = time.monotonic()
    last_hb = t0
    print(f"[drive-push] uploading {{rel}} ({{sz / 1048576.0:.2f}} MiB)...", flush=True)
    with tempfile.TemporaryDirectory() as eh:
        proc = subprocess.Popen(
            [
                gws, "drive", "create_file",
                "--title", title,
                "--parentId", folder_id,
                "--contentMimeType", mime,
                "--disableConversionToGoogleType",
                "--filePath", str(p),
            ],
            env={{"HOME": eh, "PATH": "/usr/local/bin:/usr/bin:/bin", "GWSCLI_OAUTH_TOKEN": tok}},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        while proc.poll() is None:
            time.sleep(1.0)
            now_m = time.monotonic()
            if now_m - last_hb >= 15.0:
                print(f"[drive-push] uploading {{rel}} ({{int(now_m - t0)}}s)...", flush=True)
                last_hb = now_m
        out_s, err_s = proc.communicate()
    if proc.returncode != 0:
        missing.append(rel)
        errors.append({{"path": rel, "rc": proc.returncode, "detail": ((err_s or out_s) or "")[-240:]}})
        continue
    raw_out = out_s.strip()
    start_idx = raw_out.find("{{")
    fid = json.loads(raw_out[start_idx:] if start_idx >= 0 else raw_out)["id"]
    dt = max(0.01, time.monotonic() - t0)
    print(f"[drive-push] OK {{rel}} ({{sz / 1048576.0:.2f}} MiB in {{dt:.1f}}s)", flush=True)
    uploaded.append({{"path": rel, "drive_file_id": fid, "size": sz, "sha256": h.hexdigest()}})

print("GPU_AGENT_DRIVE_UPLOAD_MANIFEST:" + json.dumps({{"uploaded": uploaded, "missing": missing, "errors": errors}}), flush=True)
"""


class JobWorker:
    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        provider: ColabProvider,
        file_service: FileService,
        drive_creds: DriveCredentialService | None = None,
        drive_verifier: DriveVerifier | None = None,
        budget_service: BudgetService | None = None,
        audit: AuditLogger | None = None,
        worker_id: str = "worker-1",
        release_check_delay_s: float | None = None,
        drive_broker_url: str | None = None,
        cancel_poll_s: float = 2.0,
        preparing_timeout_s: int = 900,
        upstream_backoff_s: float = 30.0,
        rolling_poll_s: float | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.provider = provider
        self.file_service = file_service
        self.drive_creds = drive_creds
        self.drive_verifier = drive_verifier
        self.budget_service = budget_service
        self.audit = audit or AuditLogger(db)
        self.worker_id = worker_id
        self.release_check_delay_s = (
            float(config.policy.watchdog.release_check_delay_s)
            if release_check_delay_s is None
            else release_check_delay_s
        )
        default_origin = (
            config.security.allowed_origins[0].rstrip("/")
            if config.security.allowed_origins
            else "https://gpu.example.com"
        )
        self.drive_broker_url = drive_broker_url or os.environ.get(
            "GPU_AGENT_DRIVE_BROKER_URL", f"{default_origin}/internal/drive-token"
        )
        self.cancel_poll_s = cancel_poll_s
        self.preparing_timeout_s = preparing_timeout_s
        self.upstream_backoff_s = upstream_backoff_s
        self.rolling_poll_s = (
            max(30.0, float(config.policy.budget.rolling_slice_s) / 2.0)
            if rolling_poll_s is None
            else float(rolling_poll_s)
        )
        self._last_principal_id: str | None = None
        self.lease_generation: int | None = None
        self._gpu_backoff_until: datetime | None = None
        self._cpu_backoff_until: datetime | None = None
        self._job_retry_counts: dict[str, int] = {}

    def _set_runtime_backoff(
        self, *, is_gpu: bool, until: datetime | None, reason: str | None = None
    ) -> None:
        key = "upstream_gpu_backoff" if is_gpu else "upstream_cpu_backoff"
        if is_gpu:
            self._gpu_backoff_until = until
        else:
            self._cpu_backoff_until = until
        try:
            with self.db.transaction() as conn:
                if until is None:
                    conn.execute("DELETE FROM runtime_state WHERE key = ?", (key,))
                else:
                    conn.execute(
                        """
                        INSERT INTO runtime_state(key, value_json, updated_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                        """,
                        (
                            key,
                            json.dumps({"until": format_rfc3339(until), "reason": reason or "UPSTREAM_CAPACITY"}),
                            self.db.clock.now_iso(),
                        ),
                    )
        except Exception:
            pass

    def notify_session_released(self, *, is_gpu: bool) -> None:
        """Immediately wake queued jobs waiting on upstream capacity or budget settlement."""
        self._set_runtime_backoff(is_gpu=is_gpu, until=None)

    def _is_cancel_requested(self, job_id: str) -> bool:
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT state FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        return row is not None and row["state"] == "CANCEL_REQUESTED"

    async def _run_cancellable(
        self,
        job_id: str,
        coro: Awaitable[_T],
        *,
        budget_exhausted: asyncio.Event | None = None,
    ) -> _T:
        """Await coro while polling CANCEL_REQUESTED and optional rolling budget exhaustion."""
        if self._is_cancel_requested(job_id):
            coro_close = getattr(coro, "close", None)
            if callable(coro_close):
                coro_close()
            raise _JobCancelled()
        if budget_exhausted is not None and budget_exhausted.is_set():
            coro_close = getattr(coro, "close", None)
            if callable(coro_close):
                coro_close()
            raise _BudgetExhausted()
        task: asyncio.Task[_T] = asyncio.create_task(coro)  # type: ignore[arg-type]
        try:
            while not task.done():
                done, _ = await asyncio.wait({task}, timeout=self.cancel_poll_s)
                if done:
                    break
                if self._is_cancel_requested(job_id):
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                    raise _JobCancelled()
                if budget_exhausted is not None and budget_exhausted.is_set():
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                    raise _BudgetExhausted()
            return await task
        except BaseException:
            if not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            raise

    async def _exec_mkdir_batch(
        self,
        *,
        job_id: str,
        colab_name: str,
        cfg_file: Path,
        dirs: list[str],
        tmp_stage: Path,
    ) -> None:
        """Create all remote job/input/output directories in one exec call with short timeout & retry."""
        uniq_dirs = sorted(set(dirs))
        mkdir_script = tmp_stage / "_mkdir.py"
        mkdir_script.write_text(
            "import pathlib\n"
            f"for d in {uniq_dirs!r}:\n"
            "    pathlib.Path(d).mkdir(parents=True, exist_ok=True)\n"
            "print('GPU_AGENT_MKDIR_OK', flush=True)\n",
            encoding="utf-8",
        )
        max_attempts = 3 if isinstance(self.provider, SubprocessColabProvider) else 1
        last_err = "unknown error"
        for attempt in range(1, max_attempts + 1):
            try:
                res = await self._run_cancellable(
                    job_id,
                    self.provider.exec_file(
                        name=colab_name,
                        script_path=mkdir_script,
                        config_file=cfg_file,
                        silence_timeout_s=30.0,
                        wall_timeout_s=45.0,
                    ),
                )
                ok_marker = (
                    "GPU_AGENT_MKDIR_OK" in res.stdout
                    if isinstance(self.provider, SubprocessColabProvider)
                    else True
                )
                if res.exit_code == 0 and ok_marker:
                    return
                last_err = f"rc={res.exit_code} stderr={res.stderr[-200:]}"
            except AppError as exc:
                if exc.code == ErrorCode.RUNTIME_LOST:
                    raise
                last_err = f"{exc.code}: {exc.message}"
            self._append_log(job_id, f"[prepare] mkdir attempt {attempt}/{max_attempts} failed ({last_err})\n")
            if attempt < max_attempts:
                if self._is_cancel_requested(job_id):
                    raise _JobCancelled()
                await asyncio.sleep(2.0)
        raise AppError(
            ErrorCode.TRANSFER_FAILED,
            f"Remote directory setup failed after {max_attempts} attempts ({last_err})",
            http_status=502,
        )

    def _session_config_file(self, session_id: str) -> Path:
        return self.config.paths.worker_home / "sessions" / f"{session_id}.json"

    def _append_log(self, job_id: str, text: str) -> None:
        if not text:
            return
        safe = redact_text(text)
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(byte_offset + LENGTH(CAST(text AS BLOB))), 0) FROM log_chunks WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            offset = int(row[0]) if row else 0
            conn.execute(
                "INSERT INTO log_chunks(job_id, byte_offset, text, created_at) VALUES (?, ?, ?, ?)",
                (job_id, offset, safe, self.db.clock.now_iso()),
            )

    def _set_job_error(
        self,
        job_id: str,
        *,
        state: str,
        code: str,
        message: str,
        execution_state: str | None = None,
        artifact_state: str | None = None,
        cleanup_state: str | None = None,
    ) -> None:
        now_iso = self.db.clock.now_iso()
        err_json = json.dumps({"code": code, "message": message})
        with self.db.transaction() as conn:
            fields = ["state = ?", "stage = ?", "error_json = ?", "updated_at = ?"]
            vals: list[Any] = [state, state, err_json, now_iso]
            if execution_state is not None:
                fields.append("execution_state = ?")
                vals.append(execution_state)
            if artifact_state is not None:
                fields.append("artifact_state = ?")
                vals.append(artifact_state)
            if cleanup_state is not None:
                fields.append("cleanup_state = ?")
                vals.append(cleanup_state)
            if state in ("FAILED", "TIMED_OUT", "RUNTIME_LOST", "CANCELLED"):
                fields.append("finished_at = COALESCE(finished_at, ?)")
                vals.append(now_iso)
            vals.append(job_id)
            conn.execute(f"UPDATE jobs SET {', '.join(fields)} WHERE job_id = ?", vals)

    def _requeue_job(self, job_id: str, *, waiting_reason: str | None = None, clear_session: bool = False) -> None:
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            if clear_session:
                conn.execute(
                    """
                    UPDATE jobs
                    SET state = 'QUEUED', stage = 'QUEUED', session_id = NULL, started_at = NULL,
                        waiting_reason = ?, updated_at = ?
                    WHERE job_id = ? AND state != 'CANCEL_REQUESTED'
                    """,
                    (waiting_reason, now_iso, job_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE jobs
                    SET state = 'QUEUED', stage = 'QUEUED', waiting_reason = ?, updated_at = ?
                    WHERE job_id = ? AND state != 'CANCEL_REQUESTED'
                    """,
                    (waiting_reason, now_iso, job_id),
                )

    def _select_fair_job(self, rows: list[dict[str, Any]]) -> dict[str, Any] | None:
        if not rows:
            return None
        by_bot: dict[str, list[dict[str, Any]]] = {}
        order: list[str] = []
        for r in rows:
            pid = r["owner_principal_id"]
            if pid not in by_bot:
                by_bot[pid] = []
                order.append(pid)
            by_bot[pid].append(r)

        if self._last_principal_id in order and len(order) > 1:
            idx = (order.index(self._last_principal_id) + 1) % len(order)
            chosen_bot = order[idx]
        else:
            chosen_bot = order[0]
        self._last_principal_id = chosen_bot
        return by_bot[chosen_bot][0]

    def pick_next_queued_job(self) -> dict[str, Any] | None:
        """Round-robin fairly across principals, FIFO within the same principal (standalone jobs only)."""
        with self.db.read_conn() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM jobs WHERE state = 'QUEUED' AND session_id IS NULL ORDER BY created_at ASC, job_id ASC"
                ).fetchall()
            ]
        return self._select_fair_job(rows)

    def claim_next_queued_job(self) -> dict[str, Any] | None:
        """Atomically pick and claim the next runnable job, letting CPU bypass blocked GPU queues."""
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        max_gpu = self.config.policy.allocation.max_gpu_sessions
        max_cpu = self.config.policy.allocation.max_cpu_sessions
        gpu_backoff = self._gpu_backoff_until is not None and now < self._gpu_backoff_until
        cpu_backoff = self._cpu_backoff_until is not None and now < self._cpu_backoff_until
        if self._gpu_backoff_until is not None and not gpu_backoff:
            self._set_runtime_backoff(is_gpu=True, until=None)
        if self._cpu_backoff_until is not None and not cpu_backoff:
            self._set_runtime_backoff(is_gpu=False, until=None)

        with self.db.transaction() as conn:
            active_gpu = int(
                conn.execute(
                    "SELECT COUNT(*) FROM sessions WHERE is_gpu_slot = 1 AND slot_active = 1"
                ).fetchone()[0]
            )
            active_cpu = int(
                conn.execute(
                    "SELECT COUNT(*) FROM sessions WHERE is_gpu_slot = 0 AND released_at IS NULL AND state IN ('ALLOCATING','READY','BUSY','RELEASING')"
                ).fetchone()[0]
            )
            gpu_blocked = gpu_backoff or (max_gpu > 0 and active_gpu >= max_gpu)
            cpu_blocked = cpu_backoff or (max_cpu > 0 and active_cpu >= max_cpu)

            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM jobs WHERE state = 'QUEUED' AND session_id IS NULL ORDER BY created_at ASC, job_id ASC"
                ).fetchall()
            ]
            eligible = [
                r
                for r in rows
                if not (
                    (r["requested_accelerator"].upper() != "CPU" and gpu_blocked)
                    or (r["requested_accelerator"].upper() == "CPU" and cpu_blocked)
                )
            ]
            chosen = self._select_fair_job(eligible)
            if chosen is None:
                return None
            cur = conn.execute(
                """
                UPDATE jobs
                SET state = 'PREFLIGHT', stage = 'PREFLIGHT', waiting_reason = NULL, updated_at = ?
                WHERE job_id = ? AND state = 'QUEUED'
                """,
                (now_iso, chosen["job_id"]),
            )
            if cur.rowcount != 1:
                return None
            chosen["state"] = "PREFLIGHT"
            chosen["stage"] = "PREFLIGHT"
            chosen["waiting_reason"] = None
            return chosen

    async def reconcile_on_startup(self) -> dict[str, Any]:
        """A05: Reconcile unfinished jobs and managed sessions after crash/restart without touching external VMs."""
        gen = self.db.acquire_lease("worker:scheduler", self.worker_id, ttl_s=self.config.policy.watchdog.worker_stale_s)
        if gen is None:
            raise AppError(ErrorCode.CONFLICT, "Another worker currently holds the scheduler lease", http_status=409)
        self.lease_generation = gen

        remote_sessions = await self.provider.sessions()
        remote_by_name = {s.name: s for s in remote_sessions}
        remote_by_ep = {s.endpoint: s for s in remote_sessions}

        reconciled_unknown = 0
        cleaned_sessions = 0
        external_sessions: list[str] = []

        with self.db.read_conn() as conn:
            managed_names = {
                r["colab_name"] for r in conn.execute("SELECT colab_name FROM sessions WHERE colab_name IS NOT NULL")
            }
            unfinished_jobs = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT * FROM jobs
                    WHERE state IN ('PREFLIGHT', 'PROVISIONING', 'PREPARING', 'RUNNING', 'COLLECTING', 'CLEANING')
                    """
                ).fetchall()
            ]

        for rs in remote_sessions:
            if rs.name not in managed_names:
                external_sessions.append(rs.endpoint)

        for job in unfinished_jobs:
            jid = job["job_id"]
            st = job["state"]
            sess_id = job["session_id"]

            if st == "CLEANING" and sess_id:
                # Safe to continue stopping a managed session already in CLEANING!
                ok = await self._stop_and_verify_session(sess_id)
                if ok:
                    cleaned_sessions += 1
                    with self.db.transaction() as conn:
                        conn.execute(
                            "UPDATE jobs SET cleanup_state = 'RELEASED', updated_at = ? WHERE job_id = ?",
                            (self.db.clock.now_iso(), jid),
                        )
            else:
                # Never re-run unknown in-flight computation! Mark UNKNOWN and preserve slot if remote exists.
                self._set_job_error(
                    jid,
                    state="UNKNOWN",
                    code=ErrorCode.ALLOCATION_UNKNOWN,
                    message="Worker restarted while job was in flight; manual/reconcile inspection required",
                    cleanup_state="UNKNOWN",
                )
                reconciled_unknown += 1
                if sess_id:
                    with self.db.transaction() as conn:
                        srow = conn.execute(
                            "SELECT colab_name, endpoint_id FROM sessions WHERE session_id = ?", (sess_id,)
                        ).fetchone()
                        if srow and (
                            srow["colab_name"] in remote_by_name or srow["endpoint_id"] in remote_by_ep
                        ):
                            conn.execute(
                                "UPDATE sessions SET state = 'UNKNOWN', cleanup_state = 'UNKNOWN', updated_at = ? WHERE session_id = ?",
                                (self.db.clock.now_iso(), sess_id),
                            )

        return {
            "lease_generation": gen,
            "reconciled_unknown_jobs": reconciled_unknown,
            "cleaned_sessions": cleaned_sessions,
            "external_unmanaged_endpoints": external_sessions,
        }

    async def _preflight(self, job: dict[str, Any]) -> tuple[list[dict[str, Any]], bool, Decimal]:
        """A14: Verify inputs, Drive revisions, disk space, and account balance BEFORE calling new_session."""
        jid = job["job_id"]
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE jobs SET state = 'PREFLIGHT', stage = 'PREFLIGHT', updated_at = ? WHERE job_id = ?",
                (now_iso, jid),
            )

        inputs = json.loads(job["input_manifest_json"])
        # Verify all local files exist on disk and Drive inputs match locked revisions/checksums!
        for item in inputs:
            if item["source"] == "local":
                with self.db.read_conn() as conn:
                    f_rec = conn.execute(
                        "SELECT * FROM files WHERE file_id = ? AND published = 1 AND deleted_at IS NULL",
                        (item["file_id"],),
                    ).fetchone()
                if f_rec is None:
                    raise AppError(
                        ErrorCode.NOT_FOUND, f"Input file missing before preflight: {item['file_id']}", http_status=404
                    )
                self.file_service.resolve_local_file_path(dict(f_rec))
            elif item["source"] == "google_drive":
                if self.drive_verifier is None:
                    raise AppError(ErrorCode.POLICY_DENIED, "Drive verifier not configured", http_status=503)
                meta = await self.drive_verifier.get_metadata(item["drive_file_id"])
                if meta.trashed:
                    raise AppError(ErrorCode.NOT_FOUND, "Drive input file is trashed", http_status=404)
                if item.get("revision_id") and meta.head_revision_id and meta.head_revision_id != item["revision_id"]:
                    raise AppError(
                        ErrorCode.CONFLICT,
                        f"Drive input revision changed ({meta.head_revision_id} != {item['revision_id']})",
                        http_status=409,
                    )
                if item.get("sha256") and meta.sha256 and meta.sha256 != item["sha256"]:
                    raise AppError(
                        ErrorCode.CONFLICT,
                        "Drive input SHA-256 mismatch at preflight",
                        http_status=409,
                    )

        # Check local disk capacity before provisioning
        self.file_service._check_disk_capacity(0)

        # Check Colab balance reserve floor (10 CU) and unmanaged external GPU sessions
        usage = await self.provider.usage()
        is_gpu = job["requested_accelerator"].upper() != "CPU"
        if is_gpu and usage.balance_cu <= self.config.policy.budget.reserve_cu_decimal:
            raise AppError(
                ErrorCode.BUDGET_LOW,
                f"Account balance ({usage.balance_cu} CU) at or below reserve floor ({self.config.policy.budget.reserve_cu} CU)",
                http_status=409,
            )

        if is_gpu:
            remote = await self.provider.sessions()
            with self.db.read_conn() as conn:
                srows = conn.execute(
                    "SELECT endpoint_id, colab_name FROM sessions WHERE endpoint_id IS NOT NULL OR colab_name IS NOT NULL"
                ).fetchall()
                managed_eps = {r["endpoint_id"] for r in srows if r["endpoint_id"]}
                managed_names = {r["colab_name"] for r in srows if r["colab_name"]}
            for rs in remote:
                if (
                    rs.hardware.upper() != "CPU"
                    and rs.endpoint not in managed_eps
                    and rs.name not in managed_names
                ):
                    raise AppError(
                        ErrorCode.RESOURCE_UNAVAILABLE,
                        "External unmanaged GPU session detected on Google account; pausing new GPU allocation",
                        http_status=409,
                        retryable=True,
                    )

        return inputs, is_gpu, usage.balance_cu

    async def _stop_and_verify_session(self, session_id: str) -> bool:
        """Stop managed session and verify endpoint disappearance from backend sessions list."""
        with self.db.read_conn() as conn:
            srow = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if srow is None:
            return False
        colab_name = srow["colab_name"]
        endpoint_id = srow["endpoint_id"]
        cfg_file = self._session_config_file(session_id)

        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET state = 'RELEASING', cleanup_state = 'PENDING', updated_at = ? WHERE session_id = ?",
                (self.db.clock.now_iso(), session_id),
            )

        target = colab_name or endpoint_id
        if not target:
            return False

        try:
            await self.provider.stop_session(name_or_endpoint=target, config_file=cfg_file)
        except AppError as exc:
            with self.db.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO release_attempts(release_id, session_id, endpoint_id, attempt_no, outcome, detail, created_at)
                    VALUES (?, ?, ?, 1, 'stop_error', ?, ?)
                    """,
                    (f"rel_{secrets.token_hex(6)}", session_id, endpoint_id, exc.message, self.db.clock.now_iso()),
                )
                conn.execute(
                    "UPDATE sessions SET cleanup_state = 'CLEANUP_FAILED', updated_at = ? WHERE session_id = ?",
                    (self.db.clock.now_iso(), session_id),
                )
            return False

        if self.release_check_delay_s > 0:
            await asyncio.sleep(self.release_check_delay_s)

        try:
            active_remote = await self.provider.sessions()
        except AppError as exc:
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE sessions SET cleanup_state = 'UNKNOWN', updated_at = ? WHERE session_id = ?",
                    (self.db.clock.now_iso(), session_id),
                )
                conn.execute(
                    """
                    INSERT INTO release_attempts(release_id, session_id, endpoint_id, attempt_no, outcome, detail, created_at)
                    VALUES (?, ?, ?, 1, 'verify_failed', ?, ?)
                    """,
                    (f"rel_{secrets.token_hex(6)}", session_id, endpoint_id, exc.message, self.db.clock.now_iso()),
                )
            return False

        still_alive = any(
            (endpoint_id and rs.endpoint == endpoint_id) or (colab_name and rs.name == colab_name)
            for rs in active_remote
        )
        now_iso = self.db.clock.now_iso()
        if still_alive:
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE sessions SET cleanup_state = 'CLEANUP_FAILED', updated_at = ? WHERE session_id = ?",
                    (now_iso, session_id),
                )
                conn.execute(
                    """
                    INSERT INTO release_attempts(release_id, session_id, endpoint_id, attempt_no, outcome, detail, created_at)
                    VALUES (?, ?, ?, 1, 'still_alive', 'Endpoint still listed after stop', ?)
                    """,
                    (f"rel_{secrets.token_hex(6)}", session_id, endpoint_id, now_iso),
                )
            return False

        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE sessions
                SET state = 'RELEASED', cleanup_state = 'RELEASED', slot_active = 0,
                    collection_protected = 0, released_at = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (now_iso, now_iso, session_id),
            )
            conn.execute(
                """
                INSERT INTO release_attempts(release_id, session_id, endpoint_id, attempt_no, outcome, detail, created_at)
                VALUES (?, ?, ?, 1, 'released', 'Verified absent from backend sessions', ?)
                """,
                (f"rel_{secrets.token_hex(6)}", session_id, endpoint_id, now_iso),
            )
        return True

    async def _collect_local_outputs(
        self,
        *,
        job: dict[str, Any],
        session_id: str,
        colab_name: str,
        cfg_file: Path,
        job_dir: str,
        declared_outputs: list[str],
    ) -> tuple[str, list[str], str | None]:
        """Protected collection for local backend: 3m grace, 10m absolute cap, 10 CU floor, per-file verify."""
        jid = job["job_id"]
        now = self.db.clock.now()
        grace_s = self.config.policy.collection.grace_s
        max_s = self.config.policy.collection.max_s

        # Preserve original started_at if collection record already exists (restart must NOT reset 10m clock! A17)
        with self.db.transaction() as conn:
            existing = conn.execute("SELECT * FROM collections WHERE job_id = ?", (jid,)).fetchone()
            if existing is None:
                started_at = now
                grace_dl = started_at + timedelta(seconds=grace_s)
                hard_dl = started_at + timedelta(seconds=max_s)
                conn.execute(
                    """
                    INSERT INTO collections(
                        job_id, session_id, owner_id, generation, started_at,
                        grace_deadline, hard_deadline, last_progress_at,
                        files_total, status, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                    """,
                    (
                        jid,
                        session_id,
                        self.worker_id,
                        self.lease_generation or 1,
                        format_rfc3339(started_at),
                        format_rfc3339(grace_dl),
                        format_rfc3339(hard_dl),
                        format_rfc3339(now),
                        len(declared_outputs),
                        format_rfc3339(now),
                    ),
                )
            else:
                hard_dl = parse_rfc3339(existing["hard_deadline"])
            conn.execute(
                "UPDATE sessions SET collection_protected = 1, updated_at = ? WHERE session_id = ?",
                (format_rfc3339(now), session_id),
            )

        # Download remote manifest first to get remote SHA-256 expectations
        manifest_local = self.config.paths.files_dir / "staging" / f"{jid}_manifest.json"
        expected_hashes: dict[str, str] = {}
        try:
            await self.provider.download_file(
                name=colab_name,
                remote_path=f"{job_dir}/_gpu_agent_manifest.json",
                local_path=manifest_local,
                config_file=cfg_file,
            )
            m_obj = json.loads(manifest_local.read_text(encoding="utf-8"))
            for entry in m_obj.get("outputs", []):
                expected_hashes[entry["path"]] = entry["sha256"]
        except Exception:
            pass
        finally:
            manifest_local.unlink(missing_ok=True)

        verified_paths: list[str] = []
        missing_paths: list[str] = []
        stop_reason: str | None = None
        bytes_rx = 0

        for idx, rel_out in enumerate(declared_outputs):
            cur_now = self.db.clock.now()
            if cur_now >= hard_dl:
                stop_reason = "COLLECTION_TIMEOUT"
                missing_paths.extend(declared_outputs[idx:])
                break
            # Check 10 CU reserve floor before starting next file download
            try:
                u = await self.provider.usage()
                if (
                    job["requested_accelerator"].upper() != "CPU"
                    and u.balance_cu <= self.config.policy.budget.reserve_cu_decimal
                ):
                    stop_reason = "RESERVE_PROTECTION"
                    missing_paths.extend(declared_outputs[idx:])
                    break
            except AppError:
                pass

            part_path = self.config.paths.files_dir / "staging" / f"{jid}_out_{idx}.part"
            try:
                await self.provider.download_file(
                    name=colab_name,
                    remote_path=f"{job_dir}/{rel_out}",
                    local_path=part_path,
                    config_file=cfg_file,
                )
                pub = self.file_service.publish_local_artifact(
                    workspace_id=job["workspace_id"],
                    owner_principal_id=job["owner_principal_id"],
                    job_id=jid,
                    logical_path=rel_out,
                    staged_part_path=part_path,
                    expected_sha256=expected_hashes.get(rel_out),
                )
                verified_paths.append(rel_out)
                bytes_rx += int(pub["size"])
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE collections
                        SET last_progress_at = ?, bytes_received = ?, files_completed = ?, updated_at = ?
                        WHERE job_id = ?
                        """,
                        (self.db.clock.now_iso(), bytes_rx, len(verified_paths), self.db.clock.now_iso(), jid),
                    )
            except AppError:
                part_path.unlink(missing_ok=True)
                missing_paths.append(rel_out)

        if not missing_paths:
            art_state = "VERIFIED"
            col_status = "COMPLETED"
        elif verified_paths:
            art_state = "PARTIAL"
            col_status = "PARTIAL"
        else:
            art_state = "FAILED"
            col_status = "FAILED"

        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE collections
                SET status = ?, stop_reason = ?, missing_json = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (col_status, stop_reason, json.dumps(missing_paths), self.db.clock.now_iso(), jid),
            )
        return art_state, missing_paths, stop_reason

    def _resolve_broker_ip(self) -> str:
        env_ip = os.environ.get("GPU_AGENT_DRIVE_BROKER_IP", "").strip()
        if env_ip:
            return env_ip
        host = urlparse(self.drive_broker_url).hostname
        if not host:
            return ""
        try:
            return socket.gethostbyname(host)
        except OSError:
            return ""

    def _resolve_drive_root_folder(self, workspace_id: str) -> str:
        with self.db.read_conn() as conn:
            wrow = conn.execute(
                "SELECT drive_root_folder_id FROM workspaces WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()
        root_id = (wrow["drive_root_folder_id"] if wrow else None) or self.config.policy.drive.root_folder_id
        if not root_id:
            raise AppError(ErrorCode.POLICY_DENIED, "Workspace has no bound Google Drive root folder ID", http_status=403)
        return str(root_id)

    async def _pull_drive_inputs(
        self,
        *,
        job_id: str,
        principal_id: str,
        endpoint_id: str,
        colab_name: str,
        cfg_file: Path,
        job_dir: str,
        drive_inputs: list[dict[str, Any]],
        tmp_stage: Path,
    ) -> None:
        """Download locked Google Drive inputs directly into Colab VM via gwscli."""
        if not drive_inputs or not isinstance(self.provider, SubprocessColabProvider):
            return
        if self.drive_creds is None:
            raise AppError(ErrorCode.POLICY_DENIED, "Drive credential service unavailable", http_status=503)

        boot = self.drive_creds.issue_bootstrap(
            job_id=job_id, endpoint_id=endpoint_id, attempt_no=1, principal_id=principal_id
        )
        boot_local = tmp_stage / "_boot_pull.tok"
        boot_local.write_text(boot, encoding="utf-8")
        if os.name != "nt":
            os.chmod(boot_local, 0o600)
        remote_boot = f"/content/.ga_boot_pull_{job_id}"
        await self._run_cancellable(
            job_id,
            self.provider.upload_file(
                name=colab_name, local_path=boot_local, remote_path=remote_boot, config_file=cfg_file
            ),
        )
        boot_local.unlink(missing_ok=True)

        pull_script = tmp_stage / "_drive_pull.py"
        pull_script.write_text(
            _VM_DRIVE_PULL_TEMPLATE.format(
                broker_fn=_VM_BROKER_EXCHANGE_FN,
                boot_path=remote_boot,
                broker_url=self.drive_broker_url,
                broker_ip=self._resolve_broker_ip(),
                job_id=job_id,
                endpoint=endpoint_id,
                attempt_no=1,
                job_dir=job_dir,
                items_json=json.dumps(drive_inputs),
            ),
            encoding="utf-8",
        )
        res = await self._run_cancellable(
            job_id,
            self.provider.exec_file(
                name=colab_name,
                script_path=pull_script,
                config_file=cfg_file,
                silence_timeout_s=120.0,
                wall_timeout_s=float(self.preparing_timeout_s),
            ),
        )
        pull_log = "\n".join(
            line for line in res.stdout.splitlines() if line.strip() != "GPU_AGENT_DRIVE_PULL_OK"
        )
        if pull_log:
            self._append_log(job_id, pull_log + "\n")
        if res.exit_code != 0 or "GPU_AGENT_DRIVE_PULL_OK" not in res.stdout:
            if res.stderr:
                self._append_log(job_id, f"[drive-pull] stderr: {res.stderr[-400:]}\n")
            raise AppError(
                ErrorCode.TRANSFER_FAILED,
                f"Direct Drive input pull failed (rc={res.exit_code})",
                http_status=502,
            )

    async def _collect_drive_outputs(
        self,
        *,
        job: dict[str, Any],
        session_id: str,
        endpoint_id: str,
        colab_name: str,
        cfg_file: Path,
        job_dir: str,
        declared_outputs: list[str],
    ) -> tuple[str, list[str], str | None]:
        """Protected collection for google_drive backend: VM -> Drive direct upload + VPS REST SHA-256 verify."""
        jid = job["job_id"]
        now = self.db.clock.now()
        grace_s = self.config.policy.collection.grace_s
        max_s = self.config.policy.collection.max_s

        with self.db.transaction() as conn:
            existing = conn.execute("SELECT * FROM collections WHERE job_id = ?", (jid,)).fetchone()
            if existing is None:
                started_at = now
                grace_dl = started_at + timedelta(seconds=grace_s)
                hard_dl = started_at + timedelta(seconds=max_s)
                conn.execute(
                    """
                    INSERT INTO collections(
                        job_id, session_id, owner_id, generation, started_at,
                        grace_deadline, hard_deadline, last_progress_at,
                        files_total, status, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                    """,
                    (
                        jid,
                        session_id,
                        self.worker_id,
                        self.lease_generation or 1,
                        format_rfc3339(started_at),
                        format_rfc3339(grace_dl),
                        format_rfc3339(hard_dl),
                        format_rfc3339(now),
                        len(declared_outputs),
                        format_rfc3339(now),
                    ),
                )
            conn.execute(
                "UPDATE sessions SET collection_protected = 1, updated_at = ? WHERE session_id = ?",
                (self.db.clock.now_iso(), session_id),
            )

        if self.drive_verifier is None:
            return "FAILED", list(declared_outputs), ErrorCode.POLICY_DENIED

        root_folder_id = self._resolve_drive_root_folder(job["workspace_id"])
        job_folder_id = await self.drive_verifier.create_folder(name=jid, parent_id=root_folder_id)

        uploaded_entries: list[dict[str, Any]] = []
        missing_paths: list[str] = []
        stop_reason: str | None = None

        if isinstance(self.provider, SubprocessColabProvider):
            if self.drive_creds is None:
                return "FAILED", list(declared_outputs), ErrorCode.POLICY_DENIED
            tmp_stage = self.config.paths.files_dir / "staging" / f"push_{jid}"
            tmp_stage.mkdir(parents=True, exist_ok=True)
            try:
                boot = self.drive_creds.issue_bootstrap(
                    job_id=jid, endpoint_id=endpoint_id, attempt_no=2, principal_id=job["owner_principal_id"]
                )
                boot_local = tmp_stage / "_boot_push.tok"
                boot_local.write_text(boot, encoding="utf-8")
                if os.name != "nt":
                    os.chmod(boot_local, 0o600)
                remote_boot = f"/content/.ga_boot_push_{jid}"
                await self.provider.upload_file(
                    name=colab_name, local_path=boot_local, remote_path=remote_boot, config_file=cfg_file
                )
                boot_local.unlink(missing_ok=True)

                push_script = tmp_stage / "_drive_push.py"
                push_script.write_text(
                    _VM_DRIVE_PUSH_TEMPLATE.format(
                        broker_fn=_VM_BROKER_EXCHANGE_FN,
                        boot_path=remote_boot,
                        broker_url=self.drive_broker_url,
                        broker_ip=self._resolve_broker_ip(),
                        job_id=jid,
                        endpoint=endpoint_id,
                        attempt_no=2,
                        job_dir=job_dir,
                        outputs_json=json.dumps(declared_outputs),
                        folder_id=job_folder_id,
                    ),
                    encoding="utf-8",
                )
                res = await self.provider.exec_file(
                    name=colab_name,
                    script_path=push_script,
                    config_file=cfg_file,
                    silence_timeout_s=120.0,
                    wall_timeout_s=float(self.config.policy.collection.max_s),
                )
                manifest_obj: dict[str, Any] | None = None
                push_lines: list[str] = []
                for line in res.stdout.splitlines():
                    if line.startswith("GPU_AGENT_DRIVE_UPLOAD_MANIFEST:"):
                        manifest_obj = json.loads(line.split("GPU_AGENT_DRIVE_UPLOAD_MANIFEST:", 1)[1])
                    elif line.strip():
                        push_lines.append(line)
                if push_lines:
                    self._append_log(jid, "\n".join(push_lines) + "\n")
                if manifest_obj is None:
                    self._append_log(jid, f"[drive-push] helper failed (rc={res.exit_code}): {res.stderr[-400:]}\n")
                    missing_paths = list(declared_outputs)
                    stop_reason = ErrorCode.TRANSFER_FAILED
                else:
                    uploaded_entries = list(manifest_obj.get("uploaded") or [])
                    missing_paths = list(manifest_obj.get("missing") or [])
                    for derr in manifest_obj.get("errors") or []:
                        self._append_log(
                            jid,
                            f"[drive-push] upload failed for {derr.get('path')} (rc={derr.get('rc')}): {derr.get('detail')}\n",
                        )
            except AppError as exc:
                missing_paths = list(declared_outputs)
                stop_reason = exc.code
            finally:
                for p in tmp_stage.glob("*"):
                    p.unlink(missing_ok=True)
                tmp_stage.rmdir()
        else:
            # Mock provider path (unit tests): pull small mock bytes, seed FakeDriveVerifier, then verify via verifier
            tmp_stage = self.config.paths.files_dir / "staging" / f"mockpush_{jid}"
            tmp_stage.mkdir(parents=True, exist_ok=True)
            try:
                import hashlib

                for rel_out in declared_outputs:
                    part_p = tmp_stage / f"{secrets.token_hex(6)}.part"
                    try:
                        await self.provider.download_file(
                            name=colab_name,
                            remote_path=f"{job_dir}/{rel_out}",
                            local_path=part_p,
                            config_file=cfg_file,
                        )
                        raw = part_p.read_bytes()
                        sha = hashlib.sha256(raw).hexdigest()
                        dfid = f"drv_{secrets.token_hex(8)}"
                        if isinstance(self.drive_verifier, FakeDriveVerifier):
                            self.drive_verifier.put(
                                DriveFileMetadata(
                                    file_id=dfid,
                                    name=Path(rel_out).name,
                                    size_bytes=len(raw),
                                    sha256=sha,
                                    head_revision_id=f"rev_{secrets.token_hex(4)}",
                                    parents=[job_folder_id],
                                    trashed=False,
                                )
                            )
                        uploaded_entries.append(
                            {"path": rel_out, "drive_file_id": dfid, "size": len(raw), "sha256": sha}
                        )
                    except AppError:
                        missing_paths.append(rel_out)
            finally:
                for p in tmp_stage.glob("*"):
                    p.unlink(missing_ok=True)
                tmp_stage.rmdir()

        verified_paths: list[str] = []
        bytes_rx = 0
        for entry in uploaded_entries:
            rel_out = str(entry["path"])
            dfid = str(entry["drive_file_id"])
            exp_size = int(entry["size"])
            exp_sha = str(entry["sha256"])
            try:
                meta = await self.drive_verifier.get_metadata(dfid)
                if (
                    meta.trashed
                    or meta.size_bytes != exp_size
                    or (meta.sha256 is not None and meta.sha256 != exp_sha)
                    or job_folder_id not in meta.parents
                ):
                    missing_paths.append(rel_out)
                    stop_reason = ErrorCode.TRANSFER_FAILED
                    continue
                self.file_service.publish_drive_artifact(
                    workspace_id=job["workspace_id"],
                    owner_principal_id=job["owner_principal_id"],
                    job_id=jid,
                    logical_path=rel_out,
                    drive_file_id=meta.file_id,
                    drive_revision_id=meta.head_revision_id,
                    size_bytes=meta.size_bytes,
                    sha256=meta.sha256 or exp_sha,
                )
                verified_paths.append(rel_out)
                bytes_rx += meta.size_bytes
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE collections
                        SET last_progress_at = ?, bytes_received = ?, files_completed = ?, updated_at = ?
                        WHERE job_id = ?
                        """,
                        (self.db.clock.now_iso(), bytes_rx, len(verified_paths), self.db.clock.now_iso(), jid),
                    )
            except AppError:
                missing_paths.append(rel_out)
                stop_reason = ErrorCode.TRANSFER_FAILED

        if not missing_paths:
            art_state = "VERIFIED"
            col_status = "COMPLETED"
        elif verified_paths:
            art_state = "PARTIAL"
            col_status = "PARTIAL"
        else:
            art_state = "FAILED"
            col_status = "FAILED"

        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE collections
                SET status = ?, stop_reason = ?, missing_json = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (col_status, stop_reason, json.dumps(missing_paths), self.db.clock.now_iso(), jid),
            )
        return art_state, missing_paths, stop_reason

    async def process_next_job(self) -> str | None:
        """Dequeue and execute one queued job end-to-end (returns job_id or None if queue empty)."""
        job = self.claim_next_queued_job()
        if job is None:
            return None
        return await self.run_claimed_job(job)

    async def _reconcile_uncertain_allocation(
        self,
        *,
        jid: str,
        session_id: str,
        colab_name: str,
        cfg_file: Path,
        is_gpu: bool,
        budget_reserved: bool,
        cancelled_by_user: bool,
        reason_message: str,
    ) -> None:
        """Verify backend after new_session timeout or mid-provisioning cancel so jobs & CU don't hang in UNKNOWN."""
        # Check if CLI already persisted an endpoint in the isolated state file before timing out/cancelling
        local_ep: str | None = None
        if cfg_file.is_file():
            try:
                state_obj = json.loads(cfg_file.read_text(encoding="utf-8"))
                entry = state_obj.get(colab_name) or {}
                ep_val = str(entry.get("endpoint") or "").strip()
                if ep_val:
                    local_ep = ep_val
            except Exception:
                local_ep = None

        remote_sessions: list[RemoteSessionInfo] | None = None
        try:
            remote_sessions = await self.provider.sessions()
        except AppError:
            remote_sessions = None

        if remote_sessions is not None:
            matched = next(
                (
                    rs
                    for rs in remote_sessions
                    if (local_ep and rs.endpoint == local_ep) or rs.name == colab_name
                ),
                None,
            )
            if matched is not None:
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE sessions SET endpoint_id = ?, actual_accelerator = ?, updated_at = ? WHERE session_id = ?",
                        (matched.endpoint, matched.hardware, self.db.clock.now_iso(), session_id),
                    )
                released = await self._stop_and_verify_session(session_id)
                if released:
                    if budget_reserved and self.budget_service is not None:
                        self.budget_service.settle_reservation(target_id=jid, actual_used_cu=Decimal("0"))
                    self.notify_session_released(is_gpu=is_gpu)
                    if cancelled_by_user or self._is_cancel_requested(jid):
                        now_iso = self.db.clock.now_iso()
                        with self.db.transaction() as conn:
                            conn.execute(
                                """
                                UPDATE jobs
                                SET state = 'CANCELLED', stage = 'CANCELLED', execution_state = 'CANCELLED',
                                    cleanup_state = 'RELEASED', error_json = NULL,
                                    finished_at = COALESCE(finished_at, ?), updated_at = ?
                                WHERE job_id = ?
                                """,
                                (now_iso, now_iso, jid),
                            )
                    else:
                        self._set_job_error(
                            jid,
                            state="FAILED",
                            code=ErrorCode.ALLOCATION_UNKNOWN,
                            message=f"{reason_message}; verified remote VM stopped and released",
                            execution_state="FAILED",
                            cleanup_state="RELEASED",
                        )
                    return
                # Stop failed -> keep RELEASING/CLEANUP_FAILED for Watchdog retry
                self._set_job_error(
                    jid,
                    state="CLEANING",
                    code=ErrorCode.CLEANUP_FAILED,
                    message=f"{reason_message}; failed to confirm remote VM release",
                    execution_state="CANCELLED" if cancelled_by_user else "UNKNOWN",
                    cleanup_state="CLEANUP_FAILED",
                )
                return

            # No direct match -> check whether any unattributed remote session of same GPU/CPU class exists
            with self.db.read_conn() as conn:
                managed_eps = {
                    r["endpoint_id"]
                    for r in conn.execute(
                        "SELECT endpoint_id FROM sessions WHERE endpoint_id IS NOT NULL AND released_at IS NULL"
                    ).fetchall()
                }
                managed_names = {
                    r["colab_name"]
                    for r in conn.execute(
                        "SELECT colab_name FROM sessions WHERE colab_name IS NOT NULL AND released_at IS NULL AND session_id != ?",
                        (session_id,),
                    ).fetchall()
                }
            unattributed_same_class = [
                rs
                for rs in remote_sessions
                if rs.endpoint not in managed_eps
                and rs.name not in managed_names
                and ((rs.variant.upper() == "GPU" or rs.hardware.upper() != "CPU") == is_gpu)
            ]
            if not unattributed_same_class:
                # Proven absent on Google backend! Free slot and reservation immediately.
                now_iso = self.db.clock.now_iso()
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE sessions
                        SET state = 'RELEASED', cleanup_state = 'NOT_ALLOCATED', slot_active = 0,
                            colab_name = NULL, released_at = ?, updated_at = ?
                        WHERE session_id = ?
                        """,
                        (now_iso, now_iso, session_id),
                    )
                if budget_reserved and self.budget_service is not None:
                    self.budget_service.settle_reservation(target_id=jid, actual_used_cu=Decimal("0"))
                self.notify_session_released(is_gpu=is_gpu)
                if cancelled_by_user or self._is_cancel_requested(jid):
                    with self.db.transaction() as conn:
                        conn.execute(
                            """
                            UPDATE jobs
                            SET state = 'CANCELLED', stage = 'CANCELLED', execution_state = 'CANCELLED',
                                cleanup_state = 'NOT_ALLOCATED', error_json = NULL,
                                finished_at = COALESCE(finished_at, ?), updated_at = ?
                            WHERE job_id = ?
                            """,
                            (now_iso, now_iso, jid),
                        )
                else:
                    self._set_job_error(
                        jid,
                        state="FAILED",
                        code=ErrorCode.ALLOCATION_UNKNOWN,
                        message=f"{reason_message}; verified no remote VM was allocated",
                        execution_state="FAILED",
                        artifact_state="NONE",
                        cleanup_state="NOT_ALLOCATED",
                    )
                return

        # Conservative fallback: backend unreachable or ambiguous unattributed VM exists -> mark UNKNOWN for Watchdog
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET state = 'UNKNOWN', cleanup_state = 'UNKNOWN', updated_at = ? WHERE session_id = ?",
                (self.db.clock.now_iso(), session_id),
            )
        self._set_job_error(
            jid,
            state="CANCEL_REQUESTED" if cancelled_by_user else "UNKNOWN",
            code=ErrorCode.ALLOCATION_UNKNOWN,
            message=reason_message,
            execution_state="CANCELLED" if cancelled_by_user else "UNKNOWN",
            cleanup_state="UNKNOWN",
        )

    async def run_claimed_job(self, job: dict[str, Any]) -> str:
        """Execute an already-claimed job concurrently with rolling CU billing and upstream cap backoff."""
        jid = job["job_id"]
        declared_outputs: list[str] = json.loads(job["outputs_json"])
        dependencies: list[str] = json.loads(job["dependencies_json"])
        args: list[str] = json.loads(job["args_json"])

        try:
            inputs, is_gpu, balance_before = await self._preflight(job)
        except AppError as exc:
            # Re-queue if temporary resource contention; otherwise fail without calling new_session!
            if exc.retryable:
                self._requeue_job(jid, waiting_reason="WAITING_EXTERNAL_GPU")
            else:
                self._set_job_error(
                    jid,
                    state="FAILED",
                    code=exc.code,
                    message=exc.message,
                    execution_state="FAILED",
                    artifact_state="NONE",
                    cleanup_state="NOT_ALLOCATED",
                )
            return jid

        budget_reserved = False
        rolling_slice_s = self.config.policy.budget.rolling_slice_s
        initial_slice_s = min(int(job["timeout_s"]), rolling_slice_s)
        if is_gpu and self.budget_service is not None:
            try:
                self.budget_service.reserve_for_allocation(
                    target_id=jid,
                    accelerator=job["requested_accelerator"],
                    duration_s=initial_slice_s,
                    account_balance_cu=balance_before,
                )
                budget_reserved = True
            except AppError as exc:
                if exc.code == ErrorCode.BUDGET_LOW and exc.retryable:
                    self._requeue_job(jid, waiting_reason="WAITING_BUDGET_SETTLEMENT")
                    self._set_runtime_backoff(
                        is_gpu=True,
                        until=self.db.clock.now() + timedelta(seconds=min(15.0, self.upstream_backoff_s)),
                        reason="WAITING_BUDGET_SETTLEMENT",
                    )
                    return jid
                self._set_job_error(
                    jid,
                    state="FAILED",
                    code=exc.code,
                    message=exc.message,
                    execution_state="FAILED",
                    artifact_state="NONE",
                    cleanup_state="NOT_ALLOCATED",
                )
                return jid

        # Reserve session row + enforce optional local concurrency cap atomically before provisioning
        session_id = f"sess_{secrets.token_hex(6)}"
        colab_name = f"ga-{session_id[-8:]}"
        cfg_file = self._session_config_file(session_id)
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        idle_s = self.config.policy.idle_minutes.seconds_for(job["requested_accelerator"])
        has_heavy_prep = any(it.get("source") == "google_drive" for it in inputs) or bool(dependencies)
        prep_buffer_s = self.preparing_timeout_s if has_heavy_prep else 180
        max_gpu = self.config.policy.allocation.max_gpu_sessions
        max_cpu = self.config.policy.allocation.max_cpu_sessions

        try:
            with self.db.transaction() as conn:
                if is_gpu and max_gpu > 0:
                    active_gpu = int(
                        conn.execute(
                            "SELECT COUNT(*) FROM sessions WHERE is_gpu_slot = 1 AND slot_active = 1"
                        ).fetchone()[0]
                    )
                    if active_gpu >= max_gpu:
                        raise RuntimeError("LOCAL_GPU_CAP")
                elif not is_gpu and max_cpu > 0:
                    active_cpu = int(
                        conn.execute(
                            "SELECT COUNT(*) FROM sessions WHERE is_gpu_slot = 0 AND released_at IS NULL AND state IN ('ALLOCATING','READY','BUSY','RELEASING')"
                        ).fetchone()[0]
                    )
                    if active_cpu >= max_cpu:
                        raise RuntimeError("LOCAL_CPU_CAP")
                conn.execute(
                    """
                    INSERT INTO sessions(
                        session_id, workspace_id, owner_principal_id, colab_name,
                        requested_accelerator, state, cleanup_state, is_gpu_slot, slot_active,
                        idle_timeout_s, hard_deadline, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'ALLOCATING', 'PENDING', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        job["workspace_id"],
                        job["owner_principal_id"],
                        colab_name,
                        job["requested_accelerator"],
                        1 if is_gpu else 0,
                        1 if is_gpu else 0,
                        idle_s,
                        format_rfc3339(now + timedelta(seconds=int(job["timeout_s"]) + prep_buffer_s)),
                        now_iso,
                        now_iso,
                    ),
                )
                conn.execute(
                    """
                    UPDATE jobs
                    SET session_id = ?, state = 'PROVISIONING', stage = 'PROVISIONING',
                        waiting_reason = NULL, started_at = ?, updated_at = ?
                    WHERE job_id = ?
                    """,
                    (session_id, now_iso, now_iso, jid),
                )
        except Exception:
            if budget_reserved and self.budget_service is not None:
                self.budget_service.settle_reservation(target_id=jid, actual_used_cu=Decimal("0"))
            self._requeue_job(jid, waiting_reason="WAITING_LOCAL_SLOT")
            return jid

        # Provision Colab VM (Google enforces upstream concurrent limits dynamically!)
        try:
            remote_info: RemoteSessionInfo = await self._run_cancellable(
                jid,
                self.provider.new_session(
                    name=colab_name,
                    accelerator=job["requested_accelerator"],
                    config_file=cfg_file,
                ),
            )
            self._job_retry_counts.pop(jid, None)
        except _JobCancelled:
            await self._reconcile_uncertain_allocation(
                jid=jid,
                session_id=session_id,
                colab_name=colab_name,
                cfg_file=cfg_file,
                is_gpu=is_gpu,
                budget_reserved=budget_reserved,
                cancelled_by_user=True,
                reason_message="Job cancelled while provisioning Colab VM",
            )
            return jid
        except AppError as exc:
            if exc.code == ErrorCode.ALLOCATION_UNKNOWN:
                # Verify backend immediately: if proven absent or cleanly stopped, free slot & budget reservation!
                await self._reconcile_uncertain_allocation(
                    jid=jid,
                    session_id=session_id,
                    colab_name=colab_name,
                    cfg_file=cfg_file,
                    is_gpu=is_gpu,
                    budget_reserved=budget_reserved,
                    cancelled_by_user=self._is_cancel_requested(jid),
                    reason_message=exc.message,
                )
                return jid

            if budget_reserved and self.budget_service is not None:
                self.budget_service.settle_reservation(target_id=jid, actual_used_cu=Decimal("0"))
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE sessions SET state = 'RELEASED', cleanup_state = 'NOT_ALLOCATED', slot_active = 0, colab_name = NULL, released_at = ?, updated_at = ? WHERE session_id = ?",
                    (self.db.clock.now_iso(), self.db.clock.now_iso(), session_id),
                )
                other_active = int(
                    conn.execute(
                        """
                        SELECT COUNT(*) FROM sessions
                        WHERE session_id != ? AND is_gpu_slot = ? AND released_at IS NULL
                          AND state IN ('ALLOCATING', 'READY', 'BUSY', 'RELEASING')
                        """,
                        (session_id, 1 if is_gpu else 0),
                    ).fetchone()[0]
                )

            if exc.code == ErrorCode.RESOURCE_UNAVAILABLE and exc.retryable:
                if other_active > 0:
                    # Upstream Google concurrency limit reached while other sessions are active -> queue gracefully!
                    self._requeue_job(jid, waiting_reason="WAITING_UPSTREAM_CAPACITY", clear_session=True)
                    self._set_runtime_backoff(
                        is_gpu=is_gpu,
                        until=self.db.clock.now() + timedelta(seconds=self.upstream_backoff_s),
                        reason="WAITING_UPSTREAM_CAPACITY",
                    )
                    return jid
                retries = self._job_retry_counts.get(jid, 0)
                if retries < 2:
                    self._job_retry_counts[jid] = retries + 1
                    self._requeue_job(jid, waiting_reason="WAITING_UPSTREAM_RETRY", clear_session=True)
                    self._set_runtime_backoff(
                        is_gpu=is_gpu,
                        until=self.db.clock.now() + timedelta(seconds=min(20.0, self.upstream_backoff_s)),
                        reason="WAITING_UPSTREAM_RETRY",
                    )
                    return jid
                self._job_retry_counts.pop(jid, None)

            self._set_job_error(
                jid,
                state="FAILED",
                code=exc.code,
                message=exc.message,
                execution_state="FAILED",
                cleanup_state="NOT_ALLOCATED",
            )
            return jid

        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE sessions
                SET endpoint_id = ?, actual_accelerator = ?, machine_shape = ?,
                    state = 'BUSY', updated_at = ?
                WHERE session_id = ?
                """,
                (remote_info.endpoint, remote_info.hardware, remote_info.shape, self.db.clock.now_iso(), session_id),
            )
            conn.execute(
                """
                UPDATE jobs
                SET actual_accelerator = ?, state = 'PREPARING', stage = 'PREPARING',
                    waiting_reason = NULL, updated_at = ?
                WHERE job_id = ?
                """,
                (remote_info.hardware, self.db.clock.now_iso(), jid),
            )

        # Rolling 30-min budget ticker for long-running GPU jobs (settles elapsed slice & guards daily/reserve floor)
        billing_acc = remote_info.hardware or job["requested_accelerator"]
        billing_state: dict[str, Any] = {
            "last_roll_at": now,
            "last_balance": balance_before,
            "already_billed_cu": Decimal("0"),
            "exhausted_msg": None,
        }
        budget_exhausted = asyncio.Event()
        rolling_stop = asyncio.Event()
        rolling_task: asyncio.Task[None] | None = None

        async def _rolling_budget_loop() -> None:
            while not rolling_stop.is_set():
                try:
                    await asyncio.wait_for(rolling_stop.wait(), timeout=self.rolling_poll_s)
                    break
                except asyncio.TimeoutError:
                    pass
                if not budget_reserved or self.budget_service is None:
                    break
                cur_now = self.db.clock.now()
                elapsed_delta_s = int((cur_now - billing_state["last_roll_at"]).total_seconds())
                if elapsed_delta_s <= 0:
                    continue
                cur_bal = billing_state["last_balance"]
                try:
                    u_snap = await self.provider.usage()
                    cur_bal = u_snap.balance_cu
                    with self.db.transaction() as conn:
                        conn.execute(
                            """
                            INSERT INTO usage_samples(balance_cu, account_rate_cu_h, active_count, observed_at)
                            VALUES (?, ?, ?, ?)
                            """,
                            (
                                str(u_snap.balance_cu),
                                str(u_snap.account_rate_cu_h),
                                u_snap.active_count,
                                u_snap.observed_at,
                            ),
                        )
                except AppError:
                    pass
                bal_drop_delta = max(Decimal("0"), billing_state["last_balance"] - cur_bal)
                rem_run_s = max(
                    0,
                    int(job["timeout_s"]) - int((cur_now - now).total_seconds()),
                )
                next_slice = min(rem_run_s, rolling_slice_s) if rem_run_s > 0 else rolling_slice_s
                try:
                    charged_d, _ = self.budget_service.roll_reservation(
                        target_id=jid,
                        accelerator=billing_acc,
                        elapsed_since_last_s=elapsed_delta_s,
                        next_slice_s=next_slice,
                        account_balance_cu=cur_bal,
                        balance_drop_delta_cu=bal_drop_delta,
                    )
                    billing_state["last_roll_at"] = cur_now
                    billing_state["last_balance"] = cur_bal
                    billing_state["already_billed_cu"] += charged_d
                except AppError as exc:
                    billing_state["last_roll_at"] = cur_now
                    billing_state["last_balance"] = cur_bal
                    billing_state["exhausted_msg"] = exc.message
                    budget_exhausted.set()
                    break

        if budget_reserved and self.budget_service is not None:
            rolling_task = asyncio.create_task(_rolling_budget_loop())

        # Prepare inputs & launcher in isolated remote directory /content/jobs/{job_id}/
        job_dir = f"/content/jobs/{jid}"
        tmp_stage = self.config.paths.files_dir / "staging" / f"run_{jid}"
        tmp_stage.mkdir(parents=True, exist_ok=True)
        exec_state = "FAILED"
        exit_code: int | None = None
        exec_error: tuple[str, str] | None = None
        script_started = False
        cancelled = False

        try:
            if self._is_cancel_requested(jid):
                raise _JobCancelled()

            # Batch-create remote job directory + all input/output parent subdirectories in one exec with retry!
            needed_dirs = [job_dir]
            for item in inputs:
                if "/" in item["path"]:
                    needed_dirs.append(f"{job_dir}/{item['path'].rsplit('/', 1)[0]}")
            for out_rel in declared_outputs:
                if "/" in out_rel:
                    needed_dirs.append(f"{job_dir}/{out_rel.rsplit('/', 1)[0]}")
            await self._exec_mkdir_batch(
                job_id=jid,
                colab_name=colab_name,
                cfg_file=cfg_file,
                dirs=needed_dirs,
                tmp_stage=tmp_stage,
            )

            for item in inputs:
                if item["source"] == "local":
                    with self.db.read_conn() as conn:
                        f_rec = dict(
                            conn.execute("SELECT * FROM files WHERE file_id = ?", (item["file_id"],)).fetchone()
                        )
                    local_src = self.file_service.resolve_local_file_path(f_rec)
                    remote_dst = f"{job_dir}/{item['path']}"
                    await self._run_cancellable(
                        jid,
                        self.provider.upload_file(
                            name=colab_name, local_path=local_src, remote_path=remote_dst, config_file=cfg_file
                        ),
                        budget_exhausted=budget_exhausted,
                    )

            drive_inputs = [it for it in inputs if it.get("source") == "google_drive"]
            if drive_inputs:
                await self._pull_drive_inputs(
                    job_id=jid,
                    principal_id=job["owner_principal_id"],
                    endpoint_id=remote_info.endpoint,
                    colab_name=colab_name,
                    cfg_file=cfg_file,
                    job_dir=job_dir,
                    drive_inputs=drive_inputs,
                    tmp_stage=tmp_stage,
                )

            spec_local = tmp_stage / "_gpu_agent_spec.json"
            spec_local.write_text(
                json.dumps(
                    {
                        "job_id": jid,
                        "job_dir": job_dir,
                        "entrypoint": job["entrypoint"],
                        "args": args,
                        "outputs": declared_outputs,
                    }
                ),
                encoding="utf-8",
            )
            await self._run_cancellable(
                jid,
                self.provider.upload_file(
                    name=colab_name,
                    local_path=spec_local,
                    remote_path=f"{job_dir}/_gpu_agent_spec.json",
                    config_file=cfg_file,
                ),
                budget_exhausted=budget_exhausted,
            )

            if dependencies:
                dep_res = await self._run_cancellable(
                    jid,
                    self.provider.install_packages(
                        name=colab_name, packages=dependencies, config_file=cfg_file
                    ),
                    budget_exhausted=budget_exhausted,
                )
                self._append_log(jid, dep_res.stdout + dep_res.stderr)
                if dep_res.exit_code != 0:
                    raise AppError(
                        ErrorCode.TRANSFER_FAILED,
                        f"Dependency installation failed (rc={dep_res.exit_code})",
                        http_status=500,
                    )

            if self._is_cancel_requested(jid):
                raise _JobCancelled()
            if budget_exhausted.is_set():
                raise _BudgetExhausted()

            # Reset session hard_deadline to start from RUNNING so PREPARING does not eat into timeout_s!
            run_now = self.db.clock.now()
            run_now_iso = format_rfc3339(run_now)
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE sessions SET hard_deadline = ?, updated_at = ? WHERE session_id = ?",
                    (format_rfc3339(run_now + timedelta(seconds=int(job["timeout_s"]))), run_now_iso, session_id),
                )
                conn.execute(
                    "UPDATE jobs SET state = 'RUNNING', stage = 'RUNNING', updated_at = ? WHERE job_id = ? AND state != 'CANCEL_REQUESTED'",
                    (run_now_iso, jid),
                )

            launcher_local = tmp_stage / "_gpu_agent_run.py"
            launcher_local.write_text(
                _REMOTE_LAUNCHER_TEMPLATE.format(spec_path=f"{job_dir}/_gpu_agent_spec.json"),
                encoding="utf-8",
            )
            script_started = True
            res = await self._run_cancellable(
                jid,
                self.provider.exec_file(
                    name=colab_name,
                    script_path=launcher_local,
                    config_file=cfg_file,
                    silence_timeout_s=0.0,
                    wall_timeout_s=float(job["timeout_s"]),
                ),
                budget_exhausted=budget_exhausted,
            )
            self._append_log(jid, res.stdout + res.stderr)
            exit_code = res.exit_code
            exec_state = "SUCCEEDED" if res.exit_code == 0 else "FAILED"
            if res.exit_code != 0:
                exec_error = ("EXECUTION_FAILED", f"Script exited with code {res.exit_code}")
        except _JobCancelled:
            cancelled = True
            exec_state = "CANCELLED"
            exec_error = None
            self._append_log(jid, "[cancel] Job cancelled by request; releasing VM.\n")
        except _BudgetExhausted:
            exec_state = "FAILED"
            exec_error = (
                ErrorCode.BUDGET_LOW,
                billing_state["exhausted_msg"] or "Daily CU budget or reserve floor reached; stopped gracefully",
            )
            self._append_log(
                jid,
                "[budget] Daily CU budget or account reserve floor reached; stopping execution and collecting available artifacts.\n",
            )
        except AppError as exc:
            exec_state = "RUNTIME_LOST" if exc.code == ErrorCode.RUNTIME_LOST else "FAILED"
            exec_error = (exc.code, exc.message)
        finally:
            rolling_stop.set()
            if rolling_task is not None:
                try:
                    await rolling_task
                except Exception:
                    pass
            for p in tmp_stage.glob("*"):
                p.unlink(missing_ok=True)
            tmp_stage.rmdir()

        # Atomically transition to COLLECTING only if the user script actually ran (never on PREPARING failure or cancel)!
        art_state = "NONE"
        missing_outputs: list[str] = []
        col_stop_reason: str | None = None

        if declared_outputs and script_started and not cancelled and exec_state != "RUNTIME_LOST":
            with self.db.transaction() as conn:
                conn.execute(
                    """
                    UPDATE jobs
                    SET state = 'COLLECTING', stage = 'COLLECTING', execution_state = ?,
                        exit_code = ?, updated_at = ?
                    WHERE job_id = ?
                    """,
                    (exec_state, exit_code, self.db.clock.now_iso(), jid),
                )
            if job["storage_backend"] == "google_drive":
                art_state, missing_outputs, col_stop_reason = await self._collect_drive_outputs(
                    job=job,
                    session_id=session_id,
                    endpoint_id=remote_info.endpoint,
                    colab_name=colab_name,
                    cfg_file=cfg_file,
                    job_dir=job_dir,
                    declared_outputs=declared_outputs,
                )
            else:
                art_state, missing_outputs, col_stop_reason = await self._collect_local_outputs(
                    job=job,
                    session_id=session_id,
                    colab_name=colab_name,
                    cfg_file=cfg_file,
                    job_dir=job_dir,
                    declared_outputs=declared_outputs,
                )
        elif declared_outputs and exec_state == "RUNTIME_LOST":
            art_state = "FAILED"

        # Stop & verify remote endpoint disappearance!
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET state = 'CLEANING', stage = 'CLEANING', execution_state = ?,
                    exit_code = ?, artifact_state = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (exec_state, exit_code, art_state, self.db.clock.now_iso(), jid),
            )

        released = await self._stop_and_verify_session(session_id)
        cleanup_state = "RELEASED" if released else "CLEANUP_FAILED"

        # Settle remaining unbilled GPU CU delta and immediately refresh usage_samples!
        if budget_reserved and self.budget_service is not None:
            rem_elapsed_s = int((self.db.clock.now() - billing_state["last_roll_at"]).total_seconds())
            if billing_state["already_billed_cu"] == Decimal("0"):
                rem_elapsed_s = max(1, rem_elapsed_s)
            else:
                rem_elapsed_s = max(0, rem_elapsed_s)
            bal_drop_delta = Decimal("0")
            try:
                usage_after = await self.provider.usage()
                total_bal_drop = max(Decimal("0"), balance_before - usage_after.balance_cu)
                bal_drop_delta = max(Decimal("0"), total_bal_drop - billing_state["already_billed_cu"])
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO usage_samples(balance_cu, account_rate_cu_h, active_count, observed_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (
                            str(usage_after.balance_cu),
                            str(usage_after.account_rate_cu_h),
                            usage_after.active_count,
                            usage_after.observed_at,
                        ),
                    )
            except AppError:
                pass
            est_delta = (
                self.budget_service.estimate_cu(billing_acc, rem_elapsed_s)
                if rem_elapsed_s > 0
                else Decimal("0")
            )
            self.budget_service.settle_reservation(
                target_id=jid, actual_used_cu=est_delta, balance_drop_cu=bal_drop_delta
            )

        # Clear upstream backoff immediately so waiting queued jobs can grab the freed Google slot!
        if released:
            self.notify_session_released(is_gpu=is_gpu)

        # Revoke any Drive bootstraps tied to this job
        if self.drive_creds is not None:
            self.drive_creds.revoke_job_bootstraps(jid)

        # Invariant (A06): Independent job SUCCEEDED requires exec SUCCEEDED AND artifacts NONE/VERIFIED AND RELEASED!
        now_iso = self.db.clock.now_iso()
        if not released:
            final_state = "CLEANING"
            err_obj = {"code": ErrorCode.CLEANUP_FAILED, "message": "Failed to confirm remote instance release"}
        elif cancelled:
            final_state = "CANCELLED"
            err_obj = None
        elif exec_state == "RUNTIME_LOST":
            final_state = "RUNTIME_LOST"
            err_obj = {"code": ErrorCode.RUNTIME_LOST, "message": exec_error[1] if exec_error else "Runtime lost"}
        elif exec_state != "SUCCEEDED":
            final_state = "TIMED_OUT" if exec_error and exec_error[0] == ErrorCode.EXECUTION_TIMEOUT else "FAILED"
            err_obj = {"code": exec_error[0] if exec_error else "EXECUTION_FAILED", "message": exec_error[1] if exec_error else "Execution failed"}
        elif declared_outputs and art_state != "VERIFIED":
            final_state = "FAILED"
            err_code = col_stop_reason or ErrorCode.OUTPUT_MISSING
            err_obj = {
                "code": err_code,
                "message": f"Artifact collection incomplete ({art_state}); missing: {missing_outputs}",
            }
        else:
            final_state = "SUCCEEDED"
            err_obj = None

        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET state = ?, stage = ?, execution_state = ?, exit_code = ?,
                    artifact_state = ?, cleanup_state = ?, error_json = ?,
                    finished_at = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (
                    final_state,
                    final_state,
                    exec_state,
                    exit_code,
                    art_state,
                    cleanup_state,
                    json.dumps(err_obj) if err_obj else None,
                    now_iso if final_state != "CLEANING" else None,
                    now_iso,
                    jid,
                ),
            )
        return jid
