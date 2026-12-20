"""P1.2 SQLite WAL, migrations, online backup, idempotency, leases, and P0 CLI fixture tests."""

from __future__ import annotations

import json
import sqlite3
from decimal import Decimal
from pathlib import Path

import pytest

from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.providers.colab.protocol import (
    parse_sessions_output,
    parse_usage_output,
    parse_version_output,
)
from gpu_agent_mcp.security.authz import IdentityService
from gpu_agent_mcp.storage.db import Database

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_sqlite_wal_upgrade_rollback_and_backup(tmp_path: Path, fake_clock: FakeClock) -> None:
    db = Database(tmp_path / "state" / "test.db", clock=fake_clock)
    assert db.schema_version() == 0

    ver = db.migrate()
    assert ver == 5
    with db.read_conn() as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        assert mode.lower() == "wal"
        assert fk == 1

    # Seed a principal, take consistent online backup, verify restored backup has data
    ident = IdentityService(db, hmac_secret="s" * 40)
    created = ident.create_principal(name="openclaw")
    backup_path = db.backup_to(tmp_path / "backup" / "snapshot.db")
    restored = Database(backup_path, clock=fake_clock)
    assert restored.schema_version() == 5
    with restored.read_conn() as conn:
        row = conn.execute(
            "SELECT name FROM principals WHERE principal_id = ?", (created["principal_id"],)
        ).fetchone()
        assert row is not None and row["name"] == "openclaw"

    # Rollback to 0 and re-upgrade cleanly
    assert db.rollback(0) == 0
    with db.read_conn() as conn:
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "principals" not in tables
    assert db.migrate() == 5


def test_multi_active_gpu_slots_allowed_after_migration_005(db: Database) -> None:
    ident = IdentityService(db, hmac_secret="s" * 40)
    bot = ident.create_principal(name="gpu_bot")
    now = db.clock.now_iso()

    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO sessions(
                session_id, workspace_id, owner_principal_id, requested_accelerator,
                state, is_gpu_slot, slot_active, idle_timeout_s, created_at, updated_at
            ) VALUES ('sess_1', ?, ?, 'T4', 'READY', 1, 1, 300, ?, ?)
            """,
            (bot["private_workspace_id"], bot["principal_id"], now, now),
        )
        conn.execute(
            """
            INSERT INTO sessions(
                session_id, workspace_id, owner_principal_id, requested_accelerator,
                state, is_gpu_slot, slot_active, idle_timeout_s, created_at, updated_at
            ) VALUES ('sess_2', ?, ?, 'L4', 'ALLOCATING', 1, 1, 180, ?, ?)
            """,
            (bot["private_workspace_id"], bot["principal_id"], now, now),
        )
        active = conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE is_gpu_slot = 1 AND slot_active = 1"
        ).fetchone()[0]
        assert active == 2


def test_idempotency_deduplication_and_conflict(db: Database) -> None:
    ident = IdentityService(db, hmac_secret="s" * 40)
    bot = ident.create_principal(name="dedup_bot")
    created_calls = 0

    def creator(conn: sqlite3.Connection) -> tuple[str, dict]:
        nonlocal created_calls
        created_calls += 1
        jid = f"job_{created_calls:02d}"
        now = db.clock.now_iso()
        conn.execute(
            """
            INSERT INTO jobs(
                job_id, workspace_id, owner_principal_id, requested_accelerator,
                state, created_at, updated_at
            ) VALUES (?, ?, ?, 'CPU', 'QUEUED', ?, ?)
            """,
            (jid, bot["private_workspace_id"], bot["principal_id"], now, now),
        )
        return jid, {"job_id": jid, "state": "QUEUED"}

    r1, replayed1 = db.idempotent_execute(
        principal_id=bot["principal_id"],
        tool="submit_job",
        request_id="req-001",
        params={"accelerator": "CPU", "entrypoint": "main.py"},
        creator=creator,
    )
    r2, replayed2 = db.idempotent_execute(
        principal_id=bot["principal_id"],
        tool="submit_job",
        request_id="req-001",
        params={"entrypoint": "main.py", "accelerator": "CPU"},  # key order invariant
        creator=creator,
    )
    assert created_calls == 1
    assert replayed1 is False and replayed2 is True
    assert r1 == r2 == {"job_id": "job_01", "state": "QUEUED"}

    with pytest.raises(AppError) as exc_info:
        db.idempotent_execute(
            principal_id=bot["principal_id"],
            tool="submit_job",
            request_id="req-001",
            params={"accelerator": "T4", "entrypoint": "main.py"},
            creator=creator,
        )
    assert exc_info.value.code == ErrorCode.IDEMPOTENCY_CONFLICT
    assert created_calls == 1


def test_lease_fencing_generations(db: Database, fake_clock: FakeClock) -> None:
    gen1 = db.acquire_lease("worker:scheduler", "worker-A", ttl_s=90)
    assert gen1 == 1
    assert db.acquire_lease("worker:scheduler", "worker-B", ttl_s=90) is None
    assert db.check_lease("worker:scheduler", "worker-A", 1) is True

    fake_clock.advance(seconds=91)
    assert db.check_lease("worker:scheduler", "worker-A", 1) is False
    gen2 = db.acquire_lease("worker:scheduler", "worker-B", ttl_s=90)
    assert gen2 == 2
    assert db.renew_lease("worker:scheduler", "worker-A", 1, ttl_s=90) is False
    assert db.renew_lease("worker:scheduler", "worker-B", 2, ttl_s=90) is True


async def test_p0_cli_fixtures_and_mock_provider(tmp_path: Path, fake_clock: FakeClock) -> None:
    fixtures = json.loads(
        (REPO_ROOT / "docs" / "p0" / "fixtures" / "cli_outputs.json").read_text(encoding="utf-8")
    )
    cmds = fixtures["commands"]

    assert parse_version_output(cmds["version"]["stdout"]) == "0.8.1"
    assert parse_sessions_output(cmds["sessions_empty"]["stdout"]) == []

    cpu_sessions = parse_sessions_output(cmds["sessions_single_cpu"]["stdout"])
    assert len(cpu_sessions) == 1 and cpu_sessions[0].hardware == "CPU"

    t4_sessions = parse_sessions_output(cmds["sessions_single_t4"]["stdout"])
    assert len(t4_sessions) == 1
    assert t4_sessions[0].hardware == "T4" and t4_sessions[0].variant == "GPU"

    multi = parse_sessions_output(cmds["sessions_multi_cpu"]["stdout"])
    assert len(multi) == 2

    u_t4 = parse_usage_output(cmds["usage_active_1_t4"]["stdout"], fake_clock.now_iso())
    assert u_t4.balance_cu == Decimal("400.00")
    assert u_t4.account_rate_cu_h == Decimal("1.32")
    assert u_t4.active_count == 1

    mock = FakeColabProvider(clock=fake_clock)
    assert await mock.version() == "0.8.1"
    s = await mock.new_session(name="s1", accelerator="T4", config_file=tmp_path / "s1.json")
    assert s.hardware == "T4"
    u_live = await mock.usage()
    assert u_live.account_rate_cu_h == Decimal("1.32")
    await mock.stop_session(name_or_endpoint=s.endpoint, config_file=tmp_path / "s1.json")
    assert (await mock.sessions()) == []
