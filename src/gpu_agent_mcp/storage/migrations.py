"""Versioned SQLite migrations with upgrade and downgrade support."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from gpu_agent_mcp.clock import Clock, SystemClock


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    up_sql: str
    down_sql: str


MIGRATION_001_UP = """
CREATE TABLE principals (
    principal_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    default_scopes TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    disabled_at TEXT
);

CREATE TABLE api_keys (
    key_id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    key_hash TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    scopes TEXT NOT NULL DEFAULT '[]',
    ip_allowlist TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    last_used_at TEXT
);
CREATE INDEX idx_api_keys_principal ON api_keys(principal_id);

CREATE TABLE oauth_bindings (
    binding_id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    client_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE(issuer, subject, client_id)
);

CREATE TABLE workspaces (
    workspace_id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('private', 'project')),
    owner_principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    drive_root_folder_id TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE workspace_grants (
    grant_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'contributor', 'reader')),
    extra_scopes TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT
);
CREATE INDEX idx_workspace_grants_lookup ON workspace_grants(workspace_id, principal_id);

CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
    owner_principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    colab_name TEXT UNIQUE,
    endpoint_id TEXT,
    requested_accelerator TEXT NOT NULL,
    actual_accelerator TEXT,
    machine_shape TEXT,
    state TEXT NOT NULL,
    cleanup_state TEXT NOT NULL DEFAULT 'NOT_ALLOCATED',
    is_gpu_slot INTEGER NOT NULL DEFAULT 0 CHECK (is_gpu_slot IN (0, 1)),
    slot_active INTEGER NOT NULL DEFAULT 0 CHECK (slot_active IN (0, 1)),
    idle_timeout_s INTEGER NOT NULL,
    idle_since TEXT,
    idle_deadline TEXT,
    hard_deadline TEXT,
    collection_protected INTEGER NOT NULL DEFAULT 0 CHECK (collection_protected IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    released_at TEXT
);
CREATE INDEX idx_sessions_workspace_created ON sessions(workspace_id, created_at);
CREATE INDEX idx_sessions_state_created ON sessions(state, created_at);
-- Enforce global single active GPU slot at database constraint level
CREATE UNIQUE INDEX idx_sessions_single_active_gpu_slot
    ON sessions(is_gpu_slot)
    WHERE is_gpu_slot = 1 AND slot_active = 1;

CREATE TABLE kernel_grants (
    grant_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    scopes TEXT NOT NULL DEFAULT '["kernel:control"]',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX idx_kernel_grants_lookup ON kernel_grants(session_id, principal_id);

CREATE TABLE requests (
    principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    tool TEXT NOT NULL,
    request_id TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    target_id TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (principal_id, tool, request_id)
);

CREATE TABLE jobs (
    job_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
    owner_principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    session_id TEXT REFERENCES sessions(session_id),
    storage_backend TEXT NOT NULL DEFAULT 'local' CHECK (storage_backend IN ('local', 'google_drive')),
    requested_accelerator TEXT NOT NULL,
    actual_accelerator TEXT,
    state TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT 'QUEUED',
    execution_state TEXT NOT NULL DEFAULT 'PENDING',
    exit_code INTEGER,
    artifact_state TEXT NOT NULL DEFAULT 'NONE',
    cleanup_state TEXT NOT NULL DEFAULT 'NOT_ALLOCATED',
    input_manifest_json TEXT NOT NULL DEFAULT '[]',
    entrypoint TEXT NOT NULL DEFAULT '',
    args_json TEXT NOT NULL DEFAULT '[]',
    dependencies_json TEXT NOT NULL DEFAULT '[]',
    outputs_json TEXT NOT NULL DEFAULT '[]',
    timeout_s INTEGER NOT NULL DEFAULT 300,
    error_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX idx_jobs_state_created ON jobs(state, created_at);
CREATE INDEX idx_jobs_workspace_created ON jobs(workspace_id, created_at);

CREATE TABLE leases (
    lease_key TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    acquired_at TEXT NOT NULL,
    heartbeat_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE files (
    file_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
    owner_principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    storage_backend TEXT NOT NULL DEFAULT 'local' CHECK (storage_backend IN ('local', 'google_drive')),
    logical_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    disk_relpath TEXT,
    drive_file_id TEXT,
    drive_revision_id TEXT,
    published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1)),
    deleted_at TEXT,
    expires_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_files_workspace_created ON files(workspace_id, created_at);
CREATE INDEX idx_files_workspace_path ON files(workspace_id, logical_path);

CREATE TABLE job_files (
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    file_id TEXT NOT NULL REFERENCES files(file_id),
    role TEXT NOT NULL CHECK (role IN ('input', 'artifact')),
    logical_path TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
    created_at TEXT NOT NULL,
    PRIMARY KEY (job_id, file_id, role)
);

CREATE TABLE log_chunks (
    chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    byte_offset INTEGER NOT NULL,
    text TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_log_chunks_job_cursor ON log_chunks(job_id, byte_offset);

CREATE TABLE usage_samples (
    sample_id INTEGER PRIMARY KEY AUTOINCREMENT,
    balance_cu TEXT NOT NULL,
    account_rate_cu_h TEXT NOT NULL,
    active_count INTEGER NOT NULL,
    observed_at TEXT NOT NULL
);
CREATE INDEX idx_usage_samples_observed ON usage_samples(observed_at);

CREATE TABLE budget_days (
    budget_date TEXT PRIMARY KEY,
    timezone TEXT NOT NULL,
    base_limit_cu TEXT NOT NULL,
    approved_extra_cu TEXT NOT NULL DEFAULT '0',
    estimated_used_cu TEXT NOT NULL DEFAULT '0',
    reserved_cu TEXT NOT NULL DEFAULT '0',
    updated_at TEXT NOT NULL
);

CREATE TABLE audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    trace_id TEXT NOT NULL,
    principal_id TEXT,
    key_id TEXT,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    outcome TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_audit_events_created ON audit_events(created_at);
"""

MIGRATION_001_DOWN = """
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS budget_days;
DROP TABLE IF EXISTS usage_samples;
DROP TABLE IF EXISTS log_chunks;
DROP TABLE IF EXISTS job_files;
DROP TABLE IF EXISTS files;
DROP TABLE IF EXISTS leases;
DROP TABLE IF EXISTS jobs;
DROP TABLE IF EXISTS requests;
DROP TABLE IF EXISTS kernel_grants;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS workspace_grants;
DROP TABLE IF EXISTS workspaces;
DROP TABLE IF EXISTS oauth_bindings;
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS principals;
"""

MIGRATION_002_UP = """
CREATE TABLE download_tickets (
    ticket_id TEXT PRIMARY KEY,
    ticket_hash TEXT NOT NULL UNIQUE,
    file_id TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
    principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    key_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_download_tickets_file ON download_tickets(file_id);
CREATE INDEX idx_download_tickets_expires ON download_tickets(expires_at);

CREATE TABLE collections (
    job_id TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
    session_id TEXT REFERENCES sessions(session_id),
    owner_id TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    started_at TEXT NOT NULL,
    grace_deadline TEXT NOT NULL,
    hard_deadline TEXT NOT NULL,
    last_progress_at TEXT NOT NULL,
    bytes_received INTEGER NOT NULL DEFAULT 0,
    files_completed INTEGER NOT NULL DEFAULT 0,
    files_total INTEGER NOT NULL DEFAULT 0,
    progress_unknown INTEGER NOT NULL DEFAULT 0 CHECK (progress_unknown IN (0, 1)),
    manifest_json TEXT NOT NULL DEFAULT '[]',
    missing_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    stop_reason TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE job_attempts (
    attempt_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    attempt_no INTEGER NOT NULL,
    colab_name TEXT,
    endpoint_id TEXT,
    state TEXT NOT NULL,
    error_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(job_id, attempt_no)
);

CREATE TABLE release_attempts (
    release_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    endpoint_id TEXT,
    attempt_no INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE drive_objects (
    drive_obj_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
    drive_file_id TEXT NOT NULL,
    drive_revision_id TEXT,
    parent_folder_id TEXT,
    logical_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
    verified_method TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_drive_objects_workspace ON drive_objects(workspace_id, drive_file_id);

CREATE TABLE drive_bootstraps (
    bootstrap_hash TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL,
    attempt_no INTEGER NOT NULL,
    principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    expires_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
"""

MIGRATION_002_DOWN = """
DROP TABLE IF EXISTS drive_bootstraps;
DROP TABLE IF EXISTS drive_objects;
DROP TABLE IF EXISTS release_attempts;
DROP TABLE IF EXISTS job_attempts;
DROP TABLE IF EXISTS collections;
DROP TABLE IF EXISTS download_tickets;
"""

MIGRATION_003_UP = """
CREATE TABLE owner_passkeys (
    credential_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    public_key_pem TEXT NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE passkey_bootstraps (
    bootstrap_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE approvals (
    approval_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('job', 'session', 'budget')),
    target_id TEXT NOT NULL,
    requester_principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    request_digest TEXT NOT NULL,
    ticket_hash TEXT NOT NULL UNIQUE,
    summary_json TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (state IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED')),
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by_credential_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_approvals_state_expires ON approvals(state, expires_at);

CREATE TABLE webauthn_challenges (
    challenge_id TEXT PRIMARY KEY,
    challenge_b64 TEXT NOT NULL UNIQUE,
    approval_id TEXT REFERENCES approvals(approval_id) ON DELETE CASCADE,
    request_digest TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE web_sessions (
    session_hash TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL REFERENCES owner_passkeys(credential_id),
    approval_id TEXT NOT NULL REFERENCES approvals(approval_id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE budget_reservations (
    reservation_id TEXT PRIMARY KEY,
    budget_date TEXT NOT NULL,
    target_id TEXT NOT NULL UNIQUE,
    amount_cu TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SETTLED', 'RELEASED')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_budget_reservations_date ON budget_reservations(budget_date, status);

CREATE TABLE budget_grants (
    approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id),
    budget_date TEXT NOT NULL,
    extra_cu TEXT NOT NULL,
    reason TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE training_runs (
    run_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
    owner_principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    latest_verified_checkpoint_id TEXT,
    latest_verified_step INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES training_runs(run_id) ON DELETE CASCADE,
    job_id TEXT NOT NULL REFERENCES jobs(job_id),
    attempt_no INTEGER NOT NULL DEFAULT 1,
    step INTEGER NOT NULL,
    epoch INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (state IN ('WRITING', 'UPLOADING', 'VERIFYING', 'VERIFIED', 'FAILED', 'PRUNED')),
    manifest_json TEXT NOT NULL,
    is_referenced INTEGER NOT NULL DEFAULT 0 CHECK (is_referenced IN (0, 1)),
    created_at TEXT NOT NULL,
    verified_at TEXT
);
CREATE INDEX idx_checkpoints_run_step ON checkpoints(run_id, step DESC);

CREATE TABLE checkpoint_parts (
    part_id TEXT PRIMARY KEY,
    checkpoint_id TEXT NOT NULL REFERENCES checkpoints(checkpoint_id) ON DELETE CASCADE,
    logical_path TEXT NOT NULL,
    drive_file_id TEXT NOT NULL,
    drive_revision_id TEXT,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
    created_at TEXT NOT NULL
);
"""

MIGRATION_003_DOWN = """
DROP TABLE IF EXISTS checkpoint_parts;
DROP TABLE IF EXISTS checkpoints;
DROP TABLE IF EXISTS training_runs;
DROP TABLE IF EXISTS budget_grants;
DROP TABLE IF EXISTS budget_reservations;
DROP TABLE IF EXISTS web_sessions;
DROP TABLE IF EXISTS webauthn_challenges;
DROP TABLE IF EXISTS approvals;
DROP TABLE IF EXISTS passkey_bootstraps;
DROP TABLE IF EXISTS owner_passkeys;
"""

MIGRATION_004_UP = """
CREATE TABLE oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    redirect_uris_json TEXT NOT NULL,
    grant_types_json TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]',
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none'
        CHECK (token_endpoint_auth_method IN ('none', 'client_secret_post')),
    client_secret_hash TEXT,
    bound_principal_id TEXT REFERENCES principals(principal_id),
    allowed_scopes_json TEXT NOT NULL DEFAULT '[]',
    allowed_resources_json TEXT NOT NULL DEFAULT '[]',
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE oauth_authorize_sessions (
    auth_req_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    resource TEXT NOT NULL,
    scope TEXT NOT NULL,
    state TEXT,
    challenge_b64 TEXT,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE oauth_token_families (
    family_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    resource TEXT NOT NULL,
    scope TEXT NOT NULL,
    revoked_at TEXT,
    revoked_reason TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_oauth_families_principal ON oauth_token_families(principal_id);

CREATE TABLE oauth_auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    resource TEXT NOT NULL,
    scope TEXT NOT NULL,
    state TEXT,
    family_id TEXT REFERENCES oauth_token_families(family_id),
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE oauth_tokens (
    token_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    token_type TEXT NOT NULL CHECK (token_type IN ('access', 'refresh')),
    family_id TEXT NOT NULL REFERENCES oauth_token_families(family_id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    resource TEXT NOT NULL,
    scope TEXT NOT NULL,
    parent_token_id TEXT,
    replaced_by_token_id TEXT,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_oauth_tokens_family ON oauth_tokens(family_id);
CREATE INDEX idx_oauth_tokens_principal ON oauth_tokens(principal_id);

CREATE TABLE upload_tickets (
    ticket_id TEXT PRIMARY KEY,
    ticket_hash TEXT NOT NULL UNIQUE,
    file_id TEXT NOT NULL UNIQUE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
    principal_id TEXT NOT NULL REFERENCES principals(principal_id),
    credential_id TEXT NOT NULL,
    auth_method TEXT NOT NULL,
    logical_path TEXT NOT NULL,
    expected_size_bytes INTEGER NOT NULL,
    expected_sha256 TEXT NOT NULL,
    request_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_upload_tickets_principal ON upload_tickets(principal_id);
CREATE INDEX idx_upload_tickets_workspace ON upload_tickets(workspace_id);
"""

MIGRATION_004_DOWN = """
DROP TABLE IF EXISTS upload_tickets;
DROP TABLE IF EXISTS oauth_tokens;
DROP TABLE IF EXISTS oauth_auth_codes;
DROP TABLE IF EXISTS oauth_token_families;
DROP TABLE IF EXISTS oauth_authorize_sessions;
DROP TABLE IF EXISTS oauth_clients;
"""

MIGRATION_005_UP = """
DROP INDEX IF EXISTS idx_sessions_single_active_gpu_slot;
CREATE INDEX IF NOT EXISTS idx_sessions_active_slots
    ON sessions(is_gpu_slot, slot_active, released_at);

ALTER TABLE jobs ADD COLUMN waiting_reason TEXT;

CREATE TABLE IF NOT EXISTS runtime_state (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

MIGRATION_005_DOWN = """
DROP TABLE IF EXISTS runtime_state;
ALTER TABLE jobs DROP COLUMN waiting_reason;
DROP INDEX IF EXISTS idx_sessions_active_slots;
CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_single_active_gpu_slot
    ON sessions(is_gpu_slot)
    WHERE is_gpu_slot = 1 AND slot_active = 1;
"""

MIGRATIONS: list[Migration] = [
    Migration(
        version=1,
        name="initial_core_schema",
        up_sql=MIGRATION_001_UP,
        down_sql=MIGRATION_001_DOWN,
    ),
    Migration(
        version=2,
        name="p2_files_collections_drive",
        up_sql=MIGRATION_002_UP,
        down_sql=MIGRATION_002_DOWN,
    ),
    Migration(
        version=3,
        name="p3_approvals_passkeys_budgets_checkpoints",
        up_sql=MIGRATION_003_UP,
        down_sql=MIGRATION_003_DOWN,
    ),
    Migration(
        version=4,
        name="p5_oauth_and_upload_tickets",
        up_sql=MIGRATION_004_UP,
        down_sql=MIGRATION_004_DOWN,
    ),
    Migration(
        version=5,
        name="multi_session_concurrency_and_runtime_state",
        up_sql=MIGRATION_005_UP,
        down_sql=MIGRATION_005_DOWN,
    ),
]


def _ensure_migrations_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )


def get_schema_version(conn: sqlite3.Connection) -> int:
    _ensure_migrations_table(conn)
    row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    return int(row[0]) if row else 0


def upgrade(
    conn: sqlite3.Connection,
    *,
    target_version: int | None = None,
    clock: Clock | None = None,
) -> int:
    clk = clock or SystemClock()
    _ensure_migrations_table(conn)
    current = get_schema_version(conn)
    target = max((m.version for m in MIGRATIONS), default=0) if target_version is None else target_version
    for m in sorted(MIGRATIONS, key=lambda item: item.version):
        if current < m.version <= target:
            conn.executescript(m.up_sql)
            conn.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                (m.version, m.name, clk.now_iso()),
            )
            conn.commit()
            current = m.version
    return current


def downgrade(conn: sqlite3.Connection, *, target_version: int = 0) -> int:
    _ensure_migrations_table(conn)
    current = get_schema_version(conn)
    for m in sorted(MIGRATIONS, key=lambda item: item.version, reverse=True):
        if target_version < m.version <= current:
            conn.executescript(m.down_sql)
            conn.execute("DELETE FROM schema_migrations WHERE version = ?", (m.version,))
            conn.commit()
            current = get_schema_version(conn)
    return current
