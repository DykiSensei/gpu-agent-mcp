"""Owner Passkey (W3C WebAuthn L3 ES256) authentication, private-chat approvals, and local recovery."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
from datetime import timedelta
from decimal import Decimal
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from gpu_agent_mcp.budget.service import BudgetService
from gpu_agent_mcp.clock import format_rfc3339, parse_rfc3339
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.storage.db import Database

RP_ID = "gpu.example.com"
ALLOWED_WEBAUTHN_ORIGIN = "https://gpu.example.com"
APPROVAL_TTL_S = 600
CHALLENGE_TTL_S = 180
WEB_SESSION_TTL_S = 300


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def verify_webauthn_assertion(
    *,
    public_key_pem: str,
    stored_sign_count: int,
    expected_challenge_b64: str,
    expected_origin: str,
    expected_rp_id: str,
    client_data_json_b64: str,
    authenticator_data_b64: str,
    signature_b64: str,
) -> int:
    """Verify a W3C WebAuthn assertion (ES256, UP+UV required, RP ID hash, Origin, challenge, sign_count)."""
    try:
        client_data_bytes = _b64u_decode(client_data_json_b64)
        client_data = json.loads(client_data_bytes.decode("utf-8"))
        auth_data = _b64u_decode(authenticator_data_b64)
        signature = _b64u_decode(signature_b64)
    except Exception as exc:
        raise AppError(ErrorCode.AUTH_REQUIRED, "Malformed WebAuthn payload", http_status=400) from exc

    if client_data.get("type") != "webauthn.get":
        raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid WebAuthn ceremony type", http_status=401)
    if client_data.get("challenge") != expected_challenge_b64:
        raise AppError(ErrorCode.AUTH_REQUIRED, "WebAuthn challenge mismatch", http_status=401)
    if client_data.get("origin") != expected_origin:
        raise AppError(ErrorCode.FORBIDDEN, "WebAuthn origin mismatch", http_status=403)

    if len(auth_data) < 37:
        raise AppError(ErrorCode.AUTH_REQUIRED, "Authenticator data truncated", http_status=400)
    rp_id_hash = auth_data[:32]
    flags = auth_data[32]
    sign_count = struct.unpack(">I", auth_data[33:37])[0]

    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_rp_hash):
        raise AppError(ErrorCode.FORBIDDEN, "WebAuthn RP ID hash mismatch", http_status=403)

    user_present = bool(flags & 0x01)
    user_verified = bool(flags & 0x04)
    if not user_present or not user_verified:
        raise AppError(
            ErrorCode.AUTH_REQUIRED,
            "WebAuthn requires both User Presence (UP) and User Verification (UV)",
            http_status=401,
        )

    if stored_sign_count > 0 and sign_count > 0 and sign_count <= stored_sign_count:
        raise AppError(ErrorCode.FORBIDDEN, "Passkey sign_count replay detected", http_status=403)

    pub_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    if not isinstance(pub_key, ec.EllipticCurvePublicKey):
        raise AppError(ErrorCode.AUTH_REQUIRED, "Unsupported Passkey algorithm", http_status=400)

    signed_payload = auth_data + hashlib.sha256(client_data_bytes).digest()
    try:
        pub_key.verify(signature, signed_payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid Passkey signature", http_status=401) from exc

    return sign_count


class OwnerApprovalService:
    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        budget_service: BudgetService,
        audit: AuditLogger | None = None,
        rp_id: str = RP_ID,
        origin: str = ALLOWED_WEBAUTHN_ORIGIN,
    ) -> None:
        self.config = config
        self.db = db
        self.budget_service = budget_service
        self.audit = audit or AuditLogger(db)
        self.rp_id = rp_id
        self.origin = origin

    def _hmac(self, raw: str) -> str:
        return hmac.new(
            self.config.security.key_hmac_secret.encode("utf-8"),
            raw.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    # --- Local owner Passkey bootstrap, registration, backup credential & recovery (A10) ---

    def issue_passkey_bootstrap(self, *, ttl_s: int = 600) -> str:
        """Local VPS admin command only: mint single-use bootstrap token to register first Passkey."""
        raw = secrets.token_urlsafe(32)
        now = self.db.clock.now()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO passkey_bootstraps(bootstrap_hash, expires_at, created_at) VALUES (?, ?, ?)",
                (self._hmac(raw), format_rfc3339(now + timedelta(seconds=ttl_s)), format_rfc3339(now)),
            )
            self.audit.record(
                trace_id="owner-local",
                action="owner.passkey_bootstrap_issued",
                resource_type="owner_passkey",
                outcome="ok",
                conn=conn,
            )
        return raw

    def register_passkey(
        self,
        *,
        credential_id: str,
        label: str,
        public_key_pem: str,
        bootstrap_token: str | None = None,
        admin_session_token: str | None = None,
    ) -> dict[str, Any]:
        """Register first Passkey via local bootstrap or backup Passkey via authenticated owner session."""
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        with self.db.transaction() as conn:
            active_count = int(
                conn.execute("SELECT COUNT(*) FROM owner_passkeys WHERE revoked_at IS NULL").fetchone()[0]
            )
            if bootstrap_token:
                b_hash = self._hmac(bootstrap_token)
                b_row = conn.execute(
                    "SELECT * FROM passkey_bootstraps WHERE bootstrap_hash = ?", (b_hash,)
                ).fetchone()
                if (
                    b_row is None
                    or b_row["used_at"] is not None
                    or b_row["revoked_at"] is not None
                    or parse_rfc3339(b_row["expires_at"]) <= now
                ):
                    raise AppError(ErrorCode.FORBIDDEN, "Invalid or expired Passkey bootstrap", http_status=403)
                conn.execute(
                    "UPDATE passkey_bootstraps SET used_at = ? WHERE bootstrap_hash = ?",
                    (now_iso, b_hash),
                )
            elif active_count > 0 and admin_session_token:
                s_row = conn.execute(
                    "SELECT * FROM web_sessions WHERE session_hash = ? AND revoked_at IS NULL",
                    (self._hmac(admin_session_token),),
                ).fetchone()
                if s_row is None or parse_rfc3339(s_row["expires_at"]) <= now:
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid owner session", http_status=401)
            else:
                raise AppError(
                    ErrorCode.FORBIDDEN,
                    "Public registration is disabled; local bootstrap token or authenticated owner session required",
                    http_status=403,
                )

            conn.execute(
                """
                INSERT INTO owner_passkeys(credential_id, label, public_key_pem, sign_count, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                (credential_id, label, public_key_pem, now_iso),
            )
            self.audit.record(
                trace_id="owner-local",
                action="owner.passkey_register",
                resource_type="owner_passkey",
                resource_id=credential_id,
                outcome="ok",
                detail={"label": label},
                conn=conn,
            )
        return {"credential_id": credential_id, "label": label}

    def begin_passkey_registration(self, *, bootstrap_token: str, label: str = "Primary") -> dict[str, Any]:
        """Issue WebAuthn L3 creation options bound to a valid one-time local bootstrap token."""
        if not bootstrap_token or not bootstrap_token.strip():
            raise AppError(ErrorCode.FORBIDDEN, "Bootstrap token is required", http_status=403)
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        b_hash = self._hmac(bootstrap_token.strip())
        with self.db.transaction() as conn:
            b_row = conn.execute(
                "SELECT * FROM passkey_bootstraps WHERE bootstrap_hash = ?", (b_hash,)
            ).fetchone()
            if (
                b_row is None
                or b_row["used_at"] is not None
                or b_row["revoked_at"] is not None
                or parse_rfc3339(b_row["expires_at"]) <= now
            ):
                raise AppError(ErrorCode.FORBIDDEN, "Invalid or expired Passkey bootstrap", http_status=403)

            existing_creds = [
                {"type": "public-key", "id": r["credential_id"]}
                for r in conn.execute(
                    "SELECT credential_id FROM owner_passkeys WHERE revoked_at IS NULL"
                ).fetchall()
            ]
            challenge_id = f"wreg_{secrets.token_hex(8)}"
            challenge_b64 = _b64u_encode(secrets.token_bytes(32))
            exp_iso = format_rfc3339(now + timedelta(seconds=CHALLENGE_TTL_S))
            conn.execute(
                """
                INSERT INTO webauthn_challenges(
                    challenge_id, challenge_b64, approval_id, request_digest, expires_at, created_at
                ) VALUES (?, ?, NULL, ?, ?, ?)
                """,
                (challenge_id, challenge_b64, b_hash, exp_iso, now_iso),
            )

        return {
            "challenge_id": challenge_id,
            "publicKey": {
                "challenge": challenge_b64,
                "rp": {"id": self.rp_id, "name": "GPU Agent MCP"},
                "user": {
                    "id": _b64u_encode(b"gpu-agent-owner"),
                    "name": f"owner@{self.rp_id}",
                    "displayName": label.strip() or "GPU Agent Owner",
                },
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                "excludeCredentials": existing_creds,
                "timeout": CHALLENGE_TTL_S * 1000,
                "attestation": "none",
                "authenticatorSelection": {
                    "userVerification": "required",
                    "residentKey": "preferred",
                },
            },
        }

    def complete_passkey_registration(
        self,
        *,
        challenge_id: str,
        bootstrap_token: str,
        label: str,
        credential_id: str,
        client_data_json_b64: str,
        public_key_spki_b64: str,
    ) -> dict[str, Any]:
        """Verify WebAuthn registration ceremony (clientDataJSON + P-256 SPKI DER) and store Passkey."""
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        b_hash = self._hmac(bootstrap_token.strip())

        with self.db.read_conn() as conn:
            ch = conn.execute(
                "SELECT * FROM webauthn_challenges WHERE challenge_id = ? AND approval_id IS NULL",
                (challenge_id,),
            ).fetchone()
        if ch is None or ch["used_at"] is not None or parse_rfc3339(ch["expires_at"]) <= now:
            raise AppError(ErrorCode.AUTH_REQUIRED, "Registration challenge expired or invalid", http_status=401)
        if not hmac.compare_digest(ch["request_digest"], b_hash):
            raise AppError(ErrorCode.FORBIDDEN, "Bootstrap token does not match registration challenge", http_status=403)

        try:
            cdj = json.loads(_b64u_decode(client_data_json_b64).decode("utf-8"))
        except Exception as exc:
            raise AppError(ErrorCode.INVALID_INPUT, "Malformed clientDataJSON", http_status=400) from exc

        if cdj.get("type") != "webauthn.create":
            raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid WebAuthn ceremony type", http_status=401)
        if cdj.get("challenge") != ch["challenge_b64"]:
            raise AppError(ErrorCode.AUTH_REQUIRED, "WebAuthn challenge mismatch", http_status=401)
        if cdj.get("origin") != self.origin:
            raise AppError(ErrorCode.FORBIDDEN, "WebAuthn origin mismatch", http_status=403)

        try:
            spki_bytes = _b64u_decode(public_key_spki_b64)
            pub = serialization.load_der_public_key(spki_bytes)
        except Exception as exc:
            raise AppError(ErrorCode.INVALID_INPUT, "Invalid SPKI public key", http_status=400) from exc

        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
            raise AppError(
                ErrorCode.INVALID_INPUT,
                "Only ES256 (P-256 / SECP256R1) Passkeys are supported",
                http_status=400,
            )

        pem = pub.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")

        with self.db.transaction() as conn:
            cur = conn.execute(
                "UPDATE webauthn_challenges SET used_at = ? WHERE challenge_id = ? AND used_at IS NULL",
                (now_iso, challenge_id),
            )
            if cur.rowcount != 1:
                raise AppError(ErrorCode.CONFLICT, "Registration challenge already used", http_status=409)

        return self.register_passkey(
            credential_id=credential_id.strip(),
            label=label.strip() or "Primary",
            public_key_pem=pem,
            bootstrap_token=bootstrap_token.strip(),
        )

    def local_recover_all_passkeys(self) -> dict[str, Any]:
        """A10: Local VPS recovery revokes ALL old passkeys, web sessions, pending approvals, and bootstraps."""
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            c_pk = conn.execute(
                "UPDATE owner_passkeys SET revoked_at = COALESCE(revoked_at, ?) WHERE revoked_at IS NULL",
                (now_iso,),
            ).rowcount
            c_ws = conn.execute(
                "UPDATE web_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE revoked_at IS NULL",
                (now_iso,),
            ).rowcount
            c_ap = conn.execute(
                "UPDATE approvals SET state = 'CANCELLED', decided_at = ? WHERE state = 'PENDING'",
                (now_iso,),
            ).rowcount
            c_bt = conn.execute(
                "UPDATE passkey_bootstraps SET revoked_at = COALESCE(revoked_at, ?) WHERE revoked_at IS NULL",
                (now_iso,),
            ).rowcount
            self.audit.record(
                trace_id="owner-local-recovery",
                action="owner.passkey_recover_all",
                resource_type="owner_passkey",
                outcome="ok",
                detail={
                    "revoked_passkeys": c_pk,
                    "revoked_sessions": c_ws,
                    "cancelled_approvals": c_ap,
                    "revoked_bootstraps": c_bt,
                },
                conn=conn,
            )
        new_bootstrap = self.issue_passkey_bootstrap()
        return {
            "revoked_passkeys": c_pk,
            "revoked_sessions": c_ws,
            "cancelled_approvals": c_ap,
            "new_bootstrap_token": new_bootstrap,
        }

    # --- Approval creation & browser Passkey flow (A09) ---

    def create_approval(
        self,
        *,
        kind: str,
        target_id: str,
        requester_principal_id: str,
        summary: dict[str, Any],
        ttl_s: int = APPROVAL_TTL_S,
        conn=None,
    ) -> dict[str, Any]:
        approval_id = f"apr_{secrets.token_hex(6)}"
        raw_ticket = secrets.token_urlsafe(32)
        t_hash = self._hmac(raw_ticket)
        summary_json = json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        req_digest = hashlib.sha256(f"{kind}:{target_id}:{summary_json}".encode("utf-8")).hexdigest()
        now = self.db.clock.now()
        expires_iso = format_rfc3339(now + timedelta(seconds=ttl_s))
        now_iso = format_rfc3339(now)

        def _insert(tx) -> None:
            tx.execute(
                """
                INSERT INTO approvals(
                    approval_id, kind, target_id, requester_principal_id,
                    request_digest, ticket_hash, summary_json, state, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (
                    approval_id,
                    kind,
                    target_id,
                    requester_principal_id,
                    req_digest,
                    t_hash,
                    summary_json,
                    expires_iso,
                    now_iso,
                ),
            )
            self.audit.record(
                trace_id=f"apr:{approval_id}",
                principal_id=requester_principal_id,
                action="approval.create",
                resource_type=kind,
                resource_id=target_id,
                outcome="pending",
                detail={"approval_id": approval_id, "request_digest": req_digest},
                conn=tx,
            )

        if conn is not None:
            _insert(conn)
        else:
            with self.db.transaction() as tx:
                _insert(tx)

        return {
            "approval_id": approval_id,
            "ticket": raw_ticket,
            "approval_url": f"{self.origin}/approve/{raw_ticket}",
            "request_digest": req_digest,
            "expires_in_s": ttl_s,
            "expires_at": expires_iso,
        }

    def preview_ticket(self, raw_ticket: str) -> dict[str, Any]:
        """GET /approve/{ticket}: strictly read-only, zero side effects, does NOT consume ticket."""
        t_hash = self._hmac(raw_ticket)
        now = self.db.clock.now()
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE ticket_hash = ?", (t_hash,)).fetchone()
            if row is None:
                raise AppError(ErrorCode.NOT_FOUND, "Approval link not found", http_status=404)
            expired = parse_rfc3339(row["expires_at"]) <= now
            return {
                "approval_id": row["approval_id"],
                "state": "EXPIRED" if (row["state"] == "PENDING" and expired) else row["state"],
                "requires_passkey": True,
            }

    def begin_passkey_assertion(self, raw_ticket: str) -> dict[str, Any]:
        """POST /owner/passkey/options: bind one-time WebAuthn challenge to approval_id + request_digest."""
        t_hash = self._hmac(raw_ticket)
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        with self.db.transaction() as conn:
            ap = conn.execute("SELECT * FROM approvals WHERE ticket_hash = ?", (t_hash,)).fetchone()
            if ap is None:
                raise AppError(ErrorCode.NOT_FOUND, "Approval ticket not found", http_status=404)
            if ap["state"] != "PENDING" or parse_rfc3339(ap["expires_at"]) <= now:
                raise AppError(ErrorCode.FORBIDDEN, "Approval request is no longer pending", http_status=409)

            pks = conn.execute(
                "SELECT credential_id FROM owner_passkeys WHERE revoked_at IS NULL"
            ).fetchall()
            if not pks:
                raise AppError(ErrorCode.FORBIDDEN, "No active owner Passkey registered", http_status=403)

            challenge_id = f"chg_{secrets.token_hex(6)}"
            challenge_b64 = _b64u_encode(secrets.token_bytes(32))
            conn.execute(
                """
                INSERT INTO webauthn_challenges(
                    challenge_id, challenge_b64, approval_id, request_digest, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    challenge_id,
                    challenge_b64,
                    ap["approval_id"],
                    ap["request_digest"],
                    format_rfc3339(now + timedelta(seconds=CHALLENGE_TTL_S)),
                    now_iso,
                ),
            )
        return {
            "challenge_id": challenge_id,
            "challenge": challenge_b64,
            "rpId": self.rp_id,
            "userVerification": "required",
            "allowCredentials": [{"type": "public-key", "id": r["credential_id"]} for r in pks],
            "approval_id": ap["approval_id"],
            "request_digest": ap["request_digest"],
        }

    def complete_passkey_assertion(
        self,
        *,
        challenge_id: str,
        credential_id: str,
        client_data_json_b64: str,
        authenticator_data_b64: str,
        signature_b64: str,
    ) -> dict[str, Any]:
        """POST /owner/passkey/verify: verify Passkey assertion and establish scoped owner session + CSRF."""
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        with self.db.transaction() as conn:
            chg = conn.execute(
                "SELECT * FROM webauthn_challenges WHERE challenge_id = ?", (challenge_id,)
            ).fetchone()
            if chg is None or chg["used_at"] is not None or parse_rfc3339(chg["expires_at"]) <= now:
                raise AppError(ErrorCode.AUTH_REQUIRED, "WebAuthn challenge invalid or expired", http_status=401)
            # Consume challenge immediately to prevent replay
            conn.execute(
                "UPDATE webauthn_challenges SET used_at = ? WHERE challenge_id = ?",
                (now_iso, challenge_id),
            )

            pk = conn.execute(
                "SELECT * FROM owner_passkeys WHERE credential_id = ? AND revoked_at IS NULL",
                (credential_id,),
            ).fetchone()
            if pk is None:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Unknown or revoked owner Passkey", http_status=401)

            new_sc = verify_webauthn_assertion(
                public_key_pem=pk["public_key_pem"],
                stored_sign_count=int(pk["sign_count"]),
                expected_challenge_b64=chg["challenge_b64"],
                expected_origin=self.origin,
                expected_rp_id=self.rp_id,
                client_data_json_b64=client_data_json_b64,
                authenticator_data_b64=authenticator_data_b64,
                signature_b64=signature_b64,
            )
            conn.execute(
                "UPDATE owner_passkeys SET sign_count = ? WHERE credential_id = ?",
                (new_sc, credential_id),
            )

            ap = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (chg["approval_id"],)
            ).fetchone()
            if ap is None or ap["state"] != "PENDING" or parse_rfc3339(ap["expires_at"]) <= now:
                raise AppError(ErrorCode.FORBIDDEN, "Approval request expired or already decided", http_status=409)

            raw_sess = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(24)
            conn.execute(
                """
                INSERT INTO web_sessions(
                    session_hash, credential_id, approval_id, csrf_token, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    self._hmac(raw_sess),
                    credential_id,
                    ap["approval_id"],
                    csrf,
                    format_rfc3339(now + timedelta(seconds=WEB_SESSION_TTL_S)),
                    now_iso,
                ),
            )

        return {
            "session_cookie": raw_sess,
            "csrf_token": csrf,
            "approval_id": ap["approval_id"],
            "request_digest": ap["request_digest"],
            "summary": json.loads(ap["summary_json"]),
        }

    def decide_approval(
        self,
        *,
        approval_id: str,
        session_cookie: str,
        csrf_token: str,
        request_digest: str,
        decision: str,
    ) -> dict[str, Any]:
        """POST /owner/approvals/{id}/decision: atomically consume approval once on matching digest + CSRF."""
        if decision not in ("approve", "reject"):
            raise AppError(ErrorCode.INVALID_INPUT, "decision must be 'approve' or 'reject'", http_status=400)
        if not session_cookie or not csrf_token:
            raise AppError(ErrorCode.AUTH_REQUIRED, "Owner Passkey session and CSRF token required", http_status=401)

        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        s_hash = self._hmac(session_cookie)

        with self.db.transaction() as conn:
            ws = conn.execute(
                "SELECT * FROM web_sessions WHERE session_hash = ? AND revoked_at IS NULL", (s_hash,)
            ).fetchone()
            if ws is None or parse_rfc3339(ws["expires_at"]) <= now:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid or expired owner session", http_status=401)
            if ws["approval_id"] != approval_id:
                raise AppError(ErrorCode.FORBIDDEN, "Session is not scoped to this approval", http_status=403)
            if not hmac.compare_digest(ws["csrf_token"], csrf_token):
                raise AppError(ErrorCode.FORBIDDEN, "CSRF validation failed", http_status=403)

            ap = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
            if ap is None:
                raise AppError(ErrorCode.NOT_FOUND, "Approval not found", http_status=404)
            if ap["state"] != "PENDING":
                raise AppError(ErrorCode.CONFLICT, f"Approval already in terminal state {ap['state']}", http_status=409)
            if parse_rfc3339(ap["expires_at"]) <= now:
                conn.execute(
                    "UPDATE approvals SET state = 'EXPIRED', decided_at = ? WHERE approval_id = ?",
                    (now_iso, approval_id),
                )
                raise AppError(ErrorCode.CONFLICT, "Approval request has expired", http_status=409)
            if not hmac.compare_digest(ap["request_digest"], request_digest):
                raise AppError(ErrorCode.CONFLICT, "Request digest mismatch (parameters changed)", http_status=409)

            new_state = "APPROVED" if decision == "approve" else "REJECTED"
            conn.execute(
                """
                UPDATE approvals
                SET state = ?, decided_at = ?, decided_by_credential_id = ?
                WHERE approval_id = ? AND state = 'PENDING'
                """,
                (new_state, now_iso, ws["credential_id"], approval_id),
            )
            # Invalidate the single-approval web session after decision
            conn.execute(
                "UPDATE web_sessions SET revoked_at = ? WHERE session_hash = ?", (now_iso, s_hash)
            )

            kind = ap["kind"]
            target_id = ap["target_id"]
            summary = json.loads(ap["summary_json"])

            if kind == "job":
                next_job_state = "QUEUED" if decision == "approve" else "REJECTED"
                conn.execute(
                    "UPDATE jobs SET state = ?, stage = ?, updated_at = ? WHERE job_id = ? AND state = 'AWAITING_APPROVAL'",
                    (next_job_state, next_job_state, now_iso, target_id),
                )
            elif kind == "session":
                next_sess_state = "REQUESTED" if decision == "approve" else "REJECTED"
                conn.execute(
                    "UPDATE sessions SET state = ?, updated_at = ? WHERE session_id = ? AND state = 'AWAITING_APPROVAL'",
                    (next_sess_state, now_iso, target_id),
                )
            elif kind == "budget" and decision == "approve":
                self.budget_service.apply_approved_grant(
                    approval_id=approval_id,
                    budget_date=summary["budget_date"],
                    extra_cu=Decimal(str(summary["extra_cu"])),
                    reason=summary.get("reason", ""),
                    conn=conn,
                )

            self.audit.record(
                trace_id=f"apr:{approval_id}",
                principal_id=ap["requester_principal_id"],
                action=f"approval.{decision}",
                resource_type=kind,
                resource_id=target_id,
                outcome=new_state.lower(),
                detail={"approval_id": approval_id, "credential_id": ws["credential_id"]},
                conn=conn,
            )

        return {"approval_id": approval_id, "state": new_state, "kind": kind, "target_id": target_id}
