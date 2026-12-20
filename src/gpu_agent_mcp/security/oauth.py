"""OAuth 2.1 Authorization Server (PKCE S256, Resource Binding, Passkey Binding, Refresh Rotation & Replay Revocation)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse

from gpu_agent_mcp.clock import format_rfc3339, parse_rfc3339
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.security.authz import DEFAULT_BOT_SCOPES, AuthContext
from gpu_agent_mcp.security.passkey import (
    ALLOWED_WEBAUTHN_ORIGIN,
    CHALLENGE_TTL_S,
    RP_ID,
    verify_webauthn_assertion,
)
from gpu_agent_mcp.storage.db import Database

DEFAULT_ISSUER = "https://gpu.example.com"
DEFAULT_MCP_RESOURCE = "https://gpu.example.com/mcp"
DEFAULT_FILES_RESOURCE = "https://gpu.example.com/api/v1"
AUTH_REQ_TTL_S = 600
AUTH_CODE_TTL_S = 120
ACCESS_TOKEN_TTL_S = 900
REFRESH_TOKEN_TTL_S = 30 * 86400


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compute_pkce_s256(code_verifier: str) -> str:
    return _b64u_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())


def _validate_redirect_uri(uri: str) -> str:
    clean = uri.strip()
    parsed = urlparse(clean)
    if not clean or "*" in clean or parsed.fragment:
        raise AppError(ErrorCode.INVALID_INPUT, f"Invalid redirect_uri: {uri}", http_status=400)
    if parsed.scheme == "https" and parsed.netloc:
        return clean
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost"):
        return clean
    raise AppError(
        ErrorCode.INVALID_INPUT,
        "redirect_uri must use https:// or loopback http://127.0.0.1 / http://localhost",
        http_status=400,
    )


class OAuthService:
    """Standalone OAuth 2.1 AS + token verifier scoped strictly to this service's issuer & resources."""

    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        audit: AuditLogger | None = None,
        issuer: str = DEFAULT_ISSUER,
        mcp_resource: str = DEFAULT_MCP_RESOURCE,
        files_resource: str = DEFAULT_FILES_RESOURCE,
        rp_id: str = RP_ID,
        origin: str = ALLOWED_WEBAUTHN_ORIGIN,
    ) -> None:
        self.config = config
        self.db = db
        self.audit = audit or AuditLogger(db)
        self.issuer = issuer.rstrip("/")
        self.mcp_resource = mcp_resource.rstrip("/")
        self.files_resource = files_resource.rstrip("/")
        self.rp_id = rp_id
        self.origin = origin

    def _hmac(self, raw: str) -> str:
        return hmac.new(
            self.config.security.key_hmac_secret.encode("utf-8"),
            raw.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    @property
    def resource_metadata_url(self) -> str:
        return f"{self.issuer}/.well-known/oauth-protected-resource"

    def www_authenticate_header(self, *, error: str | None = None) -> str:
        parts = [f'Bearer resource_metadata="{self.resource_metadata_url}"']
        if error:
            parts.append(f'error="{error}"')
        return ", ".join(parts)

    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": self.mcp_resource,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": list(DEFAULT_BOT_SCOPES),
        }

    def authorization_server_metadata(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/oauth/authorize",
            "token_endpoint": f"{self.issuer}/oauth/token",
            "revocation_endpoint": f"{self.issuer}/oauth/revoke",
            "registration_endpoint": f"{self.issuer}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
            "scopes_supported": list(DEFAULT_BOT_SCOPES),
        }

    # --- Client Registration ---

    def register_client(
        self,
        *,
        client_name: str,
        redirect_uris: list[str],
        token_endpoint_auth_method: str = "none",
        bound_principal_id: str | None = None,
        allowed_scopes: list[str] | None = None,
        allowed_resources: list[str] | None = None,
        trace_id: str = "oauth-reg",
    ) -> dict[str, Any]:
        clean_name = client_name.strip()
        if not clean_name:
            raise AppError(ErrorCode.INVALID_INPUT, "client_name is required", http_status=400)
        if not redirect_uris:
            raise AppError(ErrorCode.INVALID_INPUT, "At least one redirect_uri is required", http_status=400)
        norm_uris = [_validate_redirect_uri(u) for u in redirect_uris]

        if token_endpoint_auth_method not in ("none", "client_secret_post"):
            raise AppError(
                ErrorCode.INVALID_INPUT,
                "token_endpoint_auth_method must be 'none' or 'client_secret_post'",
                http_status=400,
            )

        scopes = sorted(set(DEFAULT_BOT_SCOPES if allowed_scopes is None else allowed_scopes))
        resources = [r.rstrip("/") for r in (allowed_resources or [self.mcp_resource])]
        valid_resources = {self.mcp_resource, self.files_resource}
        for r in resources:
            if r not in valid_resources:
                raise AppError(ErrorCode.INVALID_INPUT, f"Unsupported resource: {r}", http_status=400)

        client_id = f"cli_{secrets.token_hex(10)}"
        raw_secret: str | None = None
        secret_hash: str | None = None
        if token_endpoint_auth_method == "client_secret_post":
            raw_secret = f"ocs_{secrets.token_urlsafe(32)}"
            secret_hash = self._hmac(raw_secret)

        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            if bound_principal_id is not None:
                prow = conn.execute(
                    "SELECT principal_id FROM principals WHERE principal_id = ? AND status = 'active'",
                    (bound_principal_id,),
                ).fetchone()
                if prow is None:
                    raise AppError(ErrorCode.NOT_FOUND, "Bound principal not found or disabled", http_status=404)

            conn.execute(
                """
                INSERT INTO oauth_clients(
                    client_id, client_name, redirect_uris_json, grant_types_json,
                    token_endpoint_auth_method, client_secret_hash, bound_principal_id,
                    allowed_scopes_json, allowed_resources_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    client_id,
                    clean_name,
                    json.dumps(norm_uris),
                    json.dumps(["authorization_code", "refresh_token"]),
                    token_endpoint_auth_method,
                    secret_hash,
                    bound_principal_id,
                    json.dumps(scopes),
                    json.dumps(resources),
                    now_iso,
                ),
            )
            self.audit.record(
                trace_id=trace_id,
                principal_id=bound_principal_id,
                action="oauth.client_registered",
                resource_type="oauth_client",
                resource_id=client_id,
                outcome="ok",
                detail={"client_name": clean_name, "auth_method": token_endpoint_auth_method, "resources": resources},
                conn=conn,
            )

        out: dict[str, Any] = {
            "client_id": client_id,
            "client_name": clean_name,
            "redirect_uris": norm_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": token_endpoint_auth_method,
            "allowed_resources": resources,
            "allowed_scopes": scopes,
            "bound_principal_id": bound_principal_id,
            "created_at": now_iso,
        }
        if raw_secret is not None:
            out["client_secret"] = raw_secret
        return out

    def _authenticate_client(self, conn: Any, client_id: str, client_secret: str | None) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)).fetchone()
        if row is None or row["revoked_at"] is not None:
            raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid or revoked OAuth client", http_status=401)
        client = dict(row)
        if client["token_endpoint_auth_method"] == "client_secret_post":
            if not client_secret or not client["client_secret_hash"]:
                raise AppError(ErrorCode.AUTH_REQUIRED, "client_secret required", http_status=401)
            if not hmac.compare_digest(self._hmac(client_secret), client["client_secret_hash"]):
                raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid client_secret", http_status=401)
        return client

    # --- Authorization Code + Passkey Owner Confirmation ---

    def start_authorization(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        response_type: str,
        code_challenge: str,
        code_challenge_method: str,
        scope: str | None = None,
        resource: str | None = None,
        state: str | None = None,
    ) -> dict[str, Any]:
        if response_type != "code":
            raise AppError(ErrorCode.INVALID_INPUT, "Only response_type=code is supported", http_status=400)
        if code_challenge_method != "S256":
            raise AppError(ErrorCode.INVALID_INPUT, "PKCE code_challenge_method=S256 is required", http_status=400)
        if not code_challenge or len(code_challenge) < 43 or len(code_challenge) > 128:
            raise AppError(ErrorCode.INVALID_INPUT, "Invalid PKCE code_challenge", http_status=400)

        with self.db.transaction() as conn:
            crow = conn.execute("SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)).fetchone()
            if crow is None or crow["revoked_at"] is not None:
                raise AppError(ErrorCode.INVALID_INPUT, "Unknown or revoked client_id", http_status=400)
            client = dict(crow)
            allowed_uris = json.loads(client["redirect_uris_json"])
            if redirect_uri not in allowed_uris:
                raise AppError(ErrorCode.INVALID_INPUT, "redirect_uri mismatch", http_status=400)

            allowed_resources = json.loads(client["allowed_resources_json"])
            target_resource = (resource or self.mcp_resource).rstrip("/")
            if target_resource not in allowed_resources:
                raise AppError(
                    ErrorCode.FORBIDDEN,
                    f"Requested resource '{target_resource}' is not permitted for this client",
                    http_status=403,
                )

            allowed_scopes = set(json.loads(client["allowed_scopes_json"]))
            requested_scopes = (
                sorted(allowed_scopes)
                if not scope or not scope.strip()
                else sorted(set(scope.strip().split()))
            )
            if not set(requested_scopes).issubset(allowed_scopes):
                raise AppError(ErrorCode.FORBIDDEN, "Requested scope exceeds client allowance", http_status=403)

            now = self.db.clock.now()
            auth_req_id = f"oareq_{secrets.token_hex(12)}"
            expires_iso = format_rfc3339(now + timedelta(seconds=AUTH_REQ_TTL_S))
            conn.execute(
                """
                INSERT INTO oauth_authorize_sessions(
                    auth_req_id, client_id, redirect_uri, code_challenge, code_challenge_method,
                    resource, scope, state, expires_at, created_at
                ) VALUES (?, ?, ?, ?, 'S256', ?, ?, ?, ?, ?)
                """,
                (
                    auth_req_id,
                    client_id,
                    redirect_uri,
                    code_challenge,
                    target_resource,
                    " ".join(requested_scopes),
                    state,
                    expires_iso,
                    format_rfc3339(now),
                ),
            )
            principals = [
                {"principal_id": r["principal_id"], "name": r["name"]}
                for r in conn.execute(
                    "SELECT principal_id, name FROM principals WHERE status = 'active' ORDER BY name ASC"
                ).fetchall()
            ]
            if client["bound_principal_id"]:
                principals = [p for p in principals if p["principal_id"] == client["bound_principal_id"]]

        return {
            "auth_req_id": auth_req_id,
            "purpose": "oauth_connector_binding",
            "client_id": client_id,
            "client_name": client["client_name"],
            "resource": target_resource,
            "scopes": requested_scopes,
            "bound_principal_id": client["bound_principal_id"],
            "available_principals": principals,
            "expires_in_s": AUTH_REQ_TTL_S,
        }

    def create_passkey_options(self, *, auth_req_id: str) -> dict[str, Any]:
        now = self.db.clock.now()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_authorize_sessions WHERE auth_req_id = ?", (auth_req_id,)
            ).fetchone()
            if row is None or row["consumed_at"] is not None:
                raise AppError(ErrorCode.NOT_FOUND, "Authorization session not found", http_status=404)
            if now >= parse_rfc3339(row["expires_at"]):
                raise AppError(ErrorCode.AUTH_REQUIRED, "Authorization session expired", http_status=410)

            creds = conn.execute(
                "SELECT credential_id FROM owner_passkeys WHERE revoked_at IS NULL"
            ).fetchall()
            if not creds:
                raise AppError(ErrorCode.AUTH_REQUIRED, "No owner Passkey registered", http_status=403)

            challenge_b64 = _b64u_encode(secrets.token_bytes(32))
            conn.execute(
                "UPDATE oauth_authorize_sessions SET challenge_b64 = ? WHERE auth_req_id = ?",
                (challenge_b64, auth_req_id),
            )

        return {
            "auth_req_id": auth_req_id,
            "rpId": self.rp_id,
            "challenge": challenge_b64,
            "timeout": CHALLENGE_TTL_S * 1000,
            "userVerification": "required",
            "allowCredentials": [{"type": "public-key", "id": c["credential_id"]} for c in creds],
        }

    def confirm_authorization_with_passkey(
        self,
        *,
        auth_req_id: str,
        principal_id: str,
        credential_id: str,
        client_data_json_b64: str,
        authenticator_data_b64: str,
        signature_b64: str,
    ) -> dict[str, Any]:
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        with self.db.transaction() as conn:
            sess = conn.execute(
                "SELECT * FROM oauth_authorize_sessions WHERE auth_req_id = ?", (auth_req_id,)
            ).fetchone()
            if sess is None or sess["consumed_at"] is not None:
                raise AppError(ErrorCode.NOT_FOUND, "Authorization session not found or already consumed", http_status=404)
            if now >= parse_rfc3339(sess["expires_at"]):
                raise AppError(ErrorCode.AUTH_REQUIRED, "Authorization session expired", http_status=410)
            if not sess["challenge_b64"]:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Passkey challenge not initialized", http_status=400)

            client = conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?", (sess["client_id"],)
            ).fetchone()
            if client is None or client["revoked_at"] is not None:
                raise AppError(ErrorCode.AUTH_REQUIRED, "OAuth client revoked", http_status=401)
            if client["bound_principal_id"] and client["bound_principal_id"] != principal_id:
                raise AppError(
                    ErrorCode.FORBIDDEN,
                    "Client is pre-bound to a different Bot principal",
                    http_status=403,
                )

            prow = conn.execute(
                "SELECT principal_id, name FROM principals WHERE principal_id = ? AND status = 'active'",
                (principal_id,),
            ).fetchone()
            if prow is None:
                raise AppError(ErrorCode.NOT_FOUND, "Target Bot principal not found or disabled", http_status=404)

            pk = conn.execute(
                "SELECT * FROM owner_passkeys WHERE credential_id = ? AND revoked_at IS NULL",
                (credential_id,),
            ).fetchone()
            if pk is None:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Unknown or revoked Passkey", http_status=401)

            new_sign_count = verify_webauthn_assertion(
                public_key_pem=pk["public_key_pem"],
                stored_sign_count=int(pk["sign_count"]),
                expected_challenge_b64=sess["challenge_b64"],
                expected_origin=self.origin,
                expected_rp_id=self.rp_id,
                client_data_json_b64=client_data_json_b64,
                authenticator_data_b64=authenticator_data_b64,
                signature_b64=signature_b64,
            )

            conn.execute(
                "UPDATE owner_passkeys SET sign_count = ? WHERE credential_id = ?",
                (new_sign_count, credential_id),
            )
            conn.execute(
                "UPDATE oauth_authorize_sessions SET consumed_at = ? WHERE auth_req_id = ?",
                (now_iso, auth_req_id),
            )

            raw_code = f"oac_{secrets.token_urlsafe(32)}"
            code_exp = format_rfc3339(now + timedelta(seconds=AUTH_CODE_TTL_S))
            conn.execute(
                """
                INSERT INTO oauth_auth_codes(
                    code_hash, client_id, principal_id, redirect_uri, code_challenge,
                    code_challenge_method, resource, scope, state, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 'S256', ?, ?, ?, ?, ?)
                """,
                (
                    self._hmac(raw_code),
                    sess["client_id"],
                    principal_id,
                    sess["redirect_uri"],
                    sess["code_challenge"],
                    sess["resource"],
                    sess["scope"],
                    sess["state"],
                    code_exp,
                    now_iso,
                ),
            )
            # Record principal OAuth binding for traceability
            conn.execute(
                """
                INSERT OR IGNORE INTO oauth_bindings(binding_id, principal_id, issuer, subject, client_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    f"ob_{secrets.token_hex(8)}",
                    principal_id,
                    self.issuer,
                    f"owner:{principal_id}",
                    sess["client_id"],
                    now_iso,
                ),
            )
            self.audit.record(
                trace_id=f"oauth_{auth_req_id[-6:]}",
                principal_id=principal_id,
                action="oauth.code_issued",
                resource_type="oauth_client",
                resource_id=sess["client_id"],
                outcome="ok",
                detail={"resource": sess["resource"], "scope": sess["scope"]},
                conn=conn,
            )

        sep = "&" if "?" in sess["redirect_uri"] else "?"
        redirect_url = f"{sess['redirect_uri']}{sep}code={raw_code}"
        if sess["state"]:
            redirect_url += f"&state={sess['state']}"
        return {
            "redirect_url": redirect_url,
            "code": raw_code,
            "state": sess["state"],
            "principal_id": principal_id,
            "resource": sess["resource"],
        }

    # --- Token Exchange & Refresh Rotation with Replay Family Revocation (A12) ---

    def _revoke_family_tx(self, conn: Any, family_id: str, reason: str, now_iso: str) -> None:
        conn.execute(
            "UPDATE oauth_token_families SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = COALESCE(revoked_reason, ?) WHERE family_id = ?",
            (now_iso, reason, family_id),
        )
        conn.execute(
            "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
            (now_iso, family_id),
        )

    def _mint_token_pair_tx(
        self,
        conn: Any,
        *,
        family_id: str,
        client_id: str,
        principal_id: str,
        resource: str,
        scope: str,
        parent_refresh_id: str | None = None,
    ) -> dict[str, Any]:
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        access_id = f"oat_{secrets.token_hex(10)}"
        refresh_id = f"ort_{secrets.token_hex(10)}"
        raw_access = f"gam_at_{secrets.token_urlsafe(32)}"
        raw_refresh = f"gam_rt_{secrets.token_urlsafe(32)}"
        access_exp = format_rfc3339(now + timedelta(seconds=ACCESS_TOKEN_TTL_S))
        refresh_exp = format_rfc3339(now + timedelta(seconds=REFRESH_TOKEN_TTL_S))

        conn.execute(
            """
            INSERT INTO oauth_tokens(
                token_id, token_hash, token_type, family_id, client_id, principal_id,
                resource, scope, parent_token_id, expires_at, created_at
            ) VALUES (?, ?, 'access', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                access_id,
                self._hmac(raw_access),
                family_id,
                client_id,
                principal_id,
                resource,
                scope,
                parent_refresh_id,
                access_exp,
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO oauth_tokens(
                token_id, token_hash, token_type, family_id, client_id, principal_id,
                resource, scope, parent_token_id, expires_at, created_at
            ) VALUES (?, ?, 'refresh', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                refresh_id,
                self._hmac(raw_refresh),
                family_id,
                client_id,
                principal_id,
                resource,
                scope,
                parent_refresh_id,
                refresh_exp,
                now_iso,
            ),
        )
        return {
            "access_token": raw_access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_S,
            "refresh_token": raw_refresh,
            "scope": scope,
            "resource": resource,
            "_access_id": access_id,
            "_refresh_id": refresh_id,
        }

    def exchange_authorization_code(
        self,
        *,
        client_id: str,
        code: str,
        redirect_uri: str,
        code_verifier: str,
        resource: str | None = None,
        client_secret: str | None = None,
        trace_id: str = "oauth-token",
    ) -> dict[str, Any]:
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        code_hash = self._hmac(code)
        commit_error: AppError | None = None

        with self.db.transaction() as conn:
            self._authenticate_client(conn, client_id, client_secret)
            crow = conn.execute(
                "SELECT * FROM oauth_auth_codes WHERE code_hash = ?", (code_hash,)
            ).fetchone()
            if crow is None:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid authorization code", http_status=400)

            if crow["consumed_at"] is not None:
                # RFC 6749 / OAuth 2.1: authorization code replay revokes the issued token family!
                if crow["family_id"]:
                    self._revoke_family_tx(conn, crow["family_id"], "auth_code_replay", now_iso)
                self.audit.record(
                    trace_id=trace_id,
                    principal_id=crow["principal_id"],
                    action="oauth.code_replay_revoked",
                    resource_type="oauth_client",
                    resource_id=client_id,
                    outcome="revoked",
                    conn=conn,
                )
                commit_error = AppError(
                    ErrorCode.AUTH_REQUIRED, "Authorization code already consumed", http_status=400
                )
            else:
                if now >= parse_rfc3339(crow["expires_at"]):
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Authorization code expired", http_status=400)
                if crow["client_id"] != client_id or crow["redirect_uri"] != redirect_uri:
                    raise AppError(ErrorCode.AUTH_REQUIRED, "client_id or redirect_uri mismatch", http_status=400)
                if resource is not None and resource.rstrip("/") != crow["resource"]:
                    raise AppError(ErrorCode.FORBIDDEN, "Resource/audience mismatch", http_status=400)

                expected_challenge = compute_pkce_s256(code_verifier)
                if not hmac.compare_digest(expected_challenge, crow["code_challenge"]):
                    raise AppError(ErrorCode.AUTH_REQUIRED, "PKCE code_verifier mismatch", http_status=400)

                prow = conn.execute(
                    "SELECT status FROM principals WHERE principal_id = ?", (crow["principal_id"],)
                ).fetchone()
                if prow is None or prow["status"] != "active":
                    raise AppError(ErrorCode.FORBIDDEN, "Bound principal is disabled", http_status=403)

                family_id = f"ofam_{secrets.token_hex(10)}"
                conn.execute(
                    """
                    INSERT INTO oauth_token_families(family_id, client_id, principal_id, resource, scope, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (family_id, client_id, crow["principal_id"], crow["resource"], crow["scope"], now_iso),
                )
                conn.execute(
                    "UPDATE oauth_auth_codes SET consumed_at = ?, family_id = ? WHERE code_hash = ?",
                    (now_iso, family_id, code_hash),
                )
                pair = self._mint_token_pair_tx(
                    conn,
                    family_id=family_id,
                    client_id=client_id,
                    principal_id=crow["principal_id"],
                    resource=crow["resource"],
                    scope=crow["scope"],
                )
                self.audit.record(
                    trace_id=trace_id,
                    principal_id=crow["principal_id"],
                    key_id=pair["_access_id"],
                    action="oauth.token_issued",
                    resource_type="oauth_family",
                    resource_id=family_id,
                    outcome="ok",
                    detail={"grant_type": "authorization_code", "resource": crow["resource"]},
                    conn=conn,
                )

        if commit_error is not None:
            raise commit_error

        return {k: v for k, v in pair.items() if not k.startswith("_")}

    def refresh_access_token(
        self,
        *,
        client_id: str,
        refresh_token: str,
        resource: str | None = None,
        scope: str | None = None,
        client_secret: str | None = None,
        trace_id: str = "oauth-refresh",
    ) -> dict[str, Any]:
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        tok_hash = self._hmac(refresh_token)
        commit_error: AppError | None = None

        with self.db.transaction() as conn:
            self._authenticate_client(conn, client_id, client_secret)
            row = conn.execute(
                "SELECT * FROM oauth_tokens WHERE token_hash = ? AND token_type = 'refresh'",
                (tok_hash,),
            ).fetchone()
            if row is None:
                raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid refresh token", http_status=400)

            fam = conn.execute(
                "SELECT * FROM oauth_token_families WHERE family_id = ?", (row["family_id"],)
            ).fetchone()

            # A12: Refresh token replay detection -> commit revocation of ENTIRE token family!
            if row["used_at"] is not None or row["revoked_at"] is not None or (fam and fam["revoked_at"] is not None):
                self._revoke_family_tx(conn, row["family_id"], "refresh_token_replay", now_iso)
                self.audit.record(
                    trace_id=trace_id,
                    principal_id=row["principal_id"],
                    key_id=row["token_id"],
                    action="oauth.refresh_replay_revoked",
                    resource_type="oauth_family",
                    resource_id=row["family_id"],
                    outcome="revoked",
                    conn=conn,
                )
                commit_error = AppError(
                    ErrorCode.AUTH_REQUIRED,
                    "Refresh token reuse detected; token family revoked",
                    http_status=400,
                )
            else:
                if row["client_id"] != client_id:
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Refresh token client mismatch", http_status=400)
                if now >= parse_rfc3339(row["expires_at"]):
                    raise AppError(ErrorCode.AUTH_REQUIRED, "Refresh token expired", http_status=400)
                if resource is not None and resource.rstrip("/") != row["resource"]:
                    raise AppError(ErrorCode.FORBIDDEN, "Cannot change resource on refresh", http_status=400)

                granted_scopes = set(row["scope"].split())
                if scope and scope.strip():
                    req_scopes = set(scope.strip().split())
                    if not req_scopes.issubset(granted_scopes):
                        raise AppError(ErrorCode.FORBIDDEN, "Cannot escalate scope on refresh", http_status=400)
                    new_scope = " ".join(sorted(req_scopes))
                else:
                    new_scope = row["scope"]

                prow = conn.execute(
                    "SELECT status FROM principals WHERE principal_id = ?", (row["principal_id"],)
                ).fetchone()
                if prow is None or prow["status"] != "active":
                    self._revoke_family_tx(conn, row["family_id"], "principal_disabled", now_iso)
                    commit_error = AppError(ErrorCode.FORBIDDEN, "Bound principal is disabled", http_status=403)
                else:
                    pair = self._mint_token_pair_tx(
                        conn,
                        family_id=row["family_id"],
                        client_id=client_id,
                        principal_id=row["principal_id"],
                        resource=row["resource"],
                        scope=new_scope,
                        parent_refresh_id=row["token_id"],
                    )
                    conn.execute(
                        "UPDATE oauth_tokens SET used_at = ?, replaced_by_token_id = ? WHERE token_id = ?",
                        (now_iso, pair["_refresh_id"], row["token_id"]),
                    )
                    self.audit.record(
                        trace_id=trace_id,
                        principal_id=row["principal_id"],
                        key_id=pair["_access_id"],
                        action="oauth.token_refreshed",
                        resource_type="oauth_family",
                        resource_id=row["family_id"],
                        outcome="ok",
                        conn=conn,
                    )

        if commit_error is not None:
            raise commit_error

        return {k: v for k, v in pair.items() if not k.startswith("_")}

    def revoke_token(self, *, raw_token: str, trace_id: str = "oauth-revoke") -> None:
        """RFC 7009 revocation: revoking a refresh token revokes its entire family; unknown tokens silently succeed."""
        now_iso = self.db.clock.now_iso()
        tok_hash = self._hmac(raw_token)
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT token_id, token_type, family_id, principal_id FROM oauth_tokens WHERE token_hash = ?",
                (tok_hash,),
            ).fetchone()
            if row is None:
                return
            if row["token_type"] == "refresh":
                self._revoke_family_tx(conn, row["family_id"], "client_revoked", now_iso)
            else:
                conn.execute(
                    "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE token_id = ?",
                    (now_iso, row["token_id"]),
                )
            self.audit.record(
                trace_id=trace_id,
                principal_id=row["principal_id"],
                key_id=row["token_id"],
                action="oauth.token_revoked",
                resource_type="oauth_token",
                resource_id=row["token_id"],
                outcome="ok",
                conn=conn,
            )

    def revoke_client(self, client_id: str, *, trace_id: str = "admin") -> None:
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE oauth_clients SET revoked_at = COALESCE(revoked_at, ?) WHERE client_id = ?",
                (now_iso, client_id),
            )
            fams = conn.execute(
                "SELECT family_id FROM oauth_token_families WHERE client_id = ?", (client_id,)
            ).fetchall()
            for f in fams:
                self._revoke_family_tx(conn, f["family_id"], "client_revoked", now_iso)
            self.audit.record(
                trace_id=trace_id,
                action="oauth.client_revoked",
                resource_type="oauth_client",
                resource_id=client_id,
                outcome="ok",
                conn=conn,
            )

    # --- Access Token Verification (Dual Auth + Audience Enforcement) ---

    def authenticate_bearer_token(
        self,
        raw_token: str,
        *,
        required_resource: str,
        client_ip: str,
        trace_id: str,
    ) -> AuthContext:
        tok_hash = self._hmac(raw_token)
        now = self.db.clock.now()
        with self.db.read_conn() as conn:
            row = conn.execute(
                """
                SELECT t.*, f.revoked_at AS family_revoked_at, c.revoked_at AS client_revoked_at,
                       p.name AS principal_name, p.status AS principal_status, p.default_scopes AS principal_scopes_json
                FROM oauth_tokens t
                JOIN oauth_token_families f ON f.family_id = t.family_id
                JOIN oauth_clients c ON c.client_id = t.client_id
                JOIN principals p ON p.principal_id = t.principal_id
                WHERE t.token_hash = ? AND t.token_type = 'access'
                """,
                (tok_hash,),
            ).fetchone()

        if row is None:
            self.audit.record(
                trace_id=trace_id,
                action="auth.oauth_reject",
                resource_type="http",
                outcome="invalid_token",
                detail={"client_ip": client_ip},
            )
            raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid OAuth bearer token", http_status=401)

        if (
            row["revoked_at"] is not None
            or row["family_revoked_at"] is not None
            or row["client_revoked_at"] is not None
        ):
            raise AppError(ErrorCode.AUTH_REQUIRED, "OAuth token has been revoked", http_status=401)

        if now >= parse_rfc3339(row["expires_at"]):
            raise AppError(ErrorCode.AUTH_REQUIRED, "OAuth access token expired", http_status=401)

        if row["principal_status"] != "active":
            raise AppError(ErrorCode.FORBIDDEN, "Principal is disabled", http_status=403)

        # Strict resource/audience binding (A12 & P5.2): MCP token CANNOT access REST /api/v1/*!
        if row["resource"].rstrip("/") != required_resource.rstrip("/"):
            self.audit.record(
                trace_id=trace_id,
                principal_id=row["principal_id"],
                key_id=row["token_id"],
                action="auth.oauth_audience_mismatch",
                resource_type="http",
                outcome="forbidden",
                detail={"token_resource": row["resource"], "required_resource": required_resource},
            )
            raise AppError(
                ErrorCode.FORBIDDEN,
                "OAuth token audience does not authorize this resource",
                http_status=403,
            )

        p_scopes = frozenset(json.loads(row["principal_scopes_json"]))
        c_scopes = frozenset(row["scope"].split())
        eff = p_scopes & c_scopes

        return AuthContext(
            principal_id=row["principal_id"],
            principal_name=row["principal_name"],
            key_id=row["token_id"],
            auth_method="oauth",
            principal_scopes=p_scopes,
            credential_scopes=c_scopes,
            effective_scopes=eff,
            client_ip=client_ip,
            trace_id=trace_id,
        )

    def is_token_active(self, token_id: str) -> bool:
        """Live revocation check used by /d/{ticket} and /u/{ticket} for OAuth-issued tickets."""
        now = self.db.clock.now()
        with self.db.read_conn() as conn:
            row = conn.execute(
                """
                SELECT t.revoked_at, t.expires_at, f.revoked_at AS fam_rev, c.revoked_at AS cli_rev
                FROM oauth_tokens t
                JOIN oauth_token_families f ON f.family_id = t.family_id
                JOIN oauth_clients c ON c.client_id = t.client_id
                WHERE t.token_id = ?
                """,
                (token_id,),
            ).fetchone()
        if row is None:
            return False
        if row["revoked_at"] or row["fam_rev"] or row["cli_rev"]:
            return False
        return now < parse_rfc3339(row["expires_at"])
