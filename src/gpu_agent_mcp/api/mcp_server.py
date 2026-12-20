"""FastMCP server wiring P1.4 read/query tools over Streamable HTTP."""

from __future__ import annotations

import json
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent, ToolAnnotations

from gpu_agent_mcp.api.context import require_current_auth
from gpu_agent_mcp.api.query_service import QueryService
from gpu_agent_mcp.errors import AppError
from gpu_agent_mcp.files.service import FileService
from gpu_agent_mcp.jobs.service import JobService
from gpu_agent_mcp.sessions.service import SessionService

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

MUTATING_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def _ok_result(data: dict[str, Any]) -> CallToolResult:
    return CallToolResult(
        isError=False,
        content=[TextContent(type="text", text=json.dumps(data, ensure_ascii=False))],
        structuredContent=data,
    )


def _err_result(err: AppError, trace_id: str) -> CallToolResult:
    payload = err.to_payload(trace_id)
    return CallToolResult(
        isError=True,
        content=[TextContent(type="text", text=f"[{err.code}] {err.message}")],
        structuredContent=payload,
    )


def build_mcp_server(
    query_service: QueryService,
    *,
    file_service: FileService | None = None,
    job_service: JobService | None = None,
    session_service: SessionService | None = None,
) -> FastMCP:
    # Host/Origin checks are strictly enforced in our outer SecurityAuthMiddleware.
    mcp = FastMCP(
        name="gpu-agent-mcp",
        instructions="Remote GPU orchestration MCP service (P1 query surface).",
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    @mcp.tool(
        name="get_usage",
        description="Get Colab compute unit balance, account usage rate, active count, and daily budget.",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def get_usage() -> CallToolResult:
        auth = require_current_auth()
        try:
            data = await query_service.get_usage(auth)
            return _ok_result(data)
        except AppError as exc:
            return _err_result(exc, auth.trace_id)

    @mcp.tool(
        name="list_workspaces",
        description="List authorized private and shared project workspaces visible to the authenticated bot, including workspace_id, slug, role, and Drive availability.",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def list_workspaces(
        kind: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> CallToolResult:
        auth = require_current_auth()
        try:
            data = query_service.list_workspaces(auth, kind=kind, cursor=cursor, limit=limit)
            return _ok_result(data)
        except AppError as exc:
            return _err_result(exc, auth.trace_id)

    @mcp.tool(
        name="list_sessions",
        description="List visible Colab sessions, hardware, idle deadline, and protection status.",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def list_sessions(
        workspace_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> CallToolResult:
        auth = require_current_auth()
        try:
            data = query_service.list_sessions(
                auth, workspace_id=workspace_id, cursor=cursor, limit=limit
            )
            return _ok_result(data)
        except AppError as exc:
            return _err_result(exc, auth.trace_id)

    @mcp.tool(
        name="get_job",
        description="Get job status, stage, execution result, artifacts, and cleanup status.",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def get_job(job_id: str) -> CallToolResult:
        auth = require_current_auth()
        try:
            data = query_service.get_job(auth, job_id=job_id)
            return _ok_result(data)
        except AppError as exc:
            return _err_result(exc, auth.trace_id)

    @mcp.tool(
        name="list_jobs",
        description="List visible jobs across authorized workspaces.",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def list_jobs(
        workspace_id: str | None = None,
        state: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> CallToolResult:
        auth = require_current_auth()
        try:
            data = query_service.list_jobs(
                auth, workspace_id=workspace_id, state=state, cursor=cursor, limit=limit
            )
            return _ok_result(data)
        except AppError as exc:
            return _err_result(exc, auth.trace_id)

    @mcp.tool(
        name="get_logs",
        description="Read redacted job logs incrementally by byte cursor.",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def get_logs(
        job_id: str,
        cursor: int | None = None,
        limit_bytes: int | None = None,
    ) -> CallToolResult:
        auth = require_current_auth()
        try:
            data = query_service.get_logs(
                auth, job_id=job_id, cursor=cursor, limit_bytes=limit_bytes
            )
            return _ok_result(data)
        except AppError as exc:
            return _err_result(exc, auth.trace_id)

    @mcp.tool(
        name="list_files",
        description="List published file versions in an authorized workspace.",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def list_files(
        workspace_id: str,
        prefix: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> CallToolResult:
        auth = require_current_auth()
        try:
            data = query_service.list_files(
                auth, workspace_id=workspace_id, prefix=prefix, cursor=cursor, limit=limit
            )
            return _ok_result(data)
        except AppError as exc:
            return _err_result(exc, auth.trace_id)

    @mcp.tool(
        name="read_file",
        description="Read a UTF-8 text slice of an authorized published file.",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def read_file(
        file_id: str,
        offset: int = 0,
        limit_bytes: int | None = None,
    ) -> CallToolResult:
        auth = require_current_auth()
        try:
            data = query_service.read_file(
                auth, file_id=file_id, offset=offset, limit_bytes=limit_bytes
            )
            return _ok_result(data)
        except AppError as exc:
            return _err_result(exc, auth.trace_id)

    @mcp.tool(
        name="get_artifacts",
        description="List verified artifact metadata for an authorized job.",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def get_artifacts(job_id: str, issue_links: bool = False) -> CallToolResult:
        auth = require_current_auth()
        try:
            data = query_service.get_artifacts(auth, job_id=job_id, issue_links=issue_links)
            return _ok_result(data)
        except AppError as exc:
            return _err_result(exc, auth.trace_id)

    if file_service is not None:

        @mcp.tool(
            name="write_file",
            description="Write an immutable UTF-8 text file (up to 64 KiB) to an authorized workspace.",
            annotations=MUTATING_ANNOTATIONS,
        )
        async def write_file(
            workspace_id: str,
            path: str,
            text: str,
            request_id: str,
        ) -> CallToolResult:
            auth = require_current_auth()
            try:
                data = file_service.write_text_file(
                    auth, workspace_id=workspace_id, path=path, text=text, request_id=request_id
                )
                return _ok_result(data)
            except AppError as exc:
                return _err_result(exc, auth.trace_id)

        @mcp.tool(
            name="create_upload_ticket",
            description="Pre-reserve an immutable file ID and issue a single-use 10-minute POST /u/{ticket} URL bound to exact size and SHA-256.",
            annotations=MUTATING_ANNOTATIONS,
        )
        async def create_upload_ticket(
            workspace_id: str,
            path: str,
            size: int,
            sha256: str,
            request_id: str,
        ) -> CallToolResult:
            auth = require_current_auth()
            try:
                data = file_service.create_upload_ticket(
                    auth,
                    workspace_id=workspace_id,
                    path=path,
                    size=size,
                    sha256=sha256,
                    request_id=request_id,
                )
                return _ok_result(data)
            except AppError as exc:
                return _err_result(exc, auth.trace_id)

    if job_service is not None:

        @mcp.tool(
            name="submit_job",
            description="Submit an asynchronous Python job to Colab with idempotent request_id.",
            annotations=MUTATING_ANNOTATIONS,
        )
        async def submit_job(
            workspace_id: str,
            request_id: str,
            accelerator: str,
            inputs: list[dict[str, Any]],
            entrypoint: str,
            args: list[str] | None = None,
            dependencies: list[str] | None = None,
            outputs: list[str] | None = None,
            timeout_s: int = 300,
            storage_backend: Literal["local", "google_drive"] = "local",
        ) -> CallToolResult:
            auth = require_current_auth()
            try:
                data = job_service.submit_job(
                    auth,
                    workspace_id=workspace_id,
                    request_id=request_id,
                    accelerator=accelerator,
                    inputs=inputs,
                    entrypoint=entrypoint,
                    args=args,
                    dependencies=dependencies,
                    outputs=outputs,
                    timeout_s=timeout_s,
                    storage_backend=storage_backend,
                )
                return _ok_result(data)
            except AppError as exc:
                return _err_result(exc, auth.trace_id)

        @mcp.tool(
            name="cancel_job",
            description="Cancel a queued or running job safely without aborting protected artifact collection.",
            annotations=MUTATING_ANNOTATIONS,
        )
        async def cancel_job(job_id: str, request_id: str) -> CallToolResult:
            auth = require_current_auth()
            try:
                data = job_service.cancel_job(auth, job_id=job_id, request_id=request_id)
                return _ok_result(data)
            except AppError as exc:
                return _err_result(exc, auth.trace_id)

        @mcp.tool(
            name="request_budget_increase",
            description="Request a same-day global CU budget top-up requiring owner Passkey approval.",
            annotations=MUTATING_ANNOTATIONS,
        )
        async def request_budget_increase(
            budget_date: str,
            extra_cu: float,
            reason: str,
            request_id: str,
        ) -> CallToolResult:
            auth = require_current_auth()
            try:
                data = job_service.request_budget_increase(
                    auth,
                    budget_date=budget_date,
                    extra_cu=extra_cu,
                    reason=reason,
                    request_id=request_id,
                )
                return _ok_result(data)
            except AppError as exc:
                return _err_result(exc, auth.trace_id)

    if session_service is not None:

        @mcp.tool(
            name="create_session",
            description="Create an interactive Colab session (high-cost accelerators require owner Passkey approval).",
            annotations=MUTATING_ANNOTATIONS,
        )
        async def create_session(
            workspace_id: str,
            accelerator: str,
            request_id: str,
            timeout_s: int | None = None,
        ) -> CallToolResult:
            auth = require_current_auth()
            try:
                data = session_service.create_session(
                    auth,
                    workspace_id=workspace_id,
                    accelerator=accelerator,
                    request_id=request_id,
                    timeout_s=timeout_s,
                )
                return _ok_result(data)
            except AppError as exc:
                return _err_result(exc, auth.trace_id)

        @mcp.tool(
            name="stop_session",
            description="Stop an interactive Colab session and confirm remote release.",
            annotations=MUTATING_ANNOTATIONS,
        )
        async def stop_session(session_id: str, request_id: str) -> CallToolResult:
            auth = require_current_auth()
            try:
                data = await session_service.stop_session(
                    auth, session_id=session_id, request_id=request_id
                )
                return _ok_result(data)
            except AppError as exc:
                return _err_result(exc, auth.trace_id)

        @mcp.tool(
            name="execute_python",
            description="Execute Python code serially inside an active interactive session kernel.",
            annotations=MUTATING_ANNOTATIONS,
        )
        async def execute_python(
            session_id: str,
            code: str,
            request_id: str,
            timeout_s: int | None = None,
            outputs: list[str] | None = None,
        ) -> CallToolResult:
            auth = require_current_auth()
            try:
                data = await session_service.execute_python(
                    auth,
                    session_id=session_id,
                    code=code,
                    request_id=request_id,
                    timeout_s=timeout_s,
                    outputs=outputs,
                )
                return _ok_result(data)
            except AppError as exc:
                return _err_result(exc, auth.trace_id)

        @mcp.tool(
            name="install_packages",
            description="Install validated Python packages inside an active interactive session.",
            annotations=MUTATING_ANNOTATIONS,
        )
        async def install_packages(
            session_id: str,
            packages: list[str],
            request_id: str,
        ) -> CallToolResult:
            auth = require_current_auth()
            try:
                data = await session_service.install_packages(
                    auth, session_id=session_id, packages=packages, request_id=request_id
                )
                return _ok_result(data)
            except AppError as exc:
                return _err_result(exc, auth.trace_id)

    return mcp
