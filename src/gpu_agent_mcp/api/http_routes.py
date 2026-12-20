"""HTTP file, log, artifact, and download-ticket routes (/api/v1/* and /d/{ticket})."""

from __future__ import annotations

import re
from pathlib import Path
from typing import AsyncIterator

from fastapi import APIRouter, File, Form, Header, Request, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse

from gpu_agent_mcp.api.context import require_current_auth
from gpu_agent_mcp.api.query_service import QueryService
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.files.service import FileService

_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")


def _parse_range_header(range_header: str, total_size: int) -> tuple[int, int]:
    m = _RANGE_RE.match(range_header.strip())
    if not m:
        raise AppError(ErrorCode.INVALID_INPUT, "Invalid Range header", http_status=416)
    start_s, end_s = m.group(1), m.group(2)
    if not start_s and not end_s:
        raise AppError(ErrorCode.INVALID_INPUT, "Empty Range header", http_status=416)
    if start_s and end_s:
        start, end = int(start_s), int(end_s)
    elif start_s:
        start, end = int(start_s), total_size - 1
    else:
        suffix = int(end_s)
        if suffix == 0:
            raise AppError(ErrorCode.INVALID_INPUT, "Zero suffix range", http_status=416)
        start = max(0, total_size - suffix)
        end = total_size - 1
    if start < 0 or start >= total_size or end < start:
        raise AppError(ErrorCode.INVALID_INPUT, "Range not satisfiable", http_status=416)
    end = min(end, total_size - 1)
    return start, end


def _stream_file_response(
    *,
    file_service: FileService,
    file_id: str,
    disk_path: Path,
    filename: str,
    sha256: str,
    range_header: str | None,
) -> StreamingResponse | JSONResponse:
    total_size = disk_path.stat().st_size
    etag = f'"{sha256}"'
    safe_name = Path(filename).name.replace('"', "")
    base_headers = {
        "ETag": etag,
        "Accept-Ranges": "bytes",
        "Cache-Control": "no-store",
        "Content-Disposition": f'attachment; filename="{safe_name}"',
    }

    if range_header:
        try:
            start, end = _parse_range_header(range_header, total_size)
        except AppError:
            return JSONResponse(
                {"ok": False, "error": {"code": ErrorCode.INVALID_INPUT, "message": "Range not satisfiable"}},
                status_code=416,
                headers={"Content-Range": f"bytes */{total_size}", "Cache-Control": "no-store"},
            )
        status_code = 206
        length = end - start + 1
        base_headers["Content-Range"] = f"bytes {start}-{end}/{total_size}"
        base_headers["Content-Length"] = str(length)
    else:
        start, end = 0, total_size - 1
        status_code = 200
        length = total_size
        base_headers["Content-Length"] = str(length)

    async def body_iter() -> AsyncIterator[bytes]:
        with file_service.reader_guard(file_id):
            with open(disk_path, "rb") as fp:
                fp.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = fp.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    yield chunk

    return StreamingResponse(
        body_iter(),
        status_code=status_code,
        media_type="application/octet-stream",
        headers=base_headers,
    )


def build_http_router(file_service: FileService, query_service: QueryService) -> APIRouter:
    router = APIRouter()

    @router.post("/api/v1/files", status_code=201)
    async def upload_file(
        workspace_id: str = Form(...),
        path: str = Form(...),
        file: UploadFile = File(...),
        idempotency_key: str = Header(..., alias="Idempotency-Key"),
    ) -> JSONResponse:
        auth = require_current_auth()

        async def _chunks() -> AsyncIterator[bytes]:
            while data := await file.read(65536):
                yield data

        try:
            meta = await file_service.upload_stream(
                auth,
                workspace_id=workspace_id,
                path=path,
                chunks=_chunks(),
                idempotency_key=idempotency_key,
            )
            return JSONResponse(meta, status_code=201, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload(auth.trace_id), status_code=exc.http_status)

    @router.get("/api/v1/files/{file_id}")
    async def get_file_meta(file_id: str) -> JSONResponse:
        auth = require_current_auth()
        try:
            meta = file_service.get_file_metadata(auth, file_id)
            return JSONResponse(meta, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload(auth.trace_id), status_code=exc.http_status)

    @router.get("/api/v1/files/{file_id}/download")
    async def download_file(file_id: str, request: Request):
        auth = require_current_auth()
        try:
            rec = file_service.authorizer.check_file_access(auth, file_id)
            disk_path = file_service.resolve_local_file_path(rec)
            return _stream_file_response(
                file_service=file_service,
                file_id=file_id,
                disk_path=disk_path,
                filename=rec["logical_path"],
                sha256=rec["sha256"],
                range_header=request.headers.get("range"),
            )
        except AppError as exc:
            return JSONResponse(exc.to_payload(auth.trace_id), status_code=exc.http_status)

    @router.delete("/api/v1/files/{file_id}")
    async def delete_file(
        file_id: str,
        idempotency_key: str = Header(..., alias="Idempotency-Key"),
    ) -> JSONResponse:
        auth = require_current_auth()
        try:
            res = file_service.delete_file(auth, file_id=file_id, idempotency_key=idempotency_key)
            return JSONResponse(res, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload(auth.trace_id), status_code=exc.http_status)

    @router.get("/api/v1/jobs/{job_id}/logs")
    async def get_job_logs(job_id: str, cursor: int | None = None, limit_bytes: int | None = None) -> JSONResponse:
        auth = require_current_auth()
        try:
            res = query_service.get_logs(auth, job_id=job_id, cursor=cursor, limit_bytes=limit_bytes)
            return JSONResponse(res, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload(auth.trace_id), status_code=exc.http_status)

    @router.get("/api/v1/jobs/{job_id}/artifacts")
    async def get_job_artifacts(job_id: str, issue_links: bool = False) -> JSONResponse:
        auth = require_current_auth()
        try:
            res = query_service.get_artifacts(auth, job_id=job_id, issue_links=issue_links)
            return JSONResponse(res, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload(auth.trace_id), status_code=exc.http_status)

    @router.get("/d/{ticket}")
    async def download_via_ticket(ticket: str, request: Request):
        try:
            rec = file_service.validate_download_ticket(ticket)
            disk_path = file_service.resolve_local_file_path(rec)
            return _stream_file_response(
                file_service=file_service,
                file_id=rec["file_id"],
                disk_path=disk_path,
                filename=rec["logical_path"],
                sha256=rec["sha256"],
                range_header=request.headers.get("range"),
            )
        except AppError as exc:
            return JSONResponse(exc.to_payload("ticket"), status_code=exc.http_status)

    @router.post("/u/{ticket}", status_code=201)
    async def upload_via_ticket(ticket: str, request: Request) -> JSONResponse:
        try:
            meta = await file_service.consume_upload_ticket(ticket, chunks=request.stream())
            return JSONResponse(meta, status_code=201, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(
                exc.to_payload("upload-ticket"),
                status_code=exc.http_status,
                headers={"Cache-Control": "no-store"},
            )

    return router
