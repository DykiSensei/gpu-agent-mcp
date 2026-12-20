"""Google Drive REST API v3 independent metadata/SHA-256 verifier and headless trash client."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

import httpx

from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.drive.credentials import DriveCredentialService


@dataclass(frozen=True)
class DriveFileMetadata:
    file_id: str
    name: str
    size_bytes: int
    sha256: str | None
    head_revision_id: str | None
    parents: list[str]
    trashed: bool
    mime_type: str = "application/octet-stream"


class DriveVerifier(Protocol):
    async def get_metadata(self, file_id: str) -> DriveFileMetadata: ...
    async def trash_file(self, file_id: str) -> None: ...
    async def create_folder(self, *, name: str, parent_id: str) -> str: ...


class RestDriveVerifier:
    """Uses official Google Drive REST v3 API for ~100ms SHA-256 verification and headless trash."""

    def __init__(self, creds: DriveCredentialService, *, timeout_s: float = 15.0) -> None:
        self.creds = creds
        self.timeout_s = timeout_s

    async def get_metadata(self, file_id: str) -> DriveFileMetadata:
        token, _ = await self.creds.get_valid_access_token()
        url = (
            f"https://www.googleapis.com/drive/v3/files/{file_id}"
            "?fields=id,name,size,sha256Checksum,headRevisionId,parents,trashed,mimeType"
        )
        async with httpx.AsyncClient(timeout=self.timeout_s) as client:
            resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
            if resp.status_code == 401:
                token, _ = await self.creds.get_valid_access_token(force_refresh=True)
                resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
        if resp.status_code == 404:
            raise AppError(ErrorCode.OUTPUT_MISSING, f"Drive file not found: {file_id}", http_status=404)
        if resp.status_code != 200:
            raise AppError(
                ErrorCode.TRANSFER_FAILED,
                f"Drive metadata request failed (HTTP {resp.status_code})",
                http_status=502,
            )
        d = resp.json()
        return DriveFileMetadata(
            file_id=str(d["id"]),
            name=str(d.get("name", "")),
            size_bytes=int(d.get("size", 0)),
            sha256=d.get("sha256Checksum"),
            head_revision_id=d.get("headRevisionId"),
            parents=list(d.get("parents") or []),
            trashed=bool(d.get("trashed", False)),
            mime_type=str(d.get("mimeType", "application/octet-stream")),
        )

    async def trash_file(self, file_id: str) -> None:
        token, _ = await self.creds.get_valid_access_token()
        url = f"https://www.googleapis.com/drive/v3/files/{file_id}?fields=id,trashed"
        async with httpx.AsyncClient(timeout=self.timeout_s) as client:
            resp = await client.patch(
                url,
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                json={"trashed": True},
            )
            if resp.status_code == 401:
                token, _ = await self.creds.get_valid_access_token(force_refresh=True)
                resp = await client.patch(
                    url,
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    json={"trashed": True},
                )
        if resp.status_code != 200:
            raise AppError(
                ErrorCode.TRANSFER_FAILED,
                f"Drive trash failed for {file_id} (HTTP {resp.status_code})",
                http_status=502,
            )

    async def create_folder(self, *, name: str, parent_id: str) -> str:
        token, _ = await self.creds.get_valid_access_token()
        url = "https://www.googleapis.com/drive/v3/files?fields=id,name,mimeType,parents"
        payload = {
            "name": name,
            "mimeType": "application/vnd.google-apps.folder",
            "parents": [parent_id],
        }
        async with httpx.AsyncClient(timeout=self.timeout_s) as client:
            resp = await client.post(
                url,
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                json=payload,
            )
            if resp.status_code == 401:
                token, _ = await self.creds.get_valid_access_token(force_refresh=True)
                resp = await client.post(
                    url,
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    json=payload,
                )
        if resp.status_code not in (200, 201):
            raise AppError(
                ErrorCode.TRANSFER_FAILED,
                f"Drive folder creation failed (HTTP {resp.status_code})",
                http_status=502,
            )
        return str(resp.json()["id"])


@dataclass
class FakeDriveVerifier:
    files: dict[str, DriveFileMetadata] = field(default_factory=dict)

    def put(self, meta: DriveFileMetadata) -> None:
        self.files[meta.file_id] = meta

    async def get_metadata(self, file_id: str) -> DriveFileMetadata:
        if file_id not in self.files:
            raise AppError(ErrorCode.OUTPUT_MISSING, f"Drive file not found: {file_id}", http_status=404)
        return self.files[file_id]

    async def trash_file(self, file_id: str) -> None:
        if file_id not in self.files:
            raise AppError(ErrorCode.NOT_FOUND, f"Drive file not found: {file_id}", http_status=404)
        old = self.files[file_id]
        self.files[file_id] = DriveFileMetadata(
            file_id=old.file_id,
            name=old.name,
            size_bytes=old.size_bytes,
            sha256=old.sha256,
            head_revision_id=old.head_revision_id,
            parents=old.parents,
            trashed=True,
            mime_type=old.mime_type,
        )

    async def create_folder(self, *, name: str, parent_id: str) -> str:
        fid = f"drv_dir_{name}"
        self.files[fid] = DriveFileMetadata(
            file_id=fid,
            name=name,
            size_bytes=0,
            sha256=None,
            head_revision_id=None,
            parents=[parent_id],
            trashed=False,
            mime_type="application/vnd.google-apps.folder",
        )
        return fid
