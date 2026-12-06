"""Private Investigation Sandbox client (VirusTotal Private Scanning)."""

from __future__ import annotations

import asyncio
import hashlib
import io
import zipfile
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..config import Settings


SUPPORTED_SANDBOX_EXTENSIONS = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".rtf",
        ".txt",
        ".html",
        ".htm",
        ".js",
        ".vbs",
        ".ps1",
        ".bat",
        ".cmd",
        ".apk",
        ".exe",
        ".dll",
        ".elf",
        ".zip",
    }
)


@dataclass
class UrlSandboxReport:
    url: str
    status: str  # analyzed | failed_or_timed_out | provider_unavailable
    provider: str
    final_url: str | None = None
    redirect_chain: list[str] = field(default_factory=list)
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    tls_issuer: str | None = None
    domain_info: dict[str, Any] = field(default_factory=dict)
    observed_network_requests: list[str] = field(default_factory=list)
    phishing_indicators: list[str] = field(default_factory=list)
    corroborated_malicious: bool = False
    error_detail: str | None = None


@dataclass
class FileSandboxReport:
    file_name: str
    sha256: str
    # One of: analyzed, static_only, executed, unsupported,
    # encrypted_or_inaccessible, failed_or_timed_out
    execution_status: str
    provider: str
    file_type: str | None = None
    archive_inspection_status: str | None = None
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    observable_behaviors: list[str] = field(default_factory=list)
    network_activity: list[str] = field(default_factory=list)
    file_operations: list[str] = field(default_factory=list)
    corroborated_malicious: bool = False
    error_detail: str | None = None


def inspect_zip_encryption(file_bytes: bytes) -> tuple[bool, str | None]:
    """Safely inspects ZIP headers in memory without extracting any entries."""
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            infos = zf.infolist()
            if not infos:
                return False, "empty_archive"
            for info in infos:
                if info.flag_bits & 0x1:
                    return True, "encrypted_zip_archive"
            return False, "unencrypted_zip_archive"
    except zipfile.BadZipFile:
        return False, "invalid_or_corrupt_zip"


class VirusTotalSandboxClient:
    """Integrates with VirusTotal Private Scanning (with honest capability reporting)."""

    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._http_client = http_client

    @property
    def provider_label(self) -> str:
        return (
            "VirusTotal Private Scanning"
            if self._settings.vt_private_scanning_enabled
            else "VirusTotal Standard API (Private Scanning disabled)"
        )

    async def scan_url(self, url: str) -> UrlSandboxReport:
        if not self._settings.vt_api_key:
            return UrlSandboxReport(
                url=url,
                status="provider_unavailable",
                provider=self.provider_label,
                error_detail="The link could not be checked further right now.",
            )

        endpoint = (
            f"{self.BASE_URL}/private/urls"
            if self._settings.vt_private_scanning_enabled
            else f"{self.BASE_URL}/urls"
        )
        headers = {"x-apikey": self._settings.vt_api_key}

        try:
            client = self._http_client or httpx.AsyncClient(
                timeout=self._settings.vt_timeout_seconds
            )
            should_close = self._http_client is None
            try:
                submit_resp = await client.post(
                    endpoint,
                    headers=headers,
                    data={"url": url},
                )
                if submit_resp.status_code in (401, 403):
                    return UrlSandboxReport(
                        url=url,
                        status="provider_unavailable",
                        provider=self.provider_label,
                        error_detail=f"VirusTotal plan/auth error ({submit_resp.status_code}).",
                    )
                submit_resp.raise_for_status()
                analysis_id = submit_resp.json()["data"]["id"]
                analysis = await self._poll_analysis(client, headers, analysis_id)
            finally:
                if should_close:
                    await client.aclose()

            if analysis is None:
                return UrlSandboxReport(
                    url=url,
                    status="failed_or_timed_out",
                    provider=self.provider_label,
                    error_detail="Sandbox URL analysis timed out.",
                )

            attrs = analysis.get("data", {}).get("attributes", {})
            stats = attrs.get("stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))

            return UrlSandboxReport(
                url=url,
                status="analyzed",
                provider=self.provider_label,
                final_url=attrs.get("last_final_url") or url,
                redirect_chain=list(attrs.get("redirection_chain", [])),
                malicious_count=malicious,
                suspicious_count=suspicious,
                harmless_count=harmless,
                corroborated_malicious=malicious >= 2,
            )
        except Exception as exc:
            return UrlSandboxReport(
                url=url,
                status="failed_or_timed_out",
                provider=self.provider_label,
                error_detail=f"Sandbox request failed: {type(exc).__name__}",
            )

    async def scan_file(
        self,
        *,
        file_name: str,
        file_bytes: bytes,
        mime_type: str | None = None,
    ) -> FileSandboxReport:
        sha256 = hashlib.sha256(file_bytes).hexdigest()
        lower_name = file_name.lower()
        ext = f".{lower_name.rsplit('.', 1)[-1]}" if "." in lower_name else ""

        if ext == ".zip" or (mime_type and "zip" in mime_type.lower()):
            is_encrypted, archive_status = inspect_zip_encryption(file_bytes)
            if is_encrypted:
                return FileSandboxReport(
                    file_name=file_name,
                    sha256=sha256,
                    execution_status="encrypted_or_inaccessible",
                    provider=self.provider_label,
                    file_type=mime_type or "application/zip",
                    archive_inspection_status=archive_status,
                    error_detail="ZIP archive is password-protected/encrypted; contents could not be inspected.",
                )

        if ext and ext not in SUPPORTED_SANDBOX_EXTENSIONS:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="unsupported",
                provider=self.provider_label,
                file_type=mime_type or ext,
                error_detail=f"File type '{ext}' is not supported by the pilot sandbox.",
            )

        if not self._settings.vt_api_key:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="failed_or_timed_out",
                provider=self.provider_label,
                file_type=mime_type,
                error_detail="The link could not be checked further right now.",
            )

        endpoint = (
            f"{self.BASE_URL}/private/files"
            if self._settings.vt_private_scanning_enabled
            else f"{self.BASE_URL}/files"
        )
        headers = {"x-apikey": self._settings.vt_api_key}

        try:
            client = self._http_client or httpx.AsyncClient(
                timeout=self._settings.vt_timeout_seconds
            )
            should_close = self._http_client is None
            try:
                upload_resp = await client.post(
                    endpoint,
                    headers=headers,
                    files={"file": (file_name, file_bytes, mime_type or "application/octet-stream")},
                )
                if upload_resp.status_code in (401, 403):
                    return FileSandboxReport(
                        file_name=file_name,
                        sha256=sha256,
                        execution_status="failed_or_timed_out",
                        provider=self.provider_label,
                        file_type=mime_type,
                        error_detail=f"VirusTotal plan/auth error ({upload_resp.status_code}).",
                    )
                upload_resp.raise_for_status()
                analysis_id = upload_resp.json()["data"]["id"]
                analysis = await self._poll_analysis(client, headers, analysis_id)
            finally:
                if should_close:
                    await client.aclose()

            if analysis is None:
                return FileSandboxReport(
                    file_name=file_name,
                    sha256=sha256,
                    execution_status="failed_or_timed_out",
                    provider=self.provider_label,
                    file_type=mime_type,
                    error_detail="Sandbox file analysis timed out.",
                )

            attrs = analysis.get("data", {}).get("attributes", {})
            stats = attrs.get("stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))
            has_behavior = bool(attrs.get("sandbox_verdicts"))

            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="executed" if has_behavior else "static_only",
                provider=self.provider_label,
                file_type=mime_type,
                malicious_count=malicious,
                suspicious_count=suspicious,
                harmless_count=harmless,
                corroborated_malicious=malicious >= 2,
            )
        except Exception as exc:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="failed_or_timed_out",
                provider=self.provider_label,
                file_type=mime_type,
                error_detail=f"Sandbox file upload failed: {type(exc).__name__}",
            )

    async def _poll_analysis(
        self,
        client: httpx.AsyncClient,
        headers: dict[str, str],
        analysis_id: str,
        max_attempts: int = 8,
    ) -> dict[str, Any] | None:
        prefix = "private/analyses" if self._settings.vt_private_scanning_enabled else "analyses"
        url = f"{self.BASE_URL}/{prefix}/{analysis_id}"
        for _ in range(max_attempts):
            resp = await client.get(url, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            status = data.get("data", {}).get("attributes", {}).get("status")
            if status == "completed":
                return data
            await asyncio.sleep(1.5)
        return None
