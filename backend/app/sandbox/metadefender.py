"""MetaDefender Cloud (Community tier) sandbox client.

Drop-in alternative to VirusTotalSandboxClient: same report dataclasses,
same scan_url/scan_file/provider_label interface, honest capability
reporting. The free Community tier allows 500 file scans/day with a
strict request rate, so polling is spaced and 429s are treated as
"try again later" rather than hard failures.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from typing import Any

import httpx

from ..config import Settings
from .virustotal import (
    SUPPORTED_SANDBOX_EXTENSIONS,
    FileSandboxReport,
    UrlSandboxReport,
    inspect_zip_encryption,
)

BASE_URL = "https://cloud.metadefender.com/v4"

# Free-tier pacing: poll roughly every 20s, cap total wait time.
_POLL_INTERVAL_SECONDS = 20.0
_MAX_POLL_ATTEMPTS = 10
# Minimum gap between outbound API calls (rate limiter for 4 req/min tier).
_MIN_REQUEST_GAP_SECONDS = 16.0


class MetaDefenderSandboxClient:
    """Integrates MetaDefender Cloud Community API (multi-engine scanning)."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._http_client = http_client
        self._last_request_at = 0.0

    @property
    def provider_label(self) -> str:
        return "MetaDefender Cloud (Community tier)"

    @property
    def _apikey(self) -> str:
        return self._settings.metadefender_api_key or ""

    async def _throttle(self) -> None:
        """Enforce a minimum gap between outbound requests (free tier)."""
        now = time.monotonic()
        wait = self._last_request_at + _MIN_REQUEST_GAP_SECONDS - now
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_request_at = time.monotonic()

    async def scan_url(self, url: str) -> UrlSandboxReport:
        if not self._apikey:
            return UrlSandboxReport(
                url=url,
                status="provider_unavailable",
                provider=self.provider_label,
                error_detail="The link could not be checked further right now.",
            )

        try:
            client = self._http_client or httpx.AsyncClient(
                timeout=self._settings.vt_timeout_seconds
            )
            should_close = self._http_client is None
            try:
                import base64

                encoded = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
                await self._throttle()
                resp = await client.get(
                    f"{BASE_URL}/url/{encoded}",
                    headers={"apikey": self._apikey},
                )
                if resp.status_code == 404:
                    return UrlSandboxReport(
                        url=url,
                        status="failed_or_timed_out",
                        provider=self.provider_label,
                        error_detail="The link could not be checked further right now.",
                    )
                if resp.status_code == 429:
                    return UrlSandboxReport(
                        url=url,
                        status="failed_or_timed_out",
                        provider=self.provider_label,
                        error_detail="The link could not be checked further right now.",
                    )
                if resp.status_code in (401, 403):
                    return UrlSandboxReport(
                        url=url,
                        status="provider_unavailable",
                        provider=self.provider_label,
                        error_detail="The sandbox service rejected the connection.",
                    )
                resp.raise_for_status()
                body = resp.json()
            finally:
                if should_close:
                    await client.aclose()

            lookup = body.get("lookup_results", {}) or {}
            sources = lookup.get("sources", []) or []
            malicious = sum(1 for s in sources if s.get("assessment", "") == "malicious")
            suspicious = sum(1 for s in sources if s.get("assessment", "") == "suspicious")
            harmless = sum(1 for s in sources if s.get("assessment", "") == "clean")
            detected = malicious + suspicious

            return UrlSandboxReport(
                url=url,
                status="analyzed" if sources else "failed_or_timed_out",
                provider=self.provider_label,
                final_url=url,
                malicious_count=malicious,
                suspicious_count=suspicious,
                harmless_count=harmless,
                corroborated_malicious=detected >= 2,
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
            zip_inspection_status = archive_status
        else:
            zip_inspection_status = None

        if ext and ext not in SUPPORTED_SANDBOX_EXTENSIONS:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="unsupported",
                provider=self.provider_label,
                file_type=mime_type or ext,
                error_detail=f"File type '{ext}' is not supported by the pilot sandbox.",
            )

        if not self._apikey:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="failed_or_timed_out",
                provider=self.provider_label,
                file_type=mime_type,
                archive_inspection_status=zip_inspection_status,
                error_detail="The link could not be checked further right now.",
            )

        client = self._http_client or httpx.AsyncClient(
            timeout=self._settings.vt_timeout_seconds
        )
        should_close = self._http_client is None
        try:
            # Hash-reputation shortcut: a known file needs no upload.
            hash_report = await self._lookup_hash(client, sha256)
            if hash_report is not None:
                return hash_report
            return await self._upload_and_scan(client, file_name, file_bytes, mime_type, sha256)
        except Exception as exc:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="failed_or_timed_out",
                provider=self.provider_label,
                file_type=mime_type,
                error_detail=f"Sandbox request failed: {type(exc).__name__}",
            )
        finally:
            if should_close:
                await client.aclose()

    async def _lookup_hash(
        self, client: httpx.AsyncClient, sha256: str
    ) -> FileSandboxReport | None:
        """Instant known-verdict lookup; returns None when the hash is unknown."""
        await self._throttle()
        resp = await client.get(
            f"{BASE_URL}/hash/{sha256}",
            headers={"apikey": self._apikey},
        )
        if resp.status_code == 404:
            return None
        if resp.status_code == 429:
            return FileSandboxReport(
                file_name="",
                sha256=sha256,
                execution_status="failed_or_timed_out",
                provider=self.provider_label,
                error_detail="The file could not be checked further right now.",
            )
        if resp.status_code in (401, 403):
            return FileSandboxReport(
                file_name="",
                sha256=sha256,
                execution_status="provider_unavailable",
                provider=self.provider_label,
                error_detail="The sandbox service rejected the connection.",
            )
        resp.raise_for_status()
        body = resp.json()
        scan_results = body.get("scan_results", {}) or {}
        return self._file_report_from_scan_results(
            file_name=body.get("file_info", {}).get("display_name", ""),
            sha256=sha256,
            mime_type=body.get("file_info", {}).get("file_type_description"),
            scan_results=scan_results,
        )

    async def _upload_and_scan(
        self,
        client: httpx.AsyncClient,
        file_name: str,
        file_bytes: bytes,
        mime_type: str | None,
        sha256: str,
    ) -> FileSandboxReport:
        await self._throttle()
        upload_resp = await client.post(
            f"{BASE_URL}/file",
            headers={
                "apikey": self._apikey,
                "filename": file_name,
                "content-type": "application/octet-stream",
            },
            content=file_bytes,
        )
        if upload_resp.status_code == 429:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="failed_or_timed_out",
                provider=self.provider_label,
                file_type=mime_type,
                error_detail="The file could not be checked further right now.",
            )
        if upload_resp.status_code in (401, 403):
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="provider_unavailable",
                provider=self.provider_label,
                file_type=mime_type,
                error_detail="The sandbox service rejected the connection.",
            )
        upload_resp.raise_for_status()
        data_id = upload_resp.json().get("data_id")
        if not data_id:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="failed_or_timed_out",
                provider=self.provider_label,
                file_type=mime_type,
                error_detail="The file could not be checked further right now.",
            )

        # Poll with free-tier pacing until the scan completes.
        for _ in range(_MAX_POLL_ATTEMPTS):
            await self._throttle()
            poll_resp = await client.get(
                f"{BASE_URL}/file/{data_id}",
                headers={"apikey": self._apikey},
            )
            if poll_resp.status_code == 429:
                continue
            poll_resp.raise_for_status()
            body = poll_resp.json()
            scan_results = body.get("scan_results", {}) or {}
            progress = scan_results.get("progress_percentage", 0)
            if progress in (100, "100"):
                return self._file_report_from_scan_results(
                    file_name=file_name,
                    sha256=sha256,
                    mime_type=mime_type,
                    scan_results=scan_results,
                )

        return FileSandboxReport(
            file_name=file_name,
            sha256=sha256,
            execution_status="failed_or_timed_out",
            provider=self.provider_label,
            file_type=mime_type,
            error_detail="Sandbox file analysis timed out.",
        )

    def _file_report_from_scan_results(
        self,
        *,
        file_name: str,
        sha256: str,
        mime_type: str | None,
        scan_results: dict[str, Any],
    ) -> FileSandboxReport:
        """Map MetaDefender per-engine results onto the shared report."""
        details = scan_results.get("details", []) or []
        malicious = 0
        suspicious = 0
        harmless = 0
        threats: list[str] = []
        for engine in details:
            threat_found = str(engine.get("threat_found") or "").strip()
            if threat_found:
                malicious += 1
                threats.append(f"{engine.get('engine_name')}: {threat_found}")
            else:
                harmless += 1
        overall = scan_results.get("scan_all_result_a", "")
        if suspicious == 0 and malicious == 0 and overall == "Suspicious":
            suspicious = 1

        return FileSandboxReport(
            file_name=file_name,
            sha256=sha256,
            execution_status="analyzed",
            provider=self.provider_label,
            file_type=mime_type,
            malicious_count=malicious,
            suspicious_count=suspicious,
            harmless_count=harmless,
            observable_behaviors=threats[:5],
            corroborated_malicious=malicious >= 2,
        )
