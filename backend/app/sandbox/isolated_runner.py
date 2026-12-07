"""Client for the separate isolated script-execution sandbox container."""

from __future__ import annotations

import base64
import hashlib

import httpx

from ..config import Settings
from .virustotal import FileSandboxReport


class IsolatedScriptSandboxClient:
    """Delegates approved script samples to the isolated sandbox-runner container."""

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings
        self._http_client = http_client

    async def scan_script(
        self,
        *,
        file_name: str,
        file_bytes: bytes,
        mime_type: str | None = None,
    ) -> FileSandboxReport:
        sha256 = hashlib.sha256(file_bytes).hexdigest()
        if not self._settings.isolated_sandbox_enabled:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="failed_or_timed_out",
                provider="Isolated Script Sandbox (disabled)",
                file_type=mime_type,
                error_detail="SECURLY_ISOLATED_SANDBOX_ENABLED is false.",
            )

        payload = {
            "file_name": file_name,
            "content_b64": base64.b64encode(file_bytes).decode("ascii"),
            "expected_sha256": sha256,
        }
        url = f"{self._settings.isolated_sandbox_url}/run-script"
        try:
            client = self._http_client or httpx.AsyncClient(timeout=15)
            should_close = self._http_client is None
            try:
                resp = await client.post(url, json=payload)
                resp.raise_for_status()
                data = resp.json()
            finally:
                if should_close:
                    await client.aclose()

            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status=data.get("execution_status", "executed"),
                provider="Isolated Script Sandbox Container",
                file_type=mime_type,
                observable_behaviors=list(data.get("observable_behaviors", [])),
            )
        except Exception as exc:
            return FileSandboxReport(
                file_name=file_name,
                sha256=sha256,
                execution_status="failed_or_timed_out",
                provider="Isolated Script Sandbox Container",
                file_type=mime_type,
                error_detail=f"Isolated sandbox request failed: {type(exc).__name__}",
            )
