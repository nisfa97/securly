"""MetaDefender Cloud sandbox client tests (mocked transport, no network)."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import httpx
import pytest

from app.config import Settings
from app.sandbox.metadefender import MetaDefenderSandboxClient


def _settings(
    tmp_path: Path,
    *,
    md_key: str = "md-test-key",
    throttle: bool = True,
) -> Settings:
    settings = Settings(
        env="test",
        secret_key="test-secret-key-32-bytes-minimum!!",
        database_path=str(tmp_path / "md.db"),
        ai_provider="none",
        ai_api_key="",
        ai_model="",
        ai_base_url="",
        vt_api_key="",
        vt_private_scanning_enabled=False,
        vt_timeout_seconds=5,
        sandbox_provider="metadefender",
        malwareanalyzer_api_key="",
        metadefender_api_key=md_key,
        default_retention_days=7,
        rate_limit_per_minute=5,
        max_file_size_bytes=1024 * 1024,
    )
    return settings


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_no_key_degrades_honestly(tmp_path: Path) -> None:
    sandbox = MetaDefenderSandboxClient(_settings(tmp_path, md_key=""))
    report = await sandbox.scan_file(
        file_name="invoice.pdf", file_bytes=b"%PDF-1.4 harmless"
    )
    assert report.execution_status == "failed_or_timed_out"
    assert "could not be checked" in (report.error_detail or "")

    url_report = await sandbox.scan_url("https://example.com/")
    assert url_report.status == "provider_unavailable"


@pytest.mark.asyncio
async def test_hash_lookup_shortcut_returns_known_verdict(tmp_path: Path) -> None:
    file_bytes = b"%PDF-1.4 eicar-like test"
    sha = hashlib.sha256(file_bytes).hexdigest()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.endswith(f"/hash/{sha}"):
            return httpx.Response(
                200,
                json={
                    "file_info": {"display_name": "invoice.pdf"},
                    "scan_results": {
                        "progress_percentage": 100,
                        "scan_all_result_a": "Infected",
                        "scan_all_result_i": 1,
                        "total_avs": 3,
                        "details": [
                            {"engine_name": "ClamAV", "threat_found": "EICAR-Test-File"},
                            {"engine_name": "ESET", "threat_found": "EICAR"},
                            {"engine_name": "BitDefender", "threat_found": ""},
                        ],
                    },
                },
            )
        return httpx.Response(404)

    sandbox = MetaDefenderSandboxClient(
        _settings(tmp_path), http_client=_client(handler)
    )
    # Bypass throttling delays for tests.
    sandbox._MIN_REQUEST_GAP_OVERRIDE = 0  # noqa: SLF001

    async def no_throttle() -> None:
        return None

    sandbox._throttle = no_throttle  # noqa: SLF001
    report = await sandbox.scan_file(file_name="invoice.pdf", file_bytes=file_bytes)
    assert report.execution_status == "analyzed"
    assert report.malicious_count == 2
    assert report.corroborated_malicious is True
    assert any("EICAR" in t for t in report.observable_behaviors)


@pytest.mark.asyncio
async def test_upload_and_poll_full_scan(tmp_path: Path) -> None:
    file_bytes = b"PK\x03\x04-fake-apk-test-content"
    sha = hashlib.sha256(file_bytes).hexdigest()
    poll_count = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.endswith(f"/hash/{sha}"):
            return httpx.Response(404)
        if request.method == "POST" and request.url.path.endswith("/file"):
            return httpx.Response(200, json={"data_id": "scan-123"})
        if request.method == "GET" and request.url.path.endswith("/file/scan-123"):
            poll_count["n"] += 1
            if poll_count["n"] < 2:
                return httpx.Response(
                    200,
                    json={"scan_results": {"progress_percentage": 50}},
                )
            return httpx.Response(
                200,
                json={
                    "scan_results": {
                        "progress_percentage": 100,
                        "scan_all_result_a": "Infected",
                        "details": [
                            {"engine_name": "ClamAV", "threat_found": "Test.Heur"},
                            {"engine_name": "Kaspersky", "threat_found": "Trojan.Win32.Test"},
                            {"engine_name": "Avira", "threat_found": ""},
                            {"engine_name": "McAfee", "threat_found": ""},
                        ],
                    }
                },
            )
        return httpx.Response(404)

    sandbox = MetaDefenderSandboxClient(
        _settings(tmp_path), http_client=_client(handler)
    )

    async def no_throttle() -> None:
        return None

    sandbox._throttle = no_throttle  # noqa: SLF001
    report = await sandbox.scan_file(
        file_name="Invoice_Receipt.pdf.apk",
        file_bytes=file_bytes,
        mime_type="application/vnd.android.package-archive",
    )
    assert report.execution_status == "analyzed"
    assert report.malicious_count == 2
    assert report.corroborated_malicious is True
    assert poll_count["n"] == 2


@pytest.mark.asyncio
async def test_rate_limit_429_treated_as_try_again(tmp_path: Path) -> None:
    file_bytes = b"%PDF-1.4 test"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    sandbox = MetaDefenderSandboxClient(
        _settings(tmp_path), http_client=_client(handler)
    )

    async def no_throttle() -> None:
        return None

    sandbox._throttle = no_throttle  # noqa: SLF001
    report = await sandbox.scan_file(file_name="doc.pdf", file_bytes=file_bytes)
    assert report.execution_status == "failed_or_timed_out"
    # Friendly, non-technical error for the user.
    assert "could not be checked" in (report.error_detail or "")


@pytest.mark.asyncio
async def test_unsupported_extension_rejected_before_any_request(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={})

    sandbox = MetaDefenderSandboxClient(
        _settings(tmp_path), http_client=_client(handler)
    )
    report = await sandbox.scan_file(file_name="script.sh", file_bytes=b"#!/bin/sh\n")
    assert report.execution_status == "unsupported"
    assert requests == []  # never contacted the provider


@pytest.mark.asyncio
async def test_encrypted_zip_detected_locally(tmp_path: Path) -> None:
    import io
    import zipfile

    # Unencrypted zip: inspected locally, then honest degradation (no key).
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("readme.txt", "hello")

    sandbox = MetaDefenderSandboxClient(_settings(tmp_path, md_key=""))
    report = await sandbox.scan_file(
        file_name="archive.zip", file_bytes=buffer.getvalue()
    )
    assert report.archive_inspection_status == "unencrypted_zip_archive"
    assert report.execution_status == "failed_or_timed_out"

    # Encrypted zip: flagged before any provider call, key or not.
    secret_buffer = io.BytesIO()
    with zipfile.ZipFile(secret_buffer, "w") as zf:
        zf.writestr("secret.txt", "hidden")
    raw_zip = bytearray(secret_buffer.getvalue())
    cd_idx = raw_zip.index(b"PK\x01\x02")
    raw_zip[cd_idx + 8] |= 0x01

    report2 = await sandbox.scan_file(
        file_name="secret.zip", file_bytes=bytes(raw_zip)
    )
    assert report2.execution_status == "encrypted_or_inaccessible"
    assert report2.archive_inspection_status == "encrypted_zip_archive"


@pytest.mark.asyncio
async def test_url_reputation_lookup(tmp_path: Path) -> None:
    import base64

    url = "https://scam-example.xyz/login"
    encoded = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.endswith(f"/url/{encoded}"):
            return httpx.Response(
                200,
                json={
                    "lookup_results": {
                        "sources": [
                            {"assessment": "malicious"},
                            {"assessment": "malicious"},
                            {"assessment": "clean"},
                        ]
                    }
                },
            )
        return httpx.Response(404)

    sandbox = MetaDefenderSandboxClient(
        _settings(tmp_path), http_client=_client(handler)
    )

    async def no_throttle() -> None:
        return None

    sandbox._throttle = no_throttle  # noqa: SLF001
    report = await sandbox.scan_url(url)
    assert report.status == "analyzed"
    assert report.malicious_count == 2
    assert report.corroborated_malicious is True
