"""Phase 2 & 5 backend unit and API security tests."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.sandbox.virustotal import UrlSandboxReport
from app.security import ApprovedScope, SecurityPolicyError, authorize_tool_call, validate_public_http_url
from app.verdict_guard import (
    VERDICT_CONFIRMED_THREAT,
    VERDICT_COULDNT_VERIFY,
    VERDICT_LIKELY_LEGITIMATE,
    VERDICT_LIKELY_SCAM,
    validate_verdict,
)


def _test_settings(tmp_path: Path) -> Settings:
    return Settings(
        env="test",
        secret_key="test-secret-key-32-bytes-minimum!!",
        database_path=str(tmp_path / "test.db"),
        ai_provider="none",
        ai_api_key="",
        ai_model="",
        ai_base_url="",
        vt_api_key="",
        vt_private_scanning_enabled=False,
        vt_timeout_seconds=5,
        sandbox_provider="virustotal",
        malwareanalyzer_api_key="",
        metadefender_api_key="",
        default_retention_days=7,
        rate_limit_per_minute=60,
        max_file_size_bytes=1024 * 1024,
    )


def test_ssrf_blocks_internal_addresses() -> None:
    for bad_url in [
        "http://127.0.0.1/admin",
        "http://localhost:8080/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1/router",
        "file:///etc/passwd",
    ]:
        with pytest.raises(SecurityPolicyError):
            validate_public_http_url(bad_url, resolve_dns=False)

    assert (
        validate_public_http_url("https://example.com/login", resolve_dns=False)
        == "https://example.com/login"
    )


def test_ai_tool_scope_blocks_unauthorized_tool_and_redirect_url() -> None:
    scope = ApprovedScope(approved_url="https://example.com/safe")

    with pytest.raises(SecurityPolicyError):
        authorize_tool_call(
            tool_name="execute_shell",
            arguments={"cmd": "whoami"},
            scope=scope,
        )

    with pytest.raises(SecurityPolicyError):
        authorize_tool_call(
            tool_name="scan_approved_url",
            arguments={"url": "https://attacker-injected.com/steal"},
            scope=scope,
        )


def test_verdict_guard_prevents_uncorroborated_confirmed_threat_and_incomplete_safe() -> None:
    # AI claims Confirmed threat without corroborated sandbox evidence -> downgraded
    res1 = validate_verdict(
        proposed_verdict=VERDICT_CONFIRMED_THREAT,
        proposed_risk_level="high",
        proposed_summary="AI thinks this is bad",
        proposed_action="Avoid",
        url_report=None,
        file_report=None,
    )
    assert res1.verdict == VERDICT_LIKELY_SCAM
    assert res1.policy_downgraded is True

    # AI claims Likely legitimate when URL sandbox failed -> downgraded to Couldn't verify
    failed_url = UrlSandboxReport(
        url="https://example.com",
        status="failed_or_timed_out",
        provider="VirusTotal",
        error_detail="Timed out",
    )
    res2 = validate_verdict(
        proposed_verdict=VERDICT_LIKELY_LEGITIMATE,
        proposed_risk_level="low",
        proposed_summary="Looks fine",
        proposed_action="None",
        url_report=failed_url,
        file_report=None,
    )
    assert res2.verdict == VERDICT_COULDNT_VERIFY
    assert res2.policy_downgraded is True


def test_api_enforces_file_size_limit(tmp_path: Path) -> None:
    settings = _test_settings(tmp_path)
    file_bytes = b"%PDF-1.4\n".ljust(settings.max_file_size_bytes, b" ")
    with TestClient(create_app(settings)) as client:
        for contents, expected_status in [(file_bytes, 202), (file_bytes + b" ", 413)]:
            response = client.post(
                "/api/v1/investigations",
                headers={"X-Device-ID": "upload-size-test"},
                data={"content_type": "file", "consent_approved": "true"},
                files={"file": ("test.pdf", contents, "application/pdf")},
            )
            assert response.status_code == expected_status
        assert f"{settings.max_file_size_bytes:,}-byte limit" in response.json()["detail"]


def test_api_auth_consent_and_investigation_lifecycle(tmp_path: Path) -> None:
    app = create_app(_test_settings(tmp_path))
    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": "pilot@securly.dev", "password": "StrongPassword123!"},
        )
        assert reg.status_code == 201
        token = reg.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Declined consent must be rejected
        declined = client.post(
            "/api/v1/investigations",
            headers=headers,
            data={
                "content_type": "text",
                "consent_approved": "false",
                "submitted_text": "Test message",
            },
        )
        assert declined.status_code == 400

        # SSRF attempt must be rejected
        ssrf = client.post(
            "/api/v1/investigations",
            headers=headers,
            data={
                "content_type": "url",
                "consent_approved": "true",
                "submitted_url": "http://127.0.0.1:8000/secret",
            },
        )
        assert ssrf.status_code == 400

        # Valid text scam investigation
        created = client.post(
            "/api/v1/investigations",
            headers=headers,
            data={
                "content_type": "text",
                "consent_approved": "true",
                "submitted_text": "LHDN: Akaun anda digantung, masukkan kod TAC segera.",
            },
        )
        assert created.status_code == 202
        inv_id = created.json()["investigation_id"]

        detail = client.get(f"/api/v1/investigations/{inv_id}", headers=headers)
        assert detail.status_code == 200
        body = detail.json()
        assert body["status"] == "completed"
        assert body["verdict"] == VERDICT_LIKELY_SCAM

        # Encrypted ZIP test -> Couldn't verify + encrypted_or_inaccessible
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("secret.txt", b"encrypted-bytes")
        raw_zip = bytearray(buf.getvalue())
        cd_idx = raw_zip.index(b"PK\x01\x02")
        raw_zip[cd_idx + 8] |= 0x01  # set encrypted flag bit in central directory

        zip_resp = client.post(
            "/api/v1/investigations",
            headers=headers,
            data={"content_type": "file", "consent_approved": "true"},
            files={"file": ("locked.zip", bytes(raw_zip), "application/zip")},
        )
        assert zip_resp.status_code == 202
        zip_id = zip_resp.json()["investigation_id"]
        zip_detail = client.get(f"/api/v1/investigations/{zip_id}", headers=headers).json()
        assert zip_detail["verdict"] == VERDICT_COULDNT_VERIFY
        assert zip_detail["file_status"] == "encrypted_or_inaccessible"

        # History & deletion
        history = client.get("/api/v1/investigations", headers=headers)
        assert history.status_code == 200
        assert len(history.json()["items"]) == 2

        deleted = client.delete(f"/api/v1/investigations/{inv_id}", headers=headers)
        assert deleted.status_code == 204
