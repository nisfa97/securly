"""FastAPI backend for Securly AI-Powered Scam Detector."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import uuid
from contextlib import asynccontextmanager
from http import HTTPStatus
from typing import Any

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    UploadFile,
    status,
)
from pydantic import BaseModel, Field

from .ai_coordinator import AICoordinator
from .config import Settings
from .db import Database, utc_now_iso
from .sandbox.virustotal import VirusTotalSandboxClient
from .security import (
    ApprovedScope,
    RateLimiter,
    SecurityPolicyError,
    create_access_token,
    hash_password,
    validate_public_http_url,
    verify_access_token,
    verify_password,
)


class AuthRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=128)


class PreferencesUpdate(BaseModel):
    preferred_language: str = Field(default="Auto (EN + BM)", max_length=40)
    retention_days: int = Field(default=7, ge=1, le=365)


logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    db = Database(cfg.database_path)
    db.run_migrations()
    limiter = RateLimiter(max_requests=cfg.rate_limit_per_minute, window_seconds=60)
    status_limiter = RateLimiter(max_requests=60, window_seconds=60)
    if cfg.sandbox_provider == "metadefender":
        from .sandbox.metadefender import MetaDefenderSandboxClient

        sandbox: Any = MetaDefenderSandboxClient(cfg)
    elif cfg.sandbox_provider == "malwareanalyzer":
        from .sandbox.malwareanalyzer import MalwareAnalyzerSandboxClient

        sandbox = MalwareAnalyzerSandboxClient(cfg)
    else:
        sandbox = VirusTotalSandboxClient(cfg)
    coordinator = AICoordinator(cfg, sandbox)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        db.run_migrations()
        db.purge_expired_investigations()
        yield

    app = FastAPI(
        title="Securly Investigation API",
        version="0.2.0",
        lifespan=lifespan,
    )

    def resolve_current_user(
        authorization: str | None,
        x_device_id: str | None,
        device_limiter: RateLimiter,
    ) -> dict[str, Any]:
        # Auto notification link checks run without an account: the app
        # sends a stable random device ID instead of a session token.
        if (not authorization or not authorization.startswith("Bearer ")) and x_device_id:
            device_key = x_device_id.strip()
            if not device_key:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid device ID.",
                )
            retry_after = device_limiter.record_request(f"device:{device_key}")
            if retry_after is not None:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait before sending another request.",
                    headers={"Retry-After": str(retry_after)},
                )
            device_user_id = f"device_{device_key}"
            # Full key in the email keeps it unique per device (a truncated
            # prefix can collide across devices).
            device_email = f"device-{device_key}@anonymous"
            with db.connect() as conn:
                row = conn.execute(
                    "SELECT id, email, preferred_language, retention_days, created_at FROM users WHERE id = ?",
                    (device_user_id,),
                ).fetchone()
                if not row:
                    # FK constraints require a users row; provision one.
                    conn.execute(
                        "INSERT INTO users (id, email, password_hash, password_salt, preferred_language, retention_days, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            device_user_id,
                            device_email,
                            "device",
                            "device",
                            "auto",
                            cfg.default_retention_days,
                            utc_now_iso(),
                        ),
                    )
                    row = {
                        "id": device_user_id,
                        "email": device_email,
                        "preferred_language": "auto",
                        "retention_days": cfg.default_retention_days,
                        "created_at": utc_now_iso(),
                    }
            return dict(row) if not isinstance(row, dict) else row
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid Bearer token.",
            )
        token = authorization.removeprefix("Bearer ").strip()
        user_id = verify_access_token(token, cfg.secret_key)
        if not user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token.",
            )
        with db.connect() as conn:
            row = conn.execute(
                "SELECT id, email, preferred_language, retention_days, created_at FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found.",
            )
        return dict(row)

    def get_current_user(
        authorization: str | None = Header(default=None),
        x_device_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return resolve_current_user(authorization, x_device_id, limiter)

    def get_polling_user(
        authorization: str | None = Header(default=None),
        x_device_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return resolve_current_user(authorization, x_device_id, status_limiter)

    async def _run_investigation_job(
        *,
        investigation_id: str,
        user_id: str,
        scope: ApprovedScope,
        submitted_text: str | None,
        submitted_url: str | None,
        file_name: str | None,
        file_bytes: bytes | None,
        mime_type: str | None,
    ) -> None:
        with db.connect() as conn:
            conn.execute(
                """
                UPDATE investigations
                SET status = 'running',
                    url_status = ?,
                    file_status = ?,
                    ai_status = 'running',
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    "running" if submitted_url else "not_applicable",
                    "running" if file_bytes is not None else "not_applicable",
                    utc_now_iso(),
                    investigation_id,
                ),
            )

        try:
            outcome = await coordinator.investigate(
                scope=scope,
                submitted_text=submitted_text,
                submitted_url=submitted_url,
                file_name=file_name,
                file_bytes=file_bytes,
                mime_type=mime_type,
            )

            for violation in outcome.policy_violations:
                db.add_audit_log(
                    action="policy_violation_blocked",
                    detail=violation,
                    user_id=user_id,
                    investigation_id=investigation_id,
                )
                db.add_evidence(
                    investigation_id=investigation_id,
                    source="policy_guard",
                    category="security_policy",
                    title="Unsafe or out-of-scope action blocked",
                    detail=violation,
                    severity="high",
                )

            # Agent swarm findings: short plain-language per-agent results
            # surfaced to the app as "How we checked this".
            if outcome.swarm_result:
                agent_names = {
                    "link": "Link Agent",
                    "message": "Message Agent",
                    "file": "File Agent",
                    "verdict": "Verdict Agent",
                }
                for finding in outcome.swarm_result.agent_findings:
                    db.add_evidence(
                        investigation_id=investigation_id,
                        source=f"agent_{finding.agent}",
                        category="agent_finding",
                        title=agent_names.get(finding.agent, finding.agent),
                        detail=finding.finding,
                        severity="info",
                    )

            if outcome.url_report:
                ur = outcome.url_report
                db.add_evidence(
                    investigation_id=investigation_id,
                    source="url_sandbox",
                    category="url_analysis",
                    title=f"URL Sandbox ({ur.status})",
                    detail=ur.error_detail
                    or f"Malicious: {ur.malicious_count}, Suspicious: {ur.suspicious_count}, Harmless: {ur.harmless_count}",
                    severity="critical" if ur.corroborated_malicious else "info",
                    raw_data={
                        "final_url": ur.final_url,
                        "redirect_chain": ur.redirect_chain,
                        "malicious": ur.malicious_count,
                        "suspicious": ur.suspicious_count,
                    },
                )

            if outcome.file_report:
                fr = outcome.file_report
                db.add_evidence(
                    investigation_id=investigation_id,
                    source="file_sandbox",
                    category="file_analysis",
                    title=f"File Sandbox ({fr.execution_status})",
                    detail=fr.error_detail
                    or f"Malicious: {fr.malicious_count}, Suspicious: {fr.suspicious_count}, Harmless: {fr.harmless_count}",
                    severity="critical" if fr.corroborated_malicious else "info",
                    raw_data={
                        "sha256": fr.sha256,
                        "execution_status": fr.execution_status,
                        "archive_inspection_status": fr.archive_inspection_status,
                    },
                )

            provider_info = {
                "ai_coordinator": outcome.ai_provider_used,
                "sandbox_provider": sandbox.provider_label,
                "policy_downgraded": outcome.assessment.policy_downgraded,
            }

            with db.connect() as conn:
                conn.execute(
                    """
                    UPDATE investigations
                    SET status = 'completed',
                        url_status = ?,
                        file_status = ?,
                        ai_status = 'completed',
                        verdict = ?,
                        risk_level = ?,
                        summary = ?,
                        recommended_action = ?,
                        investigation_coverage = ?,
                        sandbox_execution_status = ?,
                        provider_info_json = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        outcome.url_report.status if outcome.url_report else "not_applicable",
                        outcome.file_report.execution_status
                        if outcome.file_report
                        else "not_applicable",
                        outcome.assessment.verdict,
                        outcome.assessment.risk_level,
                        outcome.assessment.summary,
                        outcome.assessment.recommended_action,
                        outcome.assessment.investigation_coverage,
                        outcome.assessment.sandbox_execution_status,
                        json.dumps(provider_info),
                        utc_now_iso(),
                        investigation_id,
                    ),
                )
            db.add_audit_log(
                action="investigation_completed",
                detail=f"verdict={outcome.assessment.verdict}",
                user_id=user_id,
                investigation_id=investigation_id,
            )
        except Exception as exc:
            logger.exception("Investigation job failed for %s", investigation_id)
            with db.connect() as conn:
                conn.execute(
                    """
                    UPDATE investigations
                    SET status = 'failed',
                        ai_status = 'failed',
                        verdict = ?,
                        risk_level = 'unknown',
                        summary = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        "Couldn't verify",
                        f"Investigation failed unexpectedly ({type(exc).__name__}).",
                        utc_now_iso(),
                        investigation_id,
                    ),
                )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/v1/auth/register", status_code=status.HTTP_201_CREATED)
    def register(req: AuthRequest) -> dict[str, Any]:
        email = req.email.strip().lower()
        pw_hash, salt = hash_password(req.password)
        user_id = str(uuid.uuid4())
        now = utc_now_iso()
        with db.connect() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE email = ?", (email,)
            ).fetchone()
            if existing:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Email is already registered.",
                )
            conn.execute(
                """
                INSERT INTO users (id, email, password_hash, password_salt, retention_days, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (user_id, email, pw_hash, salt, cfg.default_retention_days, now),
            )
        token = create_access_token(user_id, cfg.secret_key)
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {"id": user_id, "email": email},
        }

    @app.post("/api/v1/auth/login")
    def login(req: AuthRequest) -> dict[str, Any]:
        email = req.email.strip().lower()
        with db.connect() as conn:
            row = conn.execute(
                "SELECT id, email, password_hash, password_salt FROM users WHERE email = ?",
                (email,),
            ).fetchone()
        if not row or not verify_password(
            req.password, row["password_hash"], row["password_salt"]
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )
        token = create_access_token(row["id"], cfg.secret_key)
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {"id": row["id"], "email": row["email"]},
        }

    @app.get("/api/v1/users/me/preferences")
    def get_preferences(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        return {
            "preferred_language": user["preferred_language"],
            "retention_days": user["retention_days"],
        }

    @app.put("/api/v1/users/me/preferences")
    def update_preferences(
        body: PreferencesUpdate,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        with db.connect() as conn:
            conn.execute(
                "UPDATE users SET preferred_language = ?, retention_days = ? WHERE id = ?",
                (body.preferred_language, body.retention_days, user["id"]),
            )
        return body.model_dump()

    @app.post("/api/v1/investigations", status_code=status.HTTP_202_ACCEPTED)
    async def create_investigation(
        background_tasks: BackgroundTasks,
        content_type: str = Form(...),
        consent_approved: bool = Form(...),
        submitted_text: str | None = Form(default=None),
        submitted_url: str | None = Form(default=None),
        file: UploadFile | None = File(default=None),
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        retry_after = limiter.record_request(user["id"])
        if retry_after is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait before submitting another request.",
                headers={"Retry-After": str(retry_after)},
            )
        if not consent_approved:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Explicit per-item user consent is required.",
            )

        clean_url: str | None = None
        if submitted_url and submitted_url.strip():
            try:
                clean_url = validate_public_http_url(submitted_url.strip())
            except SecurityPolicyError as exc:
                db.add_audit_log(
                    action="ssrf_or_url_blocked",
                    detail=str(exc),
                    user_id=user["id"],
                )
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=str(exc),
                ) from exc

        file_bytes: bytes | None = None
        file_name: str | None = None
        mime_type: str | None = None
        file_sha256: str | None = None

        if file is not None:
            file_bytes = await file.read(cfg.max_file_size_bytes + 1)
            if len(file_bytes) > cfg.max_file_size_bytes:
                raise HTTPException(
                    status_code=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    detail=f"Uploaded file exceeds the {cfg.max_file_size_bytes:,}-byte limit.",
                )
            file_name = file.filename or "uploaded_file"
            mime_type = file.content_type
            file_sha256 = hashlib.sha256(file_bytes).hexdigest()

        if not (submitted_text and submitted_text.strip()) and not clean_url and file_bytes is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide text, a URL, or a file to investigate.",
            )

        investigation_id = str(uuid.uuid4())
        consent_id = str(uuid.uuid4())
        now = utc_now_iso()
        retention_days = int(user["retention_days"])
        expires_at = Database.compute_expiry_iso(retention_days)

        transmitted_fields: list[str] = []
        if submitted_text and submitted_text.strip():
            transmitted_fields.append("Selected message text")
        if clean_url:
            transmitted_fields.append("Selected URL")
        if file_bytes is not None:
            transmitted_fields.append(f"Original file ({file_name})")

        with db.connect() as conn:
            conn.execute(
                """
                INSERT INTO consent_records (
                    id, user_id, investigation_id, content_type, approved,
                    transmitted_fields_json, ai_provider, sandbox_provider,
                    uploads_original_file, retention_days, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    consent_id,
                    user["id"],
                    investigation_id,
                    content_type,
                    1,
                    json.dumps(transmitted_fields),
                    cfg.ai_provider,
                    sandbox.provider_label,
                    1 if file_bytes is not None else 0,
                    retention_days,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO investigations (
                    id, user_id, content_type, status, url_status, file_status, ai_status,
                    submitted_text, submitted_url, submitted_file_name, submitted_file_sha256,
                    created_at, updated_at, expires_at
                ) VALUES (?, ?, ?, 'pending', ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation_id,
                    user["id"],
                    content_type,
                    "pending" if clean_url else "not_applicable",
                    "pending" if file_bytes is not None else "not_applicable",
                    submitted_text.strip() if submitted_text else None,
                    clean_url,
                    file_name,
                    file_sha256,
                    now,
                    now,
                    expires_at,
                ),
            )

        db.add_audit_log(
            action="investigation_created",
            detail=f"content_type={content_type}",
            user_id=user["id"],
            investigation_id=investigation_id,
        )

        scope = ApprovedScope(
            approved_url=clean_url,
            approved_file_sha256=file_sha256,
            approved_file_name=file_name,
        )
        background_tasks.add_task(
            _run_investigation_job,
            investigation_id=investigation_id,
            user_id=user["id"],
            scope=scope,
            submitted_text=submitted_text.strip() if submitted_text else None,
            submitted_url=clean_url,
            file_name=file_name,
            file_bytes=file_bytes,
            mime_type=mime_type,
        )

        return {
            "investigation_id": investigation_id,
            "status": "pending",
        }

    @app.get("/api/v1/investigations/{investigation_id}")
    def get_investigation(
        investigation_id: str,
        user: dict[str, Any] = Depends(get_polling_user),
    ) -> dict[str, Any]:
        with db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM investigations WHERE id = ? AND user_id = ?",
                (investigation_id, user["id"]),
            ).fetchone()
            if not row:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Investigation not found.",
                )
            evidence_rows = conn.execute(
                "SELECT id, source, category, title, detail, severity, raw_data_json, created_at "
                "FROM investigation_evidence WHERE investigation_id = ? ORDER BY created_at ASC",
                (investigation_id,),
            ).fetchall()

        data = dict(row)
        data["provider_info"] = (
            json.loads(data["provider_info_json"])
            if data.get("provider_info_json")
            else None
        )
        data.pop("provider_info_json", None)
        data["evidence"] = [
            {
                **dict(ev),
                "raw_data": json.loads(ev["raw_data_json"])
                if ev["raw_data_json"]
                else None,
            }
            for ev in evidence_rows
        ]
        for ev in data["evidence"]:
            ev.pop("raw_data_json", None)
        return data

    @app.get("/api/v1/investigations")
    def list_investigations(
        q: str | None = Query(default=None),
        verdict: str | None = Query(default=None),
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        sql = (
            "SELECT id, content_type, status, verdict, risk_level, summary, "
            "submitted_url, submitted_file_name, created_at, expires_at "
            "FROM investigations WHERE user_id = ?"
        )
        params: list[Any] = [user["id"]]
        if verdict:
            sql += " AND verdict = ?"
            params.append(verdict)
        if q:
            like = f"%{q.strip()}%"
            sql += " AND (submitted_text LIKE ? OR submitted_url LIKE ? OR submitted_file_name LIKE ? OR summary LIKE ?)"
            params.extend([like, like, like, like])
        sql += " ORDER BY created_at DESC LIMIT 100"

        with db.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return {"items": [dict(r) for r in rows]}

    @app.delete(
        "/api/v1/investigations/{investigation_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        response_model=None,
    )
    def delete_investigation(
        investigation_id: str,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> None:
        with db.connect() as conn:
            cursor = conn.execute(
                "DELETE FROM investigations WHERE id = ? AND user_id = ?",
                (investigation_id, user["id"]),
            )
        if cursor.rowcount == 0:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Investigation not found.",
            )

    @app.post("/api/v1/retention/purge")
    def purge_expired(_: dict[str, Any] = Depends(get_current_user)) -> dict[str, int]:
        deleted = db.purge_expired_investigations()
        return {"deleted_count": deleted}

    return app


app = create_app()
