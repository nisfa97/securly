"""Isolated script-execution sandbox service.

Runs inside a separate container with --network=none, read-only rootfs,
non-root user, and strict per-execution timeouts. Never runs on the backend host.
"""

from __future__ import annotations

import base64
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Securly Isolated Script Sandbox", version="0.1.0")

ALLOWED_SCRIPT_EXTENSIONS = {".py", ".sh", ".js", ".ps1", ".bat"}
MAX_SCRIPT_BYTES = 512 * 1024  # 512 KB
EXECUTION_TIMEOUT_SECONDS = 8


class ScriptRunRequest(BaseModel):
    file_name: str = Field(min_length=1, max_length=255)
    content_b64: str = Field(min_length=1)
    expected_sha256: str = Field(min_length=64, max_length=64)


class ScriptRunResponse(BaseModel):
    file_name: str
    sha256: str
    execution_status: str
    exit_code: int | None = None
    stdout_preview: str = ""
    stderr_preview: str = ""
    observable_behaviors: list[str] = []


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/run-script", response_model=ScriptRunResponse)
def run_script(req: ScriptRunRequest) -> ScriptRunResponse:
    ext = Path(req.file_name).suffix.lower()
    if ext not in ALLOWED_SCRIPT_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported script extension '{ext}'.",
        )

    try:
        raw_bytes = base64.b64decode(req.content_b64, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 payload.") from exc

    if len(raw_bytes) > MAX_SCRIPT_BYTES:
        raise HTTPException(status_code=413, detail="Script exceeds 512 KB limit.")

    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha256 != req.expected_sha256.lower():
        raise HTTPException(status_code=400, detail="SHA-256 scope mismatch.")

    interpreter = {
        ".py": ["python3", "-I"],
        ".sh": ["sh"],
    }.get(ext)

    if interpreter is None:
        return ScriptRunResponse(
            file_name=req.file_name,
            sha256=actual_sha256,
            execution_status="static_only",
            observable_behaviors=[
                f"Interpreter for '{ext}' not enabled in Linux sandbox; static inspection only."
            ],
        )

    with tempfile.TemporaryDirectory(prefix="securly_sbx_") as tmpdir:
        script_path = os.path.join(tmpdir, "sample" + ext)
        with open(script_path, "wb") as f:
            f.write(raw_bytes)

        try:
            proc = subprocess.run(
                [*interpreter, script_path],
                cwd=tmpdir,
                capture_output=True,
                text=True,
                timeout=EXECUTION_TIMEOUT_SECONDS,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
            )
            behaviors: list[str] = [f"Executed in isolated container (exit={proc.returncode})"]
            if proc.stdout:
                behaviors.append("Produced stdout output")
            if proc.stderr:
                behaviors.append("Produced stderr output")
            return ScriptRunResponse(
                file_name=req.file_name,
                sha256=actual_sha256,
                execution_status="executed",
                exit_code=proc.returncode,
                stdout_preview=proc.stdout[:500],
                stderr_preview=proc.stderr[:500],
                observable_behaviors=behaviors,
            )
        except subprocess.TimeoutExpired:
            return ScriptRunResponse(
                file_name=req.file_name,
                sha256=actual_sha256,
                execution_status="failed_or_timed_out",
                observable_behaviors=["Execution timed out in isolated sandbox."],
            )
