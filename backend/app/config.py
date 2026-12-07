"""Environment-based configuration for the Securly backend."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv_if_present() -> None:
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


@dataclass(frozen=True)
class Settings:
    env: str
    secret_key: str
    database_path: str
    ai_provider: str
    ai_api_key: str
    ai_model: str
    ai_base_url: str
    vt_api_key: str
    vt_private_scanning_enabled: bool
    vt_timeout_seconds: int
    sandbox_provider: str
    metadefender_api_key: str
    malwareanalyzer_api_key: str
    default_retention_days: int
    rate_limit_per_minute: int
    max_file_size_bytes: int
    isolated_sandbox_enabled: bool = False
    isolated_sandbox_url: str = "http://sandbox-runner:9000"

    @classmethod
    def from_env(cls) -> "Settings":
        _load_dotenv_if_present()
        provider = os.getenv("SECURLY_AI_PROVIDER", "ilmu").lower()
        is_ilmu_or_glm = provider in {"ilmu", "glm"}
        return cls(
            env=os.getenv("SECURLY_ENV", "development"),
            secret_key=os.getenv(
                "SECURLY_SECRET_KEY", "dev-only-change-before-production"
            ),
            database_path=os.getenv("SECURLY_DATABASE_PATH", "./securly.db"),
            ai_provider=provider,
            ai_api_key=os.getenv("SECURLY_AI_API_KEY", ""),
            ai_model=os.getenv(
                "SECURLY_AI_MODEL",
                "glm-4-plus" if provider == "glm" else ("ilmu-glm-5.3" if is_ilmu_or_glm else "gpt-4o-mini"),
            ),
            ai_base_url=os.getenv(
                "SECURLY_AI_BASE_URL",
                "https://open.bigmodel.cn/api/paas/v4"
                if provider == "glm"
                else ("https://api.ilmu.ai/v1" if is_ilmu_or_glm else "https://api.openai.com/v1"),
            ).rstrip("/"),
            vt_api_key=os.getenv("SECURLY_VT_API_KEY", ""),
            isolated_sandbox_enabled=os.getenv("SECURLY_ISOLATED_SANDBOX_ENABLED", "false").lower() == "true",
            isolated_sandbox_url=os.getenv("SECURLY_ISOLATED_SANDBOX_URL", "http://sandbox-runner:9000").rstrip("/"),
            sandbox_provider=os.getenv("SECURLY_SANDBOX_PROVIDER", "virustotal").lower(),
            metadefender_api_key=os.getenv("SECURLY_METADEFENDER_API_KEY", ""),
            malwareanalyzer_api_key=os.getenv("SECURLY_MALWAREANALYZER_API_KEY", ""),
            vt_private_scanning_enabled=os.getenv(
                "SECURLY_VT_PRIVATE_SCANNING_ENABLED", "false"
            ).lower()
            in {"1", "true", "yes"},
            vt_timeout_seconds=int(os.getenv("SECURLY_VT_TIMEOUT_SECONDS", "30")),
            default_retention_days=int(
                os.getenv("SECURLY_DEFAULT_RETENTION_DAYS", "7")
            ),
            rate_limit_per_minute=int(
                os.getenv("SECURLY_RATE_LIMIT_PER_MINUTE", "30")
            ),
            max_file_size_bytes=int(
                os.getenv("SECURLY_MAX_FILE_SIZE_BYTES", str(10 * 1024 * 1024))
            ),
        )
