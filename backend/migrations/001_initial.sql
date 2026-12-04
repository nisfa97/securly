-- 001_initial.sql: Initial Securly database schema

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    preferred_language TEXT NOT NULL DEFAULT 'Auto (EN + BM)',
    retention_days INTEGER NOT NULL DEFAULT 7,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS consent_records (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    content_type TEXT NOT NULL,
    approved INTEGER NOT NULL,
    transmitted_fields_json TEXT NOT NULL,
    ai_provider TEXT NOT NULL,
    sandbox_provider TEXT NOT NULL,
    uploads_original_file INTEGER NOT NULL,
    retention_days INTEGER NOT NULL,
    decided_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    content_type TEXT NOT NULL,
    status TEXT NOT NULL,
    url_status TEXT NOT NULL,
    file_status TEXT NOT NULL,
    ai_status TEXT NOT NULL,
    submitted_text TEXT,
    submitted_url TEXT,
    submitted_file_name TEXT,
    submitted_file_sha256 TEXT,
    verdict TEXT,
    risk_level TEXT,
    summary TEXT,
    recommended_action TEXT,
    investigation_coverage TEXT,
    sandbox_execution_status TEXT,
    provider_info_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_investigations_user_created
    ON investigations (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS investigation_evidence (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    source TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    severity TEXT NOT NULL,
    raw_data_json TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    user_id TEXT,
    investigation_id TEXT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);
