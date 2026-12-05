# Security and Privacy Documentation

## 1. Privacy-First Data Handling & Per-Item Consent
- **Zero Automatic Uploads**: Both `OnDeviceDetector` (`lib/services/on_device_detector.dart`) and `ScamNotificationListenerService` (`android/app/src/main/kotlin/com/example/securly/ScamNotificationListenerService.kt`) run strictly on-device. Notification previews and Share-to-Scan items are never uploaded automatically.
- **Explicit Per-Item Consent**: `ConsentService.buildRequest()` (`lib/services/consent_service.dart`) and `ConsentSheet` (`lib/ui/widgets/consent_sheet.dart`) display the exact item preview, transmitted fields, AI and sandbox providers, whether the original file will be uploaded, and the configured retention period (`retentionDays`).
- **Declined Consent = Zero Uploads**: Declining consent returns `null` from `ConsentService.recordDecision()` and makes zero HTTP calls. On the backend, `POST /api/v1/investigations` also rejects `consent_approved=false` with HTTP `400`.
- **Conversation Isolation**: Only the user-selected/shared item is transmitted; surrounding conversation messages remain on-device.
- **Retention & Secure Deletion**: Each investigation stores an `expires_at` timestamp computed from the user's `retention_days` (1–365 days, default 7). Expired records are purged on startup and via `POST /api/v1/retention/purge`, and users can delete individual investigations via `DELETE /api/v1/investigations/{id}` (cascading to `investigation_evidence`).

## 2. Credential & API Key Isolation
- All AI (`SECURLY_AI_API_KEY`) and sandbox (`SECURLY_VT_API_KEY`) credentials live exclusively in backend environment variables (`backend/app/config.py`, `backend/.env.example`).
- No AI or sandbox API keys are embedded in the Flutter (`lib/`) or Android (`android/`) source code (verified by automated secret-scanning tests in `test/phase6_evaluation_test.dart`).
- Passwords are hashed using PBKDF2-HMAC-SHA256 (200,000 iterations with per-user 16-byte random salt) and API sessions use HMAC-SHA256 signed tokens (`backend/app/security.py`).

## 3. AI Prompt-Injection & Tool-Scope Isolation
- **Instruction vs. Data Separation**: `AICoordinator._call_openai_synthesis()` wraps all untrusted user text, URLs, file names, and sandbox outputs inside `<untrusted_data type="investigation_evidence">...</untrusted_data>` tags, with system instructions forbidding execution of commands found inside untrusted data.
- **Strict Tool Allowlist & Scope Enforcement**: `authorize_tool_call()` (`backend/app/security.py`) permits only `scan_approved_url` (with exact match to `ApprovedScope.approved_url`) and `scan_approved_file` (with exact match to `ApprovedScope.approved_file_sha256`). Redirect-based scope expansion and arbitrary tool invocations raise `SecurityPolicyError` and are logged to `audit_logs`.

## 4. SSRF & Network Boundary Protection
- `validate_public_http_url()` (`backend/app/security.py`) restricts schemes to `http`/`https`, blocks `localhost`, `*.local`, `*.internal`, `*.localhost`, `metadata.google.internal`, and rejects private, loopback, link-local, reserved, multicast, and unspecified IPv4/IPv6 addresses (including DNS-resolved IPs).

## 5. Honest Verdict & Coverage Enforcement (`verdict_guard.py`)
- **Corroborated Evidence Required for `Confirmed threat`**: `validate_verdict()` downgrades AI-proposed `Confirmed threat` if neither `url_report.corroborated_malicious` nor `file_report.corroborated_malicious` is `True`.
- **No False Safety on Incomplete Scans**: If any sandbox step is `unsupported`, `encrypted_or_inaccessible`, `failed_or_timed_out`, or `provider_unavailable`, `validate_verdict()` overrides `Likely legitimate` to `Couldn't verify` and marks `investigation_coverage` as `Partial / Incomplete`.
- **Sandboxed Execution**: Files are never executed on the user's phone or backend server; ZIP encryption is checked in memory via `inspect_zip_encryption()` without extracting entries.
