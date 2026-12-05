# Phase 6 Test Cases and Test Results

## 1. Flutter Automated Tests (`flutter test --no-pub --suppress-analytics`)

All **16** Flutter unit, widget, privacy, and evaluation tests passed:

| Test File | Test Case | Scope / Phase 6 Requirement | Result |
| :--- | :--- | :--- | :--- |
| `test/consent_service_test.dart` | `declining consent returns null and guarantees zero upload` | Consent & privacy: zero upload on decline | Passed |
| `test/consent_service_test.dart` | `approving file consent discloses original file upload` | Consent disclosure for file uploads | Passed |
| `test/on_device_detector_test.dart` | `detects English bank phishing with OTP and shortened URL` | English scam detection + URL/phone extraction | Passed |
| `test/on_device_detector_test.dart` | `detects Bahasa Melayu LHDN / account suspension scam` | Bahasa Melayu scam detection | Passed |
| `test/on_device_detector_test.dart` | `detects mixed-language (EN + BM) scam message` | Mixed-language scam detection | Passed |
| `test/on_device_detector_test.dart` | `rates benign everyday message as low risk` | Low false-positive baseline | Passed |
| `test/on_device_detector_test.dart` | `flags attachment-only notification preview` | Notification attachment hint handling | Passed |
| `test/on_device_detector_test.dart` | `flags executable APK file extension on ScanItem` | Risky file extension screening | Passed |
| `test/investigation_ui_test.dart` | `parses InvestigationReport JSON with all Phase 3 fields` | Typed API response parsing | Passed |
| `test/investigation_ui_test.dart` | `ResultsScreen renders verdict, coverage, and supporting evidence` | Honest incomplete coverage display | Passed |
| `test/investigation_ui_test.dart` | `SecurlyApp renders all 5 bottom navigation destinations` | Navigation & UI screens | Passed |
| `test/widget_test.dart` | `Home dashboard navigates to Scan and enforces consent decline` | End-to-end UI consent decline flow | Passed |
| `test/phase6_evaluation_test.dart` | `Share-to-Scan handles suspicious text, URL, and document offline` | Functional Share-to-Scan & zero auto-upload | Passed |
| `test/phase6_evaluation_test.dart` | `Declined consent results in zero uploads and isolates single item` | Conversation isolation & zero upload | Passed |
| `test/phase6_evaluation_test.dart` | `No AI or VirusTotal API keys are hardcoded in Flutter or Android code` | Key extraction prevention | Passed |
| `test/phase6_evaluation_test.dart` | `Evaluates English, Bahasa Melayu, and Mixed-language accuracy & latency` | Multilingual latency, FPR, and FNR | Passed |

## 2. Backend Security, Sandbox & API Tests (`backend/tests/`)

Test suites authored in `backend/tests/test_backend.py` and `backend/tests/test_phase6_security.py`:

| Test File | Test Case | Scope / Phase 6 Requirement | Execution Status |
| :--- | :--- | :--- | :--- |
| `test_backend.py` | `test_ssrf_blocks_internal_addresses` | SSRF internal IP/localhost blocking | Authored (Python not installed in build env) |
| `test_backend.py` | `test_ai_tool_scope_blocks_unauthorized_tool_and_redirect_url` | Unauthorized tool & redirect scope block | Authored (Python not installed in build env) |
| `test_backend.py` | `test_verdict_guard_prevents_uncorroborated_confirmed_threat_and_incomplete_safe` | Verdict integrity & incomplete scan guard | Authored (Python not installed in build env) |
| `test_backend.py` | `test_api_auth_consent_and_investigation_lifecycle` | Auth, consent=false block, EN/BM/ZIP, history, delete | Authored (Python not installed in build env) |
| `test_phase6_security.py` | `test_sandbox_harmless_and_suspicious_urls` | Harmless URL sandbox analysis (`MockTransport`) | Authored (Python not installed in build env) |
| `test_phase6_security.py` | `test_sandbox_corroborated_phishing_url_and_file_behavior` | Corroborated URL + file behavioral report | Authored (Python not installed in build env) |
| `test_phase6_security.py` | `test_sandbox_timeout_unsupported_and_incomplete_reports` | Timeouts, unsupported types, encrypted ZIP | Authored (Python not installed in build env) |
| `test_phase6_security.py` | `test_ai_prompt_injection_and_uncorroborated_claim_blocked` | Prompt injection & `<untrusted_data>` isolation | Authored (Python not installed in build env) |
| `test_phase6_security.py` | `test_ssrf_and_scope_enforcement_comprehensive` | Extended SSRF (IPv6, metadata, `.local`) & scope | Authored (Python not installed in build env) |
| `test_phase6_security.py` | `test_retention_purge_and_rate_limiting` | Retention expiry purge & HTTP 429 rate limit | Authored (Python not installed in build env) |

## 3. Physical Android Device Verification Checklist

Because no physical Android device (`adb`) was attached in the build environment, the following physical-device checks must be executed on a target Android handset after installing `app-release.apk`:
1. Enable Notification Access for Securly in Android Settings and select WhatsApp/Telegram/Messages in Securly Settings.
2. Lock the device screen and send a test scam message (e.g., `"Your account suspended, send OTP"`); verify local warning notification appears without network upload.
3. Tap the warning notification to verify navigation into Securly.
4. Share a text message, URL, and `.pdf` from WhatsApp/Chrome via Android Share Sheet to Securly; verify Share-to-Scan preview and per-item consent sheet.
5. Decline consent and verify zero backend requests; test offline detection with Airplane Mode enabled; test network interruption recovery during backend polling.
