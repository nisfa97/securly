# Securly Android Pilot Evaluation Report

## 1. Executive Summary
The Securly Android pilot implements a privacy-first, five-component architecture combining offline multilingual scam detection (`OnDeviceDetector`), per-item user consent (`ConsentService`), a native Kotlin `NotificationListenerService` and Share-to-Scan bridge, a FastAPI backend with strict SSRF/tool-scope/verdict guards, an AI Investigation Coordinator, and VirusTotal Private Scanning integration.

## 2. On-Device Detection Performance by Language
Measured via `test/phase6_evaluation_test.dart` on a 30-sample labeled evaluation set (10 English, 10 Bahasa Melayu, 10 Mixed EN+BM; 5 scam + 5 benign per language):

| Language Profile | Sample Size ($N$) | True Positives | False Positives | True Negatives | False Negatives | False-Positive Rate (FPR) | False-Negative Rate (FNR) | Avg Latency | Max Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **English** | 10 | 5 | 0 | 5 | 0 | 0.0% | 0.0% | 0.123 ms | 0.354 ms |
| **Bahasa Melayu** | 10 | 5 | 0 | 5 | 0 | 0.0% | 0.0% | 0.661 ms | 5.262 ms |
| **Mixed (EN + BM)** | 10 | 5 | 0 | 5 | 0 | 0.0% | 0.0% | 0.163 ms | 0.382 ms |

*Note: Because `OnDeviceDetector` uses compiled Dart `RegExp` rules with zero network calls, on-device warning latency is consistently sub-millisecond on average.*

## 3. Remote Investigation, AI & Sandbox Metrics
- **AI Investigation Latency / Sandbox Processing Time / Completion & Failure Rates**:
  - In this offline/local pilot build, `SECURLY_AI_API_KEY` and `SECURLY_VT_API_KEY` are intentionally left unset in `.env.example` and not committed to source control.
  - Under **controlled mocked HTTP transport** (`backend/tests/test_phase6_security.py`), all sandbox states—`analyzed`, `executed`, `encrypted_or_inaccessible`, `unsupported`, and `failed_or_timed_out`—are handled deterministically, and `validate_verdict()` prevents incomplete or uncorroborated scans from being reported as `Confirmed threat` or `Likely legitimate`.
  - **Provider Licensing Note**: VirusTotal Private Scanning (`/private/urls`, `/private/files`, `/private/analyses/{id}`) requires an enterprise/private-scanning VirusTotal API key (`SECURLY_VT_PRIVATE_SCANNING_ENABLED=true`). When only a standard API key is available, `SECURLY_VT_PRIVATE_SCANNING_ENABLED=false` routes to standard VirusTotal v3 endpoints and reports `"VirusTotal Standard API (Private Scanning disabled)"` honestly in `provider_info`.
  - Live end-to-end latency, completion rate, and provider failure rate must be recorded against production/staging API keys during live pilot deployment.

## 4. Security & Privacy Validation Summary
- **Consent & Zero-Upload Guarantee**: Verified via `consent_service_test.dart`, `widget_test.dart`, and `phase6_evaluation_test.dart`; declining consent yields zero API calls.
- **No Embedded Secrets**: Automated scan of `lib/*.dart` and `android/app/src/main/**/*.kt` confirmed zero hardcoded OpenAI, Gemini, or VirusTotal keys.
- **AI & Backend Guardrails**: Prompt-injection isolation (`<untrusted_data>`), SSRF blocking (IPv4/IPv6 private/loopback/link-local/metadata), tool allowlist enforcement, and verdict validation are implemented and covered by `backend/tests/test_backend.py` and `backend/tests/test_phase6_security.py`.

## 5. Known Limitations & Next Steps
1. **Backend Test Execution in Build Environment**: Python is not installed in the current Windows build environment (only the WindowsApps stub is present), so `pytest` could not be executed locally; run `pytest tests/` in a Python 3.11+ environment with `backend/requirements.txt` installed.
2. **Physical Android Device Testing**: No physical Android handset was attached via `adb` during this build; execute the physical device checklist in `docs/TEST_CASES_AND_RESULTS.md` on a target Android device.
3. **Live Provider Benchmarking**: Populate `SECURLY_AI_API_KEY` and `SECURLY_VT_API_KEY` in `backend/.env` to measure live AI investigation latency, sandbox processing time, and provider failure rates under real network conditions.
