# Securly — AI-Powered Scam Detector with Private Investigation Sandbox

Securly is a privacy-first, cross-platform Flutter mobile application (Android pilot, iOS-ready architecture) paired with a FastAPI backend, an AI Investigation Coordinator, and an isolated private sandbox (VirusTotal Private Scanning) to detect scams, phishing URLs, and suspicious files across **English**, **Bahasa Melayu**, and **mixed-language** conversations.

## Project Structure

- `lib/` — Flutter application (UI, state management, offline detection engine, consent service, platform bridge, typed API client)
- `android/app/src/main/kotlin/com/example/securly/` — Native Android Kotlin implementation (`MainActivity.kt`, `ScamNotificationListenerService.kt`) for Share-to-Scan, SAF file picker, and local notification monitoring
- `backend/` — FastAPI backend (`app/main.py`, `app/ai_coordinator.py`, `app/security.py`, `app/verdict_guard.py`, `app/sandbox/virustotal.py`, `app/db.py`, `migrations/001_initial.sql`)
- `test/` — Flutter unit, widget, consent, and Phase 6 multilingual evaluation tests
- `backend/tests/` — Backend unit, API, security, and sandbox tests
- `docs/` — Architecture, API, Security & Privacy, Test Cases & Results, and Pilot Evaluation Report

## Prerequisites

- **Flutter SDK**: 3.14+ (Dart 3.14.0) with Android SDK / JDK 20 for Android APK builds
- **Python**: 3.11+ for the FastAPI backend

## Backend Setup & Run

1. Navigate to the backend directory and create a virtual environment:
   ```bash
   cd backend
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # macOS / Linux:
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
2. Configure environment variables (never commit real keys):
   ```bash
   cp .env.example .env
   ```
   Edit `.env` to set:
   - `SECURLY_SECRET_KEY` (32+ byte random secret for HMAC access tokens)
   - `SECURLY_AI_PROVIDER` (`openai` or `none` for deterministic policy fallback)
   - `SECURLY_AI_API_KEY` and `SECURLY_AI_MODEL` (e.g., `gpt-4o-mini`)
   - `SECURLY_VT_API_KEY` and `SECURLY_VT_PRIVATE_SCANNING_ENABLED` (`true` if licensed for VirusTotal Private Scanning, `false` otherwise)
3. Start the backend server:
   ```bash
   uvicorn app.main:app --host 0.0.0.0 --port 8000
   ```
4. Verify health:
   ```bash
   curl http://localhost:8000/health
   ```

## Flutter Mobile App Setup & Run

1. Install dependencies from the repository root:
   ```bash
   flutter pub get
   ```
2. Run Flutter tests:
   ```bash
   flutter test
   ```
3. Build the Android APK:
   ```bash
   flutter build apk --release
   ```
   The APK is output to `build/app/outputs/flutter-apk/app-release.apk`.
4. Connect to the backend from the Android app:
   - Open **Settings** in the app.
   - Set **Backend Base URL** (`http://10.0.2.2:8000` for Android Emulator, or your LAN/HTTPS backend URL for a physical device).
   - Register or sign in with your account.

## Running Backend Tests

```bash
cd backend
pytest tests/
```

## Documentation

- [Architecture Documentation](docs/ARCHITECTURE.md)
- [API Documentation](docs/API.md)
- [Security and Privacy Documentation](docs/SECURITY_AND_PRIVACY.md)
- [Test Cases and Test Results](docs/TEST_CASES_AND_RESULTS.md)
- [Pilot Evaluation Report](docs/PILOT_EVALUATION_REPORT.md)
