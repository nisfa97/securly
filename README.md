# Securly — AI-Powered Scam Detector with Private Investigation Sandbox

Securly was built by peonyio, a team of four students studying at Universiti Kuala Lumpur Malaysian Institute of Information Technology (UniKL MIIT). We teamed up because we share a real interest in mobile apps, AI, and keeping people safe online.

Growing up and studying in Malaysia, we've all seen how common digital scams have become in our daily lives—whether it's fake delivery texts, sketchy links in WhatsApp groups, or disguised files sent on Telegram in English, Bahasa Melayu, or Manglish. Between the four of us, we split the work across Flutter and Android development, the FastAPI backend, the AI agents, and the malware sandbox. Our goal was simple: build something that catches scams before people tap on them, while keeping their private messages strictly on their own phones.

Securly is a privacy-first Flutter mobile application (Android pilot, iOS-ready architecture) paired with a FastAPI backend, a multi-agent AI swarm, and an isolated detonation sandbox to detect scams, phishing URLs, and suspicious files across **English**, **Bahasa Melayu**, and **mixed-language** conversations.

When a scam message arrives in WhatsApp, Telegram, or SMS, Securly reads the notification, warns you instantly, and — without any sign-in or user input — has its AI agents verify the link or file and deliver a plain-language verdict.

## What Securly Does

| Capability | How it works |
|---|---|
| **Automatic notification monitoring** | An Android `NotificationListenerService` watches notifications from apps you choose (WhatsApp, Telegram, Google Messages by default). Suspicious messages trigger a system warning notification — even when the app is closed. |
| **Offline instant detection** | An on-device detector (English + Bahasa Melayu rules) scores messages in milliseconds. No network needed for the first warning. |
| **AI agent swarm** | When a suspicious notification contains a link, the app automatically submits **only the URL** to the backend. The backend runs the agents that have input to review, then the Verdict Agent considers their findings and the sandbox evidence. |
| **Sandbox detonation** | Shared files are detonated in MalwareAnalyzer's free anonymous sandbox (multi-engine static + dynamic analysis). Disguised installers like `Invoice.pdf.apk` get flagged with real engine findings. |
| **Traffic-light UI** | Warnings are color-coded end to end: full red card for scams, yellow for "not sure", green for safe. Tapping a warning opens the details with each agent's plain-language finding. |
| **Privacy by design** | Message text never leaves the device automatically. Only URLs are auto-submitted. File uploads require explicit per-item consent showing exactly what will be shared. No account or sign-in required. |

## User Guide

### 1. Install and turn on protection

1. Install the APK on your Android phone (see build instructions below, or use the debug build from `build/app/outputs/flutter-apk/app-debug.apk`).
2. Open **Securly** → tap **Privacy** (bottom right) → **Account & settings**.
3. Enable **Check message previews** — the app will ask for two Android permissions:
   - **Notification access** — allows Securly to read message previews. Tap *Open Settings* → toggle *Securly Notification Monitor* on.
   - **Notifications** (Android 13+) — allows Securly to show you warning alerts.
4. Choose which apps to monitor under **Apps to check** (WhatsApp, Telegram, Google Messages, Messenger).
5. The home screen shows a **"Turn on automatic protection"** card until everything is enabled. When it disappears, you're protected.

### 2. Daily use — it's automatic

You don't do anything. When a scam message arrives:

1. **Within seconds** a red warning appears (system notification + in-app card) with the sender name and why it looks suspicious.
2. When the online check finishes, the card updates automatically with the verdict and a one-line explanation. **How we checked this** shows the available agent findings.
3. Tapping the warning notification opens the app directly on that warning.

This works even when the app is closed — Android keeps the monitoring service alive, and verdicts sync in next time you open the app.

### 3. Manual checks (optional)

- **Check a message or link**: Home → *Checks* → *Quick Scan* → paste the text or URL → **Analyze Offline**. If you want the deeper AI check, tap *Review what to share* → the consent sheet shows exactly what will be uploaded → **Approve & Submit**.
- **Check a file**: Home → **Check a file** → pick the file, or share it from any app (*Share → Securly*). Disguised installers (`.pdf.apk` double-extension tricks) are flagged instantly offline; approving the deeper check detonates the file in the sandbox.
- **Past checks**: Home → *Checks* → *History* for previous investigations with verdicts.

### 4. Reading the warning card

- **Red card** — *"Looks like a scam"* / *"Suspicious message"*: do not click, reply, or share codes.
- **Yellow card** — *"Not sure yet"*: be careful; check with the company directly.
- **Green** — *"Looks safe"*: nothing suspicious found, stay alert anyway.
- Each card shows the sender, a one-line explanation, and a **Review warning** button for the full breakdown including every AI agent's finding.

### 5. The notification demo

Home → **Preview a notification →** runs a built-in simulation of the entire flow (detection → agents → verdict) using sample data that never leaves your device.

## Project Structure

- `lib/` — Flutter application (UI, state management, offline detection engine, consent service, platform bridge, typed API client)
- `android/app/src/main/kotlin/com/example/securly/` — Native Android Kotlin implementation (`MainActivity.kt`, `ScamNotificationListenerService.kt`, `ScamDetector.kt`) for Share-to-Scan, SAF file picker, notification monitoring, and on-device scoring
- `backend/` — FastAPI backend (`app/main.py`, `app/swarm.py` AI agents, `app/ai_coordinator.py`, `app/security.py`, `app/verdict_guard.py`, `app/sandbox/` with MalwareAnalyzer / MetaDefender / VirusTotal clients)
- `test/` — Flutter unit, widget, notification-flow, auto-investigation, and UI tests
- `backend/tests/` — Backend unit, API, security, and sandbox-provider tests

## Prerequisites

- **Flutter SDK**: 3.14+ (Dart 3.14.0) with Android SDK / JDK 17+ for Android APK builds
- **Python**: 3.11+ for the FastAPI backend

## Backend Setup & Run

1. Create a virtual environment and install dependencies:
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
   - `SECURLY_AI_PROVIDER` (`ilmu` by default, `openai`, or `none` for deterministic policy fallback) and `SECURLY_AI_API_KEY` for the selected provider. ILMU uses `ilmu-glm-5.3` at `https://api.ilmu.ai/v1`.
   - Sandbox provider: `SECURLY_SANDBOX_PROVIDER=malwareanalyzer` (free, anonymous, no key needed — default), `metadefender` (free Community tier, register at https://id.opswat.com/register), or `virustotal`. Optional provider keys: `SECURLY_MALWAREANALYZER_API_KEY` (makes submissions private), `SECURLY_METADEFENDER_API_KEY`, `SECURLY_VT_API_KEY`.
3. Start the backend server:
   ```bash
   uvicorn app.main:app --host 0.0.0.0 --port 8000
   ```
4. Verify health:
   ```bash
   curl http://localhost:8000/health
   ```

The backend binds `0.0.0.0` so the Android emulator reaches it via `10.0.2.2:8000` (or use `adb reverse tcp:8000 tcp:8000`).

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
4. Install on a device/emulator:
   ```bash
   adb install build/app/outputs/flutter-apk/app-release.apk
   ```
   On an emulator, connect it to your local backend:
   ```bash
   adb reverse tcp:8000 tcp:8000
   ```
5. For an APK distributed to phones, set your deployed Securly service URL when building:
   ```bash
   flutter build apk --release --dart-define=SECURLY_SERVICE_URL=https://your-securly-service.example
   ```
   Keep the AI provider key in the server environment. The Flutter build needs only the Securly service URL. No sign-in is required in the app.

## Testing

```bash
# Flutter app (unit + widget + notification-flow + auto-investigation)
flutter test

# Android native detector
cd android && gradle :app:testDebugUnitTest --tests "com.example.securly.ScamDetectorTest"

# Backend (sandbox providers, security, verdict guard, API)
cd backend && pytest tests/
```

## Troubleshooting

- **No warnings appearing** — check Privacy → Settings: monitoring toggle on, notification access granted, and the messaging app is in the *Apps to check* list.
- **"We're not sure" on everything** — the backend is likely unreachable; verify `curl http://<server>:8000/health` and the emulator tunnel (`adb reverse`).
- **Warning fires but no AI verdict** — the AI key is missing/invalid in `backend/.env`; the backend log (`uvicorn` console) will show agent errors.

## Documentation

- [Architecture Documentation](docs/ARCHITECTURE.md)
- [API Documentation](docs/API.md)
- [Security and Privacy Documentation](docs/SECURITY_AND_PRIVACY.md)
- [Test Cases and Test Results](docs/TEST_CASES_AND_RESULTS.md)
- [Pilot Evaluation Report](docs/PILOT_EVALUATION_REPORT.md)
