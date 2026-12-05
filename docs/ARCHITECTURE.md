# Architecture Documentation

## 1. Five-Component Modular Architecture

Securly separates local user interaction, offline screening, backend policy enforcement, AI coordination, and remote sandbox execution:

```
┌──────────────────────────────────────────────────────────┐
│               A. Flutter Mobile Application              │
│  UI Screens (Home, Scan, Investigate, Results, History,  │
│  Settings) · ConsentService · AppController · ApiClient  │
├───────────────────────────┬──────────────────────────────┤
│ B. On-Device Detection    │ Native Platform Bridge       │
│    Engine (Dart, Offline) │ Android Kotlin (Pilot) /     │
│    EN / BM / Mixed        │ Future iOS Swift Extensions  │
└───────────────────────────┴──────────────┬───────────────┘
                                           │ HTTPS + Bearer Token
                                           │ (Only after Per-Item Consent)
                                           ▼
┌──────────────────────────────────────────────────────────┐
│                     C. Backend API (FastAPI)             │
│  Auth (PBKDF2 + HMAC) · Rate Limiter · SSRF Validator    │
│  Consent Records · SQLite Migrations · Audit Logging     │
├───────────────────────────┬──────────────────────────────┤
│ D. AI Investigation       │ E. Private Investigation     │
│    Coordinator            │    Sandbox                   │
│  `scan_approved_url`      │  VirusTotal Private Scanning │
│  `scan_approved_file`     │  (or honest capability       │
│  + `verdict_guard.py`     │   fallback if unlicensed)    │
└───────────────────────────┴──────────────────────────────┘
```

### A. Flutter Mobile Application (`lib/`)
- **Screens (`lib/ui/screens/`)**: `HomeScreen`, `ScanScreen`, `InvestigationScreen`, `ResultsScreen`, `HistoryScreen`, `SettingsScreen`.
- **State (`lib/state/app_controller.dart`)**: `AppController` coordinates offline scans, Share-to-Scan events, notification alerts, per-item consent, and asynchronous investigation polling.
- **Consent (`lib/services/consent_service.dart`, `lib/ui/widgets/consent_sheet.dart`)**: Builds a `ConsentRequest` disclosing exact transmitted fields, AI/sandbox providers, original file upload status, and retention period before any network call is permitted.

### B. On-Device Detection Engine (`lib/services/on_device_detector.dart`)
- Runs 100% offline with zero network or AI API dependencies.
- Detects suspicious phrases (English, Bahasa Melayu, and mixed-language code-switching), suspicious URLs (raw IP hosts, URL shorteners, high-risk TLDs), phone numbers in suspicious contexts, risky file extensions (`.apk`, `.exe`, `.bat`, `.ps1`, `.vbs`, `.zip`), and attachment-only notification hints.

### C. Backend API (`backend/app/`)
- **FastAPI (`main.py`)**: Handles user registration/login, preferences, investigation job creation (`202 Accepted`), background task execution, polling (`GET /api/v1/investigations/{id}`), history search/filter, deletion, and retention purging.
- **Database (`db.py`, `migrations/001_initial.sql`)**: SQLite with ordered SQL migrations (`schema_migrations`, `users`, `consent_records`, `investigations`, `investigation_evidence`, `audit_logs`).

### D. AI Investigation Coordinator (`backend/app/ai_coordinator.py`)
- Operates as an evidence analyst and tool coordinator, never an unrestricted agent.
- Declares only two tools: `scan_approved_url` and `scan_approved_file`.
- Executes approved URL and file sandbox scans in parallel (`asyncio.gather`).
- Wraps all untrusted content in `<untrusted_data>` tags and enforces `validate_verdict()` in `verdict_guard.py`.

### E. Private Investigation Sandbox (`backend/app/sandbox/virustotal.py`)
- Integrates with VirusTotal Private Scanning (`/private/urls`, `/private/files`, `/private/analyses/{id}`) when `SECURLY_VT_PRIVATE_SCANNING_ENABLED=true`, or standard VirusTotal API v3 when `false`.
- Inspects ZIP archive headers in memory (`inspect_zip_encryption`) without extracting files.
- Distinguishes explicit file execution statuses: `executed`, `static_only`, `unsupported`, `encrypted_or_inaccessible`, and `failed_or_timed_out`.

## 2. Native Android & Future iOS Compatibility

- **Android Pilot (`android/app/src/main/kotlin/com/example/securly/`)**:
  - `MainActivity.kt`: Handles `ACTION_SEND` / `ACTION_SEND_MULTIPLE` Share-to-Scan intents, Storage Access Framework (`ACTION_OPEN_DOCUMENT`) file picking, and `MethodChannel` / `EventChannel` bridges.
  - `ScamNotificationListenerService.kt`: Opt-in `NotificationListenerService` restricted to user-selected packages (`DEFAULT_PACKAGES`: WhatsApp, Telegram, Messages). Performs offline regex screening and posts local warnings without uploading notification text.
- **Future iOS Compatibility (`lib/services/platform_bridge.dart`)**:
  - `PlatformCapabilities` explicitly models `supportsNotificationListener` (`true` on Android, `false` on iOS) and `supportsShareExtension` (`true`).
  - Future iOS releases can implement Swift Share Extensions and Apple's `ILMessageFilterExtension` for eligible SMS/MMS from unknown senders, reusing the exact same Flutter UI, `OnDeviceDetector`, `ConsentService`, and FastAPI backend without any backend redesign.
