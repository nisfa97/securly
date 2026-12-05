# Securly Investigation API Documentation

Base URL: `http://localhost:8000` (Android Emulator: `http://10.0.2.2:8000`)

All `/api/v1/*` endpoints except `/api/v1/auth/register` and `/api/v1/auth/login` require:
```http
Authorization: Bearer <access_token>
```

## 1. Health Check
- **GET** `/health`
- **Response `200 OK`**: `{"status": "ok"}`

## 2. Authentication

### Register
- **POST** `/api/v1/auth/register`
- **Request JSON**:
  ```json
  {"email": "user@example.com", "password": "StrongPassword123!"}
  ```
- **Response `201 Created`**:
  ```json
  {
    "access_token": "<hmac_token>",
    "token_type": "bearer",
    "user": {"id": "<uuid>", "email": "user@example.com"}
  }
  ```
- **Errors**: `409 Conflict` if email already exists.

### Login
- **POST** `/api/v1/auth/login`
- **Request JSON**:
  ```json
  {"email": "user@example.com", "password": "StrongPassword123!"}
  ```
- **Response `200 OK`**: Same shape as Register.
- **Errors**: `401 Unauthorized` on invalid credentials.

## 3. User Preferences

### Get Preferences
- **GET** `/api/v1/users/me/preferences`
- **Response `200 OK`**:
  ```json
  {"preferred_language": "Auto (EN + BM)", "retention_days": 7}
  ```

### Update Preferences
- **PUT** `/api/v1/users/me/preferences`
- **Request JSON**:
  ```json
  {"preferred_language": "Bahasa Melayu", "retention_days": 14}
  ```
- **Response `200 OK`**: Returns updated preferences (`retention_days` constrained to `1..365`).

## 4. Investigations

### Create Investigation (Async Job)
- **POST** `/api/v1/investigations`
- **Content-Type**: `multipart/form-data`
- **Form Fields**:
  - `content_type` (required): `text` | `url` | `file` | `image`
  - `consent_approved` (required): `true` (if `false`, returns `400 Bad Request` with zero persistence/uploads)
  - `submitted_text` (optional): Selected message text
  - `submitted_url` (optional): Public `http://` or `https://` URL (internal/private/loopback/link-local targets are blocked with `400 Bad Request`)
  - `file` (optional): Multipart file upload (subject to `SECURLY_MAX_FILE_SIZE_BYTES`)
- **Response `202 Accepted`**:
  ```json
  {"investigation_id": "<uuid>", "status": "pending"}
  ```

### Get Investigation Status & Report
- **GET** `/api/v1/investigations/{investigation_id}`
- **Response `200 OK`**:
  ```json
  {
    "id": "<uuid>",
    "user_id": "<uuid>",
    "content_type": "url",
    "status": "completed",
    "url_status": "analyzed",
    "file_status": "not_applicable",
    "ai_status": "completed",
    "verdict": "Confirmed threat",
    "risk_level": "critical",
    "summary": "Confirmed threat — Corroborated malicious findings were detected by the private sandbox.",
    "recommended_action": "Do not click links, open attachments, transfer funds, or share verification codes.",
    "investigation_coverage": "Complete (URL: analyzed)",
    "sandbox_execution_status": "URL: analyzed",
    "provider_info": {
      "ai_coordinator": "OpenAI (gpt-4o-mini)",
      "sandbox_provider": "VirusTotal Private Scanning",
      "policy_downgraded": false
    },
    "evidence": [
      {
        "id": "<uuid>",
        "source": "url_sandbox",
        "category": "url_analysis",
        "title": "URL Sandbox (analyzed)",
        "detail": "Malicious: 6, Suspicious: 1, Harmless: 2",
        "severity": "critical",
        "raw_data": {"final_url": "...", "redirect_chain": ["..."], "malicious": 6, "suspicious": 1},
        "created_at": "2026-12-05T06:00:00+00:00"
      }
    ],
    "created_at": "2026-12-05T06:00:00+00:00",
    "updated_at": "2026-12-05T06:00:05+00:00",
    "expires_at": "2026-12-12T06:00:00+00:00"
  }
  ```

### List / Search Scan History
- **GET** `/api/v1/investigations?q=<search>&verdict=<verdict>`
- **Response `200 OK`**: `{"items": [ ... ]}` (up to 100 most recent investigations for the authenticated user).

### Delete Investigation
- **DELETE** `/api/v1/investigations/{investigation_id}`
- **Response `204 No Content`**

## 5. Retention Management

### Purge Expired Investigations
- **POST** `/api/v1/retention/purge`
- **Response `200 OK`**: `{"deleted_count": 0}`
