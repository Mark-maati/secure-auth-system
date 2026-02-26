# Auth System

Production-grade authentication system built with FastAPI and PostgreSQL.

## Features

- **JWT Authentication** -- Short-lived access tokens (15 min) with refresh token rotation (7 day)
- **Refresh Token Reuse Detection** -- Revokes all sessions if a stolen token is replayed
- **Role-Based Access Control** -- Hierarchical roles: `user < moderator < admin < super_admin`
- **Two-Factor Authentication** -- TOTP-based 2FA (Google Authenticator compatible)
- **OAuth2 Social Login** -- Google and GitHub provider support
- **API Key Authentication** -- SHA-256 hashed keys with prefix-based identification
- **Account Lockout** -- Locks account after 5 failed login attempts for 15 minutes
- **Password History** -- Prevents reuse of the last 5 passwords
- **Email Verification** -- Token-based email verification flow
- **Password Reset** -- Secure token-based password reset with history check
- **Session Management** -- List and revoke individual sessions
- **Account Deletion** -- GDPR-compliant self-service account deletion
- **Audit Logging** -- Persistent security event log with filtering
- **Webhook Notifications** -- HMAC-signed webhook dispatch for security events
- **Rate Limiting** -- Redis-backed rate limiting (falls back to in-memory)
- **Security Headers** -- HSTS, X-Frame-Options, CSP, Referrer-Policy, Permissions-Policy
- **Request Tracing** -- UUID-based request ID middleware
- **Deep Health Checks** -- DB + Redis connectivity verification

## Project Structure

```
auth_system/
├── app/
│   ├── api/
│   │   ├── deps.py              # Dependency injection (JWT, API key auth)
│   │   └── routes/
│   │       ├── admin.py         # Admin endpoints (users, audit logs, webhooks)
│   │       └── auth.py          # Auth endpoints (24 routes)
│   ├── core/
│   │   ├── errors.py            # Global exception handlers
│   │   ├── logging.py           # Structured logging
│   │   ├── permissions.py       # RBAC with role hierarchy
│   │   └── security.py          # Password hashing, JWT encode/decode
│   ├── middleware/
│   │   ├── request_id.py        # X-Request-ID tracing
│   │   └── security_headers.py  # Security response headers
│   ├── models/
│   │   └── user.py              # SQLAlchemy models (7 tables)
│   ├── schemas/
│   │   └── auth.py              # Pydantic request/response schemas
│   ├── services/
│   │   ├── audit.py             # Audit logging service
│   │   ├── auth.py              # Core auth business logic
│   │   ├── email.py             # Async email (aiosmtplib)
│   │   ├── oauth.py             # Google/GitHub OAuth code exchange
│   │   ├── totp.py              # TOTP generation and verification
│   │   └── webhook.py           # HMAC-signed webhook dispatch
│   ├── config.py                # Pydantic Settings (env-based config)
│   ├── database.py              # Async SQLAlchemy engine + session
│   └── main.py                  # FastAPI app, middleware, health checks
├── alembic/
│   └── versions/
│       ├── 001_initial_schema.py
│       └── 002_add_extended_features.py
├── tests/
│   ├── conftest.py              # Shared fixtures (in-memory SQLite)
│   ├── test_security.py         # Password hashing, JWT tests
│   ├── test_totp.py             # TOTP service tests
│   ├── test_permissions.py      # RBAC tests
│   ├── test_schemas.py          # Schema validation tests
│   ├── test_auth_service.py     # Auth service integration tests
│   └── test_audit_service.py    # Audit service integration tests
├── docker-compose.yml           # PostgreSQL 15 + Redis 7 + app
├── Dockerfile                   # Multi-stage build, non-root user
├── requirements.txt
├── pyproject.toml
├── .env.example
└── .gitignore
```

## Quick Start

### Prerequisites

- Python 3.11+
- PostgreSQL 15
- Redis 7

### Using Docker Compose

```bash
cp .env.example .env
# Edit .env with your settings (SECRET_KEY, SMTP, OAuth credentials)
docker-compose up --build
```

The API will be available at `http://localhost:8000`.

### Local Development

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
venv\Scripts\activate     # Windows

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with your database URL and settings

# Run migrations
alembic upgrade head

# Start the server
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Running Tests

```bash
pip install -r requirements.txt
pytest
```

## API Endpoints

### Authentication

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| POST | `/api/v1/auth/register` | Register new user | No |
| POST | `/api/v1/auth/login` | Login (supports 2FA) | No |
| POST | `/api/v1/auth/refresh` | Refresh access token | No |
| POST | `/api/v1/auth/logout` | Revoke all sessions | JWT |
| POST | `/api/v1/auth/verify-email` | Verify email address | No |
| POST | `/api/v1/auth/resend-verification` | Resend verification email | JWT |
| POST | `/api/v1/auth/password-reset/request` | Request password reset | No |
| POST | `/api/v1/auth/password-reset/confirm` | Confirm password reset | No |
| GET | `/api/v1/auth/me` | Get current user info | JWT |
| POST | `/api/v1/auth/change-password` | Change password | JWT |

### Two-Factor Authentication

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| POST | `/api/v1/auth/2fa/setup` | Get TOTP secret and QR URI | JWT |
| POST | `/api/v1/auth/2fa/confirm` | Enable 2FA with verification | JWT |
| POST | `/api/v1/auth/2fa/disable` | Disable 2FA | JWT |

### Session Management

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| GET | `/api/v1/auth/sessions` | List active sessions | JWT |
| DELETE | `/api/v1/auth/sessions/{id}` | Revoke a session | JWT |

### API Keys

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| POST | `/api/v1/auth/api-keys` | Create API key | JWT |
| GET | `/api/v1/auth/api-keys` | List API keys | JWT |
| DELETE | `/api/v1/auth/api-keys/{id}` | Revoke API key | JWT |

### OAuth Social Login

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| POST | `/api/v1/auth/oauth/callback` | OAuth code exchange | No |
| GET | `/api/v1/auth/oauth/accounts` | List linked accounts | JWT |
| DELETE | `/api/v1/auth/oauth/accounts/{id}` | Unlink OAuth account | JWT |

### Account

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| POST | `/api/v1/auth/delete-account` | Delete account (GDPR) | JWT |

### Admin

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| GET | `/api/v1/admin/users` | List all users | Admin |
| PATCH | `/api/v1/admin/users/{id}/role` | Update user role | Super Admin |
| POST | `/api/v1/admin/users/{id}/deactivate` | Deactivate user | Admin |
| POST | `/api/v1/admin/users/{id}/activate` | Activate user | Admin |
| GET | `/api/v1/admin/audit-logs` | View audit logs | Admin |
| POST | `/api/v1/admin/webhooks` | Create webhook | Admin |
| GET | `/api/v1/admin/webhooks` | List webhooks | Admin |
| DELETE | `/api/v1/admin/webhooks/{id}` | Delete webhook | Admin |
| PATCH | `/api/v1/admin/webhooks/{id}/toggle` | Toggle webhook | Admin |

### Health

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| GET | `/health` | Basic health check | No |
| GET | `/health/deep` | DB + Redis connectivity | No |

## Configuration

All configuration is managed through environment variables (see `.env.example`):

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `postgresql+asyncpg://...` | Async PostgreSQL connection string |
| `SECRET_KEY` | -- | JWT signing key (change in production) |
| `ALGORITHM` | `HS256` | JWT algorithm |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | Access token lifetime |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh token lifetime |
| `REDIS_URL` | `redis://localhost:6379` | Redis connection for rate limiting |
| `SMTP_HOST` | `smtp.gmail.com` | SMTP server |
| `SMTP_PORT` | `587` | SMTP port |
| `SMTP_USER` | -- | SMTP username |
| `SMTP_PASSWORD` | -- | SMTP password |
| `FROM_EMAIL` | `noreply@example.com` | Sender email |
| `APP_NAME` | `Auth System` | Application name (used in TOTP issuer) |
| `FRONTEND_URL` | `http://localhost:3000` | Frontend URL (CORS + OAuth redirects) |
| `GOOGLE_CLIENT_ID` | -- | Google OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | -- | Google OAuth client secret |
| `GITHUB_CLIENT_ID` | -- | GitHub OAuth client ID |
| `GITHUB_CLIENT_SECRET` | -- | GitHub OAuth client secret |

## Database Models

- **users** -- Core user table with role, lockout, 2FA fields
- **refresh_tokens** -- JWT refresh token storage with revocation tracking
- **verification_tokens** -- Email verification and password reset tokens
- **audit_logs** -- Security event audit trail
- **password_history** -- Previous password hashes (reuse prevention)
- **api_keys** -- Hashed API keys with prefix and expiration
- **oauth_accounts** -- Linked Google/GitHub accounts
- **webhook_endpoints** -- Webhook URLs with event filtering and HMAC secrets

## Security Highlights

- Passwords hashed with bcrypt (passlib)
- JWT tokens with short expiry and type enforcement (`access` vs `refresh`)
- Refresh token rotation with reuse detection (compromised token revokes all sessions)
- Account lockout after 5 failed attempts (15-minute window)
- Rate limiting on sensitive endpoints (registration, login, password reset)
- Security headers on all responses (HSTS, X-Frame-Options DENY, etc.)
- Password reset endpoint returns generic message to prevent email enumeration
- API keys stored as SHA-256 hashes, never in plaintext
- Webhook payloads signed with HMAC-SHA256
- CORS restricted to configured frontend URL

## Interactive Docs

Once the server is running:

- Swagger UI: `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`
