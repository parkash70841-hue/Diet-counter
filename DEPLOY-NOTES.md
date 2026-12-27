# PSH Diet — Phase 1 backend foundation (not yet deployed)

## Included
- Existing Gemini and tracker code preserved as the starting point.
- Optional PostgreSQL connection using `DATABASE_URL`.
- PSH Diet automatically creates and uses its own PostgreSQL schema named `pshdiet`; its `users` table is isolated from RepQuest tables in the shared database.
- User table foundation for creator accounts.
- Username/password registration, login, session status and logout JSON endpoints.
- Guest mode remains available when `DATABASE_URL` is not configured.
- Passwords are stored as Werkzeug scrypt hashes, never plaintext.
- Shared database-backed rate limits on registration and login; bounded per-worker in-memory limits on guest AI endpoints so those features do not depend on account database availability.
- Session cookie uses HttpOnly and SameSite=Lax; HTTPS secure cookies are enabled by default.

## Required Render environment variables before enabling accounts
- `DATABASE_URL`: the existing Render PostgreSQL **Internal Database URL** for `repquest-db` (copy it from the database page; do not paste it into chat). The app creates/uses the separate `pshdiet` schema, leaving RepQuest's `public` schema untouched.
- `SECRET_KEY`: long random secret, stable across deploys and workers.
- `GEMINI_API_KEY`: existing Gemini key.
- `COOKIE_SECURE=true` (default; only set false for local HTTP testing).

Build command: `pip install -r requirements.txt`
Start command: `gunicorn main:app`

## Endpoints added
- `GET /api/auth/status`
- `POST /api/auth/register` JSON: `{ "username": "creator_name", "display_name": "Creator", "password": "at-least-12-characters" }`
- `POST /api/auth/login` JSON: `{ "username": "creator_name", "password": "..." }`
- `POST /api/auth/logout`

Registration requires a 3–24 character username using lowercase letters, numbers or underscores; display name 1–60 characters; password 12–128 characters.

## Important status and limitations
- This is backend groundwork only. The existing front-end has not yet been wired to account controls.
- Existing profile, meals, custom foods and history remain in browser localStorage. No automatic cloud migration or cross-device sync has been implemented.
- Guest mode still uses the existing local tracker. Recipe publishing is not implemented yet.
- The legacy transformation onboarding and weight-related dashboard UI have not yet been replaced. That requires a separate careful UI refactor so old profile data is not silently lost and old dashboard assumptions do not break.
- The database table is created automatically on first request. For a larger production system, move to versioned migrations before adding more tables.
- The shared Render PostgreSQL instance is currently on the free plan and its dashboard reports an expiry date of 10 January 2027; check its plan/expiry before relying on it for production data.
- No Render deployment has been performed or verified.

## Test before deployment
1. In the `Diet-counter` Render service, add `DATABASE_URL` using the existing `repquest-db` Internal Database URL, and add a stable `SECRET_KEY`. Keep the existing `GEMINI_API_KEY`. Do not replace all environment variables.
2. Deploy to a staging service first.
3. Test guest mode and all existing food/AI features.
4. Test account register/login/status/logout and duplicate usernames.
5. Confirm passwords are never returned in API responses or logs.
6. Confirm HTTPS cookies work on the actual domain.
7. Back up existing localStorage data before implementing any future migration.

## Phase 1 hardening notes (review update)
- When `DATABASE_URL` is configured, the app now requires a stable `SECRET_KEY` of at least 32 characters; it no longer silently creates a temporary account-session key.
- Account cookies are HttpOnly, SameSite=Lax, Secure by default, and have a 30-day permanent-session lifetime.
- Account POST endpoints validate the request Origin (or Referer fallback) against the app host to block cross-origin submissions.
- Database initialization failures now return a clear 503 for account endpoints while leaving guest tracking routes available.
- Registration and login database failures return controlled service-unavailable responses instead of uncaught exceptions.
- Runtime integration tests have not yet been completed in this environment. Do not treat this bundle as production-verified.

## Phase 1 hardening updates

- PostgreSQL creates the isolated `pshdiet` schema only during initialization. Normal connections only set `search_path`; they do not execute schema DDL.
- Authentication rate limits are stored in the `auth_rate_limits` table, so registration/login limits are shared across Gunicorn workers and survive worker restarts. Guest AI endpoints use bounded per-worker in-memory limits and remain available if optional account storage is unavailable. If the database-backed limiter is unavailable, account registration/login fail closed with HTTP 503.
- Account POST origin checks validate host and scheme, using Render's `X-Forwarded-Proto` scheme when provided. The WSGI app trusts only one reverse proxy for forwarded client IP and scheme headers; forwarded host headers are not trusted.
- The embedded HTML template is a raw Python string to avoid invalid-escape warnings from JavaScript regular expressions.

Python syntax and embedded JavaScript syntax checks pass. The SQLite upsert used by the shared authentication limiter has been checked locally. Full Flask route tests and live PostgreSQL/Render integration tests have not been run in this environment. Account endpoints require database configuration and fail closed with HTTP 503 if the shared limiter or database is unavailable.


## Additional reliability fix

- Non-account AI endpoints (`/scan_food`, `/parse_text_food`, and `/coach_chat`) no longer depend on PostgreSQL being available just to pass their rate limiter. They use bounded per-worker in-memory limits; account registration/login continue to use the shared database-backed limiter.
- Account registration/login reject malformed non-object JSON with HTTP 400 instead of raising an exception.
- Render's single reverse-proxy hop is configured through Werkzeug `ProxyFix` for client IP and HTTPS scheme only.
