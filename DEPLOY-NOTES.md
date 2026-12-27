# PSH Diet — Feature Update Package

## What is included

- Preserves the existing Flask/Gemini food-tracker backend and its original tracker/history flows.
- Adds a profile-only onboarding screen; no body measurements or weight goals are requested in new onboarding.
- Adds a Feature Hub with Recipe Hub, saved recipes, AI recipe ideas, pantry inventory, meal planner, grocery-gap notes, simple food-log insights, and achievement markers.
- Adds optional account registration/login/logout and account deletion using the configured PostgreSQL database.
- Adds server-side recipe submissions for signed-in users. Submissions start as `pending`; only usernames listed in `RECIPE_MODERATOR_USERNAMES` can review them through `/api/admin/recipes`.
- Adds an in-app live camera capture flow using `getUserMedia`, image resizing, and the existing `/scan_food` endpoint. The app stops camera tracks when the camera closes.
- Adds optional browser speech recognition and opt-in spoken AI Coach replies where supported by the browser.
- Adds local JSON export and local-data deletion controls.
- Adds notification permission request only; scheduled reminders/push delivery are not configured.
- Keeps guest meal history, pantry, plans, and saved recipes in browser localStorage. These are not synced to the account or across devices.

## Render configuration

Keep the existing settings and secrets. Required for accounts and community recipe submissions:

- `DATABASE_URL`: existing Render PostgreSQL internal URL (do not paste it into chat or commit it).
- `SECRET_KEY`: stable secret of at least 32 characters.
- `GEMINI_API_KEY`: existing Gemini API key.
- `COOKIE_SECURE=true`
- Optional: `RECIPE_MODERATOR_USERNAMES` as a comma-separated list of trusted moderator usernames.

Build command: `pip install -r requirements.txt`
Start command: `gunicorn main:app`

The app uses the isolated `pshdiet` schema in the shared database. Do not change the schema to `public`.

## Important limitations

- Guest food history and pantry/planner data remain local to the browser; account login does not sync these records between devices.
- The Recipe Hub includes AI ideas and a moderation queue API. A dedicated moderator dashboard, public creator profiles, public likes, and community bookmarks are not yet included.
- Notification permission can be requested, but recurring reminder scheduling and push subscription delivery are not configured.
- Voice features depend on browser speech API support and may not work in every Android browser.
- Camera capture requires HTTPS and user permission. Gallery upload remains as a fallback.
- This package has not been deployed. Do not assume live service changes until the files are committed and a Render deployment completes.

## Deploy safely

1. Back up the currently deployed `main.py` and `requirements.txt` in GitHub.
2. Replace only those files with the versions in this package.
3. Verify `DATABASE_URL`, `SECRET_KEY`, and `GEMINI_API_KEY` are configured in Render.
4. Deploy to a staging service first if available. Do not point staging at production data for destructive tests.
5. Test guest tracking, camera permission/capture, AI food parsing, AI Coach, account registration/login/logout/deletion, recipe submission/moderation, local export/deletion, and existing history behavior.
6. Only then update the production service.

No GitHub upload or Render deployment has been performed by this package creation.
