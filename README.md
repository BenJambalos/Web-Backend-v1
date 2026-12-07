# HyQual

HyQual is organized into two top-level projects:

- `frontend/` — React and Vite web application.
- `backend/` — Express API, MySQL schema, authentication, mobile/device
  endpoints, admin bootstrap, and the Firebase data importer.

Each directory has its own `package.json` and `package-lock.json`. Install
each project's dependencies from the repository root:

```sh
npm ci --prefix frontend
npm ci --prefix backend
```

## Local development

1. Copy `backend/.env.example` to `backend/.env` and fill in your MySQL
   connection settings. For local development with Railway MySQL, use the
   database's public URL as `MYSQL_PUBLIC_URL`; Railway's private
   `*.railway.internal` hostname only resolves from within Railway. The app
   prefers `MYSQL_PUBLIC_URL` locally and `MYSQL_URL` on Railway.
2. Start the API and website together in one terminal:

   ```sh
   npm run dev --prefix frontend
   ```

This command starts both servers and stops them together when you press
Ctrl+C. The Vite dev server proxies `/api` to `http://localhost:3000`. The
backend creates the MySQL schema at startup.

Create the initial superadmin by setting `BOOTSTRAP_ADMIN_EMAIL` and
`BOOTSTRAP_ADMIN_PASSWORD` in `backend/.env`, then running:

```sh
npm run create:superadmin --prefix backend
```

Remove those bootstrap variables after setup.

## Railway deployment

The folders are independent projects, but the current deployment serves the
built web app and API from one Railway service:

- Keep Railway's **Root Directory** set to the repository root.
- Set Railway's **Config File** to `backend/railway.json`.
- Set the build command to install and build both projects:
  `npm ci --prefix frontend && npm run build --prefix frontend && npm ci --prefix backend`
- Set the start command to `npm start --prefix backend`.
- Keep the health check path `/api/health`.
- Set `MYSQL_URL` to a Railway MySQL service variable reference, and set
  `APP_URL` to the public HTTPS frontend origin. If it is omitted, password
  reset links use the request origin only when it matches `CORS_ORIGIN`.
  When testing a Railway backend from a local frontend, set `APP_URL` to the
  local frontend URL (usually `http://localhost:5173`) in Railway's backend
  variables; set `CORS_ORIGIN` to include that exact origin as well.
  Railway Free, Trial, and Hobby plans disable outbound SMTP, so configure a
  transactional email HTTPS API. Mailjet is supported with `MAILJET_API_KEY`,
  `MAILJET_API_SECRET`, and `MAILJET_FROM_EMAIL`; verify and activate the sender
  address in Mailjet before sending to users. If Mailjet is not configured,
  Brevo is supported with `BREVO_API_KEY` and `BREVO_FROM_EMAIL`; Resend remains
  supported with `RESEND_API_KEY` and `RESEND_FROM_EMAIL`. Providers are
  prioritized in that order.
  SMTP is also supported on platforms/plans that permit outbound SMTP by
  setting `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, and `SMTP_FROM`.
  For local testing without email delivery, set `EXPOSE_RESET_TOKEN=true`
  outside production; the login page will show a one-time reset link. Never
  enable this in production.

Do not deploy with `backend/` as Railway's Root Directory for this combined
setup: the backend serves the built assets from its sibling `frontend/`
directory.

## Mobile and device clients

The API is available under `/api`. Mobile and firmware clients should use the
following API routes:

- `POST /api/auth/register` creates a pending account.
- `POST /api/device/registrations` registers a device for an owned farm and
  requires a signed-in session.
- `POST /api/device/readings` and `POST /api/device/state` use
  `X-Device-Id` and `X-Device-Token` headers.

Example firmware payloads:

```json
{ "readings": [{ "parameter": "temperature", "value": 28.4, "createdAt": "2026-01-01T00:00:00.000Z" }] }
```

```json
{ "stateKey": "battery", "value": { "percent": 90 } }
```

Register devices and provision their per-device token in the superadmin Device
Registry. The token is displayed once and stored hashed by the API.

## Firebase export import

The importer accepts prepared Firebase JSON exports with `users`, `collections`,
`readings`, and `deviceState` properties. Run it from the repository root:

```sh
npm run import:data --prefix backend -- path/to/prepared-export.json
```

Set `MYSQL_URL` or the individual MySQL variables in `backend/.env` first.
Imported Firebase passwords are not retained; imported users must use password
reset to set a new password.


## HyQual MySQL schema and demo seed

The backend now uses the relational tables in `schema.sql` directly (accounts, user_profiles,
addresses,
aquaculture_farms, ponds, monitoring_devices, device_status, device_maintenance,
water_quality_readings, water_quality_forecasts, parameter_thresholds,
early_warning_notifications, activity_logs, and password_resets).

Profile, account, farm, pond, device, and alert changes are written to
`activity_logs` in the same transaction as the change. Audit descriptions
include the changed fields and their old/new values. Passwords and device
secrets are never recorded. Farm owners may rename their own farms and ponds;
other farm/pond fields remain restricted to superadmins.
User addresses are stored in `addresses` by `user_profiles.user_id`; superadmins
can enter or update them from User Management. Street, barangay, and city must
all be provided together. Existing user address records are returned with the
profile and displayed in the user details and profile pages.

Creating a BFAR Admin through User Management requires confirmation. In the
same transaction, any existing active BFAR Admin accounts are disabled before
the new account is created. Disabled BFAR Admin accounts are retained, omitted
from the User Management list, and cannot sign in.
Disabled BFAR Admin accounts are automatically deleted if they remain disabled
for 30 days. Cleanup runs at startup and daily; activating an account before
cleanup excludes it. Deleting an account cascades to its linked profile,
addresses, reset tokens, and account activity logs.

For a **new empty MySQL database**, run `schema.sql` first and then `seed_data.sql` against
the same database. The application creates missing schema tables at startup, but deliberately
does not automatically import demo seed rows into a live database. Do not run the seed repeatedly
unless you have cleared the existing demo rows first.
The application also updates existing account tables at startup to support account archiving and
restoring each account's previous status.

Website features that require storage not present in the supplied schema (for example online
presence tracking and queued email delivery) are left disabled rather than creating extra tables.
The website's supported farms, ponds, devices, readings, alerts, account, and audit-log APIs map
to the supplied schema. Farm map coordinates are stored as nullable latitude/longitude fields;
existing databases need to run `npm run migrate:farm-coordinates` from `backend/` before using
farm location editing.

## ML forecasts and risk results

The ML service reads `water_quality_readings` and writes its outputs to
`water_quality_forecasts` and `risk_classification_results`. The website reads
those tables through the authenticated `GET /api/analytics/ml` endpoint; the
backend remains connected to MySQL, so the browser must not connect directly
to the database or call the ML service.

For an existing database, run the additive migration once from the `backend/`
directory, with the usual MySQL environment variables configured:

```sh
npm run migrate:ml
```

For a new database, `schema.sql` already includes the ML tables and columns.
Daily and weekly report summaries are calculated by the authenticated
`GET /api/reports/readings?from=<ISO timestamp>&to=<ISO timestamp>` endpoint
from all stored sensor readings in the requested half-open time range. It
returns per-pond averages, minima, maxima, sample counts, and out-of-normal
readings; forecasts are shown separately as predicted future values. The
frontend displays no-data values when a pond has no measurements in the range.


## ML analytics and existing databases

The backend serves authenticated `GET /api/analytics/ml` for the Admin Reports & Analytics page. At startup, the backend runs `migrations/004_ml_results.sql` after initializing the base schema so an existing MySQL database receives the ML tables/indexes/notification columns that `CREATE TABLE IF NOT EXISTS` alone would not add. Back up the Railway database before deployment. The migration is designed to be rerun; if deployment logs show a migration error, resolve that error before relying on the analytics page.

Use `GET /api/health` to check that this backend build is deployed and can reach MySQL. Configure `CORS_ORIGIN` to the frontend's exact public origin if the frontend is deployed separately. Never commit `.env`; configure secrets in Railway variables and use `.env.example` as the template.
