# BioBridge eAcademy — Cloudflare Workers edition

A catalog-first eAcademy with separate student and administrator experiences, implemented as a Cloudflare Worker with D1 (SQLite) and a private R2 bucket. The Worker serves both static sites and the API; no separate app server or public object bucket is required.

## Included

- Student website (`/`): course catalog, pending student self-registration, sign-in, certificate area, password change and public verification.
- Administrator experience (`/admin`): one-time first-admin bootstrap, sign-in, course management, pending signup approval, active student account creation, certificate template studio, single and CSV certificate issue, registry review/revoke.
- Certificate generation: upload a PNG/JPEG blank design once; position dynamic text and Code 128 barcode fields; generate printable PDF and SVG; students and verifiers can download PDF and save the SVG preview as PNG.
- D1 migrations, R2 private object storage, role-checked bearer sessions, PBKDF2-SHA256 password hashes, failed-login lockout, one-time admin bootstrap, API security headers and audit records.
- Example certificate artwork and CSV in `public/assets/`.

There are no lessons, student progress tracking, online payments or enrollment workflow. Course pages are catalog/details only. CSV import supports up to 50 student rows per request; split larger lists into multiple CSV uploads. Admin-created accounts do not send an email—the admin must deliver the temporary password privately. Self-signups remain inactive until approved.

## Requirements

- Node.js **22.19.0 or newer** and npm (Wrangler 4.174 requires this Node version).
- A Cloudflare account with Workers, D1 and R2 enabled. A custom domain must be on Cloudflare DNS if you want `learn.example.com` and `admin.example.com`.
- For GitHub Actions deployment: a Cloudflare API token with Workers Scripts edit, D1 edit, R2 edit and account read permissions, plus the Cloudflare account ID.

## Run locally

```bash
npm ci
cp .dev.vars.example .dev.vars
# Edit .dev.vars and set a unique, long local ADMIN_BOOTSTRAP_SECRET.
npm run db:local
npm run dev
```

Open the local URL Wrangler prints. Use `/` for students and `/admin` for administrators. Local D1/R2 resources are simulated by Wrangler and do not touch production. Never commit `.dev.vars` or any real secret.

### First local administrator

Go to `/admin` → **First-time admin setup**. Enter the `ADMIN_BOOTSTRAP_SECRET` from `.dev.vars`, then set the admin name, email and a strong password. Bootstrap is available only until the first admin is created in that database.

## Create Cloudflare resources and deploy

From the repository root, sign in once using `npx wrangler login` (or use the GitHub Actions token).

1. Create the D1 database:

   ```bash
   npx wrangler d1 create biobridge-eacademy --update-config
   ```

   The command should write the real database ID into `wrangler.jsonc`. If it does not update the file, copy the UUID it prints into `d1_databases[0].database_id`; the all-zero UUID currently in the starter config is a local placeholder, not a real production database. If you already created the database, use `npx wrangler d1 list` and paste its ID.

2. Create the private R2 bucket (do not enable public access):

   ```bash
   npx wrangler r2 bucket create biobridge-eacademy-files
   ```

3. Apply the database schema to the remote D1 database:

   ```bash
   npm run db:remote
   ```

4. Add the one-time bootstrap secret as a Cloudflare Worker secret:

   ```bash
   npx wrangler secret put ADMIN_BOOTSTRAP_SECRET
   ```

   Enter a unique random value at the prompt. Do **not** reuse the example/local secret, store it in source control, or put it in `wrangler.jsonc`.

5. Review `ALLOWED_HOSTS` in `wrangler.jsonc`, then deploy:

   ```bash
   npm ci
   npm run typecheck
   npm test
   npm run deploy
   ```

   Wrangler publishes a `*.workers.dev` URL by default. Visit `/admin` and create the first production administrator using the secret from step 4.

### Separate student/admin subdomains

In Cloudflare Dashboard → **Workers & Pages** → `biobridge-eacademy` → **Settings** → **Domains & Routes**, add two Custom Domains, for example `learn.example.com` and `admin.example.com`. They can point to the same Worker: `/` shows the student site on the learning hostname; `/` on a hostname beginning with `admin.` shows the admin site; `/admin` is an admin path on either host. Cloudflare provisions DNS and TLS for eligible custom domains.

Also add both exact hostnames to the comma-separated `ALLOWED_HOSTS` variable in `wrangler.jsonc` (e.g. `learn.example.com,admin.example.com`), alongside the existing local/Workers preview hosts, and redeploy. This allow-list is deliberate: unlisted custom hosts receive a 400 response. If you use a different domain layout, update the Worker’s admin-host detection in `src/index.ts` to match it.

The sites are separate user experiences, not separately deployed services: both use this same Worker, D1 database and R2 bucket. Admin APIs require an active admin role even if a student discovers their URLs.

## GitHub

1. Create a private GitHub repository and upload the contents of this project (not the parent folder). Keep `.dev.vars`, `.wrangler/`, `node_modules/` and any real credentials out of Git; `.gitignore` already excludes them.
2. In GitHub → **Settings → Secrets and variables → Actions**, add:
   - `CLOUDFLARE_API_TOKEN`
   - `CLOUDFLARE_ACCOUNT_ID`
3. The included `deploy.yml` workflow runs typecheck/tests and deploys on pushes to `main`. It assumes you have created the Cloudflare resources, set the real D1 ID, applied the remote migration, and configured the bootstrap secret first. The GitHub workflow does not create account resources or assign custom domains.
4. You can also connect the repository from Cloudflare Workers & Pages for Git-based deployment. Avoid enabling two automatic deployment systems for the same Worker at once.

## Official Cloudflare references

- [Wrangler configuration (`wrangler.jsonc`)](https://developers.cloudflare.com/workers/wrangler/configuration/)
- [D1 Wrangler commands and migrations](https://developers.cloudflare.com/d1/wrangler-commands/)
- [Create R2 buckets](https://developers.cloudflare.com/r2/buckets/create-buckets/)
- [Workers custom domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)

## Useful commands

```bash
npm run dev       # Local Worker + static assets
npm run db:local  # Apply migrations to Wrangler's local D1
npm run db:remote # Apply migrations to production D1 (confirm before running)
npm run typecheck
npm test
npm run deploy
```

Health endpoints: `/api/healthz` (Worker) and `/api/readyz` (D1 connectivity).

## CSV format

UTF-8 CSV, header required; `student_name` is mandatory. `email`, `issue_date` (YYYY-MM-DD) and `registration_id` are optional. Example:

```csv
student_name,email,issue_date,registration_id
Ayesha Khan,ayesha@example.com,2026-12-16,BB-AYESHA2026
```

Each valid row is issued independently. The response reports issued count and line-specific row errors, so review the result after import. Registration IDs must be unique.

## Security and operations notes

- Keep the R2 bucket private; all file access is through Worker routes that verify certificate status.
- Use HTTPS and a strong unique administrator password. Store the bootstrap secret in Cloudflare Secrets, not `vars`.
- Back up/monitor D1 and R2 using your Cloudflare account’s retention and recovery controls; this repository does not configure automated off-site backups.
- There is no transactional email, password-reset email, invitation system, rate-limit service, payment integration or student enrollment flow in this catalog-only version. Protect admin account access and deliver temporary passwords out-of-band.
- `npm audit --omit=dev` should remain clean for production dependencies. Re-run `npm audit` when updating the development toolchain.

## Project map

- `src/index.ts` — Worker routes, authorization, D1/R2 operations and API.
- `src/security.ts` — password/session security.
- `src/certificates.ts` — upload validation and SVG/PDF rendering.
- `migrations/` — D1 schema.
- `public/index.html` — student-facing site.
- `public/admin.html` — administrator UI and template designer.
- `public/assets/` — bundled artwork, sample CSV and fonts.
- `wrangler.jsonc` — Worker, static asset, D1/R2 and host configuration.
