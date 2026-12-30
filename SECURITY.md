# Security notes (v3, reviewed 2026-12-30)

## Tenant isolation
- Every user and record carries `org_id`. All record, version, user, audit,
  stats, export and backup queries filter by the caller's organization;
  cross-organization ids return "not found" (no existence leak).
- The user dict handed to `Vault(...)` is re-validated against the database
  (role, organization, active flag), so a forged/stale dict gains nothing.
- Admins manage users/tokens only inside their own organization; creating a
  user in another organization is refused. Backup contains only the
  caller's organization; restore replaces only that organization, refuses
  backups whose usernames belong to another organization, keeps the
  restoring admin's account, and invalidates the organization's sessions
  and API tokens. Pre-restore copy of the DB file stays on the server.
- Unauthenticated callers see nothing once accounts exist. Legacy
  single-user CLI mode works only before the first account is created.
- New organizations: operator-only via CLI (`orgadd`); the web UI creates
  only the first organization at first-run setup. Usernames are globally
  unique. A user belongs to exactly one organization.

## Auth & data
- PBKDF2-HMAC-SHA256 (200k rounds) password hashing, per-user salt,
  constant-time comparison, 5-attempt lockout, hashed expiring web sessions,
  role checks on every mutation (viewer read-only, editor own records,
  admin for users/backup/restore/export), self-demotion guard, sessions and
  API tokens revoked on password change / deactivation / restore.
- API tokens: `mv_` + 32 random bytes, only the SHA-256 is stored, shown
  once, optional expiry, revocable; a token inherits its user's role and
  organization exactly (viewer token = read-only, org-scoped).

## Encrypted records
- v3 encrypts title+tags+category+body as one authenticated payload
  (PBKDF2 + HMAC stream + HMAC tag); the DB row holds only a masked
  placeholder. Search/list/get/version/API/MCP responses never contain
  ciphertext, and locked records show only "🔒 Encrypted record", id and
  timestamps. Locked records never match queries/filters. v2-encrypted rows
  (plaintext title/tags in the row) are masked the same way on read.
- Record passwords are supplied per request (web form POST, CLI flag/env,
  `X-Vault-Password` header, MCP env) and are never stored or put in URLs.
- Limits: existence/id/timestamps/creator of encrypted records are visible;
  the cipher is a stdlib construction, not certified for classified data;
  a stolen DB allows offline brute-force of weak record passwords. Admin
  JSON export contains encrypted records as ciphertext — protect the file.

## Web & files
- All output HTML-escaped (XSS), CSRF token on every cookie-authenticated
  POST, HttpOnly SameSite session cookie, security headers, parameterized
  SQL only, restore accepts exactly {vault.db, manifest.json} (no path
  traversal), SHA-256 manifest verification, 500 MB cap, schema validation,
  upload size limit, binds 127.0.0.1 by default. REST API uses Bearer
  tokens (no cookies), so CSRF does not apply.
- Record fields are type-validated (text title/content/category/tags,
  non-empty title), search limits are clamped, API tokens require a
  positive expiry, and non-object JSON API bodies are rejected with 400.
- Serve behind TLS before any network exposure; protect the .db and backup
  files with OS permissions. No built-in rate limiting beyond login
  lockout, no SSO, no email password reset.
