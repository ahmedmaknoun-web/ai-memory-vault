Honest status: fixed V3 source is unpacked in this repository; `ai-memory-vault-v3.zip` is the same release as a downloadable bundle. MIT 2026.

# AI Memory Vault v3

A **multi-organization company memory system** for teams and AI agents: save
operations, projects and important information with timestamps, retrieve them
by keyword, keep full version history, and let AI agents read/write through a
REST API or MCP. Python standard library only, zero dependencies, SQLite.

## What's new in v3 (review fixes)

1. **Tenant isolation (organizations/workspaces).** Every user belongs to one
   organization and every record belongs to an organization. Search, get,
   update, delete, version history, stats, audit, export and backup are all
   scoped to the caller's organization — a record from another company looks
   exactly like a missing record. Admins manage users only inside their own
   organization. Existing v2 databases migrate automatically: everything
   lands in a `Default` organization. The operator creates further
   organizations with `cli.py orgadd` (no public web sign-up).
2. **Multi-word search.** `supplier delivery` finds records containing both
   words anywhere in title/tags/category/body (tokenized AND, ranked).
   `"supplier delivery"` matches the exact phrase; phrases and terms mix.
3. **Version history.** Every add/edit/restore saves a version. View history
   and restore any previous version in the web UI (`History / edit`), CLI
   (`history`, `restore-version`) and API. Restoring is itself a new
   version, so it can be undone.
4. **Encrypted records stay hidden.** Title, tags, category and body are
   encrypted together; without the record password, search/list/get/history
   show only `🔒 Encrypted record` + id + timestamps — never title, tags,
   body or raw ciphertext. Locked records never match a search query (that
   would leak that the hidden text matched). Unlock per request: web form
   field, CLI `--password`, API `X-Vault-Password` header.
5. **API + MCP for AI agents** (below), with per-user tokens scoped to that
   user's organization and role.

Kept from v2: PBKDF2 password hashing + login lockout, hashed expiring
sessions, CSRF protection, XSS escaping, security headers, org-scoped
backup/restore with SHA-256 integrity manifest, audit trail, record
integrity hashes (`verify`).

## Quick start

```bash
python3 web_ui.py                 # http://127.0.0.1:8765 -> create organization + admin
# or CLI:
python3 cli.py useradd boss --role admin --org "Acme Ltd"
python3 cli.py --user boss demo
python3 cli.py --user boss search "supplier delivery"
python3 cli.py --user boss add "Project Falcon" "Phase 2 Monday" --category project --tags falcon
python3 cli.py --user boss history 1
python3 cli.py --user boss restore-version 1 1
python3 cli.py --user boss useradd sara --role editor      # inside boss's organization
python3 cli.py orgadd "Beta SARL" beta-admin               # second company (operator)
python3 cli.py --user boss token-create agent-1            # API token, shown once
python3 cli.py --user boss backup backup.zip               # own organization only
python3 -m pytest test_vault.py -q                         # 17 tests
```

Environment: `VAULT_DB`, `VAULT_HOST`, `VAULT_PORT`, `VAULT_PASSWORD`
(record encryption), `VAULT_USER_PASSWORD` (CLI login).

## REST API (for AI agents)

Served by `web_ui.py` / `api.py` under `/api/v1`. Auth:
`Authorization: Bearer mv_...` — create tokens in the web UI (**API
tokens**) or with `cli.py token-create`. A token acts as its user: same
organization, same role (give agents viewer/editor tokens). Optional header
`X-Vault-Password: ...` unlocks encrypted records for that request.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/health` | liveness (no auth) |
| GET | `/api/v1/me` | token's user, role, organization |
| GET | `/api/v1/records?q=supplier+delivery&category=&tag=&limit=50` | search |
| GET | `/api/v1/recent?limit=10` | most recent records |
| POST | `/api/v1/records` `{title, content, category, tags, encrypt, password}` | add |
| GET | `/api/v1/records/{id}` | get one |
| PUT/PATCH | `/api/v1/records/{id}` `{title?, content?, category?, tags?, encrypt?}` | edit (new version) |
| DELETE | `/api/v1/records/{id}` | delete |
| GET | `/api/v1/records/{id}/versions` | version history |
| POST | `/api/v1/records/{id}/versions/{n}/restore` | restore a version |

```bash
curl -H "Authorization: Bearer mv_..." \
  "http://127.0.0.1:8765/api/v1/records?q=supplier+delivery"
curl -X POST -H "Authorization: Bearer mv_..." -H "Content-Type: application/json" \
  -d '{"title":"Agent note","content":"saved by agent","tags":"mcp"}' \
  http://127.0.0.1:8765/api/v1/records
```

## MCP server (for AI agents)

`mcp_server.py` speaks MCP over stdio (JSON-RPC 2.0): `initialize`,
`tools/list`, `tools/call` with tools **search_memory**, **add_memory**,
**get_record**, **list_recent**.

```json
{"mcpServers": {"memory-vault": {
  "command": "python3", "args": ["/path/to/mcp_server.py"],
  "env": {"VAULT_DB": "/path/to/vault.db", "VAULT_API_TOKEN": "mv_..."}}}}
```

Auth via `VAULT_API_TOKEN` (recommended) or `VAULT_USER` +
`VAULT_USER_PASSWORD`; optional `VAULT_PASSWORD` unlocks encrypted records.

## Honest scope / limits

- Built for a company (or several companies on one server) on a local
  machine or intranet. For internet exposure put it behind a TLS reverse
  proxy; there is no built-in TLS, rate limiting beyond login lockout, SSO,
  or email password reset.
- Usernames are globally unique across organizations (one login name per
  person). A user belongs to exactly one organization; no cross-org sharing.
- New organizations are created by the server operator via CLI — there is
  deliberately no public self-service sign-up in the web UI.
- Record encryption is a stdlib construction (PBKDF2 + HMAC stream,
  authenticated) — fine for company-internal data, **not** a certified
  cipher for classified/military use. Anyone with the database file and a
  weak record password can brute-force it offline; use strong passwords.
  Existence, id, timestamps and creator of encrypted records remain visible.
- Search is in-memory token matching over the organization's records —
  instant for thousands of records, not a full-text index for millions.
- Backup/restore is per organization; sessions and API tokens are not
  backed up (users re-login, agents get fresh tokens after a restore).
  The restoring admin's own account is kept as-is.
- Demo data is fictional.

## Price suggestion

**$350** base system (organizations, roles, web UI, versions, API/MCP,
backup/restore included). Customization (cloud hosting, Arabic/French UI,
SSO, integrations) quoted separately.

## Repository layout

The v3 source lives directly in this repository (`vault.py`, `cli.py`,
`web_ui.py`, `api.py`, `mcp_server.py`, `test_vault.py`, `SECURITY.md`) so it
can be browsed, reviewed, and contributed to on GitHub. The
`ai-memory-vault-v3.zip` archive is kept as a downloadable bundle of the same
release (it also contains `preview.png`); `ai-memory-vault.zip` is the older
v2 archive.
