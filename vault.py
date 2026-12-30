"""AI Memory Vault v3 - multi-organization company memory.

Zero dependencies (Python standard library only), SQLite storage.

Tenancy: every user belongs to exactly one organization (workspace) and every
record belongs to an organization. All reads/writes (search, get, update,
delete, versions, stats, audit, export, backup) are scoped to the caller's
organization; a record in another organization is indistinguishable from a
missing one. Roles apply *inside* an organization: admin (users, backup,
restore, export), editor (add/edit/delete own records), viewer (read-only).

Legacy local mode: if no user accounts exist yet and no user is supplied, the
CLI works single-user in the default organization. Once accounts exist, an
unauthenticated caller sees nothing; authentication is required.

Encrypted records (v3): title, tags, category and body are encrypted together
as one payload, so the database row itself only holds a masked placeholder.
Search/list/get/version views never return ciphertext, and without the
correct record password they show only the masked title plus id/timestamps.
Locked encrypted records never match a search query or filter (that would
leak that the hidden text matched); they appear, masked, only in an
unfiltered listing. Records encrypted by v2 (plaintext title/tags in the
row) are masked the same way on read.
"""
import sqlite3, hashlib, hmac, json, os, base64, datetime, secrets, zipfile, shutil, re
from pathlib import Path

ROLES = ("admin", "editor", "viewer")
SESSION_HOURS = 12
MAX_FAILED = 5
LOCK_MINUTES = 5
MASKED_TITLE = "🔒 Encrypted record"
DEFAULT_ORG_ID = 1
DEFAULT_ORG_NAME = "Default"

SCHEMA = """
CREATE TABLE IF NOT EXISTS organizations(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, created_at TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS idx_orgs_name ON organizations(name COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS records(
  id INTEGER PRIMARY KEY, title TEXT, category TEXT, tags TEXT, content TEXT,
  encrypted INTEGER, created_at TEXT, updated_at TEXT, hash TEXT,
  created_by TEXT, updated_by TEXT, org_id INTEGER);
CREATE TABLE IF NOT EXISTS record_versions(
  id INTEGER PRIMARY KEY, record_id INTEGER NOT NULL, org_id INTEGER,
  version_no INTEGER NOT NULL, title TEXT, category TEXT, tags TEXT,
  content TEXT, encrypted INTEGER, hash TEXT, saved_by TEXT, saved_at TEXT);
CREATE INDEX IF NOT EXISTS idx_versions_record ON record_versions(record_id, version_no);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, action TEXT, record_id INTEGER, at TEXT,
  detail TEXT, username TEXT, org_id INTEGER);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL,
  pw_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'viewer',
  active INTEGER NOT NULL DEFAULT 1, failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT, created_at TEXT, org_id INTEGER);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
  expires_at TEXT NOT NULL, created_at TEXT);
CREATE TABLE IF NOT EXISTS api_tokens(
  id INTEGER PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, username TEXT NOT NULL,
  org_id INTEGER, name TEXT, created_at TEXT, expires_at TEXT,
  last_used_at TEXT, revoked INTEGER NOT NULL DEFAULT 0);
"""

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def _key(pw, salt):
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, 200_000, 32)

def encrypt(text, pw):
    salt = os.urandom(16); k = _key(pw, salt); data = text.encode(); stream = b''; c = 0
    while len(stream) < len(data):
        stream += hmac.new(k, salt + c.to_bytes(4, 'big'), hashlib.sha256).digest(); c += 1
    ct = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(k, b'tag' + salt + ct, hashlib.sha256).digest()
    return base64.b64encode(salt + tag + ct).decode()

def decrypt(blob, pw):
    raw = base64.b64decode(blob); salt, tag, ct = raw[:16], raw[16:48], raw[48:]; k = _key(pw, salt)
    if not hmac.compare_digest(tag, hmac.new(k, b'tag' + salt + ct, hashlib.sha256).digest()):
        raise ValueError('wrong password or tampered data')
    stream = b''; c = 0
    while len(stream) < len(ct):
        stream += hmac.new(k, salt + c.to_bytes(4, 'big'), hashlib.sha256).digest(); c += 1
    return bytes(a ^ b for a, b in zip(ct, stream)).decode()

def _hash_password(pw):
    salt = os.urandom(16)
    return base64.b64encode(salt).decode(), base64.b64encode(_key(pw, salt)).decode()

def _check_password(pw, salt_b64, hash_b64):
    try:
        salt = base64.b64decode(salt_b64); expected = base64.b64decode(hash_b64)
    except Exception:
        return False
    return hmac.compare_digest(_key(pw, salt), expected)

def _record_hash(title, stored):
    return hashlib.sha256((title + stored).encode()).hexdigest()

def parse_query(q):
    """Split a query into quoted phrases and bare terms (all must match)."""
    q = q or ''
    phrases = [p.lower() for p in re.findall(r'"([^"]+)"', q) if p.strip()]
    rest = re.sub(r'"[^"]*"', ' ', q)
    terms = [t.lower() for t in rest.split() if t.strip()]
    return phrases, terms

class PermissionDenied(Exception):
    pass

class Vault:
    def __init__(self, path='vault.db', password=None, user=None):
        """user: dict from authenticate()/user_for_session()/authenticate_token().
        Re-validated against the DB (role, org, active), so a stale or forged
        dict gains nothing. password: record-encryption unlock password."""
        self.path = str(path)
        self.password = password
        self.user = None
        self._decrypt_cache = {}
        self._connect()
        self._migrate()
        if user and user.get("username"):
            self.user = self._user_dict(user["username"])

    def _connect(self):
        self.db = sqlite3.connect(self.path, timeout=10); self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")

    def _migrate(self):
        self.db.executescript(SCHEMA)
        wanted = {
            "records": {"created_by": "TEXT", "updated_by": "TEXT", "org_id": "INTEGER"},
            "audit": {"username": "TEXT", "org_id": "INTEGER"},
            "users": {"org_id": "INTEGER"},
        }
        for table, cols in wanted.items():
            have = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            for col, typ in cols.items():
                if col not in have:
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
        self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_records_org ON records(org_id)")
        self.db.execute(
            "INSERT OR IGNORE INTO organizations(id,name,created_at) VALUES(?,?,?)",
            (DEFAULT_ORG_ID, DEFAULT_ORG_NAME, now()))
        for table in ("users", "records", "audit"):
            self.db.execute(
                f"UPDATE {table} SET org_id=? WHERE org_id IS NULL", (DEFAULT_ORG_ID,))
        self.db.execute(
            "INSERT INTO record_versions(record_id,org_id,version_no,title,category,"
            "tags,content,encrypted,hash,saved_by,saved_at) "
            "SELECT r.id,r.org_id,1,r.title,r.category,r.tags,r.content,r.encrypted,"
            "r.hash,COALESCE(r.updated_by,r.created_by),COALESCE(r.updated_at,r.created_at) "
            "FROM records r WHERE NOT EXISTS "
            "(SELECT 1 FROM record_versions v WHERE v.record_id=r.id)")
        self.db.commit()

    # ---------- identity / permissions ----------
    def has_users(self):
        return self.db.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0

    def _user_dict(self, username):
        r = self.db.execute(
            "SELECT u.username,u.role,u.active,u.org_id,o.name AS org_name "
            "FROM users u LEFT JOIN organizations o ON o.id=u.org_id "
            "WHERE u.username=?", (username,)).fetchone()
        if not r or not r["active"]:
            return None
        return {"username": r["username"], "role": r["role"],
                "org_id": r["org_id"], "org_name": r["org_name"]}

    @property
    def username(self):
        return self.user["username"] if self.user else "local"

    @property
    def org_id(self):
        """Caller's organization. None = unauthenticated after setup (sees nothing)."""
        if self.user:
            return self.user["org_id"]
        return DEFAULT_ORG_ID if not self.has_users() else None

    @property
    def org_name(self):
        if self.user:
            return self.user.get("org_name")
        if not self.has_users():
            r = self.db.execute("SELECT name FROM organizations WHERE id=?",
                                (DEFAULT_ORG_ID,)).fetchone()
            return r[0] if r else DEFAULT_ORG_NAME
        return None

    @property
    def role(self):
        if self.user:
            return self.user["role"]
        return "admin" if not self.has_users() else "viewer"

    def _require(self, *roles):
        if self.role not in roles or self.org_id is None:
            raise PermissionDenied(f"role '{self.role}' cannot do this (needs {'/'.join(roles)})")

    def _audit(self, a, rid, d='', org_id=None, username=None):
        self.db.execute(
            'INSERT INTO audit(action,record_id,at,detail,username,org_id) VALUES(?,?,?,?,?,?)',
            (a, rid, now(), d, username or self.username,
             self.org_id if org_id is None else org_id))

    # ---------- organizations & accounts ----------
    @staticmethod
    def _validate_new_user(username, password, role):
        if not username or len(username) > 64 or any(c.isspace() for c in username):
            raise ValueError("invalid username")
        if role not in ROLES:
            raise ValueError("invalid role")
        if not password or len(password) < 8:
            raise ValueError("password must be at least 8 characters")

    def create_organization(self, name, admin_username, admin_password):
        """Create a new organization with its first admin. Local/operator
        action (CLI): the web UI creates only the first organization during
        first-run setup and does not expose public sign-up. Usernames are
        globally unique across organizations."""
        name = (name or "").strip()
        if not name or len(name) > 80:
            raise ValueError("invalid organization name")
        admin_username = (admin_username or "").strip().lower()
        self._validate_new_user(admin_username, admin_password, "admin")
        try:
            cur = self.db.execute(
                "INSERT INTO organizations(name,created_at) VALUES(?,?)", (name, now()))
        except sqlite3.IntegrityError:
            raise ValueError("organization already exists")
        org_id = cur.lastrowid
        salt, pw_hash = _hash_password(admin_password)
        try:
            self.db.execute(
                "INSERT INTO users(username,salt,pw_hash,role,created_at,org_id) "
                "VALUES(?,?,?,?,?,?)",
                (admin_username, salt, pw_hash, "admin", now(), org_id))
        except sqlite3.IntegrityError:
            self.db.rollback()
            raise ValueError("username already exists")
        self._audit("org_create", None, name, org_id=org_id, username=admin_username)
        self.db.commit()
        return {"id": org_id, "name": name, "admin": admin_username}

    def list_organizations(self):
        """Operator view (CLI): organization names and counts only."""
        return [dict(r) for r in self.db.execute(
            "SELECT o.id,o.name,o.created_at,"
            "(SELECT COUNT(*) FROM users u WHERE u.org_id=o.id) AS users,"
            "(SELECT COUNT(*) FROM records r WHERE r.org_id=o.id) AS records "
            "FROM organizations o ORDER BY o.id")]

    def create_user(self, username, password, role="viewer", org_name=None):
        """Admin creates a user inside their own organization. First-run (no
        users yet): first admin in the default org, optionally naming it."""
        username = (username or "").strip().lower()
        self._validate_new_user(username, password, role)
        if self.has_users():
            self._require("admin")
            if org_name and org_name.strip().lower() != (self.org_name or "").lower():
                raise PermissionDenied("admins can only add users to their own organization")
            org_id = self.org_id
        else:
            org_id = DEFAULT_ORG_ID
            if org_name and org_name.strip():
                try:
                    self.db.execute("UPDATE organizations SET name=? WHERE id=?",
                                    (org_name.strip()[:80], DEFAULT_ORG_ID))
                except sqlite3.IntegrityError:
                    raise ValueError("organization already exists")
        salt, pw_hash = _hash_password(password)
        try:
            self.db.execute(
                "INSERT INTO users(username,salt,pw_hash,role,created_at,org_id) "
                "VALUES(?,?,?,?,?,?)", (username, salt, pw_hash, role, now(), org_id))
        except sqlite3.IntegrityError:
            raise ValueError("username already exists")
        self._audit("user_create", None, f"{username}:{role}", org_id=org_id)
        self.db.commit()
        return username

    def authenticate(self, username, password):
        username = (username or "").strip().lower()
        r = self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not r or not r["active"]:
            _key(password or "", os.urandom(16))  # blunt timing oracle
            return None
        if r["locked_until"] and r["locked_until"] > now():
            return None
        if not _check_password(password or "", r["salt"], r["pw_hash"]):
            fails = r["failed_attempts"] + 1
            locked = None
            if fails >= MAX_FAILED:
                locked = (datetime.datetime.now(datetime.timezone.utc)
                          + datetime.timedelta(minutes=LOCK_MINUTES)).isoformat()
                fails = 0
            self.db.execute("UPDATE users SET failed_attempts=?,locked_until=? WHERE username=?",
                            (fails, locked, username)); self.db.commit()
            return None
        self.db.execute("UPDATE users SET failed_attempts=0,locked_until=NULL WHERE username=?",
                        (username,)); self.db.commit()
        return self._user_dict(username)

    def list_users(self):
        self._require("admin")
        return [dict(r) for r in self.db.execute(
            "SELECT username,role,active,created_at,org_id FROM users "
            "WHERE org_id=? ORDER BY username", (self.org_id,))]

    def _org_user(self, username):
        return self.db.execute(
            "SELECT * FROM users WHERE username=? AND org_id=?",
            (username, self.org_id)).fetchone()

    def set_user(self, username, role=None, active=None):
        self._require("admin")
        username = username.strip().lower()
        if not self._org_user(username):
            raise ValueError("user not found")
        if username == self.username and (active == 0 or (role and role != "admin")):
            raise ValueError("you cannot demote/deactivate yourself")
        if role is not None:
            if role not in ROLES:
                raise ValueError("invalid role")
            self.db.execute("UPDATE users SET role=? WHERE username=?", (role, username))
        if active is not None:
            self.db.execute("UPDATE users SET active=? WHERE username=?",
                            (1 if active else 0, username))
            if not active:
                self.db.execute("DELETE FROM sessions WHERE username=?", (username,))
                self.db.execute("UPDATE api_tokens SET revoked=1 WHERE username=?", (username,))
        self._audit("user_update", None, username); self.db.commit()

    def change_password(self, username, new_password):
        username = username.strip().lower()
        if self.username != username:
            self._require("admin")
            if not self._org_user(username):
                raise ValueError("user not found")
        if not new_password or len(new_password) < 8:
            raise ValueError("password must be at least 8 characters")
        salt, pw_hash = _hash_password(new_password)
        self.db.execute(
            "UPDATE users SET salt=?,pw_hash=?,failed_attempts=0,locked_until=NULL "
            "WHERE username=?", (salt, pw_hash, username))
        self.db.execute("DELETE FROM sessions WHERE username=?", (username,))
        self.db.execute("UPDATE api_tokens SET revoked=1 WHERE username=?", (username,))
        self._audit("password_change", None, username); self.db.commit()

    # ---------- sessions (web UI) ----------
    def create_session(self, username):
        token = secrets.token_urlsafe(32)
        expires = (datetime.datetime.now(datetime.timezone.utc)
                   + datetime.timedelta(hours=SESSION_HOURS)).isoformat()
        self.db.execute(
            "INSERT INTO sessions(token_hash,username,expires_at,created_at) VALUES(?,?,?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), username, expires, now()))
        self.db.commit()
        return token

    def user_for_session(self, token):
        if not token:
            return None
        r = self.db.execute(
            "SELECT s.expires_at,s.username FROM sessions s WHERE s.token_hash=?",
            (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        if not r or r["expires_at"] <= now():
            return None
        return self._user_dict(r["username"])

    def destroy_session(self, token):
        if token:
            self.db.execute("DELETE FROM sessions WHERE token_hash=?",
                            (hashlib.sha256(token.encode()).hexdigest(),)); self.db.commit()

    # ---------- API tokens (REST / MCP agents) ----------
    def create_api_token(self, name="agent", expires_days=90):
        """Token bound to the current user (same role + organization).
        Plaintext returned once; only its SHA-256 is stored."""
        if not self.user:
            raise PermissionDenied("login required to create an API token")
        if expires_days is not None and int(expires_days) <= 0:
            raise ValueError("expires_days must be positive")
        token = "mv_" + secrets.token_urlsafe(32)
        expires = None
        if expires_days:
            expires = (datetime.datetime.now(datetime.timezone.utc)
                       + datetime.timedelta(days=int(expires_days))).isoformat()
        cur = self.db.execute(
            "INSERT INTO api_tokens(token_hash,username,org_id,name,created_at,expires_at) "
            "VALUES(?,?,?,?,?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), self.username, self.org_id,
             (name or "agent")[:80], now(), expires))
        self._audit("api_token_create", None, name); self.db.commit()
        return {"id": cur.lastrowid, "token": token, "name": name,
                "username": self.username, "org_id": self.org_id,
                "role": self.role, "expires_at": expires}

    def list_api_tokens(self):
        if not self.user:
            raise PermissionDenied("login required")
        if self.role == "admin":
            rows = self.db.execute(
                "SELECT id,username,name,created_at,expires_at,last_used_at,revoked "
                "FROM api_tokens WHERE org_id=? ORDER BY id DESC", (self.org_id,))
        else:
            rows = self.db.execute(
                "SELECT id,username,name,created_at,expires_at,last_used_at,revoked "
                "FROM api_tokens WHERE username=? ORDER BY id DESC", (self.username,))
        return [dict(r) for r in rows]

    def revoke_api_token(self, token_id):
        if not self.user:
            raise PermissionDenied("login required")
        r = self.db.execute("SELECT username,org_id FROM api_tokens WHERE id=?",
                            (int(token_id),)).fetchone()
        if not r or r["org_id"] != self.org_id or \
                (r["username"] != self.username and self.role != "admin"):
            raise ValueError("token not found")
        self.db.execute("UPDATE api_tokens SET revoked=1 WHERE id=?", (int(token_id),))
        self._audit("api_token_revoke", None, str(token_id)); self.db.commit()

    def authenticate_token(self, token):
        if not token:
            return None
        r = self.db.execute(
            "SELECT * FROM api_tokens WHERE token_hash=?",
            (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        if not r or r["revoked"] or (r["expires_at"] and r["expires_at"] <= now()):
            return None
        user = self._user_dict(r["username"])
        if not user or user["org_id"] != r["org_id"]:
            return None
        self.db.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (now(), r["id"]))
        self.db.commit()
        return user

    # ---------- records ----------
    def _encrypt_payload(self, title, category, tags, content):
        payload = json.dumps({"v": 3, "title": title, "category": category,
                              "tags": tags, "content": content}, ensure_ascii=False)
        return encrypt(payload, self.password)

    def _unlock(self, raw):
        """Decrypt an encrypted row. Returns dict(title,category,tags,content)
        or None if locked. Handles v3 payloads and v2 legacy rows."""
        if not self.password:
            return None
        cache_key = (hashlib.sha256(str(raw["content"]).encode()).hexdigest(),
                     hashlib.sha256(self.password.encode()).hexdigest())
        if cache_key not in self._decrypt_cache:
            try:
                self._decrypt_cache[cache_key] = decrypt(raw["content"], self.password)
            except Exception:
                self._decrypt_cache[cache_key] = None
        plain = self._decrypt_cache[cache_key]
        if plain is None:
            return None
        try:
            data = json.loads(plain)
        except Exception:
            data = None
        if isinstance(data, dict) and data.get("v") == 3 and "content" in data:
            return {"title": data.get("title", ""), "category": data.get("category", "general"),
                    "tags": data.get("tags", ""), "content": data.get("content", "")}
        return {"title": raw["title"], "category": raw["category"],
                "tags": raw["tags"], "content": plain}  # v2 legacy

    def _public(self, raw):
        """Caller-safe view: never ciphertext; encrypted records fully masked
        unless unlocked with the correct record password."""
        d = {k: raw[k] for k in raw.keys() if k != "hash"}
        if d.get("encrypted"):
            unlocked = self._unlock(raw)
            if unlocked:
                d.update(unlocked); d["locked"] = False
            else:
                d.update({"title": MASKED_TITLE, "category": "encrypted",
                          "tags": "", "content": "[encrypted]", "locked": True})
        else:
            d["locked"] = False
        return d

    def _snapshot(self, rid):
        r = self.db.execute('SELECT * FROM records WHERE id=?', (rid,)).fetchone()
        nxt = self.db.execute(
            'SELECT COALESCE(MAX(version_no),0)+1 FROM record_versions WHERE record_id=?',
            (rid,)).fetchone()[0]
        self.db.execute(
            'INSERT INTO record_versions(record_id,org_id,version_no,title,category,tags,'
            'content,encrypted,hash,saved_by,saved_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
            (rid, r["org_id"], nxt, r["title"], r["category"], r["tags"], r["content"],
             r["encrypted"], r["hash"], self.username, now()))
        return nxt

    def add(self, title, content, category='general', tags='', encrypt_record=False):
        self._require("admin", "editor")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("title required")
        if not isinstance(content, str):
            raise ValueError("content must be text")
        if (category is not None and not isinstance(category, str)) or \
                (tags is not None and not isinstance(tags, str)):
            raise ValueError("category and tags must be text")
        title = title.strip()
        category = category or 'general'
        tags = tags or ''
        enc = 1 if encrypt_record else 0
        if enc and not self.password:
            raise ValueError('password required to encrypt')
        if enc:
            stored = self._encrypt_payload(title, category, tags, content)
            row_title, row_category, row_tags = MASKED_TITLE, 'encrypted', ''
        else:
            stored, row_title, row_category, row_tags = content, title, category, tags
        h = _record_hash(row_title, stored); t = now()
        cur = self.db.execute(
            'INSERT INTO records(title,category,tags,content,encrypted,created_at,'
            'updated_at,hash,created_by,updated_by,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
            (row_title, row_category, row_tags, stored, enc, t, t, h,
             self.username, self.username, self.org_id))
        self._snapshot(cur.lastrowid)
        self._audit('add', cur.lastrowid, MASKED_TITLE if enc else title)
        self.db.commit(); return cur.lastrowid

    def _raw_record(self, rid):
        if self.org_id is None:
            return None
        return self.db.execute(
            'SELECT * FROM records WHERE id=? AND org_id=?',
            (rid, self.org_id)).fetchone()

    def get(self, rid):
        r = self._raw_record(rid)
        if not r:
            return None
        self._audit('view', rid); self.db.commit()
        return self._public(r)

    def _own_or_admin(self, rid):
        r = self._raw_record(rid)
        if not r:
            raise ValueError("record not found")
        if self.role != "admin" and r["created_by"] != self.username:
            raise PermissionDenied("editors can only change their own records")
        return r

    def update(self, rid, title=None, content=None, category=None, tags=None,
               encrypt_record=None):
        self._require("admin", "editor")
        r = self._own_or_admin(rid)
        was_encrypted = bool(r["encrypted"])
        want_encrypted = was_encrypted if encrypt_record is None else bool(encrypt_record)
        if was_encrypted:
            current = self._unlock(r)
            if current is None:
                raise ValueError('correct record password required to update encrypted record')
        else:
            current = {"title": r["title"], "category": r["category"],
                       "tags": r["tags"], "content": r["content"]}
        for value in (title, content, category, tags):
            if value is not None and not isinstance(value, str):
                raise ValueError("record fields must be text")
        new_title = title.strip() if title is not None else current["title"]
        if not new_title:
            raise ValueError("title required")
        new_category = category if category is not None else current["category"]
        new_tags = tags if tags is not None else current["tags"]
        new_content = content if content is not None else current["content"]
        if want_encrypted:
            if not self.password:
                raise ValueError('password required to encrypt')
            stored = self._encrypt_payload(new_title, new_category, new_tags, new_content)
            row_title, row_category, row_tags = MASKED_TITLE, 'encrypted', ''
        else:
            stored, row_title = new_content, new_title
            row_category, row_tags = new_category, new_tags
        self.db.execute(
            'UPDATE records SET title=?,category=?,tags=?,content=?,encrypted=?,'
            'updated_at=?,hash=?,updated_by=? WHERE id=? AND org_id=?',
            (row_title, row_category, row_tags, stored, 1 if want_encrypted else 0,
             now(), _record_hash(row_title, stored), self.username, rid, self.org_id))
        self._snapshot(rid)
        self._audit('update', rid, MASKED_TITLE if want_encrypted else new_title)
        self.db.commit()

    def delete(self, rid):
        self._require("admin", "editor"); self._own_or_admin(rid)
        self.db.execute('DELETE FROM record_versions WHERE record_id=?', (rid,))
        self.db.execute('DELETE FROM records WHERE id=? AND org_id=?', (rid, self.org_id))
        self._audit('delete', rid); self.db.commit()

    # ---------- version history ----------
    def list_versions(self, rid):
        if not self._raw_record(rid):
            raise ValueError("record not found")
        rows = self.db.execute(
            'SELECT * FROM record_versions WHERE record_id=? AND org_id=? '
            'ORDER BY version_no DESC', (rid, self.org_id)).fetchall()
        return [self._public(r) for r in rows]

    def get_version(self, rid, version_no):
        if not self._raw_record(rid):
            return None
        r = self.db.execute(
            'SELECT * FROM record_versions WHERE record_id=? AND version_no=? AND org_id=?',
            (rid, int(version_no), self.org_id)).fetchone()
        return self._public(r) if r else None

    def restore_version(self, rid, version_no):
        """Make an old version current again; the restore is itself saved as
        a new version, so it can be undone."""
        self._require("admin", "editor"); self._own_or_admin(rid)
        v = self.db.execute(
            'SELECT * FROM record_versions WHERE record_id=? AND version_no=? AND org_id=?',
            (rid, int(version_no), self.org_id)).fetchone()
        if not v:
            raise ValueError("version not found")
        if v["encrypted"] and self._unlock(v) is None:
            raise ValueError('correct record password required to restore encrypted version')
        self.db.execute(
            'UPDATE records SET title=?,category=?,tags=?,content=?,encrypted=?,'
            'updated_at=?,hash=?,updated_by=? WHERE id=? AND org_id=?',
            (v["title"], v["category"], v["tags"], v["content"], v["encrypted"],
             now(), _record_hash(v["title"], v["content"]), self.username,
             rid, self.org_id))
        new_no = self._snapshot(rid)
        self._audit('restore_version', rid, f"v{version_no} -> v{new_no}")
        self.db.commit()
        return new_no

    # ---------- search ----------
    def search(self, q='', category=None, tag=None, limit=None):
        """Tokenized AND search: every term and every "quoted phrase" must
        match somewhere in title/tags/category/content. Ranked by weighted
        occurrences (title > tags > content)."""
        if self.org_id is None:
            return []
        phrases, terms = parse_query(q)
        rows = self.db.execute(
            'SELECT * FROM records WHERE org_id=? ORDER BY created_at DESC, id DESC',
            (self.org_id,)).fetchall()
        out = []
        for r in rows:
            d = self._public(r)
            if d["locked"]:
                if phrases or terms or category or tag:
                    continue  # never let a query match hidden text
                d['score'] = 0; out.append(d); continue
            hay = (d['title'] + ' ' + (d['category'] or '') + ' ' +
                   (d['tags'] or '') + ' ' + d['content']).lower()
            if any(t not in hay for t in terms) or any(p not in hay for p in phrases):
                continue
            if category and d['category'] != category:
                continue
            if tag and tag.lower() not in [x.strip().lower()
                                           for x in (d['tags'] or '').split(',')]:
                continue
            score = 0
            for t in terms:
                score += (5 * d['title'].lower().count(t)
                          + 2 * (d['tags'] or '').lower().count(t)
                          + d['content'].lower().count(t))
            for p in phrases:
                score += 10 + 5 * d['title'].lower().count(p) + d['content'].lower().count(p)
            d['score'] = score
            out.append(d)
        out = sorted(out, key=lambda x: -x['score'])  # stable: recency within score
        return out[:max(0, int(limit))] if limit is not None else out

    def list(self, limit=None):
        return self.search('', limit=limit)

    def list_recent(self, limit=10):
        return self.search('', limit=limit)

    def verify(self):
        if self.org_id is None:
            return []
        return [r['id'] for r in self.db.execute(
                    'SELECT * FROM records WHERE org_id=?', (self.org_id,))
                if _record_hash(r['title'], r['content']) != r['hash']]

    def audit_log(self, limit=200):
        if self.org_id is None:
            return []
        return [dict(r) for r in self.db.execute(
            'SELECT * FROM audit WHERE org_id=? ORDER BY id DESC LIMIT ?',
            (self.org_id, int(limit)))]

    def export_json(self, path):
        """Admin export of this organization's records in stored form.
        Encrypted records stay ciphertext (protect the file like the DB)."""
        self._require("admin")
        data = [dict(r) for r in self.db.execute(
            'SELECT * FROM records WHERE org_id=?', (self.org_id,))]
        Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False))
        self._audit('export', None, str(path)); self.db.commit(); return len(data)

    def import_json(self, path):
        self._require("admin", "editor")
        data = json.loads(Path(path).read_text()); n = 0
        if not isinstance(data, list):
            raise ValueError("import file must contain a list of records")
        for d in data:
            if not isinstance(d, dict) or not isinstance(d.get('title'), str) \
                    or not isinstance(d.get('content'), str):
                raise ValueError("each imported record needs text title and content")
            cur = self.db.execute(
                'INSERT INTO records(title,category,tags,content,encrypted,created_at,'
                'updated_at,hash,created_by,updated_by,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                (d['title'], d.get('category', 'general'), d.get('tags', ''), d['content'],
                 d.get('encrypted', 0), d.get('created_at', now()), now(),
                 _record_hash(d['title'], d['content']),
                 self.username, self.username, self.org_id))
            self._snapshot(cur.lastrowid)
            self._audit('import', cur.lastrowid,
                        MASKED_TITLE if d.get('encrypted') else d['title']); n += 1
        self.db.commit(); return n

    # ---------- backup / restore (organization-scoped) ----------
    def backup(self, path):
        """Zip with this organization's data only (org, users, records,
        versions, audit) + integrity manifest. Sessions/API tokens excluded."""
        self._require("admin")
        path = Path(path)
        fd, tmp_name = __import__('tempfile').mkstemp(
            suffix=".tmp.db", dir=str(path.parent or '.'))
        os.close(fd); tmp_db = Path(tmp_name)
        dest = sqlite3.connect(str(tmp_db)); dest.row_factory = sqlite3.Row
        try:
            dest.executescript(SCHEMA)
            for table, where in (("organizations", "id=?"), ("users", "org_id=?"),
                                 ("records", "org_id=?"), ("record_versions", "org_id=?"),
                                 ("audit", "org_id=?")):
                rows = self.db.execute(
                    f"SELECT * FROM {table} WHERE {where}", (self.org_id,)).fetchall()
                if not rows:
                    continue
                cols = rows[0].keys()
                dest.executemany(
                    f"INSERT INTO {table}({','.join(cols)}) "
                    f"VALUES({','.join('?' * len(cols))})",
                    [[r[c] for c in cols] for r in rows])
            dest.commit()
        finally:
            dest.close()
        raw = tmp_db.read_bytes()
        manifest = {"app": "ai-memory-vault", "version": 3, "created_at": now(),
                    "created_by": self.username,
                    "org_id": self.org_id, "org_name": self.org_name,
                    "records": self.db.execute(
                        'SELECT COUNT(*) FROM records WHERE org_id=?',
                        (self.org_id,)).fetchone()[0],
                    "users": self.db.execute(
                        'SELECT COUNT(*) FROM users WHERE org_id=?',
                        (self.org_id,)).fetchone()[0],
                    "db_sha256": hashlib.sha256(raw).hexdigest()}
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("vault.db", raw)
            z.writestr("manifest.json", json.dumps(manifest, indent=2))
        tmp_db.unlink(missing_ok=True)
        self._audit('backup', None, str(path)); self.db.commit()
        return manifest

    def restore(self, path):
        """Replace this organization's data with a verified backup. Other
        organizations untouched; the restoring admin's own account is kept;
        org sessions/tokens invalidated; pre-restore DB copy kept on server.
        v2 whole-database backups restore into the caller's organization."""
        self._require("admin")
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if names != {"vault.db", "manifest.json"}:
                raise ValueError("invalid backup archive")
            if sum(i.file_size for i in z.infolist()) > 500_000_000:
                raise ValueError("backup too large")
            manifest = json.loads(z.read("manifest.json"))
            raw = z.read("vault.db")
        if manifest.get("app") != "ai-memory-vault":
            raise ValueError("not an AI Memory Vault backup")
        if hashlib.sha256(raw).hexdigest() != manifest.get("db_sha256"):
            raise ValueError("backup integrity check failed (hash mismatch)")
        tmp = Path(self.path + ".restore.tmp")
        tmp.write_bytes(raw)
        try:
            src = sqlite3.connect(str(tmp)); src.row_factory = sqlite3.Row
            tables = {r[0] for r in src.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"records", "users", "audit"} <= tables:
                raise ValueError("backup database schema invalid")
            src_users = [dict(r) for r in src.execute("SELECT * FROM users")]
            src_records = [dict(r) for r in src.execute("SELECT * FROM records")]
            src_audit = [dict(r) for r in src.execute("SELECT * FROM audit")]
            src_versions = ([dict(r) for r in src.execute("SELECT * FROM record_versions")]
                            if "record_versions" in tables else [])
            src.close()
        finally:
            tmp.unlink(missing_ok=True)
        for u in src_users:  # usernames are global; never steal another org's
            clash = self.db.execute(
                "SELECT org_id FROM users WHERE username=?", (u["username"],)).fetchone()
            if clash and clash[0] != self.org_id:
                raise ValueError(
                    f"backup user '{u['username']}' belongs to another organization")
        pre = Path(self.path + ".pre-restore")
        if Path(self.path).exists():
            shutil.copyfile(self.path, pre)
        org = self.org_id
        try:
            self.db.execute("BEGIN")
            self.db.execute("DELETE FROM record_versions WHERE org_id=?", (org,))
            self.db.execute("DELETE FROM records WHERE org_id=?", (org,))
            self.db.execute("DELETE FROM audit WHERE org_id=?", (org,))
            org_users = [r[0] for r in self.db.execute(
                "SELECT username FROM users WHERE org_id=?", (org,))]
            for name in org_users:
                self.db.execute("DELETE FROM sessions WHERE username=?", (name,))
                self.db.execute("DELETE FROM api_tokens WHERE username=?", (name,))
            self.db.execute("DELETE FROM users WHERE org_id=? AND username!=?",
                            (org, self.username))
            for u in src_users:
                if u["username"] == self.username:
                    continue  # keep restoring admin's account as-is
                self.db.execute(
                    "INSERT INTO users(username,salt,pw_hash,role,active,"
                    "failed_attempts,locked_until,created_at,org_id) "
                    "VALUES(?,?,?,?,?,0,NULL,?,?)",
                    (u["username"], u["salt"], u["pw_hash"], u["role"],
                     u.get("active", 1), u.get("created_at"), org))
            id_map = {}
            for r in src_records:
                cur = self.db.execute(
                    "INSERT INTO records(title,category,tags,content,encrypted,"
                    "created_at,updated_at,hash,created_by,updated_by,org_id) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (r["title"], r.get("category"), r.get("tags"), r["content"],
                     r.get("encrypted", 0), r.get("created_at"), r.get("updated_at"),
                     r.get("hash") or _record_hash(r["title"], r["content"]),
                     r.get("created_by"), r.get("updated_by"), org))
                id_map[r["id"]] = cur.lastrowid
            versioned = set()
            for v in src_versions:
                if v["record_id"] not in id_map:
                    continue
                versioned.add(v["record_id"])
                self.db.execute(
                    "INSERT INTO record_versions(record_id,org_id,version_no,title,"
                    "category,tags,content,encrypted,hash,saved_by,saved_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (id_map[v["record_id"]], org, v["version_no"], v["title"],
                     v.get("category"), v.get("tags"), v["content"],
                     v.get("encrypted", 0), v.get("hash"),
                     v.get("saved_by"), v.get("saved_at")))
            for old_id, new_id in id_map.items():
                if old_id not in versioned:
                    self._snapshot(new_id)
            for a in src_audit:
                self.db.execute(
                    "INSERT INTO audit(action,record_id,at,detail,username,org_id) "
                    "VALUES(?,?,?,?,?,?)",
                    (a["action"], id_map.get(a.get("record_id")), a.get("at"),
                     a.get("detail"), a.get("username"), org))
            self._audit('restore', None, str(path))
            self.db.commit()
        except Exception:
            self.db.rollback(); raise
        return manifest

    def stats(self):
        if self.org_id is None:
            return {'records': 0, 'categories': [], 'users': 0,
                    'audit_events': 0, 'org_id': None, 'org_name': None}
        return {'records': self.db.execute(
                    'SELECT COUNT(*) FROM records WHERE org_id=?',
                    (self.org_id,)).fetchone()[0],
                'categories': [r[0] for r in self.db.execute(
                    'SELECT DISTINCT category FROM records WHERE org_id=?',
                    (self.org_id,))],
                'users': self.db.execute(
                    'SELECT COUNT(*) FROM users WHERE org_id=?',
                    (self.org_id,)).fetchone()[0],
                'audit_events': self.db.execute(
                    'SELECT COUNT(*) FROM audit WHERE org_id=?',
                    (self.org_id,)).fetchone()[0],
                'org_id': self.org_id, 'org_name': self.org_name}
