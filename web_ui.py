"""AI Memory Vault web UI + REST API (zero dependencies).

  python3 web_ui.py            # http://127.0.0.1:8765

First visit: create the organization + admin account. Then login required.
Everything is scoped to the logged-in user's organization. Encrypted records
show masked until unlocked per-request with their record password (typed
into the search/record form; never stored server-side, never in a URL).

REST API for AI agents (Bearer token, see README): /api/v1/...
Environment: VAULT_DB, VAULT_HOST, VAULT_PORT. Put behind a TLS reverse
proxy before any network exposure.
"""
import html, json, os, re, secrets, tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
from vault import Vault, PermissionDenied

DB = os.environ.get('VAULT_DB', 'vault.db')

CSS = """
*{box-sizing:border-box}body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
header{background:#1e293b;padding:14px 22px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
h1{font-size:20px;margin:0}h1 span{color:#38bdf8}main{max-width:960px;margin:24px auto;padding:0 16px}
.card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:16px;margin:14px 0}
.meta{color:#94a3b8;font-size:13px}.badge{background:#0ea5e9;color:#fff;border-radius:20px;padding:2px 10px;font-size:12px}
.badge.org{background:#7c3aed}.tag{background:#334155;border-radius:20px;padding:2px 9px;font-size:12px;margin-right:4px}
input,select,textarea{background:#0f172a;color:#e2e8f0;border:1px solid #475569;border-radius:8px;padding:10px;width:100%;margin:5px 0}
input[type=checkbox]{width:auto}button{background:#0ea5e9;color:#fff;border:0;border-radius:8px;padding:10px 18px;cursor:pointer;font-weight:600}
button.danger{background:#dc2626}button.ghost{background:#334155}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1}.err{color:#f87171}.ok{color:#4ade80}
a{color:#38bdf8}table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #334155;text-align:left}
.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{flex:1;min-width:140px;text-align:center}
.stat b{font-size:26px;display:block;color:#38bdf8}code{word-break:break-all}
"""

def esc(x):
    return html.escape(str(x if x is not None else ''), quote=True)

def page(title, body, user=None):
    who = ''
    if user:
        who = (f"<div>{esc(user['username'])} "
               f"<span class=badge>{esc(user['role'])}</span> "
               f"<span class='badge org'>{esc(user.get('org_name'))}</span> "
               f"<a href=/users>Users</a> · <a href=/tokens>API tokens</a> · "
               f"<a href=/backup-page>Backup</a> · <a href=/logout>Logout</a></div>")
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{esc(title)} - AI Memory Vault</title><style>{CSS}</style></head>"
            f"<body><header><h1>AI <span>Memory Vault</span></h1>{who}</header>"
            f"<main>{body}</main></body></html>").encode()

class H(BaseHTTPRequestHandler):
    db_path = DB

    def send_html(self, body, status=200, extra=None):
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        for k, val in (extra or []):
            self.send_header(k, val)
        self.end_headers(); self.wfile.write(body)

    def send_json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers(); self.wfile.write(body)

    def redirect(self, to, extra=None):
        self.send_html(b'', 303, [('Location', to)] + (extra or []))

    def cookie(self, name):
        c = SimpleCookie(self.headers.get('Cookie', ''))
        return c[name].value if name in c else None

    def vault(self, password=None):
        v = Vault(self.db_path, password)
        token = self.cookie('session')
        user = v.user_for_session(token)
        if user:
            v.user = user
        return v, user, token

    def csrf_ok(self, token):
        return secrets.compare_digest(
            self.form.get('csrf', [''])[0],
            __import__('hashlib').sha256(('csrf' + (token or '')).encode()).hexdigest()[:32])

    def csrf_field(self, token):
        import hashlib
        val = hashlib.sha256(('csrf' + (token or '')).encode()).hexdigest()[:32]
        return f"<input type=hidden name=csrf value={val}>"

    def read_form(self):
        length = max(0, int(self.headers.get('Content-Length') or 0))
        if length > 20_000_000:
            raise ValueError('request too large')
        raw = self.rfile.read(length) if length else b''
        ctype = self.headers.get('Content-Type', '')
        self.upload = None
        if ctype.startswith('multipart/form-data'):
            boundary = ctype.split('boundary=')[-1].strip().encode()
            self.form = {}
            for part in raw.split(b'--' + boundary):
                if b'\r\n\r\n' not in part:
                    continue
                head, data = part.split(b'\r\n\r\n', 1)
                if data.endswith(b'\r\n'):
                    data = data[:-2]
                name = ''
                for token in head.decode('utf-8', 'ignore').split(';'):
                    token = token.strip()
                    if token.startswith('name='):
                        name = token[5:].strip('"')
                if 'filename=' in head.decode('utf-8', 'ignore'):
                    if data:
                        self.upload = data
                elif name:
                    self.form[name] = [data.decode('utf-8', 'ignore')]
        else:
            self.form = parse_qs(raw.decode('utf-8', 'ignore'))
        return self.form

    def f(self, name, default=''):
        return self.form.get(name, [default])[0]

    # ----- REST API (Bearer token; no cookies, so no CSRF) -----
    def handle_api(self, method):
        parsed = urlparse(self.path); path = parsed.path
        qs = parse_qs(parsed.query)
        if path == '/api/v1/health' and method == 'GET':
            return self.send_json({"ok": True, "app": "ai-memory-vault", "version": 3})
        auth = self.headers.get('Authorization', '')
        token = auth[7:].strip() if auth.lower().startswith('bearer ') else None
        probe = Vault(self.db_path)
        user = probe.authenticate_token(token) if token else None
        if not user:
            return self.send_json({"error": "invalid or missing API token"}, 401)
        v = Vault(self.db_path, self.headers.get('X-Vault-Password') or None, user=user)
        body = {}
        if method in ('POST', 'PUT', 'PATCH'):
            length = max(0, int(self.headers.get('Content-Length') or 0))
            if length > 5_000_000:
                return self.send_json({"error": "request too large"}, 413)
            raw = self.rfile.read(length) if length else b''
            if raw:
                try:
                    body = json.loads(raw)
                except Exception:
                    return self.send_json({"error": "invalid JSON body"}, 400)
            if not isinstance(body, dict):
                return self.send_json({"error": "JSON body must be an object"}, 400)
            if body.get('password') and not v.password:
                v.password = body['password']
        m = re.fullmatch(r'/api/v1/records/(\d+)(?:/versions(?:/(\d+)/restore)?)?', path)
        try:
            if path == '/api/v1/me' and method == 'GET':
                return self.send_json({"username": user['username'], "role": user['role'],
                                       "org_id": user['org_id'], "org_name": user['org_name']})
            if path == '/api/v1/records' and method == 'GET':
                rows = v.search(qs.get('q', [''])[0],
                                category=qs.get('category', [None])[0],
                                tag=qs.get('tag', [None])[0],
                                limit=int(qs.get('limit', ['50'])[0]))
                return self.send_json({"records": rows, "count": len(rows)})
            if path == '/api/v1/recent' and method == 'GET':
                rows = v.list_recent(int(qs.get('limit', ['10'])[0]))
                return self.send_json({"records": rows, "count": len(rows)})
            if path == '/api/v1/records' and method == 'POST':
                rid = v.add(body.get('title', ''), body.get('content', ''),
                            body.get('category', 'general') or 'general',
                            body.get('tags', ''), bool(body.get('encrypt')))
                return self.send_json({"id": rid, "record": v.get(rid)}, 201)
            if m:
                rid = int(m.group(1))
                if m.group(2) and method == 'POST':
                    new_no = v.restore_version(rid, int(m.group(2)))
                    return self.send_json({"id": rid, "restored_to_version": new_no,
                                           "record": v.get(rid)})
                if '/versions' in path and method == 'GET':
                    return self.send_json({"versions": v.list_versions(rid)})
                if method == 'GET':
                    rec = v.get(rid)
                    if rec is None:
                        return self.send_json({"error": "record not found"}, 404)
                    return self.send_json({"record": rec})
                if method in ('PUT', 'PATCH'):
                    v.update(rid, title=body.get('title'), content=body.get('content'),
                             category=body.get('category'), tags=body.get('tags'),
                             encrypt_record=body.get('encrypt'))
                    return self.send_json({"record": v.get(rid)})
                if method == 'DELETE':
                    v.delete(rid)
                    return self.send_json({"deleted": rid})
            return self.send_json({"error": "not found"}, 404)
        except PermissionDenied as exc:
            return self.send_json({"error": str(exc)}, 403)
        except ValueError as exc:
            status = 404 if 'not found' in str(exc) else 400
            return self.send_json({"error": str(exc)}, status)

    def do_PUT(self):
        if urlparse(self.path).path.startswith('/api/'):
            return self.handle_api('PUT')
        self.send_html(page('Not found', "<p>Not found.</p>"), 404)

    def do_PATCH(self):
        if urlparse(self.path).path.startswith('/api/'):
            return self.handle_api('PATCH')
        self.send_html(page('Not found', "<p>Not found.</p>"), 404)

    def do_DELETE(self):
        if urlparse(self.path).path.startswith('/api/'):
            return self.handle_api('DELETE')
        self.send_html(page('Not found', "<p>Not found.</p>"), 404)

    # ----- pages -----
    def dashboard(self, v, user, token, q='', cat=''):
        st = v.stats(); rows = v.search(q, category=cat or None)
        cards = ''
        for r in rows:
            tags = ''.join(f"<span class=tag>{esc(t.strip())}</span>"
                           for t in (r['tags'] or '').split(',') if t.strip())
            delete = ''
            if user['role'] == 'admin' or (user['role'] == 'editor'
                                           and r.get('created_by') == user['username']):
                delete = (f"<form method=post action=/delete style='display:inline'>"
                          + self.csrf_field(token) +
                          f"<input type=hidden name=id value={r['id']}>"
                          "<button class='danger'>Delete</button></form>")
            cards += (f"<div class=card><b>{esc(r['title'])}</b> "
                      f"<span class=badge>{esc(r['category'])}</span>"
                      f"<div class=meta>#{r['id']} · {esc(r['created_at'])} · "
                      f"by {esc(r.get('created_by'))}</div>"
                      f"<p>{esc(r['content'][:600])}</p>{tags} "
                      f"<a href='/record?id={r['id']}'>History / edit</a> {delete}</div>")
        add_form = ''
        if user['role'] in ('admin', 'editor'):
            add_form = ("<div class=card><h3>Save new record</h3><form method=post action=/add>"
                        + self.csrf_field(token) +
                        "<input name=title placeholder='Operation / project name' required>"
                        "<div class=row><input name=category placeholder='Category' value=general>"
                        "<input name=tags placeholder='tags,comma,separated'></div>"
                        "<textarea name=content rows=4 placeholder='Information to remember...' required></textarea>"
                        "<label><input type=checkbox name=encrypt value=1> Encrypt record "
                        "(title/tags/body hidden until unlocked)</label>"
                        "<input name=record_password type=password autocomplete=off "
                        "placeholder='Record password (only if encrypting)'>"
                        "<button>Save to vault</button></form></div>")
        body = (f"<div class=stats><div class='card stat'><b>{st['records']}</b>records</div>"
                f"<div class='card stat'><b>{len(st['categories'])}</b>categories</div>"
                f"<div class='card stat'><b>{st['users']}</b>users in {esc(st['org_name'])}</div>"
                f"<div class='card stat'><b>{st['audit_events']}</b>audit events</div></div>"
                "<div class=card><form method=post action=/search>" + self.csrf_field(token) +
                "<div class=row>"
                f"<input name=q value=\"{esc(q)}\" placeholder='Search: supplier delivery  or  \"exact phrase\"'>"
                f"<input name=category value=\"{esc(cat)}\" placeholder='Category filter'>"
                "<input name=unlock_password type=password autocomplete=off "
                "placeholder='Unlock password (encrypted records)'>"
                "<button>Search</button></div></form></div>"
                + add_form + (cards or "<div class=card>No records found.</div>"))
        return self.send_html(page('Dashboard', body, user))

    def record_page(self, v, user, token, rid):
        rec = v.get(rid)
        if rec is None:
            return self.send_html(page('Record', "<p class=err>Record not found.</p>", user), 404)
        versions = v.list_versions(rid)
        can_edit = user['role'] == 'admin' or (user['role'] == 'editor'
                                               and rec.get('created_by') == user['username'])
        vrows = ''
        for ver in versions:
            restore = ''
            if can_edit:
                restore = ("<form method=post action=/restore-version style='display:inline'>"
                           + self.csrf_field(token) +
                           f"<input type=hidden name=id value={rid}>"
                           f"<input type=hidden name=version_no value={ver['version_no']}>"
                           "<input name=record_password type=password autocomplete=off "
                           "placeholder='Record password if encrypted' style='width:220px'>"
                           "<button class=ghost>Restore</button></form>")
            vrows += (f"<div class=card><b>v{ver['version_no']}</b> {esc(ver['title'])} "
                      f"<span class=badge>{esc(ver['category'])}</span>"
                      f"<div class=meta>{esc(ver['saved_at'])} · by {esc(ver['saved_by'])}</div>"
                      f"<p>{esc(ver['content'][:600])}</p>{restore}</div>")
        if rec['locked']:
            main = (f"<div class=card><b>{esc(rec['title'])}</b>"
                    f"<div class=meta>#{rec['id']} · {esc(rec['created_at'])}</div>"
                    "<p>Title, tags and content are hidden until unlocked.</p>"
                    "<form method=post action=/record>" + self.csrf_field(token) +
                    f"<input type=hidden name=id value={rid}>"
                    "<input name=unlock_password type=password autocomplete=off "
                    "placeholder='Record password' required>"
                    "<button>Unlock</button></form></div>")
        else:
            edit = ''
            if can_edit:
                edit = ("<div class=card><h3>Edit (saves a new version)</h3>"
                        "<form method=post action=/update>" + self.csrf_field(token) +
                        f"<input type=hidden name=id value={rid}>"
                        f"<input name=title value=\"{esc(rec['title'])}\" required>"
                        f"<div class=row><input name=category value=\"{esc(rec['category'])}\">"
                        f"<input name=tags value=\"{esc(rec['tags'])}\"></div>"
                        f"<textarea name=content rows=5>{esc(rec['content'])}</textarea>"
                        "<label><input type=checkbox name=encrypt value=1"
                        + (" checked" if rec['encrypted'] else "") +
                        "> Encrypted</label>"
                        "<input name=record_password type=password autocomplete=off "
                        "placeholder='Record password (required if encrypted)'>"
                        "<button>Save new version</button></form></div>")
            main = (f"<div class=card><b>{esc(rec['title'])}</b> "
                    f"<span class=badge>{esc(rec['category'])}</span>"
                    f"<div class=meta>#{rec['id']} · {esc(rec['created_at'])} · "
                    f"by {esc(rec.get('created_by'))}</div>"
                    f"<p>{esc(rec['content'])}</p></div>" + edit)
        body = main + "<h2>Version history</h2>" + vrows + "<p><a href=/>Back</a></p>"
        return self.send_html(page('Record', body, user))

    def do_GET(self):
        parsed = urlparse(self.path); path = parsed.path
        qs = parse_qs(parsed.query)
        if path.startswith('/api/'):
            return self.handle_api('GET')
        v, user, token = self.vault()
        if not v.has_users():
            return self.send_html(page('Setup',
                "<div class=card><h2>Create your organization</h2>"
                "<form method=post action=/setup>"
                "<input name=org_name placeholder='Organization / company name' required>"
                "<input name=username placeholder='Admin username' required autocomplete=username>"
                "<input name=password type=password placeholder='Password (min 8 chars)' required autocomplete=new-password>"
                "<button>Create organization + admin</button></form></div>"))
        if path == '/logout':
            v.destroy_session(token)
            return self.redirect('/login', [('Set-Cookie', 'session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax')])
        if not user:
            msg = "<p class=err>Invalid login or account locked.</p>" if qs.get('e') else ''
            return self.send_html(page('Login',
                f"<div class=card><h2>Login</h2>{msg}"
                "<form method=post action=/login>"
                "<input name=username placeholder=Username required autocomplete=username>"
                "<input name=password type=password placeholder=Password required autocomplete=current-password>"
                "<button>Login</button></form></div>"))
        if path == '/record':
            try:
                return self.record_page(v, user, token, int(qs.get('id', ['0'])[0]))
            except ValueError:
                return self.send_html(page('Record', "<p class=err>Bad record id.</p>", user), 400)
        if path == '/tokens':
            rows = ''.join(
                f"<tr><td>{t['id']}</td><td>{esc(t['username'])}</td><td>{esc(t['name'])}</td>"
                f"<td>{esc(t['expires_at'] or 'never')}</td>"
                f"<td>{'revoked' if t['revoked'] else 'active'}</td>"
                f"<td><form method=post action=/tokens/revoke>" + self.csrf_field(token) +
                f"<input type=hidden name=id value={t['id']}>"
                "<button class='danger'>Revoke</button></form></td></tr>"
                for t in v.list_api_tokens())
            body = ("<div class=card><h2>API tokens</h2><p class=meta>Tokens act as you: "
                    "same organization, same role. Give AI agents a viewer/editor token, "
                    "never an admin token unless needed.</p>"
                    f"<table><tr><th>#</th><th>User</th><th>Name</th><th>Expires</th>"
                    f"<th>Status</th><th></th></tr>{rows}</table></div>"
                    "<div class=card><h3>Create token</h3>"
                    "<form method=post action=/tokens/create>" + self.csrf_field(token) +
                    "<div class=row><input name=name placeholder='Token name (e.g. agent-1)' required>"
                    "<input name=expires_days type=number value=90 min=1 max=3650></div>"
                    "<button>Create token</button></form></div><p><a href=/>Back</a></p>")
            return self.send_html(page('API tokens', body, user))
        if path == '/users':
            if user['role'] != 'admin':
                return self.send_html(page('Users', "<p class=err>Admins only.</p>", user), 403)
            rows = ''.join(
                f"<tr><td>{esc(u['username'])}</td><td>{esc(u['role'])}</td>"
                f"<td>{'active' if u['active'] else 'disabled'}</td><td>{esc(u['created_at'])}</td></tr>"
                for u in v.list_users())
            body = (f"<div class=card><h2>Users in {esc(user.get('org_name'))}</h2>"
                    f"<table><tr><th>User</th><th>Role</th><th>Status</th><th>Created</th></tr>{rows}</table></div>"
                    "<div class=card><h3>Add user</h3><form method=post action=/users/add>"
                    + self.csrf_field(token) +
                    "<div class=row><input name=username placeholder=Username required>"
                    "<input name=password type=password placeholder='Password (min 8)' required>"
                    "<select name=role><option>viewer</option><option>editor</option>"
                    "<option>admin</option></select></div><button>Add user</button></form></div>"
                    "<div class=card><h3>Change role / status</h3><form method=post action=/users/set>"
                    + self.csrf_field(token) +
                    "<div class=row><input name=username placeholder=Username required>"
                    "<select name=role><option value=''>keep role</option><option>viewer</option>"
                    "<option>editor</option><option>admin</option></select>"
                    "<select name=active><option value=''>keep status</option>"
                    "<option value=yes>active</option><option value=no>disabled</option></select></div>"
                    "<button>Save</button></form></div><p><a href=/>Back</a></p>")
            return self.send_html(page('Users', body, user))
        if path == '/backup-page':
            if user['role'] != 'admin':
                return self.send_html(page('Backup', "<p class=err>Admins only.</p>", user), 403)
            body = ("<div class=card><h2>Backup</h2><p>Download a verified backup of "
                    f"<b>{esc(user.get('org_name'))}</b> only (data + integrity manifest). "
                    "Sessions and API tokens are not included.</p>"
                    "<form method=post action=/backup>" + self.csrf_field(token) +
                    "<button>Download backup</button></form></div>"
                    "<div class=card><h2>Restore</h2><p class=err>Restoring replaces this "
                    "organization's data. Other organizations are untouched. A pre-restore "
                    "copy is kept on the server.</p>"
                    "<form method=post action=/restore enctype=multipart/form-data>"
                    + self.csrf_field(token) +
                    "<input type=file name=file accept=.zip required>"
                    "<button class=danger>Restore backup</button></form></div>"
                    "<p><a href=/>Back</a></p>")
            return self.send_html(page('Backup', body, user))
        return self.dashboard(v, user, token)

    def do_POST(self):
        path = urlparse(self.path).path
        if path.startswith('/api/'):
            return self.handle_api('POST')
        try:
            self.read_form()
        except ValueError as exc:
            return self.send_html(page('Error', f"<p class=err>{esc(exc)}</p>"), 413)
        v, user, token = self.vault()
        try:
            if path == '/setup' and not v.has_users():
                v.create_user(self.f('username'), self.f('password'), 'admin',
                              org_name=self.f('org_name'))
                return self.redirect('/login')
            if path == '/login':
                account = v.authenticate(self.f('username'), self.f('password'))
                if not account:
                    return self.redirect('/login?e=1')
                new_token = v.create_session(account['username'])
                return self.redirect('/', [('Set-Cookie',
                    f'session={new_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={12*3600}')])
            if not user:
                return self.redirect('/login')
            if not self.csrf_ok(token):
                return self.send_html(page('Error', "<p class=err>Bad CSRF token.</p>", user), 403)
            if path == '/search':
                vv, _, _ = self.vault(password=self.f('unlock_password') or None)
                return self.dashboard(vv, user, token, q=self.f('q'), cat=self.f('category'))
            if path == '/record':
                vv, _, _ = self.vault(password=self.f('unlock_password') or None)
                return self.record_page(vv, user, token, int(self.f('id')))
            if path == '/add':
                vv, _, _ = self.vault(password=self.f('record_password') or None)
                vv.add(self.f('title'), self.f('content'),
                       self.f('category', 'general') or 'general', self.f('tags'),
                       encrypt_record=bool(self.f('encrypt')))
                return self.redirect('/')
            if path == '/update':
                vv, _, _ = self.vault(password=self.f('record_password') or None)
                vv.update(int(self.f('id')), title=self.f('title'),
                          content=self.f('content'),
                          category=self.f('category') or 'general',
                          tags=self.f('tags'), encrypt_record=bool(self.f('encrypt')))
                return self.redirect(f"/record?id={int(self.f('id'))}")
            if path == '/restore-version':
                vv, _, _ = self.vault(password=self.f('record_password') or None)
                vv.restore_version(int(self.f('id')), int(self.f('version_no')))
                return self.redirect(f"/record?id={int(self.f('id'))}")
            if path == '/delete':
                v.delete(int(self.f('id'))); return self.redirect('/')
            if path == '/tokens/create':
                made = v.create_api_token(self.f('name') or 'agent',
                                          int(self.f('expires_days') or 90))
                body = ("<div class=card><h2>Token created</h2>"
                        "<p>Copy it now - it is shown only once:</p>"
                        f"<p><code>{esc(made['token'])}</code></p>"
                        "<p><a href=/tokens>Back to tokens</a></p></div>")
                return self.send_html(page('API token', body, user))
            if path == '/tokens/revoke':
                v.revoke_api_token(int(self.f('id'))); return self.redirect('/tokens')
            if path == '/users/add':
                v.create_user(self.f('username'), self.f('password'), self.f('role', 'viewer'))
                return self.redirect('/users')
            if path == '/users/set':
                v.set_user(self.f('username'), role=self.f('role') or None,
                           active=None if not self.f('active') else self.f('active') == 'yes')
                return self.redirect('/users')
            if path == '/backup':
                with tempfile.NamedTemporaryFile(suffix='.zip', delete=False) as tmp:
                    name = tmp.name
                v.backup(name)
                data = open(name, 'rb').read(); os.unlink(name)
                self.send_response(200)
                self.send_header('Content-Type', 'application/zip')
                self.send_header('Content-Disposition', 'attachment; filename="ai-memory-vault-backup.zip"')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers(); self.wfile.write(data); return
            if path == '/restore':
                if not self.upload:
                    raise ValueError('no backup file uploaded')
                with tempfile.NamedTemporaryFile(suffix='.zip', delete=False) as tmp:
                    tmp.write(self.upload); name = tmp.name
                try:
                    v.restore(name)
                finally:
                    os.unlink(name)
                return self.redirect('/login?restored=1')
            return self.send_html(page('Not found', "<p>Not found.</p>", user), 404)
        except (PermissionDenied, ValueError) as exc:
            return self.send_html(page('Error',
                f"<div class=card><p class=err>{esc(exc)}</p><p><a href=/>Back</a></p></div>",
                user), 400)

    def log_message(self, *a):
        pass

def make_server(db_path=None, host='127.0.0.1', port=8765):
    handler = type('BoundH', (H,), {'db_path': db_path or DB})
    return ThreadingHTTPServer((host, port), handler)

if __name__ == '__main__':
    host = os.environ.get('VAULT_HOST', '127.0.0.1')
    port = int(os.environ.get('VAULT_PORT', '8765'))
    print(f'http://{host}:{port}  (web UI + /api/v1 REST API)')
    make_server(DB, host, port).serve_forever()
