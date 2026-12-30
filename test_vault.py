import os, tempfile, zipfile, json, sqlite3, subprocess, sys, threading
import urllib.request, urllib.error
import pytest
from vault import Vault, encrypt, decrypt, PermissionDenied, MASKED_TITLE

def tmp():
    fd, path = tempfile.mkstemp(suffix='.db'); os.close(fd); os.unlink(path)
    return path

def test_add_search():
    v = Vault(tmp())
    v.add('Operation Falcon', 'secret training plan', 'operation', 'falcon,training')
    v.add('Budget', 'office supplies', 'finance', '')
    assert len(v.search('falcon')) == 1 and v.search('falcon')[0]['title'] == 'Operation Falcon'
    assert len(v.search('', category='finance')) == 1
    assert len(v.search('', tag='training')) == 1
    assert v.search('falcon')[0]['created_at']

def test_encryption():
    assert decrypt(encrypt('hello', 'pw'), 'pw') == 'hello'
    with pytest.raises(ValueError):
        decrypt(encrypt('hello', 'pw'), 'wrong')
    p = tmp(); v = Vault(p, password='pw123456')
    i = v.add('Secret Plan', 'hidden body', 'operation', 'secret-tag', True)
    got = v.get(i)
    assert got['content'] == 'hidden body' and got['title'] == 'Secret Plan'
    locked = Vault(p).get(i)
    assert locked['title'] == MASKED_TITLE and locked['tags'] == ''
    assert locked['content'] == '[encrypted]' and locked['locked'] is True

def test_integrity_audit_export():
    p = tmp(); v = Vault(p); i = v.add('A', 'content'); v.get(i)
    assert v.verify() == [] and len(v.audit_log()) >= 2
    v.db.execute("UPDATE records SET content='tampered' WHERE id=?", (i,)); v.db.commit()
    assert v.verify() == [i]
    v2 = Vault(tmp()); v.export_json('/tmp/exp.json')
    assert v2.import_json('/tmp/exp.json') == 1

def test_ranking():
    v = Vault(tmp()); v.add('Other', 'falcon mentioned'); v.add('Falcon Project', 'x')
    assert v.search('falcon')[0]['title'] == 'Falcon Project'

def make_team():
    p = tmp(); v = Vault(p)
    v.create_user('boss', 'boss-pass-1', 'admin', org_name='Acme Ltd')
    admin = Vault(p, user=v.authenticate('boss', 'boss-pass-1'))
    admin.create_user('ed', 'editor-pass-1', 'editor')
    admin.create_user('ed2', 'editor-pass-2', 'editor')
    admin.create_user('look', 'viewer-pass-1', 'viewer')
    return p, admin

def test_accounts_and_roles():
    p, admin = make_team()
    assert admin.authenticate('boss', 'wrong') is None
    me = admin.authenticate('boss', 'boss-pass-1')
    assert me['role'] == 'admin' and me['org_name'] == 'Acme Ltd'
    assert {u['username'] for u in admin.list_users()} == {'boss', 'ed', 'ed2', 'look'}
    with pytest.raises(ValueError):
        admin.create_user('ed', 'another-pass-1', 'viewer')  # duplicate
    with pytest.raises(ValueError):
        admin.create_user('new', 'short', 'viewer')  # weak password
    editor = Vault(p, user=admin.authenticate('ed', 'editor-pass-1'))
    viewer = Vault(p, user=admin.authenticate('look', 'viewer-pass-1'))
    rid = editor.add('Project Falcon', 'phase 2', 'project', 'falcon')
    assert viewer.search('falcon')[0]['created_by'] == 'ed'
    with pytest.raises(PermissionDenied):
        viewer.add('Nope', 'x')
    with pytest.raises(PermissionDenied):
        viewer.delete(rid)
    with pytest.raises(PermissionDenied):
        viewer.list_users()
    editor.update(rid, content='phase 3')
    assert editor.get(rid)['content'] == 'phase 3'
    other = Vault(p, user=admin.authenticate('ed2', 'editor-pass-2'))
    with pytest.raises(PermissionDenied):
        other.update(rid, content='hijack')
    with pytest.raises(PermissionDenied):
        other.delete(rid)
    admin.delete(rid)  # admin can delete any in own org
    assert admin.search('falcon') == []
    # anonymous after setup sees nothing at all
    anon = Vault(p)
    assert anon.role == 'viewer' and anon.search('') == [] and anon.stats()['records'] == 0
    with pytest.raises(PermissionDenied):
        anon.add('Nope', 'x')

def test_user_admin_guards_and_lockout():
    p, admin = make_team()
    with pytest.raises(ValueError):
        admin.set_user('boss', role='viewer')  # cannot demote self
    admin.set_user('look', role='editor')
    assert admin.authenticate('look', 'viewer-pass-1')['role'] == 'editor'
    admin.set_user('look', active=False)
    assert admin.authenticate('look', 'viewer-pass-1') is None
    for _ in range(5):
        assert admin.authenticate('ed', 'bad-password') is None
    assert admin.authenticate('ed', 'editor-pass-1') is None  # locked
    admin.change_password('ed', 'new-editor-pass')
    assert admin.authenticate('ed', 'new-editor-pass')['username'] == 'ed'

def test_sessions():
    p, admin = make_team()
    token = admin.create_session('ed')
    user = admin.user_for_session(token)
    assert user['username'] == 'ed' and user['role'] == 'editor'
    assert user['org_name'] == 'Acme Ltd'
    assert admin.user_for_session('forged') is None
    admin.destroy_session(token)
    assert admin.user_for_session(token) is None

def test_backup_restore():
    p, admin = make_team()
    admin.add('Project Falcon', 'phase 2', 'project', 'falcon')
    backup = p + '.zip'
    manifest = admin.backup(backup)
    assert manifest['records'] == 1 and manifest['users'] == 4
    assert manifest['org_name'] == 'Acme Ltd' and manifest['version'] == 3
    admin.add('Later Record', 'added after backup')
    assert len(admin.search('')) == 2
    admin.restore(backup)
    assert [r['title'] for r in admin.search('')] == ['Project Falcon']
    assert os.path.exists(p + '.pre-restore')
    assert admin.authenticate('boss', 'boss-pass-1')['role'] == 'admin'
    # version history survived the round trip
    rid = admin.search('falcon')[0]['id']
    assert [v['version_no'] for v in admin.list_versions(rid)] == [1]
    with zipfile.ZipFile(backup) as z:
        raw = z.read('vault.db'); man = json.loads(z.read('manifest.json'))
    bad = p + '-bad.zip'
    with zipfile.ZipFile(bad, 'w') as z:
        z.writestr('vault.db', raw + b'x'); z.writestr('manifest.json', json.dumps(man))
    with pytest.raises(ValueError):
        admin.restore(bad)
    viewer = Vault(p, user=admin.authenticate('look', 'viewer-pass-1'))
    with pytest.raises(PermissionDenied):
        viewer.backup(p + '-v.zip')

# ---------------- v3 fixes ----------------

def make_two_orgs():
    p, acme = make_team()  # Acme Ltd: boss/ed/ed2/look
    acme.create_organization('Beta SARL', 'beta-boss', 'beta-pass-1')
    beta = Vault(p, user=acme.authenticate('beta-boss', 'beta-pass-1'))
    beta.create_user('beta-ed', 'beta-editor-1', 'editor')
    beta.create_user('beta-look', 'beta-viewer-1', 'viewer')
    return p, acme, beta

def test_tenant_isolation():
    p, acme, beta = make_two_orgs()
    rid_a = acme.add('Acme Falcon Plan', 'acme secret roadmap', 'project', 'falcon')
    rid_b = beta.add('Beta Falcon Plan', 'beta secret roadmap', 'project', 'falcon')
    beta_viewer = Vault(p, user=beta.authenticate('beta-look', 'beta-viewer-1'))
    beta_editor = Vault(p, user=beta.authenticate('beta-ed', 'beta-editor-1'))
    # viewer/editor/admin of Beta see only Beta records
    for who in (beta, beta_editor, beta_viewer):
        assert [r['title'] for r in who.search('falcon')] == ['Beta Falcon Plan']
        assert [r['title'] for r in who.search('')] == ['Beta Falcon Plan']
        assert who.get(rid_a) is None                      # cross-org = not found
        assert who.stats()['records'] == 1 and who.stats()['users'] == 3
        assert all('Acme' not in (a['detail'] or '') for a in who.audit_log())
    assert [r['title'] for r in acme.search('falcon')] == ['Acme Falcon Plan']
    assert acme.get(rid_b) is None
    # cross-org mutation / versions / user admin are refused without leaking
    with pytest.raises(ValueError):
        beta_editor.update(rid_a, content='hijack')
    with pytest.raises(ValueError):
        beta.delete(rid_a)
    with pytest.raises(ValueError):
        beta.list_versions(rid_a)
    with pytest.raises(ValueError):
        beta.restore_version(rid_a, 1)
    assert {u['username'] for u in beta.list_users()} == \
        {'beta-boss', 'beta-ed', 'beta-look'}
    with pytest.raises(ValueError):
        beta.set_user('ed', role='admin')
    with pytest.raises(ValueError):
        beta.change_password('ed', 'hijacked-pass-1')
    with pytest.raises(PermissionDenied):
        beta.create_user('mole', 'mole-pass-123', 'viewer', org_name='Acme Ltd')
    # forged user dict gains nothing (re-validated against DB)
    forged = Vault(p, user={'username': 'beta-look', 'role': 'admin', 'org_id': 1})
    assert forged.role == 'viewer' and forged.org_id == beta.org_id
    assert [r['title'] for r in forged.search('')] == ['Beta Falcon Plan']
    # org-scoped backup contains no other-org data
    beta.backup(p + '-beta.zip')
    with zipfile.ZipFile(p + '-beta.zip') as z:
        raw = z.read('vault.db')
    assert b'Acme Falcon' not in raw and b'Beta Falcon' in raw

def test_backup_restore_keeps_other_org():
    p, acme, beta = make_two_orgs()
    acme.add('Acme Record', 'keep me')
    beta.add('Beta Record', 'beta v1')
    beta.backup(p + '-beta.zip')
    beta.add('Beta Later', 'added after backup')
    acme.add('Acme Later', 'also keep me')
    beta.restore(p + '-beta.zip')
    assert [r['title'] for r in beta.search('')] == ['Beta Record']
    assert {r['title'] for r in acme.search('')} == {'Acme Record', 'Acme Later'}
    assert beta.authenticate('beta-boss', 'beta-pass-1') is not None

def test_migration_from_v2():
    p = tmp()
    db = sqlite3.connect(p)
    db.executescript(
        "CREATE TABLE records(id INTEGER PRIMARY KEY,title TEXT,category TEXT,tags TEXT,"
        "content TEXT,encrypted INTEGER,created_at TEXT,updated_at TEXT,hash TEXT,"
        "created_by TEXT,updated_by TEXT);"
        "CREATE TABLE audit(id INTEGER PRIMARY KEY,action TEXT,record_id INTEGER,at TEXT,"
        "detail TEXT,username TEXT);"
        "CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,salt TEXT "
        "NOT NULL,pw_hash TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'viewer',"
        "active INTEGER NOT NULL DEFAULT 1,failed_attempts INTEGER NOT NULL DEFAULT 0,"
        "locked_until TEXT,created_at TEXT);"
        "CREATE TABLE sessions(token_hash TEXT PRIMARY KEY,username TEXT NOT NULL,"
        "expires_at TEXT NOT NULL,created_at TEXT);")
    import hashlib as hl
    legacy_ct = encrypt('legacy hidden body', 'legacy-pw-1')
    db.execute("INSERT INTO records VALUES(1,'Legacy Secret','operation','legacy-tag',?,1,"
               "'2026-01-01','2026-01-01',?,'boss','boss')",
               (legacy_ct, hl.sha256(('Legacy Secret' + legacy_ct).encode()).hexdigest()))
    db.execute("INSERT INTO records VALUES(2,'Plain Old','general','',"
               "'old plain body',0,'2026-01-01','2026-01-01',?,'boss','boss')",
               (hl.sha256(b'Plain Oldold plain body').hexdigest(),))
    db.commit(); db.close()
    v = Vault(p)  # migration runs; legacy local mode (no users)
    assert v.org_name == 'Default'
    assert v.search('plain')[0]['title'] == 'Plain Old'
    locked = v.get(1)  # v2 encrypted row is masked now
    assert locked['title'] == MASKED_TITLE and locked['tags'] == ''
    assert 'legacy' not in json.dumps(v.search('')).lower().replace('encrypted', '')
    unlocked = Vault(p, password='legacy-pw-1').get(1)
    assert unlocked['title'] == 'Legacy Secret'
    assert unlocked['content'] == 'legacy hidden body'
    assert [x['version_no'] for x in v.list_versions(2)] == [1]  # backfilled

def test_multiword_and_phrase_search():
    v = Vault(tmp())
    v.add('Supplier Notes', 'the delivery arrives on Monday from our supplier',
          'logistics', 'supply')
    v.add('Supplier Only', 'supplier list', 'logistics', '')
    v.add('Delivery Only', 'delivery schedule', 'logistics', '')
    v.add('Phrase Doc', 'quarterly supplier delivery report', 'report', '')
    hits = v.search('supplier delivery')
    assert {r['title'] for r in hits} == {'Supplier Notes', 'Phrase Doc'}
    phrase = v.search('"supplier delivery"')
    assert [r['title'] for r in phrase] == ['Phrase Doc']
    mixed = v.search('"supplier delivery" report')
    assert [r['title'] for r in mixed] == ['Phrase Doc']
    assert v.search('supplier nonexistentword') == []
    # terms may live in different fields (title + content)
    assert [r['title'] for r in v.search('notes monday')] == ['Supplier Notes']

def test_version_history_and_restore():
    v = Vault(tmp())
    rid = v.add('Plan', 'version one body', 'project', 'plan')
    v.update(rid, content='version two body')
    v.update(rid, title='Plan B', content='version three body')
    versions = v.list_versions(rid)
    assert [x['version_no'] for x in versions] == [3, 2, 1]
    assert versions[2]['content'] == 'version one body'
    assert v.get_version(rid, 2)['content'] == 'version two body'
    new_no = v.restore_version(rid, 1)
    assert new_no == 4
    rec = v.get(rid)
    assert rec['title'] == 'Plan' and rec['content'] == 'version one body'
    # restore is itself undoable
    v.restore_version(rid, 3)
    assert v.get(rid)['content'] == 'version three body'
    with pytest.raises(ValueError):
        v.restore_version(rid, 99)

def test_encrypted_masking_everywhere():
    p = tmp(); v = Vault(p, password='record-pw-1')
    rid = v.add('Top Secret Falcon', 'launch codes inside', 'operation',
                'falcon,classified', True)
    v.update(rid, content='launch codes updated')
    raw_ct = v.db.execute('SELECT content FROM records WHERE id=?', (rid,)).fetchone()[0]
    for who in (Vault(p), Vault(p, password='wrong-password')):
        listing = who.search('')
        assert len(listing) == 1 and listing[0]['title'] == MASKED_TITLE
        blob = json.dumps(listing) + json.dumps(who.get(rid)) + \
            json.dumps(who.list_versions(rid)) + json.dumps(who.list_recent())
        for leak in ('Top Secret', 'falcon', 'classified', 'launch codes', raw_ct):
            assert leak not in blob, leak
        # locked records never match a query/filter (would leak hidden text)
        assert who.search('falcon') == []
        assert who.search('', category='operation') == []
        assert who.search('', tag='classified') == []
    unlocked = Vault(p, password='record-pw-1')
    assert unlocked.search('falcon launch')[0]['title'] == 'Top Secret Falcon'
    assert unlocked.get(rid)['content'] == 'launch codes updated'
    assert unlocked.list_versions(rid)[1]['content'] == 'launch codes inside'
    # updating / restoring without the password is refused
    with pytest.raises(ValueError):
        Vault(p).update(rid, content='nope')
    with pytest.raises(ValueError):
        Vault(p).restore_version(rid, 1)
    assert unlocked.restore_version(rid, 1) == 3
    assert unlocked.get(rid)['content'] == 'launch codes inside'

def test_api_token_scoping():
    p, acme, beta = make_two_orgs()
    acme.add('Acme Only', 'acme body')
    viewer = Vault(p, user=acme.authenticate('look', 'viewer-pass-1'))
    made = viewer.create_api_token('agent-viewer')
    assert made['token'].startswith('mv_')
    # only the hash is stored
    stored = acme.db.execute('SELECT token_hash FROM api_tokens WHERE id=?',
                             (made['id'],)).fetchone()[0]
    assert stored != made['token'] and made['token'] not in stored
    as_token = Vault(p, user=acme.authenticate_token(made['token']))
    assert as_token.role == 'viewer' and as_token.org_id == acme.org_id
    assert [r['title'] for r in as_token.search('')] == ['Acme Only']
    with pytest.raises(PermissionDenied):
        as_token.add('Nope', 'viewer token is read-only')
    assert acme.authenticate_token('mv_forged') is None
    # beta admin cannot revoke acme's token; owner can, then it stops working
    with pytest.raises(ValueError):
        beta.revoke_api_token(made['id'])
    viewer.revoke_api_token(made['id'])
    assert acme.authenticate_token(made['token']) is None
    # expired token rejected
    made2 = viewer.create_api_token('short-lived')
    acme.db.execute("UPDATE api_tokens SET expires_at='2020-01-01' WHERE id=?",
                    (made2['id'],)); acme.db.commit()
    assert acme.authenticate_token(made2['token']) is None

def _http(method, url, token=None, body=None, headers=None):
    req = urllib.request.Request(url, method=method)
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    for k, val in (headers or {}).items():
        req.add_header(k, val)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header('Content-Type', 'application/json')
    try:
        with urllib.request.urlopen(req, data=data, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())

def test_rest_api():
    from web_ui import make_server
    p, acme, beta = make_two_orgs()
    acme_editor = Vault(p, user=acme.authenticate('ed', 'editor-pass-1'))
    acme_viewer = Vault(p, user=acme.authenticate('look', 'viewer-pass-1'))
    ed_token = acme_editor.create_api_token('agent-ed')['token']
    view_token = acme_viewer.create_api_token('agent-view')['token']
    beta_token = beta.create_api_token('agent-beta')['token']
    server = make_server(p, '127.0.0.1', 0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f'http://127.0.0.1:{port}/api/v1'
    try:
        assert _http('GET', base + '/health')[1]['ok'] is True
        assert _http('GET', base + '/records')[0] == 401
        assert _http('GET', base + '/records', token='mv_bad')[0] == 401
        status, me = _http('GET', base + '/me', token=ed_token)
        assert status == 200 and me['org_name'] == 'Acme Ltd' and me['role'] == 'editor'
        status, made = _http('POST', base + '/records', token=ed_token, body={
            'title': 'Supplier Notes', 'content': 'delivery on Monday',
            'category': 'logistics', 'tags': 'supply'})
        assert status == 201
        rid = made['id']
        status, found = _http('GET', base + '/records?q=supplier+delivery', token=view_token)
        assert [r['id'] for r in found['records']] == [rid]
        # viewer token cannot write; beta token cannot see acme record
        assert _http('POST', base + '/records', token=view_token,
                     body={'title': 'X', 'content': 'y'})[0] == 403
        assert _http('GET', f'{base}/records/{rid}', token=beta_token)[0] == 404
        assert _http('GET', base + '/records', token=beta_token)[1]['count'] == 0
        # update -> versions -> restore over the API
        assert _http('PUT', f'{base}/records/{rid}', token=ed_token,
                     body={'content': 'delivery on Tuesday'})[0] == 200
        status, vers = _http('GET', f'{base}/records/{rid}/versions', token=view_token)
        assert [v['version_no'] for v in vers['versions']] == [2, 1]
        status, restored = _http('POST', f'{base}/records/{rid}/versions/1/restore',
                                 token=ed_token, body={})
        assert restored['record']['content'] == 'delivery on Monday'
        # encrypted record masked via API, unlocked with header
        status, secret = _http('POST', base + '/records', token=ed_token, body={
            'title': 'Hidden Falcon', 'content': 'classified body', 'tags': 'falcon',
            'encrypt': True, 'password': 'record-pw-9'})
        sid = secret['id']
        status, masked = _http('GET', f'{base}/records/{sid}', token=view_token)
        assert masked['record']['title'] == MASKED_TITLE
        assert 'classified' not in json.dumps(masked)
        assert 'Hidden' not in json.dumps(masked)
        status, opened = _http('GET', f'{base}/records/{sid}', token=view_token,
                               headers={'X-Vault-Password': 'record-pw-9'})
        assert opened['record']['title'] == 'Hidden Falcon'
        status, recent = _http('GET', base + '/recent?limit=5', token=view_token)
        assert recent['count'] >= 2
        assert _http('DELETE', f'{base}/records/{sid}', token=ed_token)[0] == 200
    finally:
        server.shutdown()

def test_mcp_tools():
    p, acme, beta = make_two_orgs()
    acme.add('Supplier Notes', 'delivery arrives Monday', 'logistics', 'supply')
    editor = Vault(p, user=acme.authenticate('ed', 'editor-pass-1'))
    token = editor.create_api_token('mcp-agent')['token']
    here = os.path.dirname(os.path.abspath(__file__))
    env = dict(os.environ, VAULT_DB=p, VAULT_API_TOKEN=token)
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "search_memory",
                    "arguments": {"query": "supplier delivery"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "add_memory",
                    "arguments": {"title": "Agent Note", "content": "saved by agent",
                                  "category": "agent", "tags": "mcp"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
         "params": {"name": "list_recent", "arguments": {"limit": 5}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
         "params": {"name": "nope_tool", "arguments": {}}},
    ]
    proc = subprocess.run(
        [sys.executable, os.path.join(here, 'mcp_server.py')],
        input='\n'.join(json.dumps(m) for m in msgs) + '\n',
        capture_output=True, text=True, env=env, timeout=60, cwd=here)
    assert proc.returncode == 0, proc.stderr
    replies = {json.loads(line)['id']: json.loads(line)
               for line in proc.stdout.strip().splitlines()}
    assert replies[1]['result']['serverInfo']['name'] == 'ai-memory-vault'
    tool_names = {t['name'] for t in replies[2]['result']['tools']}
    assert tool_names == {'search_memory', 'add_memory', 'get_record', 'list_recent'}
    found = json.loads(replies[3]['result']['content'][0]['text'])
    assert [r['title'] for r in found['records']] == ['Supplier Notes']
    added = json.loads(replies[4]['result']['content'][0]['text'])
    assert added['record']['title'] == 'Agent Note'
    assert added['record']['org_id'] == acme.org_id
    recent = json.loads(replies[5]['result']['content'][0]['text'])
    assert recent['records'][0]['title'] == 'Agent Note'
    assert replies[6]['result']['isError'] is True
    # get_record through MCP + cross-org token sees nothing of Acme
    beta_token = beta.create_api_token('mcp-beta')['token']
    msgs2 = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "get_record", "arguments": {"id": added['id']}}}]
    proc2 = subprocess.run(
        [sys.executable, os.path.join(here, 'mcp_server.py')],
        input=json.dumps(msgs2[0]) + '\n', capture_output=True, text=True,
        env=dict(env, VAULT_API_TOKEN=beta_token), timeout=60, cwd=here)
    reply2 = json.loads(proc2.stdout.strip())
    assert reply2['result']['isError'] is True
    assert 'Agent Note' not in proc2.stdout

def test_input_validation_and_limits():
    p, admin = make_team()
    rid = admin.add('  Supplier Notes  ', 'delivery on Monday')
    assert admin.get(rid)['title'] == 'Supplier Notes'  # title stored stripped
    assert admin.search('supplier', limit=0) == []
    assert admin.search('supplier', limit=-5) == []
    assert len(admin.search('supplier', limit=1)) == 1
    for bad in (lambda: admin.add('', 'x'),
                lambda: admin.add(None, 'x'),
                lambda: admin.add('T', None),
                lambda: admin.add('T', 'x', category=3),
                lambda: admin.update(rid, title='   '),
                lambda: admin.update(rid, content=42),
                lambda: admin.create_api_token('never', expires_days=0),
                lambda: admin.create_api_token('past', expires_days=-1)):
        with pytest.raises(ValueError):
            bad()
    bad_import = p + '-import.json'
    with open(bad_import, 'w') as f:
        json.dump([{'title': 'No content'}], f)
    with pytest.raises(ValueError):
        admin.import_json(bad_import)
    # non-object JSON body is a clean 400, not a dropped connection
    from web_ui import make_server
    token = admin.create_api_token('agent')['token']
    server = make_server(p, '127.0.0.1', 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        status, payload = _http(
            'POST', f'http://127.0.0.1:{server.server_address[1]}/api/v1/records',
            token=token, body=['not', 'an', 'object'])
        assert status == 400 and 'object' in payload['error']
    finally:
        server.shutdown()
