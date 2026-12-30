"""AI Memory Vault CLI. Examples:
  python3 cli.py useradd boss --role admin --org "Acme Ltd"   (first account)
  python3 cli.py orgadd "Beta SARL" beta-admin                (new organization, operator)
  python3 cli.py --user boss search "supplier delivery"
  python3 cli.py --user boss history 3
  python3 cli.py --user boss restore-version 3 1
  python3 cli.py --user boss token-create agent-1
  python3 cli.py --user boss backup backup.zip
Password via --user-password or env VAULT_USER_PASSWORD (prompted if tty).
Record encryption password: --password or env VAULT_PASSWORD.
Everything is scoped to the logged-in user's organization.
"""
import argparse, getpass, json, os, sys
from vault import Vault, PermissionDenied

p = argparse.ArgumentParser(description='AI Memory Vault')
p.add_argument('--db', default=os.environ.get('VAULT_DB', 'vault.db'))
p.add_argument('--password', default=os.environ.get('VAULT_PASSWORD'),
               help='record encryption password')
p.add_argument('--user', help='account username')
p.add_argument('--user-password', default=os.environ.get('VAULT_USER_PASSWORD'))
s = p.add_subparsers(dest='cmd', required=True)
a = s.add_parser('add'); a.add_argument('title'); a.add_argument('content')
a.add_argument('--category', default='general'); a.add_argument('--tags', default='')
a.add_argument('--encrypt', action='store_true')
q = s.add_parser('search'); q.add_argument('query', nargs='?', default='')
q.add_argument('--category'); q.add_argument('--tag'); q.add_argument('--limit', type=int)
g = s.add_parser('get'); g.add_argument('id', type=int)
u = s.add_parser('update'); u.add_argument('id', type=int)
u.add_argument('--title'); u.add_argument('--content'); u.add_argument('--category')
u.add_argument('--tags'); u.add_argument('--encrypt', action='store_true')
u.add_argument('--decrypt', action='store_true')
d = s.add_parser('delete'); d.add_argument('id', type=int)
h = s.add_parser('history'); h.add_argument('id', type=int)
rv = s.add_parser('restore-version'); rv.add_argument('id', type=int)
rv.add_argument('version_no', type=int)
rc = s.add_parser('recent'); rc.add_argument('--limit', type=int, default=10)
s.add_parser('list'); s.add_parser('stats'); s.add_parser('audit'); s.add_parser('verify')
e = s.add_parser('export'); e.add_argument('path')
i = s.add_parser('import'); i.add_argument('path')
b = s.add_parser('backup'); b.add_argument('path')
r = s.add_parser('restore'); r.add_argument('path')
ua = s.add_parser('useradd'); ua.add_argument('username')
ua.add_argument('--role', default='viewer', choices=['admin', 'editor', 'viewer'])
ua.add_argument('--new-password'); ua.add_argument('--org', help='first-run organization name')
s.add_parser('users')
us = s.add_parser('userset'); us.add_argument('username')
us.add_argument('--role', choices=['admin', 'editor', 'viewer'])
us.add_argument('--active', choices=['yes', 'no'])
pw = s.add_parser('passwd'); pw.add_argument('username'); pw.add_argument('--new-password')
oa = s.add_parser('orgadd'); oa.add_argument('name'); oa.add_argument('admin_username')
oa.add_argument('--new-password')
s.add_parser('orgs')
tc = s.add_parser('token-create'); tc.add_argument('name', nargs='?', default='agent')
tc.add_argument('--expires-days', type=int, default=90)
s.add_parser('token-list')
tr = s.add_parser('token-revoke'); tr.add_argument('id', type=int)
s.add_parser('demo')
args = p.parse_args()

v = Vault(args.db, args.password)
if args.user:
    password = args.user_password
    if password is None and sys.stdin.isatty():
        password = getpass.getpass('Account password: ')
    user = v.authenticate(args.user, password or '')
    if not user:
        print('login failed'); sys.exit(1)
    v = Vault(args.db, args.password, user=user)

def new_password(given):
    return given or getpass.getpass('New password (min 8 chars): ')

try:
    if args.cmd == 'add':
        print('saved id', v.add(args.title, args.content, args.category, args.tags, args.encrypt))
    elif args.cmd == 'search':
        for r in v.search(args.query, args.category, args.tag, limit=args.limit):
            print(f"[{r['id']}] {r['created_at']} {r['title']} ({r['category']}) "
                  f"by={r.get('created_by')} tags={r['tags']}\n  {r['content'][:200]}")
    elif args.cmd == 'get':
        rec = v.get(args.id)
        print(json.dumps(rec, indent=2, ensure_ascii=False) if rec else 'not found')
    elif args.cmd == 'update':
        enc = True if args.encrypt else (False if args.decrypt else None)
        v.update(args.id, args.title, args.content, args.category, args.tags,
                 encrypt_record=enc); print('updated', args.id)
    elif args.cmd == 'delete':
        v.delete(args.id); print('deleted', args.id)
    elif args.cmd == 'history':
        for ver in v.list_versions(args.id):
            print(f"v{ver['version_no']} {ver['saved_at']} by={ver['saved_by']} "
                  f"{ver['title']} ({ver['category']}) tags={ver['tags']}\n  {ver['content'][:200]}")
    elif args.cmd == 'restore-version':
        print('restored as version', v.restore_version(args.id, args.version_no))
    elif args.cmd == 'recent':
        for r in v.list_recent(args.limit):
            print(r['id'], r['created_at'], r['title'], r['category'], r.get('created_by'))
    elif args.cmd == 'list':
        for r in v.list():
            print(r['id'], r['created_at'], r['title'], r['category'], r.get('created_by'))
    elif args.cmd == 'stats':
        print(v.stats())
    elif args.cmd == 'audit':
        for r in v.audit_log():
            print(r)
    elif args.cmd == 'verify':
        print('tampered ids:', v.verify() or 'none - integrity OK')
    elif args.cmd == 'export':
        print('exported', v.export_json(args.path))
    elif args.cmd == 'import':
        print('imported', v.import_json(args.path))
    elif args.cmd == 'backup':
        print('backup written:', v.backup(args.path))
    elif args.cmd == 'restore':
        print('restored:', v.restore(args.path))
    elif args.cmd == 'useradd':
        print('user created:', v.create_user(args.username, new_password(args.new_password),
                                             args.role, org_name=args.org))
    elif args.cmd == 'users':
        for r in v.list_users():
            print(r)
    elif args.cmd == 'userset':
        v.set_user(args.username, role=args.role,
                   active=None if args.active is None else args.active == 'yes')
        print('user updated:', args.username)
    elif args.cmd == 'passwd':
        v.change_password(args.username, new_password(args.new_password)); print('password changed')
    elif args.cmd == 'orgadd':
        print('organization created:',
              v.create_organization(args.name, args.admin_username,
                                    new_password(args.new_password)))
    elif args.cmd == 'orgs':
        for r in v.list_organizations():
            print(r)
    elif args.cmd == 'token-create':
        made = v.create_api_token(args.name, args.expires_days)
        print('token (shown once):', made['token'])
        print({k: made[k] for k in ('id', 'name', 'username', 'org_id', 'role', 'expires_at')})
    elif args.cmd == 'token-list':
        for r in v.list_api_tokens():
            print(r)
    elif args.cmd == 'token-revoke':
        v.revoke_api_token(args.id); print('token revoked', args.id)
    elif args.cmd == 'demo':
        v.add('Supplier Notes', 'Delivery arrives Monday from our supplier; stock for 30 days.', 'logistics', 'supplier,delivery')
        v.add('Project Falcon', 'New client portal, phase 2 testing next week.', 'project', 'portal,falcon')
        v.add('Office Supply Report', 'Paper, toner and coffee stocks sufficient for 30 days.', 'operations', 'supply,office')
        print('demo data added')
        for r in v.search('falcon'):
            print(r['title'], r['created_at'], r['content'])
except (PermissionDenied, ValueError) as exc:
    print('error:', exc); sys.exit(1)
