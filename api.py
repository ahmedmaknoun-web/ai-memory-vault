"""AI Memory Vault REST API server for AI agents.

Same server as the web UI (the API lives under /api/v1/); this entrypoint
exists so deployments can run/document it separately:

  VAULT_DB=vault.db VAULT_PORT=8765 python3 api.py

Auth: Authorization: Bearer mv_...   (token from web UI "API tokens" or
`cli.py --user you token-create agent-1`). Tokens act as their user: same
organization, same role. Optional header X-Vault-Password unlocks encrypted
records for that request. Endpoints are documented in README.md.
"""
import os
from web_ui import make_server, DB

if __name__ == '__main__':
    host = os.environ.get('VAULT_HOST', '127.0.0.1')
    port = int(os.environ.get('VAULT_PORT', '8765'))
    print(f'REST API: http://{host}:{port}/api/v1  (web UI on / too)')
    make_server(DB, host, port).serve_forever()
