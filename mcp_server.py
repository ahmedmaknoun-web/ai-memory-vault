"""AI Memory Vault MCP server (stdio, JSON-RPC 2.0, newline-delimited).

Lets MCP-capable AI agents use the vault as long-term memory:

  VAULT_DB=vault.db VAULT_API_TOKEN=mv_... python3 mcp_server.py

Auth (pick one):
  VAULT_API_TOKEN                 token created in the web UI / CLI (recommended;
                                  acts as that user: same organization + role)
  VAULT_USER + VAULT_USER_PASSWORD  account login
Optional: VAULT_PASSWORD = record-encryption unlock password.

Tools: search_memory, add_memory, get_record, list_recent.
Encrypted records stay masked unless VAULT_PASSWORD unlocks them; ciphertext
is never returned. Example client config:

  {"mcpServers": {"memory-vault": {
      "command": "python3", "args": ["/path/to/mcp_server.py"],
      "env": {"VAULT_DB": "/path/to/vault.db", "VAULT_API_TOKEN": "mv_..."}}}}
"""
import json, os, sys
from vault import Vault, PermissionDenied

TOOLS = [
    {"name": "search_memory",
     "description": "Search this organization's memory. All words must match "
                    "(tokenized AND); use \"quoted phrases\" for exact phrases. "
                    "Ranked by relevance. Encrypted records are masked unless unlocked.",
     "inputSchema": {"type": "object", "properties": {
         "query": {"type": "string"},
         "category": {"type": "string"},
         "tag": {"type": "string"},
         "limit": {"type": "integer", "default": 10}},
         "required": ["query"]}},
    {"name": "add_memory",
     "description": "Save a new memory record (requires editor/admin role). "
                    "Set encrypt=true with a password to hide title/tags/body.",
     "inputSchema": {"type": "object", "properties": {
         "title": {"type": "string"}, "content": {"type": "string"},
         "category": {"type": "string", "default": "general"},
         "tags": {"type": "string", "default": ""},
         "encrypt": {"type": "boolean", "default": False},
         "password": {"type": "string"}},
         "required": ["title", "content"]}},
    {"name": "get_record",
     "description": "Get one record by id (own organization only).",
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "integer"}}, "required": ["id"]}},
    {"name": "list_recent",
     "description": "List the most recent records in this organization.",
     "inputSchema": {"type": "object", "properties": {
         "limit": {"type": "integer", "default": 10}}}},
]

def make_vault(password=None):
    db = os.environ.get('VAULT_DB', 'vault.db')
    probe = Vault(db)
    token = os.environ.get('VAULT_API_TOKEN')
    if token:
        user = probe.authenticate_token(token)
    elif os.environ.get('VAULT_USER'):
        user = probe.authenticate(os.environ['VAULT_USER'],
                                  os.environ.get('VAULT_USER_PASSWORD', ''))
    elif not probe.has_users():
        user = None  # legacy local single-user mode
    else:
        user = None
    if probe.has_users() and not user:
        raise PermissionDenied(
            "MCP auth failed: set VAULT_API_TOKEN or VAULT_USER/VAULT_USER_PASSWORD")
    return Vault(db, password or os.environ.get('VAULT_PASSWORD'), user=user)

def call_tool(name, args):
    args = args or {}
    v = make_vault(args.get('password'))
    if name == 'search_memory':
        rows = v.search(args.get('query', ''), category=args.get('category'),
                        tag=args.get('tag'), limit=int(args.get('limit', 10)))
        return {"records": rows, "count": len(rows)}
    if name == 'add_memory':
        rid = v.add(args.get('title', ''), args.get('content', ''),
                    args.get('category', 'general') or 'general',
                    args.get('tags', ''), bool(args.get('encrypt')))
        return {"id": rid, "record": v.get(rid)}
    if name == 'get_record':
        rec = v.get(int(args['id']))
        if rec is None:
            raise ValueError("record not found")
        return {"record": rec, "versions": v.list_versions(int(args['id']))}
    if name == 'list_recent':
        rows = v.list_recent(int(args.get('limit', 10)))
        return {"records": rows, "count": len(rows)}
    raise ValueError(f"unknown tool: {name}")

def handle(msg):
    """One JSON-RPC message -> response dict or None (notifications)."""
    method = msg.get('method', '')
    mid = msg.get('id')
    if method.startswith('notifications/'):
        return None
    def result(payload):
        return {"jsonrpc": "2.0", "id": mid, "result": payload}
    def error(code, message):
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": code, "message": message}}
    if method == 'initialize':
        params = msg.get('params') or {}
        return result({
            "protocolVersion": params.get('protocolVersion', '2024-11-05'),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "ai-memory-vault", "version": "3.0.0"}})
    if method == 'ping':
        return result({})
    if method == 'tools/list':
        return result({"tools": TOOLS})
    if method == 'tools/call':
        params = msg.get('params') or {}
        try:
            out = call_tool(params.get('name'), params.get('arguments'))
            return result({"content": [{"type": "text",
                                        "text": json.dumps(out, ensure_ascii=False)}],
                           "isError": False})
        except (PermissionDenied, ValueError, KeyError, TypeError) as exc:
            return result({"content": [{"type": "text", "text": f"error: {exc}"}],
                           "isError": True})
    return error(-32601, f"method not found: {method}")

def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()

if __name__ == '__main__':
    main()
