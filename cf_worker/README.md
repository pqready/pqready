# pqready MCP — Cloudflare Worker

> **Status: experimental, not deployed.** The upstream deployment at
> `mcp.pqready.app` does not currently exist. This directory ships the proxy
> code so operators can self-host; it is not a hosted service.

Thin auth + streaming proxy in front of a backend that runs
`pqready-mcp` over HTTP/SSE. The Python runtime cannot execute directly inside
a Worker, so this layer handles bearer-token auth and forwards everything else
to your backend (Cloud Run, Fly, VPS, etc.).

If you front `pqready-mcp` with this Worker (or any HTTP proxy), run the
server with `PQREADY_MCP_REMOTE=1`. That mode registers only `scan_tls_endpoint`
and refuses targets that resolve to loopback, private, link-local, CGNAT, or
metadata addresses — see `pqready/mcp_server.py` for the full address filter.

## Endpoints

| Route        | Auth     | Description                                   |
| ------------ | -------- | --------------------------------------------- |
| `GET /health`| none     | Liveness probe — returns `{status, version}`. |
| `POST /mcp`  | Bearer   | Forwarded verbatim to `PQREADY_BACKEND_URL`.  |

## Configuration

`wrangler.toml`:

```toml
[vars]
PQREADY_BACKEND_URL = "https://your-backend.example/mcp"
```

Set the bearer token as a secret:

```bash
wrangler secret put PQREADY_API_TOKEN
```

## Develop & deploy

```bash
npm install
npm run dev      # local dev server
npm run deploy   # publish to Cloudflare (operators only)
```

## Client usage

```bash
curl https://mcp.pqready.app/mcp \
  -H "Authorization: Bearer $PQREADY_API_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```
