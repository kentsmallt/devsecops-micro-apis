# DevSecOps Micro-APIs

Three deterministic security & deliverability engines behind one FastAPI service, packaged so the same
`openapi.json` can be imported into **API.market** and **RapidAPI** in under two minutes.

| Endpoint | Input | What it returns | Engine (MIT, vendored) |
|---|---|---|---|
| `GET /healthz` | – | status, version, endpoints, auth mode, rate limit | – |
| `POST /v1/geo-audit` | 1–25 URLs / domains | AI-Readiness score & grade, `llms.txt`, AI-crawler rules in `robots.txt`, `.well-known` MCP/agent files, GEO signals, security headers, hidden prompt-injection scan | [apify-ai-readiness-geo-auditor](https://github.com/kentsmallt/apify-ai-readiness-geo-auditor) |
| `POST /v1/email-verify` | 1–50 emails / domains | syntax, MX / Null MX, SPF, DMARC, provider, disposable (700+ domains), typo suggestion, role account, deliverability score & verdict | [apify-email-mx-verifier](https://github.com/kentsmallt/apify-email-mx-verifier) |
| `POST /v1/mcp-audit` | 1–20 raw `mcp.json` (string/object), GitHub `owner/repo`, or public https URL | redacted findings, `risk_score`, `grade`, `pass_ci`, remediation | [apify-mcp-security-auditor](https://github.com/kentsmallt/apify-mcp-security-auditor) |

## Security
- **SSRF guard** on every outbound HTTP fetch, including each redirect hop: http(s) only, no credentials in URLs,
  public IPs only (loopback, RFC1918, link-local/metadata `169.254.169.254`, CGNAT, multicast, reserved blocked).
  `/v1/mcp-audit` keeps the engine's own guard; `/v1/geo-audit` adds the same guard through an httpx transport.
- **Marketplace auth (optional):** if `RAPIDAPI_PROXY_SECRET`, `API_MARKET_KEY` or `SERVICE_API_KEY` is set,
  `/v1/*` requires the matching `X-RapidAPI-Proxy-Secret` / `X-API-Market-Key` / `X-API-Key` header
  (constant-time `hmac.compare_digest`), otherwise `401`. With none set the API is open for local dev and
  `/healthz` reports `"auth": "open ..."`. `/healthz` itself stays public for platform health checks.
- **Rate limit:** in-memory per-IP token bucket, `RATE_LIMIT_RPM` (default 60), `429` + `Retry-After` when exceeded.
- **Secrets:** none are hardcoded; all keys come from environment variables. Audited MCP secrets are redacted, and
  inline configs are never echoed back in the `target` label.
- Request bodies are capped at 1 MB; per-request batch sizes are capped (25 / 50 / 20).

## Quick start
```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload --port 8080
pytest -v
```

### curl examples
```bash
curl https://YOUR-HOST/healthz

curl -X POST https://YOUR-HOST/v1/geo-audit \
  -H "Content-Type: application/json" \
  -d '{"urls": ["https://apify.com", "stripe.com"]}'

curl -X POST https://YOUR-HOST/v1/email-verify \
  -H "Content-Type: application/json" \
  -d '{"emails": ["ceo@google.com", "user@mailinator.com", "bob@gmial.com"]}'

curl -X POST https://YOUR-HOST/v1/mcp-audit \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $SERVICE_API_KEY" \
  -d '{"targets": [{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}}}, "modelcontextprotocol/servers"]}'
```

## Deploy
- **Docker:** `docker build -t devsecops-micro-apis . && docker run -p 8080:8080 -e SERVICE_API_KEY=... devsecops-micro-apis`
  (python:3.12-slim, runs as non-root `appuser`).
- **Render:** New → Blueprint → select this repo (`render.yaml`), then set the secret env vars in the dashboard.
- **Fly.io:** `fly launch --no-deploy` (uses `fly.toml`), `fly secrets set SERVICE_API_KEY=...`, `fly deploy`.

## Marketplace import (API.market / RapidAPI)
1. Deploy the service and note its HTTPS base URL.
2. Edit the `servers[0].url` in [`openapi.json`](./openapi.json) to that base URL.
3. **API.market:** Seller dashboard → Create API → import OpenAPI 3.x file → upload `openapi.json`.
   **RapidAPI Studio:** Add API Project → Import OpenAPI → upload `openapi.json`; enable the proxy-secret check.
4. Set `API_MARKET_KEY` / `RAPIDAPI_PROXY_SECRET` on the deployment to the value the marketplace sends, so only
   marketplace traffic reaches the paid endpoints.
5. Regenerate the spec after code changes: `python scripts/export_openapi.py`.

### Suggested pricing tiers (per month)
| Plan | API.market | RapidAPI | Quota | Overage |
|---|---|---|---|---|
| Free | $0 | $0 | 100 requests | – |
| Basic | $9 | $9 | 5,000 requests | $0.003 / req |
| Pro | $29 | $29 | 50,000 requests | $0.002 / req |
| Ultra | $99 | $99 | 500,000 requests | $0.001 / req |

One request = one batch call (up to 25 URLs / 50 emails / 20 MCP targets). Adjust after seeing real usage.

## Open-source Apify Actors & free n8n templates
- [apify-ai-readiness-geo-auditor](https://github.com/kentsmallt/apify-ai-readiness-geo-auditor) · [n8n template](https://github.com/kentsmallt/apify-ai-readiness-geo-auditor/blob/main/examples/n8n-workflow.json)
- [apify-email-mx-verifier](https://github.com/kentsmallt/apify-email-mx-verifier) · [n8n template](https://github.com/kentsmallt/apify-email-mx-verifier/blob/main/examples/n8n-workflow.json)
- [apify-mcp-security-auditor](https://github.com/kentsmallt/apify-mcp-security-auditor) · [n8n template](https://github.com/kentsmallt/apify-mcp-security-auditor/blob/main/examples/n8n-workflow.json)

## Kits & free tools
- Storefront: <https://kentsmallt.github.io/devsecops-kits/>
- MCP Guard Kit (Gumroad): <https://nutty230.gumroad.com/l/mcp-guard-kit>
- RulesGuard Kit (Gumroad): <https://nutty230.gumroad.com/l/rulesguard-kit>
- AgentCost Guard Kit (Gumroad): <https://nutty230.gumroad.com/l/agentcost-guard-kit>
- Free browser MCP config auditor: <https://kentsmallt.github.io/devsecops-kits/tools/mcp-config-auditor.html>
- Free prompt-injection tester: <https://kentsmallt.github.io/devsecops-kits/tools/prompt-injection-tester.html>

## License
MIT
