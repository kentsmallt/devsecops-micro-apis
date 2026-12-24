"""DevSecOps Micro-APIs — unified FastAPI service over three vendored pure-Python engines.

Endpoints
  GET  /healthz
  POST /v1/geo-audit     (1-25 URLs)              engine: apify-ai-readiness-geo-auditor
  POST /v1/email-verify  (1-50 emails/domains)    engine: apify-email-mx-verifier
  POST /v1/mcp-audit     (1-20 mcp.json/repo/URL) engine: apify-mcp-security-auditor
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Union

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from engines.email_engine.verifier import verify_batch
from engines.geo_engine.auditor import audit_batch as geo_audit_batch
from engines.mcp_engine.auditor import audit_batch as mcp_audit_batch

from .security import SsrfGuardTransport, TokenBucketLimiter, check_auth, configured_auth

VERSION = "1.0.0"
MAX_BODY_BYTES = 1_000_000
STORE = "https://kentsmallt.github.io/devsecops-kits/"

app = FastAPI(
    max_body_size=MAX_BODY_BYTES,
    title="DevSecOps Micro-APIs",
    version=VERSION,
    description=(
        "Three deterministic security & deliverability APIs in one service: AI-Readiness/GEO audit, "
        "bulk email MX/SPF/DMARC verification, and MCP config security audit. SSRF-guarded outbound fetches; "
        "secrets in audited configs are redacted. Storefront: " + STORE
    ),
    contact={"name": "kentsmallt", "url": "https://github.com/kentsmallt/devsecops-micro-apis"},
    license_info={"name": "MIT", "url": "https://opensource.org/licenses/MIT"},
)

limiter = TokenBucketLimiter(int(os.environ.get("RATE_LIMIT_RPM", "60") or 60))
PUBLIC_PATHS = {"/healthz", "/openapi.json", "/docs", "/redoc", "/docs/oauth2-redirect"}

# Test hooks (never set in production): allow tests to inject mock transports.
TEST_HTTP_TRANSPORT: Any = None
TEST_RESOLVER: Any = None
TEST_DNS_LOOKUP: Any = None


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if path not in PUBLIC_PATHS:
        allowed, retry = limiter.allow(_client_ip(request))
        if not allowed:
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429,
                                headers={"Retry-After": str(max(1, int(retry + 0.999)))})
        if not check_auth(request.headers):
            return JSONResponse({"detail": "Missing or invalid API credentials"}, status_code=401)
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > MAX_BODY_BYTES:
        return JSONResponse({"detail": "Request body too large"}, status_code=413)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Cache-Control", "no-store")
    return response

_mcp_auditor = __import__("engines.mcp_engine.auditor", fromlist=["auditor"])
_SECRET_KEY_NAME = re.compile(r"(key|token|secret|passw|auth|credential|bearer)", re.I)


def _redact_mcp_rows(targets: list[Any], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Defense in depth: never echo an inline config (which may embed secrets) back in the
    'target' label, and mask env values whose names look secret if the engine left them verbatim."""
    redact = _mcp_auditor.redact
    patterns = [p for _label, p in getattr(_mcp_auditor, "SECRET_PATTERNS", [])]
    for t, row in zip(targets, rows):
        if isinstance(t, dict) or (isinstance(t, str) and t.lstrip()[:1] in "{["):
            row["target"] = "inline-config"
        for f in row.get("findings") or []:
            ev = f.get("evidence")
            if not isinstance(ev, str) or "***" in ev:
                continue
            loc = str(f.get("location") or "")
            key = loc.rsplit(".", 1)[-1]
            hit = any(re.search(p, ev) for p in patterns)
            if hit or ((".env." in loc + "." or ".headers." in loc + ".") and _SECRET_KEY_NAME.search(key) and len(ev) >= 8):
                f["evidence"] = redact(ev)
    return rows


# ---------------------------------------------------------------- models
class GeoAuditRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=25,
                            examples=[["https://apify.com", "stripe.com"]],
                            description="1-25 URLs or bare domains")
    checkWellKnown: bool = True
    checkPromptInjection: bool = True
    timeoutSeconds: float = Field(12.0, ge=3, le=30)


class EmailVerifyRequest(BaseModel):
    emails: list[str] = Field(..., min_length=1, max_length=50,
                              examples=[["ceo@google.com", "user@mailinator.com", "gmial.com"]],
                              description="1-50 email addresses or bare domains")
    timeoutSeconds: float = Field(5.0, ge=1, le=20)


McpTarget = Union[str, dict[str, Any]]


class McpAuditRequest(BaseModel):
    targets: list[McpTarget] = Field(
        ..., min_length=1, max_length=20,
        examples=[[{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}}},
                   "modelcontextprotocol/servers"]],
        description="1-20 targets: raw mcp.json (string or object), GitHub owner/repo, or public https URL")
    timeoutSeconds: float = Field(12.0, ge=3, le=30)

    @field_validator("targets")
    @classmethod
    def _size(cls, v: list[McpTarget]) -> list[McpTarget]:
        for t in v:
            blob = t if isinstance(t, str) else json.dumps(t)
            if len(blob) > 200_000:
                raise ValueError("each target must be <= 200,000 characters")
        return v


class BatchResponse(BaseModel):
    count: int
    results: list[dict[str, Any]]


# ---------------------------------------------------------------- routes
@app.get("/healthz", tags=["system"], summary="Liveness and service info")
async def healthz() -> dict[str, Any]:
    auth_on = bool(configured_auth())
    return {
        "status": "ok",
        "version": VERSION,
        "endpoints": ["/healthz", "/v1/geo-audit", "/v1/email-verify", "/v1/mcp-audit", "/openapi.json"],
        "auth": "required" if auth_on else "open (no marketplace secret configured; local/dev mode)",
        "authHeadersAccepted": [h for _e, hs, _s in configured_auth() for h in hs],
        "rateLimitRpm": limiter.rpm,
    }


@app.post("/v1/geo-audit", response_model=BatchResponse, tags=["audit"],
          summary="AI-Readiness / GEO / llms.txt / hidden prompt-injection audit (1-25 URLs)")
async def geo_audit(body: GeoAuditRequest) -> dict[str, Any]:
    transport = SsrfGuardTransport(TEST_HTTP_TRANSPORT, TEST_RESOLVER)
    results = await geo_audit_batch(
        body.urls, check_well_known=body.checkWellKnown, check_prompt_injection=body.checkPromptInjection,
        max_concurrency=5, timeout_seconds=body.timeoutSeconds, transport=transport)
    for r in results:
        err = str(r.get("error") or "")
        if "SSRF" in err or "blocked" in err:
            r["status"] = "blocked"
    return {"count": len(results), "results": results}


@app.post("/v1/email-verify", response_model=BatchResponse, tags=["audit"],
          summary="Bulk email/domain MX, SPF, DMARC, disposable, typo & deliverability check (1-50)")
async def email_verify(body: EmailVerifyRequest) -> dict[str, Any]:
    results = await verify_batch(body.emails, timeout_seconds=body.timeoutSeconds, lookup=TEST_DNS_LOOKUP)
    return {"count": len(results), "results": results}


@app.post("/v1/mcp-audit", response_model=BatchResponse, tags=["audit"],
          summary="MCP config security audit: tool poisoning, secrets (redacted), unpinned packages (1-20)")
async def mcp_audit(body: McpAuditRequest) -> dict[str, Any]:
    results = await mcp_audit_batch(body.targets, max_concurrency=5, timeout_seconds=body.timeoutSeconds,
                                    resolver=TEST_RESOLVER, transport=TEST_HTTP_TRANSPORT)
    results = _redact_mcp_rows(list(body.targets)[:len(results)], results)
    return {"count": len(results), "results": results}
