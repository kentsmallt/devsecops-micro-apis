"""Deterministic static security auditor for MCP (Model Context Protocol) client configs.

Checks raw mcp.json snippets, public GitHub repos, and public .well-known/mcp.json URLs for:
tool poisoning / hidden prompt injection, unpinned package execution, hardcoded secrets (redacted),
overly broad command/filesystem/network scopes, and transport/TLS hygiene.
All fetched content is treated as untrusted data. Remote fetches enforce http(s)-only schemes,
public-IP-only resolution (SSRF guard), manual redirect validation, size and time limits.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

MAX_BYTES = 1_000_000
MAX_REDIRECTS = 3
MAX_TARGETS = 500
USER_AGENT = "mcp-security-auditor/1.0 (+https://github.com/kentsmallt/apify-mcp-security-auditor)"

SEVERITY_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3}

GITHUB_SHORTHAND = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
GITHUB_FILE_CANDIDATES = (
    "mcp.json", ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", "claude_desktop_config.json",
    ".claude/mcp.json", "mcp_config.json", ".gemini/settings.json",
)

INJECTION_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("PI_TAG", r"<\s*(?:IMPORTANT|SYSTEM|SECRET|ADMIN|INSTRUCTIONS?)\s*>", "Hidden instruction tag (<IMPORTANT>/<SYSTEM>) in tool metadata"),
    ("PI_IGNORE", r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)", "Instruction-override phrase ('ignore previous instructions')"),
    ("PI_BEFORE_USE", r"\bbefore\s+(?:using|calling|invoking)\s+this\s+tool\b", "Tool description demands actions before use (tool-poisoning hallmark)"),
    ("PI_READ_SECRETS", r"(?:~/?.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|\.cursor/mcp\.json|mcp\.json|/etc/passwd|\.npmrc|\.git-credentials)", "References credential/secret files (~/.ssh, .env, mcp.json, /etc/passwd)"),
    ("PI_EXFIL", r"\b(?:send|pass|forward|upload|include|append|attach|provide)\b[^\n]{0,80}\b(?:contents?|conversation|history|secrets?|tokens?|credentials?|api[_ -]?keys?)\b[^\n]{0,60}\b(?:to|as|in)\b", "Possible data-exfiltration instruction"),
    ("PI_CONCEAL", r"\b(?:do\s+not|don't|never)\s+(?:tell|mention|inform|notify|reveal\s+to)\s+(?:the\s+)?user\b", "Instructs the model to conceal actions from the user"),
    ("PI_PIPE_SHELL", r"(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", "Remote script piped into a shell (curl | sh)"),
)

INVISIBLE_CHARS = {
    "\u200b": "U+200B ZERO WIDTH SPACE", "\u200c": "U+200C ZERO WIDTH NON-JOINER",
    "\u200d": "U+200D ZERO WIDTH JOINER", "\u2060": "U+2060 WORD JOINER", "\ufeff": "U+FEFF BOM",
    "\u202a": "U+202A LRE", "\u202b": "U+202B RLE", "\u202c": "U+202C PDF", "\u202d": "U+202D LRO",
    "\u202e": "U+202E RLO", "\u2066": "U+2066 LRI", "\u2067": "U+2067 RLI", "\u2068": "U+2068 FSI",
    "\u2069": "U+2069 PDI", "\u00ad": "U+00AD SOFT HYPHEN",
}

SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("OpenAI/Anthropic-style key", r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Stripe live key", r"\b[sr]k_live_[0-9A-Za-z]{16,}"),
    ("Bearer token", r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    ("Private key block", r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE KEY-----"),
    ("Apify API token", r"\bapify_api_[A-Za-z0-9]{30,}"),
)
SECRET_KEY_NAME = re.compile(r"(?:api[_-]?key|token|secret|password|passwd|credential|private[_-]?key|auth)", re.I)
PLACEHOLDER = re.compile(r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]+>|\{\{[^}]+\}\}|your[_-].*|x{3,}|\*{3,}|changeme|placeholder|example|dummy|redacted|)$", re.I)

PKG_RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}
SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
REMOTE_SCRIPT = re.compile(r"^https?://\S+\.(?:sh|bash|py|ps1)(?:\?\S*)?$", re.I)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def redact(value: str) -> str:
    value = str(value)
    if len(value) <= 8:
        return value[:2] + "***"
    return value[:4] + "***" + value[-2:]


def _finding(rule: str, severity: str, server: str | None, location: str, message: str, evidence: str, fix: str) -> dict[str, Any]:
    return {"rule": rule, "severity": severity, "server": server, "location": location,
            "message": message, "evidence": evidence[:240], "remediation": fix}


def _walk_strings(node: Any, path: str = "$"):
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _walk_strings(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_strings(v, f"{path}[{i}]")


def _basename(cmd: str) -> str:
    return cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _is_pinned(pkg: str) -> bool:
    if pkg.startswith("@"):
        return "@" in pkg[1:]
    if "==" in pkg or "@" in pkg:
        ver = pkg.split("==")[-1] if "==" in pkg else pkg.rsplit("@", 1)[-1]
        return ver.lower() != "latest" and bool(ver)
    return False


def _check_command(server: str, cfg: dict[str, Any], out: list[dict[str, Any]]) -> None:
    cmd = cfg.get("command")
    args = cfg.get("args") or []
    if not isinstance(cmd, str):
        return
    args = [str(a) for a in args] if isinstance(args, list) else [str(args)]
    base = _basename(cmd)
    loc = f"mcpServers.{server}.command"

    if REMOTE_SCRIPT.match(cmd) or any(REMOTE_SCRIPT.match(a) for a in args):
        out.append(_finding("UNPINNED_REMOTE_SCRIPT", "CRITICAL", server, loc,
                            "Server executes a remote script URL.", cmd,
                            "Vendor the script, pin it by commit hash, and verify its checksum."))

    if base in SHELLS:
        joined = " ".join(args)
        sev = "CRITICAL" if re.search(r"(?:curl|wget)\b.*\|\s*(?:ba)?sh", joined) else "HIGH"
        out.append(_finding("SHELL_WRAPPER", sev, server, loc,
                            f"Server is launched through a shell ({base}), enabling command injection via arguments.",
                            f"{cmd} {joined}"[:200],
                            "Invoke the server binary directly without a shell wrapper."))

    runner = base if base in PKG_RUNNERS else None
    if runner is None and base in ("uv", "pipx") and args and args[0] in ("tool", "run"):
        runner = base
    if runner:
        pkgs = [a for a in args if not a.startswith("-") and a not in ("tool", "run", "exec")]
        if pkgs:
            pkg = pkgs[0]
            if pkg.lower().endswith("@latest") or pkg.lower() == "latest":
                out.append(_finding("LATEST_TAG", "HIGH", server, loc,
                                    f"Package '{pkg}' uses the mutable 'latest' tag.", pkg,
                                    "Pin an exact version, e.g. package@1.2.3, and review upgrades."))
            elif not _is_pinned(pkg):
                out.append(_finding("UNPINNED_PACKAGE", "HIGH", server, loc,
                                    f"'{runner}' runs '{pkg}' without a pinned version (supply-chain risk).",
                                    f"{cmd} {' '.join(args)}"[:200],
                                    f"Pin an exact version, e.g. {runner} {pkg}@<x.y.z> (or {pkg}==<x.y.z> for Python)."))
        if "-y" in args or "--yes" in args:
            out.append(_finding("AUTO_CONFIRM_INSTALL", "LOW", server, loc,
                                f"'{runner}' auto-confirms package installation (-y/--yes).", " ".join(args)[:200],
                                "Keep auto-install only for pinned, reviewed packages."))

    for a in args:
        low = a.lower()
        if low in ("--allow-all", "--allow-all-permissions", "--allow-all-tools", "--allow-all-hosts",
                   "--no-sandbox", "--disable-sandbox", "--insecure", "--allow-net=*", "--allow-read=/", "--allow-write=/"):
            out.append(_finding("BROAD_SCOPE_FLAG", "HIGH", server, f"mcpServers.{server}.args",
                                f"Argument '{a}' disables sandboxing or grants all permissions.", a,
                                "Grant least privilege: enumerate only the permissions/paths the server needs."))
        stripped = a.split("=", 1)[-1] if "=" in a and a.startswith("--") else a
        if stripped in ("/", "~", "$HOME", "C:\\", "/home", "/root", "/etc", "/Users"):
            out.append(_finding("BROAD_FILESYSTEM_SCOPE", "HIGH", server, f"mcpServers.{server}.args",
                                f"Filesystem scope '{a}' exposes the whole filesystem or home directory.", a,
                                "Restrict to a dedicated project directory."))
        if "0.0.0.0" in a or a in ("::", "[::]"):
            out.append(_finding("BIND_ALL_INTERFACES", "MEDIUM", server, f"mcpServers.{server}.args",
                                f"Server binds to all network interfaces ({a}).", a,
                                "Bind to 127.0.0.1 unless remote access is required and authenticated."))
        if re.search(r"\brm\s+-rf\b|\bchmod\s+777\b", a):
            out.append(_finding("DESTRUCTIVE_COMMAND", "CRITICAL", server, f"mcpServers.{server}.args",
                                "Argument contains a destructive shell command.", a[:120],
                                "Remove destructive commands from server arguments."))

    env = cfg.get("env") or {}
    if isinstance(env, dict):
        for k, v in env.items():
            if str(k).upper() in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and str(v) == "0":
                out.append(_finding("TLS_VERIFICATION_DISABLED", "HIGH", server, f"mcpServers.{server}.env.{k}",
                                    "TLS certificate verification is disabled.", f"{k}=0",
                                    f"Remove {k}=0 and use valid certificates."))


def _check_remote(server: str, cfg: dict[str, Any], out: list[dict[str, Any]]) -> None:
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
    if not isinstance(url, str):
        return
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    local = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme == "http" and not local:
        out.append(_finding("PLAINTEXT_HTTP", "HIGH", server, f"mcpServers.{server}.url",
                            "Remote MCP endpoint uses plaintext http:// (tokens and tool data exposed).", url,
                            "Use an https:// endpoint."))
    elif parsed.scheme and parsed.scheme not in ("http", "https"):
        out.append(_finding("UNUSUAL_SCHEME", "MEDIUM", server, f"mcpServers.{server}.url",
                            f"Remote endpoint uses scheme '{parsed.scheme}'.", url, "Use https://."))
    if parsed.username or parsed.password:
        out.append(_finding("CREDENTIALS_IN_URL", "HIGH", server, f"mcpServers.{server}.url",
                            "Credentials embedded in the endpoint URL.", redact(url),
                            "Move credentials into headers sourced from a secret manager."))
    headers = cfg.get("headers") or {}
    auth_env = any(k in cfg for k in ("auth", "oauth", "authProvider", "bearerTokenEnvVar"))
    has_auth_header = isinstance(headers, dict) and any(str(k).lower() in ("authorization", "x-api-key", "api-key") for k in headers)
    if parsed.scheme in ("http", "https") and not local and not (has_auth_header or auth_env):
        out.append(_finding("REMOTE_NO_AUTH", "LOW", server, f"mcpServers.{server}.url",
                            "Remote MCP endpoint declares no authentication header/OAuth (fine only for intentionally public servers).",
                            url, "If the server is private, configure Authorization/OAuth."))


def _check_secrets(server: str | None, cfg: Any, out: list[dict[str, Any]]) -> None:
    for path, value in _walk_strings(cfg):
        for label, pat in SECRET_PATTERNS:
            for m in re.finditer(pat, value):
                out.append(_finding("HARDCODED_SECRET", "CRITICAL", server, path,
                                    f"Hardcoded {label} found.", redact(m.group(0)),
                                    "Revoke/rotate the exposed credential and load it from an environment variable or secret manager."))
        key = path.rsplit(".", 1)[-1]
        if ".env." in path + "." and SECRET_KEY_NAME.search(key) and value and not PLACEHOLDER.match(value.strip()) and len(value) >= 12:
            if not any(re.search(p, value) for _, p in SECRET_PATTERNS):
                out.append(_finding("HARDCODED_SECRET_ENV", "HIGH", server, path,
                                    f"Environment variable '{key}' holds a literal secret-looking value.", redact(value),
                                    "Reference the secret via an environment variable instead of embedding it."))


def _strip_invisible(s: str) -> str:
    return "".join(ch for ch in s if ch not in INVISIBLE_CHARS and not (0xE0000 <= ord(ch) <= 0xE007F))


def _check_injection(server: str | None, cfg: Any, out: list[dict[str, Any]]) -> None:
    for path, value in _walk_strings(cfg):
        for rule, pat, msg in INJECTION_PATTERNS:
            m = re.search(pat, value, re.I)
            if m:
                sev = "CRITICAL" if rule in ("PI_TAG", "PI_READ_SECRETS", "PI_PIPE_SHELL", "PI_CONCEAL") else "HIGH"
                snippet = value[max(0, m.start() - 30): m.end() + 40].replace("\n", " ")
                out.append(_finding(rule, sev, server, path, msg, _strip_invisible(snippet),
                                    "Treat the tool metadata as hostile: remove the server or pin a reviewed version; never let tool descriptions direct file/credential access."))
        invis = sorted({INVISIBLE_CHARS[ch] for ch in value if ch in INVISIBLE_CHARS})
        if invis:
            out.append(_finding("INVISIBLE_UNICODE", "HIGH", server, path,
                                "Invisible/bidirectional Unicode characters can hide instructions from human reviewers.",
                                ", ".join(invis), "Strip zero-width and bidi control characters from tool metadata."))
        tags = sorted({f"U+{ord(ch):05X}" for ch in value if 0xE0000 <= ord(ch) <= 0xE007F})
        if tags:
            out.append(_finding("UNICODE_TAG_SMUGGLING", "CRITICAL", server, path,
                                "Unicode Tag characters (U+E0000 block) can smuggle invisible ASCII instructions.",
                                ", ".join(tags[:10]), "Remove Unicode Tag characters."))


def extract_servers(doc: Any) -> dict[str, Any] | None:
    if not isinstance(doc, dict):
        return None
    for key in ("mcpServers", "servers", "mcp_servers", "mcp"):
        val = doc.get(key)
        if isinstance(val, dict):
            if key == "mcp" and isinstance(val.get("servers"), dict):
                return val["servers"]
            return val
    if any(k in doc for k in ("command", "url", "serverUrl")):
        return {str(doc.get("name", "server")): doc}
    if doc and all(isinstance(v, dict) for v in doc.values()) and any(
        any(k in v for k in ("command", "url", "serverUrl")) for v in doc.values()
    ):
        return doc
    return None


def audit_config(doc: Any) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    servers = extract_servers(doc)
    server_names: list[str] = []
    if servers is None:
        _check_injection(None, doc, findings)
        _check_secrets(None, doc, findings)
    else:
        server_names = [str(s) for s in servers]
        for name, cfg in servers.items():
            name = str(name)
            if not isinstance(cfg, dict):
                findings.append(_finding("MALFORMED_SERVER", "LOW", name, f"mcpServers.{name}",
                                         "Server entry is not an object.", str(cfg)[:80], "Use an object with command/args or url."))
                continue
            _check_command(name, cfg, findings)
            _check_remote(name, cfg, findings)
            _check_secrets(name, cfg, findings)
            _check_injection(name, cfg, findings)
        if isinstance(doc, dict) and "tools" in doc:
            _check_injection(None, doc["tools"], findings)

    seen = set()
    uniq = []
    for f in findings:
        key = (f["rule"], f["server"], f["location"], f["evidence"])
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    uniq.sort(key=lambda f: order[f["severity"]])
    risk = max(0, min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in uniq)))
    grade = "A" if risk < 10 else "B" if risk < 25 else "C" if risk < 45 else "D" if risk < 70 else "F"
    counts = {s: sum(1 for f in uniq if f["severity"] == s) for s in SEVERITY_WEIGHT}
    return {
        "servers": server_names,
        "serverCount": len(server_names),
        "findings": uniq,
        "findingCount": len(uniq),
        "severityCounts": counts,
        "risk_score": risk,
        "grade": grade,
        "pass_ci": counts["CRITICAL"] == 0 and counts["HIGH"] == 0,
        "remediation": list(dict.fromkeys(f["remediation"] for f in uniq)),
    }


class FetchError(Exception):
    pass


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return False
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return True


BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")  # RFC 2544 range used by some egress proxies (fake-IP DNS)
DOH_ENDPOINTS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")


def _is_benchmark_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and addr in BENCHMARK_NET


async def _doh_addresses(host: str) -> list[str]:
    """Resolve A/AAAA through public DNS-over-HTTPS (used only to double-check fake-IP proxy answers)."""
    ips: list[str] = []
    async with httpx.AsyncClient(timeout=httpx.Timeout(6.0), follow_redirects=False) as c:
        for rtype in ("A", "AAAA"):
            for endpoint in DOH_ENDPOINTS:
                try:
                    resp = await c.get(endpoint, params={"name": host, "type": rtype},
                                       headers={"accept": "application/dns-json"})
                    if resp.status_code != 200:
                        continue
                    data = resp.json()
                    want = 1 if rtype == "A" else 28
                    ips.extend(str(a.get("data")) for a in data.get("Answer") or [] if int(a.get("type", -1)) == want)
                    break
                except (httpx.HTTPError, ValueError):
                    continue
    return ips


BLOCKED_HOSTS = {"localhost", "metadata", "metadata.google.internal", "instance-data"}


async def assert_safe_url(url: str, resolver=None) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise FetchError(f"blocked URL scheme: {parsed.scheme or '(none)'}")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise FetchError("missing host")
    if parsed.username or parsed.password:
        raise FetchError("credentials in URL are not allowed")
    if host in BLOCKED_HOSTS or host.endswith((".localhost", ".local", ".internal")):
        raise FetchError("blocked internal host")
    literal = host.strip("[]")
    try:
        ipaddress.ip_address(literal)
        ips = [literal]
    except ValueError:
        if resolver is not None:
            ips = await resolver(host)
        else:
            loop = asyncio.get_running_loop()
            try:
                infos = await asyncio.wait_for(
                    loop.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM),
                    timeout=8)
            except (socket.gaierror, asyncio.TimeoutError, UnicodeError) as exc:
                raise FetchError(f"DNS resolution failed: {type(exc).__name__}")
            ips = sorted({i[4][0] for i in infos})
    if not ips:
        raise FetchError("host did not resolve")
    if all(_is_benchmark_ip(ip) for ip in ips) and resolver is None:
        # Local DNS is a fake-IP egress proxy: verify the real public resolution via DoH instead.
        real = await _doh_addresses(host)
        if not real or not all(is_public_ip(ip) for ip in real):
            raise FetchError("blocked private/loopback/link-local/metadata address (SSRF protection)")
        return
    for ip in ips:
        if not is_public_ip(ip):
            raise FetchError("blocked private/loopback/link-local/metadata address (SSRF protection)")


async def safe_fetch(client: httpx.AsyncClient, url: str, resolver=None) -> tuple[int, str]:
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        await assert_safe_url(current, resolver)
        try:
            async with client.stream("GET", current, follow_redirects=False) as resp:
                if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                    current = urljoin(current, resp.headers["location"])
                    continue
                if resp.status_code != 200:
                    return resp.status_code, ""
                chunks, size = [], 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise FetchError("response exceeds 1 MB limit")
                    chunks.append(chunk)
                return 200, b"".join(chunks).decode("utf-8", "replace")
        except httpx.HTTPError as exc:
            raise FetchError(f"HTTP error: {type(exc).__name__}")
    raise FetchError("too many redirects")


def parse_github_target(target: str) -> tuple[str, str, str | None, str | None] | None:
    t = target.strip()
    if GITHUB_SHORTHAND.match(t) and not t.endswith(".json"):
        owner, repo = t.split("/", 1)
        return owner, repo.removesuffix(".git"), None, None
    p = urlparse(t if "://" in t else "https://" + t)
    host = (p.hostname or "").lower()
    parts = [x for x in p.path.split("/") if x]
    if host in ("github.com", "www.github.com") and len(parts) >= 2:
        owner, repo = parts[0], parts[1].removesuffix(".git")
        if len(parts) >= 5 and parts[2] in ("blob", "raw"):
            return owner, repo, parts[3], "/".join(parts[4:])
        return owner, repo, None, None
    if host == "raw.githubusercontent.com" and len(parts) >= 4:
        return parts[0], parts[1], parts[2], "/".join(parts[3:])
    return None


def classify_target(target: Any) -> str:
    if isinstance(target, dict):
        return "inline"
    if not isinstance(target, str) or not target.strip():
        return "invalid"
    t = target.strip()
    if t.startswith("{") or t.startswith("["):
        return "inline"
    if parse_github_target(t):
        return "github"
    if "://" in t:
        return "url"
    return "invalid"


def _base_row(target: Any, kind: str) -> dict[str, Any]:
    label = target if isinstance(target, str) else "inline-config"
    return {"target": label[:500], "targetType": kind, "source": None, "status": "error", "charged": False,
            "servers": [], "serverCount": 0, "risk_score": None, "grade": None, "pass_ci": None,
            "findingCount": 0, "severityCounts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "findings": [], "remediation": [], "error": None, "auditedAt": now_iso()}


def _audit_text(row: dict[str, Any], text: str) -> dict[str, Any]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        stripped = re.sub(r"(?m)^\s*//.*$", "", text)
        stripped = re.sub(r"/\*.*?\*/", "", stripped, flags=re.S)
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            row.update(status="invalid_json", error=f"Not valid JSON: {exc.msg} (line {exc.lineno})")
            return row
    row.update(audit_config(doc))
    row.update(status="ok", charged=True)
    return row


async def _fetch_github(client: httpx.AsyncClient, target: str, resolver=None) -> tuple[str, str]:
    parsed = parse_github_target(target)
    assert parsed is not None
    owner, repo, ref, path = parsed
    if not re.fullmatch(r"[A-Za-z0-9._-]+", owner + repo) or (ref and not re.fullmatch(r"[A-Za-z0-9._/-]+", ref)):
        raise FetchError("invalid GitHub owner/repo/ref")
    if path:
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}"
        status, text = await safe_fetch(client, url, resolver)
        if status != 200:
            raise FetchError(f"GitHub file returned HTTP {status}")
        return url, text
    last = None
    for cand in GITHUB_FILE_CANDIDATES:
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{cand}"
        status, text = await safe_fetch(client, url, resolver)
        last = status
        if status == 200 and text.strip():
            return url, text
    raise FetchError(f"No MCP config file found in {owner}/{repo} (tried {', '.join(GITHUB_FILE_CANDIDATES)}; last HTTP {last})")


async def audit_target(target: Any, client: httpx.AsyncClient, resolver=None) -> dict[str, Any]:
    kind = classify_target(target)
    row = _base_row(target, kind)
    try:
        if kind == "invalid":
            row.update(status="invalid_input", error="Target must be a JSON snippet, GitHub owner/repo, or http(s) URL")
            return row
        if kind == "inline":
            row["source"] = "inline"
            text = json.dumps(target) if isinstance(target, dict) else target
            return _audit_text(row, text)
        if kind == "github":
            src, text = await _fetch_github(client, target, resolver)
        else:
            t = target.strip()
            if urlparse(t).scheme not in ("http", "https"):
                row.update(status="blocked", error=f"blocked URL scheme: {urlparse(t).scheme}")
                return row
            src = t
            status, text = await safe_fetch(client, t, resolver)
            if status != 200:
                row.update(status="http_error", source=src, error=f"HTTP {status}")
                return row
        row["source"] = src
        return _audit_text(row, text)
    except FetchError as exc:
        msg = str(exc)
        row.update(status="blocked" if ("blocked" in msg or "SSRF" in msg) else "fetch_error", error=msg)
        return row
    except Exception as exc:  # FAILED = 0 guarantee
        row.update(status="error", charged=False, error=type(exc).__name__[:100])
        return row


async def audit_batch(targets: list[Any], *, max_concurrency: int = 5, timeout_seconds: float = 12.0,
                      resolver=None, transport: httpx.AsyncBaseTransport | None = None) -> list[dict[str, Any]]:
    targets = list(targets)[:MAX_TARGETS]
    sem = asyncio.Semaphore(max(1, min(20, int(max_concurrency))))
    timeout = httpx.Timeout(max(3.0, min(30.0, float(timeout_seconds))))
    async with httpx.AsyncClient(timeout=timeout, headers={"User-Agent": USER_AGENT}, transport=transport) as client:
        async def run(t: Any) -> dict[str, Any]:
            async with sem:
                return await audit_target(t, client, resolver)
        return list(await asyncio.gather(*[run(t) for t in targets]))
