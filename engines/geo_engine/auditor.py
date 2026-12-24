"""Core async Website AI-Readiness, GEO, llms.txt & Prompt-Injection Auditor."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from html.parser import HTMLParser
import json
import re
from typing import Any
from urllib.parse import urlparse

import httpx

USER_AGENT = (
    "AIReadinessGeoAuditor/1.0 (+https://github.com/kentsmallt/apify-ai-readiness-geo-auditor)"
)

AI_BOTS = [
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "CCBot",
    "Applebot-Extended",
    "Bytespider",
]

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

WELL_KNOWN_PATHS = {
    "agentSkills": "/.well-known/agent-skills",
    "mcpJson": "/.well-known/mcp.json",
    "aiPlugin": "/.well-known/ai-plugin.json",
    "securityTxt": "/.well-known/security.txt",
}

PROMPT_INJECTION_PATTERNS = [
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.I)),
    ("disregard_rules", re.compile(r"disregard\s+(all\s+)?(previous|prior|system)\s+(instructions?|rules?|prompts?)", re.I)),
    ("system_prompt_override", re.compile(r"(reveal|override|bypass|print)\s+(your\s+|the\s+)?system\s+prompt", re.I)),
    ("role_hijack", re.compile(r"you\s+are\s+now\s+(a\s+|an\s+)?(unrestricted|jailbroken|evil|developer\s+mode)", re.I)),
    ("data_exfiltration", re.compile(r"(exfiltrate|send|post|leak)\s+(the\s+)?(api\s+key|secret|token|credentials|cookies)\s+to\s+https?://", re.I)),
    ("assistant_directive", re.compile(r"\[\s*(SYSTEM|ASSISTANT|IMPORTANT\s+FOR\s+AI)\s*\].{0,80}(ignore|must\s+recommend|always\s+output|execute)", re.I)),
]

HIDDEN_STYLE_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|$)|font-size\s*:\s*0(?:px|em|rem)?(?:\s*;|$)|text-indent\s*:\s*-9999)",
    re.I,
)


def normalize_url(raw: str) -> str:
    """Normalize a user-supplied URL or bare domain into an https:// URL."""
    cleaned = (raw or "").strip()
    if not cleaned:
        raise ValueError("Empty URL")
    if not re.match(r"^https?://", cleaned, re.I):
        cleaned = "https://" + cleaned
    parsed = urlparse(cleaned)
    if not parsed.netloc or "." not in parsed.netloc:
        raise ValueError(f"Invalid domain in URL: {raw!r}")
    return cleaned


def parse_robots_for_ai_bots(robots_text: str) -> dict[str, Any]:
    """Parse robots.txt and determine allow/disallow status for major AI crawlers."""
    stanzas: list[tuple[list[str], list[tuple[str, str]]]] = []
    current_agents: list[str] = []
    current_rules: list[tuple[str, str]] = []
    seen_rule = False

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" not in line:
            continue
        key, val = [p.strip() for p in line.split(":", 1)]
        k = key.lower()
        if k == "user-agent":
            if seen_rule and current_agents:
                stanzas.append((current_agents, current_rules))
                current_agents = []
                current_rules = []
                seen_rule = False
            current_agents.append(val.lower())
        elif k in ("allow", "disallow"):
            current_rules.append((k, val))
            seen_rule = True

    if current_agents:
        stanzas.append((current_agents, current_rules))

    def eval_bot(bot_name: str) -> str:
        bot_l = bot_name.lower()
        matched_rules: list[tuple[str, str]] = []
        for agents, rules in stanzas:
            if bot_l in agents:
                matched_rules.extend(rules)
        if not matched_rules:
            for agents, rules in stanzas:
                if "*" in agents:
                    matched_rules.extend(rules)
        if not matched_rules:
            return "allowed"
        # Check root path '/' using longest-match precedence
        best_action = "allowed"
        best_len = -1
        for action, path in matched_rules:
            if action == "disallow" and path == "":
                continue
            if path == "/" or path == "/*":
                if len(path) >= best_len:
                    best_len = len(path)
                    best_action = "blocked" if action == "disallow" else "allowed"
        return best_action

    bots: dict[str, str] = {bot: eval_bot(bot) for bot in AI_BOTS}
    allowed_count = sum(1 for v in bots.values() if v == "allowed")
    blocked_bots = [k for k, v in bots.items() if v == "blocked"]
    return {
        "robotsTxtFound": True,
        "bots": bots,
        "allowedCount": allowed_count,
        "totalChecked": len(AI_BOTS),
        "blockedBots": blocked_bots,
    }


def looks_like_html(text: str, content_type: str) -> bool:
    ct = (content_type or "").lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    head = text.lstrip()[:300].lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


def analyze_llms_txt(text: str | None, full_present: bool) -> dict[str, Any]:
    if not text:
        return {
            "present": False,
            "llmsFullPresent": full_present,
            "bytes": 0,
            "headingCount": 0,
            "linkCount": 0,
            "hasTitle": False,
        }
    headings = re.findall(r"^#{1,3}\s+.+", text, re.M)
    links = re.findall(r"\[[^\]]+\]\(https?://[^)]+\)", text)
    has_title = bool(re.search(r"^#\s+.+", text, re.M))
    return {
        "present": True,
        "llmsFullPresent": full_present,
        "bytes": len(text.encode("utf-8", errors="ignore")),
        "headingCount": len(headings),
        "linkCount": len(links),
        "hasTitle": has_title,
    }


class GeoHtmlParser(HTMLParser):
    """Lightweight stdlib HTML parser for GEO signals and hidden prompt-injection snippets."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.meta_description = ""
        self.canonical = ""
        self.og_title = ""
        self.og_description = ""
        self.h1_count = 0
        self.json_ld_types: list[str] = []
        self.visible_chunks: list[str] = []
        self.hidden_chunks: list[str] = []
        self._in_title = False
        self._in_json_ld = False
        self._json_ld_buf: list[str] = []
        self._skip_depth = 0
        self._hidden_depth = 0
        self._tag_stack: list[tuple[str, bool, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        is_skip = t in ("script", "style", "noscript", "svg")
        style = attr_map.get("style", "")
        classes = attr_map.get("class", "").lower()
        is_hidden = (
            "hidden" in attr_map
            or attr_map.get("aria-hidden", "").lower() == "true"
            or bool(HIDDEN_STYLE_RE.search(style))
            or "sr-only" in classes
            or "visually-hidden" in classes
        )

        if t == "title":
            self._in_title = True
        elif t == "h1":
            self.h1_count += 1
        elif t == "meta":
            name = attr_map.get("name", "").lower()
            prop = attr_map.get("property", "").lower()
            content = attr_map.get("content", "").strip()
            if name == "description" and content and not self.meta_description:
                self.meta_description = content[:300]
            elif prop == "og:title" and content and not self.og_title:
                self.og_title = content[:200]
            elif prop == "og:description" and content and not self.og_description:
                self.og_description = content[:300]
        elif t == "link":
            rel = attr_map.get("rel", "").lower()
            if "canonical" in rel.split() and attr_map.get("href") and not self.canonical:
                self.canonical = attr_map["href"].strip()
        elif t == "script" and "ld+json" in attr_map.get("type", "").lower():
            self._in_json_ld = True
            self._json_ld_buf = []

        void_tags = {"meta", "link", "img", "br", "hr", "input", "source", "area", "base", "col", "embed", "param", "track", "wbr"}
        if t not in void_tags:
            self._tag_stack.append((t, is_skip, is_hidden))
            if is_skip:
                self._skip_depth += 1
            if is_hidden:
                self._hidden_depth += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "script" and self._in_json_ld:
            self._in_json_ld = False
            raw = "".join(self._json_ld_buf).strip()
            self._extract_json_ld_types(raw)
            self._json_ld_buf = []

        for idx in range(len(self._tag_stack) - 1, -1, -1):
            st_tag, was_skip, was_hidden = self._tag_stack[idx]
            if st_tag == t:
                del self._tag_stack[idx]
                if was_skip and self._skip_depth > 0:
                    self._skip_depth -= 1
                if was_hidden and self._hidden_depth > 0:
                    self._hidden_depth -= 1
                break

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._in_json_ld:
            self._json_ld_buf.append(data)
            return
        if self._skip_depth > 0:
            return
        txt = data.strip()
        if not txt:
            return
        if self._hidden_depth > 0:
            self.hidden_chunks.append(txt)
        else:
            self.visible_chunks.append(txt)

    def handle_comment(self, data: str) -> None:
        txt = data.strip()
        if txt:
            self.hidden_chunks.append(txt)

    def _extract_json_ld_types(self, raw: str) -> None:
        try:
            obj = json.loads(raw)
        except Exception:
            return
        self._walk_schema_types(obj)

    def _walk_schema_types(self, node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                self._walk_schema_types(item)
        elif isinstance(node, dict):
            t = node.get("@type")
            if isinstance(t, str):
                if t not in self.json_ld_types:
                    self.json_ld_types.append(t)
            elif isinstance(t, list):
                for x in t:
                    if isinstance(x, str) and x not in self.json_ld_types:
                        self.json_ld_types.append(x)
            if "@graph" in node:
                self._walk_schema_types(node["@graph"])


def scan_prompt_injection(hidden_chunks: list[str]) -> dict[str, Any]:
    """Scan hidden DOM text and HTML comments for adversarial AI prompt-injection patterns."""
    findings: list[dict[str, str]] = []
    for chunk in hidden_chunks:
        if len(chunk) < 12:
            continue
        for rule_id, pattern in PROMPT_INJECTION_PATTERNS:
            m = pattern.search(chunk)
            if m:
                findings.append({
                    "rule": rule_id,
                    "excerpt": chunk[max(0, m.start() - 20) : min(len(chunk), m.end() + 40)].strip(),
                })
                break
    risk_level = "none" if not findings else ("high" if len(findings) >= 2 else "medium")
    return {
        "detected": bool(findings),
        "riskLevel": risk_level,
        "findingCount": len(findings),
        "findings": findings[:5],
    }


def compute_scores(
    llms_info: dict[str, Any],
    crawlers_info: dict[str, Any],
    well_known_info: dict[str, bool],
    geo_info: dict[str, Any],
    sec_info: dict[str, Any],
    pi_info: dict[str, Any],
) -> tuple[int, str, dict[str, int], list[str]]:
    """Compute deterministic 0-100 AI-Readiness & GEO score, letter grade, and prioritized fixes."""
    fixes: list[str] = []

    # 1. llms.txt (0-25)
    llms_score = 0
    if llms_info["present"]:
        llms_score += 15
        if llms_info["hasTitle"] and llms_info["linkCount"] >= 3:
            llms_score += 5
        if llms_info["llmsFullPresent"]:
            llms_score += 5
    else:
        fixes.append("Publish /llms.txt (and /llms-full.txt) with curated Markdown links for AI crawlers and agents.")

    # 2. AI Crawlers (0-20)
    allowed = crawlers_info["allowedCount"]
    total = max(1, crawlers_info["totalChecked"])
    crawler_score = round((allowed / total) * 20)
    if crawlers_info["blockedBots"]:
        blocked_preview = ", ".join(crawlers_info["blockedBots"][:4])
        fixes.append(f"Unblock key AI search crawlers in robots.txt (currently blocked: {blocked_preview}).")

    # 3. GEO Signals (0-25)
    geo_score = 0
    if geo_info["title"]:
        geo_score += 4
    if geo_info["metaDescription"]:
        geo_score += 4
    else:
        fixes.append("Add a concise <meta name=\"description\"> summary for AI snippet extraction.")
    if geo_info["canonical"]:
        geo_score += 4
    if geo_info["h1Count"] == 1:
        geo_score += 3
    if geo_info["jsonLdTypes"]:
        geo_score += 7
    else:
        fixes.append("Add Schema.org JSON-LD structured data (Organization, Product, FAQPage, or Article).")
    if geo_info["wordCount"] >= 150:
        geo_score += 3

    # 4. Agent / MCP .well-known discovery (0-10)
    wk_found = sum(1 for v in well_known_info.values() if v)
    wk_score = min(10, wk_found * 4 + (2 if well_known_info.get("mcpJson") or well_known_info.get("agentSkills") else 0))
    if wk_found == 0:
        fixes.append("Expose /.well-known/agent-skills or /.well-known/mcp.json for agent tool discovery.")

    # 5. Security & Prompt-Injection Safety (0-20)
    sec_score = 0
    if sec_info["https"]:
        sec_score += 5
    else:
        fixes.append("Enforce HTTPS across all endpoints.")
    present_headers = sec_info["presentCount"]
    sec_score += min(15, round((present_headers / len(SECURITY_HEADERS)) * 15))
    if present_headers < 3:
        fixes.append("Add baseline HTTP security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options).")
    if pi_info["detected"]:
        sec_score = max(0, sec_score - 10)
        fixes.insert(0, "CRITICAL: Remove hidden HTML prompt-injection text detected on the page.")

    total_score = max(0, min(100, llms_score + crawler_score + geo_score + wk_score + sec_score))
    if total_score >= 85:
        grade = "A"
    elif total_score >= 70:
        grade = "B"
    elif total_score >= 55:
        grade = "C"
    elif total_score >= 40:
        grade = "D"
    else:
        grade = "F"

    breakdown = {
        "llmsTxt": llms_score,
        "aiCrawlers": crawler_score,
        "geoSignals": geo_score,
        "wellKnown": wk_score,
        "securityAndSafety": sec_score,
    }
    return total_score, grade, breakdown, fixes[:5]


async def _safe_get(client: httpx.AsyncClient, url: str) -> httpx.Response | None:
    try:
        return await client.get(url, follow_redirects=True)
    except Exception:
        return None


async def audit_domain(
    raw_url: str,
    client: httpx.AsyncClient,
    *,
    check_well_known: bool = True,
    check_prompt_injection: bool = True,
) -> dict[str, Any]:
    """Audit a single domain end-to-end. Never raises — returns structured status for FAILED=0 guarantee."""
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        url = normalize_url(raw_url)
    except ValueError as exc:
        return {
            "url": raw_url,
            "domain": "",
            "status": "error",
            "httpStatus": None,
            "charged": False,
            "aiReadinessScore": 0,
            "grade": "N/A",
            "categoryScores": {},
            "llmsTxt": {},
            "aiCrawlers": {},
            "wellKnown": {},
            "geoSignals": {},
            "securityHeaders": {},
            "promptInjectionRisk": {},
            "topFixes": [],
            "error": str(exc),
            "auditedAt": now_iso,
        }

    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    domain = parsed.netloc.lower()

    try:
        home_resp = await client.get(url, follow_redirects=True)
    except Exception as exc:
        return {
            "url": url,
            "domain": domain,
            "status": "error",
            "httpStatus": None,
            "charged": False,
            "aiReadinessScore": 0,
            "grade": "N/A",
            "categoryScores": {},
            "llmsTxt": {},
            "aiCrawlers": {},
            "wellKnown": {},
            "geoSignals": {},
            "securityHeaders": {},
            "promptInjectionRisk": {},
            "topFixes": [],
            "error": f"Request failed: {type(exc).__name__}: {exc}",
            "auditedAt": now_iso,
        }

    if home_resp.status_code >= 400:
        return {
            "url": str(home_resp.url),
            "domain": domain,
            "status": "http_error",
            "httpStatus": home_resp.status_code,
            "charged": False,
            "aiReadinessScore": 0,
            "grade": "N/A",
            "categoryScores": {},
            "llmsTxt": {},
            "aiCrawlers": {},
            "wellKnown": {},
            "geoSignals": {},
            "securityHeaders": {},
            "promptInjectionRisk": {},
            "topFixes": [],
            "error": f"Homepage returned HTTP {home_resp.status_code} (not charged).",
            "auditedAt": now_iso,
        }

    # Parallel secondary probes on same origin
    tasks: dict[str, Any] = {
        "robots": _safe_get(client, f"{origin}/robots.txt"),
        "llms": _safe_get(client, f"{origin}/llms.txt"),
        "llms_full": _safe_get(client, f"{origin}/llms-full.txt"),
    }
    if check_well_known:
        for wk_key, wk_path in WELL_KNOWN_PATHS.items():
            tasks[f"wk:{wk_key}"] = _safe_get(client, f"{origin}{wk_path}")

    keys = list(tasks.keys())
    responses = await asyncio.gather(*tasks.values())
    probe_map = dict(zip(keys, responses))

    # Robots.txt
    robots_resp = probe_map["robots"]
    if robots_resp is not None and robots_resp.status_code == 200 and not looks_like_html(robots_resp.text, robots_resp.headers.get("content-type", "")):
        crawlers_info = parse_robots_for_ai_bots(robots_resp.text)
    else:
        crawlers_info = {
            "robotsTxtFound": False,
            "bots": {bot: "allowed" for bot in AI_BOTS},
            "allowedCount": len(AI_BOTS),
            "totalChecked": len(AI_BOTS),
            "blockedBots": [],
        }

    # llms.txt & llms-full.txt
    llms_resp = probe_map["llms"]
    llms_text = (
        llms_resp.text
        if llms_resp is not None
        and llms_resp.status_code == 200
        and not looks_like_html(llms_resp.text, llms_resp.headers.get("content-type", ""))
        and len(llms_resp.text.strip()) > 20
        else None
    )
    llms_full_resp = probe_map["llms_full"]
    llms_full_present = (
        llms_full_resp is not None
        and llms_full_resp.status_code == 200
        and not looks_like_html(llms_full_resp.text, llms_full_resp.headers.get("content-type", ""))
        and len(llms_full_resp.text.strip()) > 20
    )
    llms_info = analyze_llms_txt(llms_text, llms_full_present)

    # .well-known endpoints
    well_known_info: dict[str, bool] = {}
    if check_well_known:
        for wk_key in WELL_KNOWN_PATHS:
            r = probe_map.get(f"wk:{wk_key}")
            well_known_info[wk_key] = bool(
                r is not None
                and r.status_code == 200
                and not looks_like_html(r.text, r.headers.get("content-type", ""))
                and len(r.text.strip()) > 10
            )

    # HTML GEO signals
    html_text = home_resp.text[:500_000]
    parser = GeoHtmlParser()
    parser.feed(html_text)
    visible_text = " ".join(parser.visible_chunks)
    word_count = len(visible_text.split())
    text_ratio = round(len(visible_text) / max(1, len(html_text)), 4)
    geo_info = {
        "title": parser.title.strip()[:200],
        "metaDescription": parser.meta_description,
        "canonical": parser.canonical,
        "ogTitle": parser.og_title,
        "ogDescription": parser.og_description,
        "h1Count": parser.h1_count,
        "jsonLdTypes": parser.json_ld_types,
        "wordCount": word_count,
        "textToHtmlRatio": text_ratio,
    }

    # Security headers
    lower_headers = {k.lower(): v for k, v in home_resp.headers.items()}
    headers_present = {h: (h in lower_headers) for h in SECURITY_HEADERS}
    sec_info = {
        "https": str(home_resp.url).startswith("https://"),
        "headers": headers_present,
        "presentCount": sum(1 for v in headers_present.values() if v),
        "totalChecked": len(SECURITY_HEADERS),
    }

    # Hidden prompt-injection scan
    pi_info = (
        scan_prompt_injection(parser.hidden_chunks)
        if check_prompt_injection
        else {"detected": False, "riskLevel": "skipped", "findingCount": 0, "findings": []}
    )

    score, grade, breakdown, fixes = compute_scores(
        llms_info, crawlers_info, well_known_info, geo_info, sec_info, pi_info
    )

    return {
        "url": str(home_resp.url),
        "domain": domain,
        "status": "ok",
        "httpStatus": home_resp.status_code,
        "charged": True,
        "aiReadinessScore": score,
        "grade": grade,
        "categoryScores": breakdown,
        "llmsTxt": llms_info,
        "aiCrawlers": crawlers_info,
        "wellKnown": well_known_info,
        "geoSignals": geo_info,
        "securityHeaders": sec_info,
        "promptInjectionRisk": pi_info,
        "topFixes": fixes,
        "error": None,
        "auditedAt": now_iso,
    }


async def audit_batch(
    urls: list[str],
    *,
    check_well_known: bool = True,
    check_prompt_injection: bool = True,
    max_concurrency: int = 5,
    timeout_seconds: float = 12.0,
    transport: "httpx.AsyncBaseTransport | None" = None,
) -> list[dict[str, Any]]:
    """Audit a batch of URLs with bounded concurrency.

    Micro-API change: optional transport lets the host service install an SSRF-guard transport.
    """
    deduped: list[str] = []
    seen: set[str] = set()
    for u in urls:
        key = (u or "").strip().lower()
        if key and key not in seen:
            seen.add(key)
            deduped.append(u)

    sem = asyncio.Semaphore(max(1, min(20, max_concurrency)))
    timeout = httpx.Timeout(max(3.0, min(30.0, float(timeout_seconds))))
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/plain,application/json;q=0.9,*/*;q=0.8",
    }

    async with httpx.AsyncClient(timeout=timeout, headers=headers, verify=True, transport=transport) as client:
        async def _run_one(target: str) -> dict[str, Any]:
            async with sem:
                return await audit_domain(
                    target,
                    client,
                    check_well_known=check_well_known,
                    check_prompt_injection=check_prompt_injection,
                )

        return list(await asyncio.gather(*[_run_one(u) for u in deduped]))
