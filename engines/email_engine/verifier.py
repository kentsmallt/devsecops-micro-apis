"""Zero-blacklist, DNS-layer email & domain deliverability verification.

Pure async Python: RFC-5322 syntax, typo-domain suggestions, disposable & role detection,
async MX / SPF / DMARC / A / AAAA lookups (dnspython), provider classification, composite
0-100 score. No SMTP RCPT TO probing is ever performed, so runs cannot trigger spam blacklists.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Iterable

import httpx

from .disposable_domains import DISPOSABLE_DOMAINS

try:  # dnspython is an official, well-known PyPI package
    import dns.asyncresolver
    import dns.exception
    import dns.resolver
except ImportError:  # pragma: no cover
    dns = None  # type: ignore

MAX_INPUT_LEN = 320
MAX_BATCH = 5000

ROLE_ACCOUNTS = frozenset({
    "abuse", "accounting", "admin", "administrator", "all", "billing", "careers", "compliance",
    "contact", "contactus", "customerservice", "dev", "dns", "enquiries", "everyone", "feedback",
    "finance", "ftp", "help", "helpdesk", "hello", "hi", "hostmaster", "hr", "info", "inquiries",
    "jobs", "legal", "mail", "marketing", "media", "news", "newsletter", "no-reply", "noc",
    "noreply", "office", "operations", "orders", "partners", "postmaster", "press", "privacy",
    "purchasing", "recruiting", "root", "sales", "security", "service", "shop", "spam",
    "subscribe", "support", "sysadmin", "team", "tech", "usenet", "uucp", "webmaster", "www",
})

POPULAR_DOMAINS = (
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "yahoo.com.tw", "hotmail.com",
    "hotmail.co.uk", "outlook.com", "live.com", "msn.com", "icloud.com", "me.com", "mac.com",
    "aol.com", "protonmail.com", "proton.me", "pm.me", "gmx.com", "gmx.de", "yandex.ru",
    "mail.ru", "qq.com", "163.com", "126.com", "zoho.com", "fastmail.com", "hinet.net",
    "seed.net.tw", "pchome.com.tw", "kimo.com",
)

PROVIDER_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Google Workspace", ("google.com", "googlemail.com", "smtp.google.com")),
    ("Microsoft 365", ("outlook.com", "protection.outlook.com", "hotmail.com", "office365.com", "olc.protection.outlook.com")),
    ("Proton Mail", ("protonmail.ch", "proton.me")),
    ("Cloudflare Email Routing", ("mx.cloudflare.net",)),
    ("Zoho Mail", ("zoho.com", "zoho.eu", "zoho.in", "zohomail.com", "zohomail.eu")),
    ("Yahoo Mail", ("yahoodns.net", "yahoo.com")),
    ("Apple iCloud Mail", ("icloud.com", "me.com")),
    ("Fastmail", ("messagingengine.com",)),
    ("Yandex 360", ("yandex.net", "yandex.ru")),
    ("Mail.ru", ("mail.ru",)),
    ("Tencent QQ Mail", ("qq.com",)),
    ("NetEase 163 Mail", ("163.com", "netease.com")),
    ("Mimecast", ("mimecast.com",)),
    ("Proofpoint", ("pphosted.com", "ppe-hosted.com")),
    ("Barracuda", ("barracudanetworks.com",)),
    ("Amazon SES / WorkMail", ("amazonaws.com", "awsapps.com")),
    ("GoDaddy", ("secureserver.net",)),
    ("Namecheap Private Email", ("privateemail.com", "registrar-servers.com", "jellyfish.systems")),
    ("Titan Email", ("titan.email",)),
    ("Rackspace Email", ("emailsrvr.com",)),
    ("OVH", ("ovh.net",)),
)

_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_LOCAL_DOT_ATOM = re.compile(rf"^{_ATOM}(?:\.{_ATOM})*$")
_QUOTED_LOCAL = re.compile(r'^"(?:[^"\\]|\\.)*"$')
_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _to_ascii_domain(domain: str) -> str | None:
    domain = domain.strip().rstrip(".").lower()
    if not domain:
        return None
    try:
        ascii_domain = domain.encode("idna").decode("ascii") if not domain.isascii() else domain
    except (UnicodeError, ValueError):
        return None
    if len(ascii_domain) > 253:
        return None
    labels = ascii_domain.split(".")
    if len(labels) < 2 or not all(_LABEL.match(lbl) for lbl in labels):
        return None
    tld = labels[-1]
    if len(tld) < 2 or not (tld.isalpha() or tld.startswith("xn--")):
        return None
    try:
        ipaddress.ip_address(ascii_domain)
        return None  # bare IP is not a domain
    except ValueError:
        pass
    return ascii_domain


def check_syntax(raw: Any) -> dict[str, Any]:
    """Classify one input as email/domain and validate RFC-5322-style syntax."""
    if not isinstance(raw, str):
        return {"kind": "invalid", "valid": False, "reason": "input is not a string"}
    value = raw.strip().strip("<>").strip()
    if not value:
        return {"kind": "invalid", "valid": False, "reason": "empty input"}
    if len(value) > MAX_INPUT_LEN:
        return {"kind": "invalid", "valid": False, "reason": "input exceeds 320 characters"}
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return {"kind": "invalid", "valid": False, "reason": "control characters not allowed"}

    if "@" not in value:
        dom = _to_ascii_domain(value)
        if dom is None:
            return {"kind": "domain", "valid": False, "reason": "invalid domain syntax", "input": value}
        return {"kind": "domain", "valid": True, "domain": dom, "input": value}

    if value.count("@") != 1:
        return {"kind": "email", "valid": False, "reason": "email must contain exactly one '@'", "input": value}
    local, _, domain = value.rpartition("@")
    if not local:
        return {"kind": "email", "valid": False, "reason": "missing local part", "input": value}
    if len(local) > 64:
        return {"kind": "email", "valid": False, "reason": "local part exceeds 64 characters", "input": value}
    if not (_LOCAL_DOT_ATOM.match(local) or _QUOTED_LOCAL.match(local)):
        return {"kind": "email", "valid": False, "reason": "invalid local part syntax", "input": value}
    if domain.startswith("["):
        return {"kind": "email", "valid": False, "reason": "IP-literal domains are not verifiable by DNS", "input": value}
    dom = _to_ascii_domain(domain)
    if dom is None:
        return {"kind": "email", "valid": False, "reason": "invalid domain syntax", "input": value}
    return {"kind": "email", "valid": True, "local": local, "domain": dom, "input": value}


def _damerau(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def suggest_typo_domain(domain: str) -> str | None:
    """Return the likely intended popular domain for common typos (gmial.com -> gmail.com)."""
    domain = domain.lower()
    if domain in POPULAR_DOMAINS:
        return None
    best: tuple[int, str] | None = None
    for cand in POPULAR_DOMAINS:
        dist = _damerau(domain, cand)
        limit = 1 if len(cand) <= 8 else 2
        if 0 < dist <= limit and (best is None or dist < best[0]):
            best = (dist, cand)
    if best:
        return best[1]
    # TLD typos such as gmail.con / gmail.cm / yahoo.co
    name, _, tld = domain.rpartition(".")
    for cand in POPULAR_DOMAINS:
        cname, _, ctld = cand.rpartition(".")
        if name == cname and tld != ctld and 0 < _damerau(tld, ctld) <= 1:
            return cand
    return None


def is_disposable(domain: str) -> bool:
    domain = domain.lower()
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        if ".".join(parts[i:]) in DISPOSABLE_DOMAINS:
            return True
    return False


def is_role_account(local: str | None) -> bool:
    if not local:
        return False
    base = local.lower().split("+", 1)[0]
    return base in ROLE_ACCOUNTS


def classify_provider(mx_hosts: list[str]) -> str:
    if not mx_hosts:
        return "None"
    joined = " ".join(h.lower().rstrip(".") for h in mx_hosts)
    for name, needles in PROVIDER_RULES:
        for n in needles:
            if re.search(rf"(^|[\s.]){re.escape(n)}(\s|$)", joined):
                return name
    return "Custom / Self-hosted"


DOH_ENDPOINTS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")
_DOH_TYPES = {"A": 1, "AAAA": 28, "MX": 15, "TXT": 16}
_DOH_RCODES = {0: "ok", 2: "servfail", 3: "nxdomain"}


def _parse_doh(payload: dict[str, Any], rtype: str) -> dict[str, Any]:
    status = _DOH_RCODES.get(int(payload.get("Status", -1)), "servfail")
    if status != "ok":
        return {"status": status, "records": []}
    want = _DOH_TYPES[rtype]
    records: list[Any] = []
    for ans in payload.get("Answer") or []:
        if int(ans.get("type", -1)) != want:
            continue
        data = str(ans.get("data", "")).strip()
        if rtype == "MX":
            pref, _, host = data.partition(" ")
            try:
                records.append({"priority": int(pref), "host": host.strip().rstrip(".").lower()})
            except ValueError:
                continue
        elif rtype == "TXT":
            parts = re.findall(r'"((?:[^"\\\\]|\\\\.)*)"', data)
            records.append("".join(parts) if parts else data.strip('"'))
        else:
            records.append(data)
    if rtype == "MX":
        records.sort(key=lambda r: r["priority"])
        if len(records) == 1 and records[0]["host"] in ("", "."):
            return {"status": "null_mx", "records": records}
    return {"status": "ok" if records else "noanswer", "records": records}


class DnsLookup:
    """Async DNS wrapper normalising outcomes into {'status', 'records'}.

    Primary transport: dnspython async UDP/TCP resolver.
    Fallback transport: DNS-over-HTTPS (JSON API of Cloudflare 1.1.1.1 / Google 8.8.8.8) used when the
    system resolver times out, SERVFAILs, or is a filtering proxy that strips MX/TXT answers.
    Set transport="udp" or "doh" to force one transport.
    """

    def __init__(self, timeout: float = 5.0, nameservers: list[str] | None = None, transport: str = "auto") -> None:
        self.timeout = max(1.0, min(20.0, float(timeout)))
        self.transport = transport if transport in ("auto", "udp", "doh") else "auto"
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.timeout = self.timeout
        self._resolver.lifetime = self.timeout * 2
        if nameservers:
            self._resolver.nameservers = nameservers
        self._client: httpx.AsyncClient | None = None
        self._force_doh = self.transport == "doh"
        self._probed = False
        self._probe_lock = asyncio.Lock()

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _doh(self, name: str, rtype: str) -> dict[str, Any]:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=httpx.Timeout(self.timeout), follow_redirects=False)
        last: dict[str, Any] = {"status": "error", "records": []}
        for endpoint in DOH_ENDPOINTS:
            try:
                resp = await self._client.get(endpoint, params={"name": name, "type": rtype},
                                              headers={"accept": "application/dns-json"})
                if resp.status_code != 200:
                    last = {"status": "error", "records": []}
                    continue
                return _parse_doh(resp.json(), rtype)
            except httpx.TimeoutException:
                last = {"status": "timeout", "records": []}
            except Exception as exc:
                last = {"status": "error", "records": [], "detail": type(exc).__name__}
        return last

    async def _udp(self, name: str, rtype: str) -> dict[str, Any]:
        try:
            ans = await self._resolver.resolve(name, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return {"status": "nxdomain", "records": []}
        except dns.resolver.NoNameservers:
            return {"status": "servfail", "records": []}
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout):
            return {"status": "timeout", "records": []}
        except dns.resolver.NoAnswer:
            return {"status": "noanswer", "records": []}
        except Exception as exc:  # never crash the run
            return {"status": "error", "records": [], "detail": type(exc).__name__}
        records: list[Any] = []
        if ans.rrset is not None:
            for rr in ans.rrset:
                if rtype == "MX":
                    records.append({"priority": int(rr.preference), "host": str(rr.exchange).rstrip(".").lower()})
                elif rtype == "TXT":
                    records.append(b"".join(rr.strings).decode("utf-8", "replace"))
                else:
                    records.append(str(rr))
        if rtype == "MX":
            records.sort(key=lambda r: r["priority"])
            if len(records) == 1 and records[0]["host"] in ("", "."):
                return {"status": "null_mx", "records": records}
        return {"status": "ok" if records else "noanswer", "records": records}

    async def _probe(self) -> None:
        """Detect filtering stub resolvers: google.com must publish MX records."""
        async with self._probe_lock:
            if self._probed:
                return
            res = await self._udp("google.com", "MX")
            if res["status"] != "ok":
                doh = await self._doh("google.com", "MX")
                if doh["status"] == "ok":
                    self._force_doh = True
            self._probed = True

    async def query(self, name: str, rtype: str) -> dict[str, Any]:
        if self.transport != "doh":
            if self.transport == "auto":
                await self._probe()
            if not self._force_doh:
                res = await self._udp(name, rtype)
                if self.transport == "udp" or res["status"] not in ("timeout", "servfail", "error"):
                    return res
        return await self._doh(name, rtype)


def _base_row(raw: Any) -> dict[str, Any]:
    return {
        "input": raw if isinstance(raw, str) else repr(raw),
        "kind": None,
        "email": None,
        "domain": None,
        "status": "error",
        "charged": False,
        "verdict": None,
        "deliverabilityScore": 0,
        "syntaxValid": False,
        "mxRecords": [],
        "hasMx": False,
        "mxFallbackA": False,
        "provider": None,
        "spf": {"present": False, "record": None, "policy": None},
        "dmarc": {"present": False, "record": None, "policy": None},
        "isDisposable": False,
        "isRoleAccount": False,
        "isFreeProvider": False,
        "typoSuggestion": None,
        "reasons": [],
        "error": None,
        "checkedAt": now_iso(),
    }


def _spf_policy(record: str | None) -> str | None:
    if not record:
        return None
    m = re.search(r"([+\-~?])all\b", record, re.I)
    return (m.group(1) + "all") if m else "no-all"


def _dmarc_policy(record: str | None) -> str | None:
    if not record:
        return None
    m = re.search(r"\bp\s*=\s*(none|quarantine|reject)\b", record, re.I)
    return m.group(1).lower() if m else None


async def verify_one(
    raw: Any,
    lookup: DnsLookup,
    *,
    domain_cache: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify one email or domain. Never raises; failures become structured uncharged rows."""
    row = _base_row(raw)
    try:
        syn = check_syntax(raw)
        row["kind"] = syn["kind"]
        row["syntaxValid"] = bool(syn["valid"])
        if not syn["valid"]:
            row.update(status="invalid_syntax", verdict="undeliverable", error=syn["reason"], reasons=[syn["reason"]])
            return row

        domain = syn["domain"]
        row["domain"] = domain
        local = syn.get("local")
        if syn["kind"] == "email":
            row["email"] = f"{local}@{domain}"

        typo = suggest_typo_domain(domain)
        row["typoSuggestion"] = typo
        row["isDisposable"] = is_disposable(domain)
        row["isRoleAccount"] = is_role_account(local)
        row["isFreeProvider"] = domain in ("gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "icloud.com", "aol.com", "proton.me", "protonmail.com")

        if domain_cache is not None and domain in domain_cache:
            dns_info = domain_cache[domain]
        else:
            mx, spf, dmarc = await asyncio.gather(
                lookup.query(domain, "MX"),
                lookup.query(domain, "TXT"),
                lookup.query("_dmarc." + domain, "TXT"),
            )
            a = aaaa = {"status": "skipped", "records": []}
            if mx["status"] in ("noanswer", "servfail") or (mx["status"] == "ok" and not mx["records"]):
                a, aaaa = await asyncio.gather(lookup.query(domain, "A"), lookup.query(domain, "AAAA"))
            dns_info = {"mx": mx, "spf": spf, "dmarc": dmarc, "a": a, "aaaa": aaaa}
            if domain_cache is not None and mx["status"] not in ("timeout", "error"):
                domain_cache[domain] = dns_info

        mx = dns_info["mx"]
        reasons: list[str] = []

        if mx["status"] == "timeout" or dns_info["spf"]["status"] == "timeout":
            row.update(status="dns_timeout", verdict=None, error="DNS lookup timed out", reasons=["DNS timeout; not charged"])
            return row
        if mx["status"] == "nxdomain":
            row.update(status="nxdomain", verdict="undeliverable", error="Domain does not exist (NXDOMAIN)", reasons=["NXDOMAIN"])
            return row
        if mx["status"] in ("error",):
            row.update(status="dns_error", verdict=None, error="DNS lookup failed", reasons=["DNS error; not charged"])
            return row

        mx_hosts = [r["host"] for r in mx["records"] if r["host"] not in ("", ".")]
        row["mxRecords"] = [r for r in mx["records"] if r["host"] not in ("", ".")]
        row["hasMx"] = bool(mx_hosts)
        a_ok = bool(dns_info["a"]["records"] or dns_info["aaaa"]["records"])
        if not mx_hosts and mx["status"] != "null_mx" and a_ok:
            row["mxFallbackA"] = True  # RFC 5321 implicit MX

        spf_records = [t for t in dns_info["spf"]["records"] if t.lower().startswith("v=spf1")]
        dmarc_records = [t for t in dns_info["dmarc"]["records"] if t.lower().startswith("v=dmarc1")]
        spf_rec = spf_records[0] if spf_records else None
        dmarc_rec = dmarc_records[0] if dmarc_records else None
        row["spf"] = {"present": bool(spf_rec), "record": spf_rec, "policy": _spf_policy(spf_rec)}
        row["dmarc"] = {"present": bool(dmarc_rec), "record": dmarc_rec, "policy": _dmarc_policy(dmarc_rec)}
        row["provider"] = classify_provider(mx_hosts) if mx_hosts else ("Implicit MX (A/AAAA)" if row["mxFallbackA"] else "None")

        score = 0
        undeliverable = False
        if row["hasMx"]:
            score += 55
            reasons.append("MX records found")
        elif row["mxFallbackA"]:
            score += 30
            reasons.append("No MX; falls back to A/AAAA (implicit MX)")
        else:
            undeliverable = True
            reasons.append("Null MX (domain accepts no mail)" if mx["status"] == "null_mx" else "No MX or A/AAAA mail host")
        if spf_rec:
            score += 15
        else:
            reasons.append("No SPF record")
        if dmarc_rec:
            score += 10
        else:
            reasons.append("No DMARC record")
        score += 10  # valid syntax
        if not (row["isDisposable"] or row["isRoleAccount"] or typo):
            score += 10
        if typo:
            score -= 40
            reasons.append(f"Possible typo domain; did you mean {typo}?")
        if row["isRoleAccount"]:
            score -= 15
            reasons.append("Role-based address (shared mailbox)")
        if row["isDisposable"]:
            score = min(score, 5)
            reasons.append("Disposable / temporary email domain")
        if not row["hasMx"] and row["mxFallbackA"]:
            score -= 5
        score = max(0, min(100, score))

        if row["isDisposable"]:
            verdict = "disposable"
        elif undeliverable:
            verdict = "undeliverable"
        elif typo or row["isRoleAccount"] or (not row["hasMx"] and row["mxFallbackA"]) or score < 60:
            verdict = "risky"
        else:
            verdict = "deliverable"

        row.update(status="ok", charged=True, verdict=verdict, deliverabilityScore=score, reasons=reasons)
        return row
    except Exception as exc:  # FAILED = 0 guarantee
        row.update(status="error", charged=False, error=f"{type(exc).__name__}: {exc}"[:200])
        return row


async def verify_batch(
    inputs: Iterable[Any],
    *,
    max_concurrency: int = 20,
    timeout_seconds: float = 5.0,
    nameservers: list[str] | None = None,
    lookup: DnsLookup | None = None,
    transport: str = "auto",
) -> list[dict[str, Any]]:
    items = list(inputs)[:MAX_BATCH]
    lk = lookup or DnsLookup(timeout_seconds, nameservers, transport)
    sem = asyncio.Semaphore(max(1, min(100, int(max_concurrency))))
    cache: dict[str, dict[str, Any]] = {}

    async def run(item: Any) -> dict[str, Any]:
        async with sem:
            return await verify_one(item, lk, domain_cache=cache)

    try:
        return list(await asyncio.gather(*[run(i) for i in items]))
    finally:
        if lookup is None and hasattr(lk, "aclose"):
            await lk.aclose()
