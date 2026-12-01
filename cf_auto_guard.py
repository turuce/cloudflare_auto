import requests

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import ipaddress
import json
import logging
import os
import re
import sys
import time
from typing import Any, Callable, Iterable
from urllib.parse import unquote_plus

# import yaml

__version__ = "0.1.0"

API_BASE = "https://api.cloudflare.com/client/v4"
TAG = "cf_autoguard"
COMMENT_TIME_FMT = "%Y-%m-%dT%H:%MZ"
MAX_WINDOW_MINUTES = 1440  # adaptive datasets: max 24h per query

log = logging.getLogger("cf_auto_guard")

Net = ipaddress.IPv4Network | ipaddress.IPv6Network

#default configuration
DEFAULTS: dict[str, Any] = {
    "window_minutes": 20,
    "hosts": [],  # empty = all hosts in the zone
    "ipv6_prefix": 64,
    "allowlist": {"cidrs": [], "asns": []},
    "thresholds": {
        "block_score": 100,
        "watch_score": 50,
        "rate_per_minute": 300,
        "error_ratio": 0.6,
        "error_ratio_min_requests": 60,
        # 403 deliberately excluded: cf-guard's own blocks return 403
        "error_statuses": [400, 401, 404, 405],
        "login_failures": 15,
        "login_failure_statuses": [401, 429],
        "waf_min_events": 3,
    },
    "scoring": {
        "weights": {
            "signature_hit": 60,   # per distinct attack class (sqli, xss, ...)
            "scanner_ua": 100,     # known offensive tooling user agent
            "suspicious_ua": 15,
            "empty_ua": 20,
            "sensitive_path": 25,  # per distinct sensitive path probed
            "waf_event": 10,       # per WAF block/challenge event
            "high_rate": 50,
            "error_ratio": 40,
            "login_abuse": 70,
        },
        "caps": {"sensitive_path": 100, "waf_event": 80},
    },
    "waf": {
        "count_actions": [
            "block", "challenge", "jschallenge", "managed_challenge",
            "challenge_failed", "jschallenge_failed", "managed_challenge_failed",
        ],
        # ID of the WAF rule that enforces the cf-guard list, so cf-guard
        # does not re-score traffic it already blocked.
        "ignore_rule_ids": [],
    },
    "blocking": {
        "ttl_hours": 24,        # behavioural detections (rate, errors, WAF)
        "ttl_hours_hard": 168,  # payload signatures / scanner tooling
        "max_new_per_run": 50,
        "abort_if_more_than": 300,  # circuit breaker: likely misconfiguration
        "max_list_items": 10000,
    },
    "login_paths": [
        r"/login\b", r"/signin\b", r"/sign-in\b", r"/wp-login\.php",
        r"/user/login", r"/account/login", r"/api/(v\d+/)?auth",
    ],
    "sensitive_paths": [
        r"/\.env(\.|$|/)", r"/\.git(/|$)", r"/\.svn/", r"/\.hg/", r"/\.aws/",
        r"/\.ssh/", r"/\.ds_store$", r"/\.htaccess$", r"/\.htpasswd$",
        r"wp-config\.php", r"/phpmyadmin", r"/pma/", r"/adminer(\.php)?$",
        r"/vendor/phpunit/", r"/cgi-bin/", r"/actuator(/|$)", r"/server-status$",
        r"/boaform/", r"/hnap1", r"/xmlrpc\.php$", r"/\.vscode/", r"/config\.(json|yml|yaml|php)$",
        r"\.(bak|old|orig|swp|sql|sqlite|tar|tar\.gz|tgz|zip|7z)$",
        r"/(backup|dump|db|database)\.", r"/shell\.php", r"/cmd\.php", r"/eval-stdin\.php",
    ],
    "scanner_user_agents": [
        r"sqlmap", r"nikto", r"nuclei", r"masscan", r"zgrab", r"nmap", r"dirbuster",
        r"gobuster", r"feroxbuster", r"\bffuf\b", r"wpscan", r"acunetix", r"netsparker",
        r"nessus", r"openvas", r"hydra", r"burp", r"jaeles", r"wfuzz", r"arachni",
        r"commix", r"xsstrike", r"zaproxy|owasp zap", r"interactsh", r"censysinspect",
    ],
    "suspicious_user_agents": [
        r"python-requests", r"python-urllib", r"aiohttp", r"go-http-client",
        r"^curl/", r"^wget/", r"libwww-perl", r"java/\d", r"okhttp", r"httpclient",
        r"scrapy", r"headlesschrome", r"phantomjs",
    ],
    "signatures": {
        "sqli": (
            r"union[\s+/*]*(all[\s+/*]*)?select|(extractvalue|updatexml)\s*\(|"
            r"sleep\s*\(\s*\d|benchmark\s*\(|waitfor[\s+]+delay|information_schema|"
            r"order[\s+]+by[\s+]+\d+[\s+]*(--|#|/\*)|/\*\*/\s*(and|or|union|select)\b|"
            r"['\")]\s*(and|or)\s*['\"(]?\d+\s*=\s*\d+"
        ),
        "xss": (
            r"<\s*script|javascript\s*:|\bon(error|load|mouseover|focus)\s*=|"
            r"<\s*(svg|img|iframe)[^>]*\bon\w+\s*=|document\.cookie|alert\s*\("
        ),
        "traversal": r"\.\./|\.\.\\|/etc/(passwd|shadow|hosts)|/proc/self/|win\.ini|boot\.ini",
        "cmdi": r"[;|`]\s*(cat|wget|curl|nc|ncat|bash|sh|id|whoami|uname|ping)\b|\$\(\s*(id|whoami|curl|wget)",
        "jndi": r"\$\{\s*(jndi|\$\{|lower:|upper:|env:)",
        "ssti": r"\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=\s*\d+\s*\*\s*\d+",
        "ssrf": r"169\.254\.169\.254|metadata\.google\.internal|file:///|gopher://|dict://",
    },
}

HARD_REASONS_PREFIX = ("sig:", "scanner_ua")

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def safe(text: Any, limit: int = 160) -> str:
    """Neutralise control characters in attacker-controlled strings (log injection)."""
    return _CTRL.sub("?", str(text))[:limit]


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(ts: dt.datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")

def deep_merge(base: dict, override: dict | None) -> dict:
    out = dict(base)
    for key, val in (override or {}).items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], val)
        else:
            out[key] = val
    return out

def normalise_payload(path: str | None, query: str | None = None) -> str:
    """Recursively URL-decode (defeats double encoding) and lowercase."""
    s = path or ""
    if query:
        s += query if query.startswith("?") else "?" + query
    for _ in range(3):
        decoded = unquote_plus(s)
        if decoded == s:
            break
        s = decoded
    return s.lower()

def subject_for(ip: str, v6_prefix: int = 64) -> Net:
    """Blocking subject: IPv4 /32, IPv6 aggregated to a /64 (attackers rotate within it)."""
    addr = ipaddress.ip_address(ip.strip())
    if addr.version == 4:
        return ipaddress.ip_network(f"{addr}/32")
    return ipaddress.ip_network(f"{addr}/{v6_prefix}", strict=False)

def subject_str(net: Net) -> str:
    if net.version == 4 and net.prefixlen == 32:
        return str(net.network_address)
    return str(net)

def compile_any(patterns: Iterable[str]) -> re.Pattern | None:
    patterns = [p for p in patterns if p]
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.I) if patterns else None

def make_comment(expires: dt.datetime, score: int, reasons: Iterable[str]) -> str:
    return f"{TAG}|exp={expires.strftime(COMMENT_TIME_FMT)}|s={score}|r={','.join(reasons)}"[:200]

def parse_comment(comment: str | None) -> dict | None:
    """Return parsed metadata for cf-guard managed items, None for anything else."""
    if not comment or not comment.startswith(TAG + "|"):
        return None
    fields = dict(p.split("=", 1) for p in comment.split("|")[1:] if "=" in p)
    try:
        exp = dt.datetime.strptime(fields["exp"], COMMENT_TIME_FMT).replace(tzinfo=dt.timezone.utc)
    except (KeyError, ValueError):
        exp = None  # malformed: treated as managed but never auto-expired
    return {"expires": exp, "score": fields.get("s"), "reasons": fields.get("r", "")}

# --------------------------------------------------------------------------- #
# Cloudflare API client
# --------------------------------------------------------------------------- #

class CFError(RuntimeError):
    pass

class Cloudflare:
    def __init__(self, token: str, timeout: int = 30):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": f"cf-guard/{__version__}",
        })

    def _request(self, method: str, path: str, **kwargs) -> dict:
        url = f"{API_BASE}{path}"
        resp = None
        for attempt in range(5):
            try:
                resp = self.session.request(method, url, timeout=self.timeout, **kwargs)
            except requests.RequestException as exc:
                if attempt == 4:
                    raise CFError(f"{method} {path}: {exc.__class__.__name__}") from None
                time.sleep(2 ** attempt)
                continue
            if resp.status_code == 429 or resp.status_code >= 500:
                wait = resp.headers.get("Retry-After")
                time.sleep(min(int(wait) if wait and wait.isdigit() else 2 ** attempt, 60))
                continue
            break
        assert resp is not None
        try:
            body = resp.json()
        except ValueError:
            raise CFError(f"{method} {path}: HTTP {resp.status_code}, non-JSON response") from None
        if not resp.ok or body.get("success") is False:
            raise CFError(f"{method} {path}: HTTP {resp.status_code}: {body.get('errors')}")
        return body

# ---- analytics ---------------------------------------------------------
    def graphql(self, query: str, variables: dict) -> dict:
        body = self._request("POST", "/graphql", json={"query": query, "variables": variables})
        if body.get("errors"):
            raise CFError(f"GraphQL: {[e.get('message') for e in body['errors']]}")
        return body["data"]
# ---- lists ---------------------------------------------------------------
    def get_list(self, account: str, list_id: str) -> dict:
        return self._request("GET", f"/accounts/{account}/rules/lists/{list_id}")["result"]

    def list_items(self, account: str, list_id: str) -> list[dict]:
        items, cursor = [], None
        while True:
            params: dict[str, Any] = {"per_page": 500}
            if cursor:
                params["cursor"] = cursor
            body = self._request("GET", f"/accounts/{account}/rules/lists/{list_id}/items", params=params)
            items.extend(body.get("result") or [])
            cursor = ((body.get("result_info") or {}).get("cursors") or {}).get("after")
            if not cursor:
                return items

    def add_items(self, account: str, list_id: str, items: list[dict]) -> None:
        body = self._request("POST", f"/accounts/{account}/rules/lists/{list_id}/items", json=items)
        self._wait(account, body["result"]["operation_id"])

    def delete_items(self, account: str, list_id: str, item_ids: list[str]) -> None:
        payload = {"items": [{"id": i} for i in item_ids]}
        body = self._request("DELETE", f"/accounts/{account}/rules/lists/{list_id}/items", json=payload)
        self._wait(account, body["result"]["operation_id"])

    def _wait(self, account: str, op_id: str, timeout: int = 180) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            res = self._request("GET", f"/accounts/{account}/rules/lists/bulk_operations/{op_id}")["result"]
            if res["status"] == "completed":
                return
            if res["status"] == "failed":
                raise CFError(f"List bulk operation failed: {res.get('error')}")
            time.sleep(2)
        raise CFError(f"List bulk operation {op_id} did not finish within {timeout}s")

    # --------------------------------------------------------------------------- #
# Data collection
# --------------------------------------------------------------------------- #
Q_HTTP = """
query ($zone: string, $filter: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject) {
  viewer { zones(filter: {zoneTag: $zone}) {
    rows: httpRequestsAdaptiveGroups(limit: 10000, filter: $filter, orderBy: [count_DESC]) {
      count
      dimensions { %s }
    }
  } }
}"""

Q_FW = """
query ($zone: string, $filter: ZoneFirewallEventsAdaptiveGroupsFilter_InputObject) {
  viewer { zones(filter: {zoneTag: $zone}) {
    rows: firewallEventsAdaptiveGroups(limit: 10000, filter: $filter, orderBy: [count_DESC]) {
      count
      dimensions { clientIP action source ruleId }
    }
  } }
}"""

IP_DIMS = "clientIP clientAsn clientCountryName edgeResponseStatus"
DETAIL_DIMS = "clientIP clientRequestHTTPMethodName clientRequestPath clientRequestQuery edgeResponseStatus userAgent"

def _rows(data: dict) -> list[dict]:
    zones = (data.get("viewer") or {}).get("zones") or []
    return (zones[0].get("rows") or []) if zones else []

def fetch_traffic(cf: Cloudflare, zone: str, since: dt.datetime, until: dt.datetime,
                  hosts: list[str]) -> tuple[list, list, list]:
    http_filter: dict[str, Any] = {"datetime_geq": iso(since), "datetime_lt": iso(until), "requestSource": "eyeball"}
    fw_filter: dict[str, Any] = {"datetime_geq": iso(since), "datetime_lt": iso(until)}
    if hosts:
        http_filter["clientRequestHTTPHost_in"] = hosts
        fw_filter["clientRequestHTTPHost_in"] = hosts

    ip_rows = _rows(cf.graphql(Q_HTTP % IP_DIMS, {"zone": zone, "filter": http_filter}))
    try:
        detail_rows = _rows(cf.graphql(Q_HTTP % DETAIL_DIMS, {"zone": zone, "filter": http_filter}))
    except CFError as exc:
        if "clientRequestQuery" not in str(exc):
            raise
        log.warning("clientRequestQuery unavailable on this plan; inspecting paths only")
        detail_rows = _rows(cf.graphql(Q_HTTP % DETAIL_DIMS.replace(" clientRequestQuery", ""),
                                       {"zone": zone, "filter": http_filter}))
    fw_rows = _rows(cf.graphql(Q_FW, {"zone": zone, "filter": fw_filter}))

    for name, rows in (("ip", ip_rows), ("detail", detail_rows), ("firewall", fw_rows)):
        if len(rows) >= 10000:
            log.warning("%s query hit the 10,000 row limit; reduce window_minutes for full coverage", name)
    return ip_rows, detail_rows, fw_rows

# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class Suspect:
    subject: Net
    reasons: dict[str, int] = dataclasses.field(default_factory=dict)
    requests: int = 0
    errors: int = 0
    login_failures: int = 0
    waf_events: int = 0
    asns: set[str] = dataclasses.field(default_factory=set)
    countries: set[str] = dataclasses.field(default_factory=set)
    paths: set[str] = dataclasses.field(default_factory=set)
    evidence: list[str] = dataclasses.field(default_factory=list)

    def add(self, reason: str, points: int, cap: int | None = None) -> None:
        total = self.reasons.get(reason, 0) + points
        self.reasons[reason] = min(total, cap) if cap is not None else total

    def note(self, text: str) -> None:
        if len(self.evidence) < 6:
            self.evidence.append(safe(text))

    @property
    def score(self) -> int:
        return sum(self.reasons.values())

    @property
    def hard(self) -> bool:
        return any(r.startswith(HARD_REASONS_PREFIX) for r in self.reasons)

    def to_dict(self) -> dict:
        return {
            "subject": subject_str(self.subject), "score": self.score, "reasons": self.reasons,
            "requests": self.requests, "errors": self.errors, "waf_events": self.waf_events,
            "login_failures": self.login_failures, "asns": sorted(self.asns),
            "countries": sorted(self.countries), "evidence": self.evidence,
        }

def score_traffic(ip_rows: list, detail_rows: list, fw_rows: list, cfg: dict,
                  window_minutes: int, skip: Callable[[Net], bool]) -> list[Suspect]:
    th, w, caps = cfg["thresholds"], cfg["scoring"]["weights"], cfg["scoring"]["caps"]
    signatures = {name: re.compile(rx, re.I) for name, rx in cfg["signatures"].items()}
    sensitive = compile_any(cfg["sensitive_paths"])
    scanner_ua = compile_any(cfg["scanner_user_agents"])
    susp_ua = compile_any(cfg["suspicious_user_agents"])
    login_rx = compile_any(cfg["login_paths"])
    error_statuses = set(th["error_statuses"])
    login_statuses = set(th["login_failure_statuses"])
    waf_actions = set(cfg["waf"]["count_actions"])
    ignore_rules = set(cfg["waf"]["ignore_rule_ids"])

    suspects: dict[Net, Suspect] = {}
    skipped: dict[Net, bool] = {}

    def get(ip: str | None) -> Suspect | None:
        if not ip:
            return None
        try:
            net = subject_for(ip, cfg["ipv6_prefix"])
        except ValueError:
            return None
        if net not in skipped:
            skipped[net] = skip(net)
        if skipped[net]:
            return None
        return suspects.setdefault(net, Suspect(net))

    # 1. Volume and error ratio
    for row in ip_rows:
        d, n = row["dimensions"], int(row["count"])
        s = get(d.get("clientIP"))
        if not s:
            continue
        s.requests += n
        if int(d.get("edgeResponseStatus") or 0) in error_statuses:
            s.errors += n
        if d.get("clientAsn"):
            s.asns.add(str(d["clientAsn"]))
        if d.get("clientCountryName"):
            s.countries.add(d["clientCountryName"])

    # 2. Payloads, sensitive paths, user agents, login abuse
    for row in detail_rows:
        d, n = row["dimensions"], int(row["count"])
        s = get(d.get("clientIP"))
        if not s:
            continue
        payload = normalise_payload(d.get("clientRequestPath"), d.get("clientRequestQuery"))
        path = normalise_payload(d.get("clientRequestPath"))
        status = int(d.get("edgeResponseStatus") or 0)
        ua = d.get("userAgent") or ""

        for name, rx in signatures.items():
            if rx.search(payload):
                if f"sig:{name}" not in s.reasons:
                    s.note(f"{name}: {payload}")
                s.add(f"sig:{name}", w["signature_hit"], cap=w["signature_hit"])

        if sensitive and sensitive.search(path) and path not in s.paths:
            s.paths.add(path)
            s.note(f"probe: {path} -> {status}")
            s.add("sensitive_path", w["sensitive_path"], cap=caps["sensitive_path"])

        if not ua.strip():
            s.add("empty_ua", w["empty_ua"], cap=w["empty_ua"])
        elif scanner_ua and scanner_ua.search(ua):
            if "scanner_ua" not in s.reasons:
                s.note(f"ua: {ua}")
            s.add("scanner_ua", w["scanner_ua"], cap=w["scanner_ua"])
        elif susp_ua and susp_ua.search(ua):
            s.add("suspicious_ua", w["suspicious_ua"], cap=w["suspicious_ua"])

        if (login_rx and login_rx.search(path)
                and (d.get("clientRequestHTTPMethodName") or "").upper() == "POST"
                and status in login_statuses):
            s.login_failures += n

    # 3. WAF / security events
    for row in fw_rows:
        d, n = row["dimensions"], int(row["count"])
        if d.get("action") not in waf_actions or d.get("ruleId") in ignore_rules:
            continue
        s = get(d.get("clientIP"))
        if s:
            s.waf_events += n

    # 4. Behavioural thresholds
    rate_limit = th["rate_per_minute"] * window_minutes
    for s in suspects.values():
        if s.requests >= rate_limit:
            s.add("high_rate", w["high_rate"])
            s.note(f"rate: {s.requests} requests in {window_minutes} min")
        if s.requests >= th["error_ratio_min_requests"] and s.errors / s.requests >= th["error_ratio"]:
            s.add("error_ratio", w["error_ratio"])
            s.note(f"errors: {s.errors}/{s.requests} client errors")
        if s.login_failures >= th["login_failures"]:
            s.add("login_abuse", w["login_abuse"])
            s.note(f"login: {s.login_failures} failed POSTs")
        if s.waf_events >= th["waf_min_events"]:
            s.add("waf", w["waf_event"] * s.waf_events, cap=caps["waf_event"])

    allow_asns = {str(a) for a in cfg["allowlist"]["asns"]}
    result = [s for s in suspects.values()
              if s.score > 0 and not (allow_asns and s.asns & allow_asns)]
    return sorted(result, key=lambda s: s.score, reverse=True)
