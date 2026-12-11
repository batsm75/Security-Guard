#!/usr/bin/env python3
"""Security Guard: scoped, low-impact website security checks. Python stdlib only."""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

APP_DIR = Path(__file__).resolve().parent
DEFAULT_SCOPE = APP_DIR / "scope.json"
REPORT_DIR = APP_DIR / "reports"
MAX_BODY = 512 * 1024
TIMEOUT = 10
UA = "SecurityGuard/1.0 (authorized low-impact assessment)"
SQL_ERRORS = [
    ("SQL syntax error", re.compile(r"you have an error in your sql syntax|syntax error.*sql|sql syntax.*error", re.I)),
    ("Database error disclosure", re.compile(r"mysql_fetch|mysqli?_|pg_query|sqlite3?\.operationalerror|ora-\d{4,5}|odbc sql server driver|sqlstate\[", re.I)),
    ("SQL parser message", re.compile(r"unclosed quotation mark|quoted string not properly terminated|unterminated string literal|incorrect syntax near", re.I)),
]
# These detectors report type and count only. Matched values are never copied into a finding or report.
LEAK_PATTERNS = [
    ("Private key material", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.I)),
    ("Cloud access key identifier", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub access token", "high", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("Slack access token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("Possible hard-coded credential", "high", re.compile(r"(?im)\b(api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd|secret)\b\s*[:=]\s*[\"']?([A-Za-z0-9_./+=-]{8,})")),
    ("Debug or stack trace disclosure", "medium", re.compile(r"Traceback \(most recent call last\):| at [\w.$]+\([^\n]+:\d+\)|Fatal error:|Stack trace:", re.I)),
]
PLACEHOLDER_VALUES = {"changeme", "change_me", "example", "placeholder", "your_secret", "your_api_key", "null", "none", "undefined", "********"}
SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "Enforces HTTPS for future visits."),
    "content-security-policy": ("Content Security Policy", "Limits executable content and reduces injection impact."),
    "x-content-type-options": ("MIME sniffing protection", "Use X-Content-Type-Options: nosniff."),
    "x-frame-options": ("Clickjacking protection", "Set X-Frame-Options or frame-ancestors in CSP."),
    "referrer-policy": ("Referrer policy", "Restricts referrer information sent to other sites."),
}

class GuardError(Exception):
    pass


def origin_of(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        raise GuardError("Target must be an absolute http:// or https:// URL.")
    if p.username is not None or p.password is not None:
        raise GuardError("URLs containing usernames or passwords are not accepted.")
    try:
        port = p.port
    except ValueError as e:
        raise GuardError("Invalid port in target URL.") from e
    host = p.hostname.lower().rstrip(".")
    default = (p.scheme.lower() == "http" and port in (None, 80)) or (p.scheme.lower() == "https" and port in (None, 443))
    return f"{p.scheme.lower()}://{host}" + (f":{port}" if port and not default else "")


def load_scope(path: Path) -> set[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise GuardError(f"Scope file not found: {path}. Copy scope.example.json to scope.json and edit it.") from e
    except (json.JSONDecodeError, OSError) as e:
        raise GuardError(f"Cannot read scope file: {e}") from e
    raw = data.get("authorized_origins", []) if isinstance(data, dict) else []
    if not isinstance(raw, list) or not raw:
        raise GuardError("Scope must contain a non-empty authorized_origins list.")
    allowed = set()
    for value in raw:
        if not isinstance(value, str):
            raise GuardError("Every scope entry must be an origin string.")
        normalized = origin_of(value)
        p = urllib.parse.urlsplit(value)
        if p.path not in ("", "/") or p.query or p.fragment:
            raise GuardError(f"Scope entries must be origins only (no path/query): {value}")
        allowed.add(normalized)
    return allowed


def validate_target(target: str, allowed: set[str]) -> str:
    target = target.strip()
    if len(target) > 2048:
        raise GuardError("Target URL is too long.")
    origin = origin_of(target)
    if origin not in allowed:
        raise GuardError(f"Out of scope: {origin} is not listed in your scope file.")
    p = urllib.parse.urlsplit(target)
    if p.fragment:
        target = urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))
    return target


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Do not follow redirects: a redirect can leave the explicitly authorized origin.
        return None


def fetch(url: str) -> tuple[int, Any, str, str]:
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.2"})
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            body = response.read(MAX_BODY).decode(response.headers.get_content_charset() or "utf-8", errors="replace")
            return response.status, response.headers, body, response.geturl()
    except urllib.error.HTTPError as e:
        body = e.read(MAX_BODY).decode("utf-8", errors="replace")
        return e.code, e.headers, body, url
    except urllib.error.URLError as e:
        raise GuardError(f"Request failed: {e.reason}") from e
    except (TimeoutError, socket.timeout) as e:
        raise GuardError("Request timed out.") from e


def finding(title: str, severity: str, detail: str, recommendation: str, category: str) -> dict[str, str]:
    return {"title": title, "severity": severity, "detail": detail, "recommendation": recommendation, "category": category}


def data_leak_checks(body: str) -> list[dict[str, str]]:
    """Look for common secret/debug markers while keeping detected values out of output."""
    results = []
    for label, severity, pattern in LEAK_PATTERNS:
        matches = list(pattern.finditer(body))
        if label == "Possible hard-coded credential":
            matches = [m for m in matches if m.group(2).strip(" '\"\t\r\n").lower() not in PLACEHOLDER_VALUES]
        count = len(matches)
        if count:
            results.append(finding(
                f"Possible data exposure: {label}", severity,
                f"Response body contains {count} match(es) for a {label.lower()} pattern. Matched values are deliberately redacted and were not saved.",
                "Verify the response and remove exposed secrets or debug output. Rotate any credential that was publicly reachable; review access logs and deploy a corrected version.",
                "Data leakage",
            ))
    return results


def scan(target: str, allowed: set[str], do_sqli: bool = False) -> dict[str, Any]:
    target = validate_target(target, allowed)
    origin = origin_of(target)
    status, headers, body, final_url = fetch(target)
    # Redirect responses are reported but never followed.
    findings: list[dict[str, str]] = []
    if 300 <= status < 400:
        findings.append(finding("Redirect not followed", "info", f"The target returned HTTP {status}; Security Guard did not follow it to avoid leaving scope.", "Add the destination origin to your written scope before assessing it.", "Reconnaissance"))
    for key, (label, recommendation) in SECURITY_HEADERS.items():
        if key == "strict-transport-security" and urllib.parse.urlsplit(target).scheme != "https":
            continue  # HSTS is meaningful only over HTTPS.
        if not headers.get(key):
            findings.append(finding(f"Missing {label}", "low", f"Response does not include {key}.", recommendation, "Web security"))
    findings.extend(data_leak_checks(body))
    cookies = headers.get_all("Set-Cookie", []) if hasattr(headers, "get_all") else []
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip() or "(unnamed)"
        lower = cookie.lower()
        if urllib.parse.urlsplit(target).scheme == "https" and "; secure" not in lower:
            findings.append(finding("Cookie missing Secure flag", "medium", f"Cookie {name} was set without Secure.", "Set Secure on cookies that should only travel over HTTPS.", "Authentication security"))
        if "; httponly" not in lower:
            findings.append(finding("Cookie missing HttpOnly flag", "low", f"Cookie {name} was set without HttpOnly.", "Set HttpOnly unless browser JavaScript needs to read this cookie.", "Authentication security"))
        if not re.search(r";\s*samesite\s*=", cookie, re.I):
            findings.append(finding("Cookie missing SameSite", "low", f"Cookie {name} has no SameSite attribute.", "Set an appropriate SameSite value, commonly Lax.", "Authentication security"))
    # Fingerprint common technology hints without crawling or guessing paths.
    server = headers.get("Server")
    powered = headers.get("X-Powered-By")
    if server or powered:
        hints = ", ".join(x for x in (f"Server: {server}" if server else "", f"X-Powered-By: {powered}" if powered else "") if x)
        findings.append(finding("Technology disclosure", "info", hints, "Consider minimizing version/product details in response headers.", "Reconnaissance"))
    if do_sqli:
        findings.extend(sqli_checks(target, body))
    return {
        "target": target, "origin": origin, "status": status, "checked_at": datetime.now(timezone.utc).isoformat(),
        "findings": findings, "summary": {level: sum(1 for x in findings if x["severity"] == level) for level in ("critical", "high", "medium", "low", "info")},
        "checks": ["HTTP response and security headers", "Cookie attributes", "Technology disclosure", "Response-body data leak patterns"] + (["Low-impact SQL error signal check"] if do_sqli else []),
    }


def sqli_checks(target: str, baseline: str) -> list[dict[str, str]]:
    """One single-quote variation per query key; no extraction, writes, or time-delay payloads."""
    p = urllib.parse.urlsplit(target)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    if not pairs:
        return [finding("SQLi check skipped", "info", "No URL query parameters were supplied; forms and request bodies are not tested.", "Manually review parameterized endpoints in an authorized test environment.", "SQL injection")]
    results = []
    seen: set[str] = set()
    for i, (key, value) in enumerate(pairs[:6]):
        if key in seen:
            continue
        seen.add(key)
        changed = list(pairs)
        # Append a quote to the existing parameter; this is a small, non-destructive error-signal probe.
        idx = next(j for j, pair in enumerate(changed) if pair[0] == key)
        changed[idx] = (key, value + "'")
        query = urllib.parse.urlencode(changed, doseq=True)
        probe_url = urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, query, ""))
        try:
            _, _, probe_body, _ = fetch(probe_url)
        except GuardError:
            continue
        for label, pattern in SQL_ERRORS:
            if pattern.search(probe_body) and not pattern.search(baseline):
                results.append(finding("Possible SQL error disclosure", "medium", f"A quote variation in parameter '{key}' produced a response matching a {label} signature. This is an indicator, not proof of exploitable SQL injection.", "Review server-side query construction and use parameterized statements; reproduce manually in a staging environment before reporting.", "SQL injection"))
                break
        time.sleep(0.35)
    if not results:
        results.append(finding("No SQL error signal observed", "info", "The limited quote-based check found no new common SQL error message. This does not prove the endpoint is free of SQL injection.", "Use code review and a dedicated authorized test plan for deeper validation; do not infer safety from this result alone.", "SQL injection"))
    return results


def save_report(data: dict[str, Any]) -> Path:
    REPORT_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_host = re.sub(r"[^a-zA-Z0-9.-]", "_", urllib.parse.urlsplit(data["target"]).hostname or "target")
    path = REPORT_DIR / f"{stamp}-{safe_host}.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


HTML = r'''<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Security Guard · Bug Hunter</title>
<style>
:root{color-scheme:dark;--bg:#080a0f;--panel:#10141d;--line:#222a37;--muted:#929bad;--text:#eef2f8;--green:#a8f0bd;--cyan:#72d9df;--red:#ff7676}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 20% -15%,#152533 0,transparent 42%),var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}.wrap{width:min(1120px,100% - 36px);margin:auto}.top{padding:29px 0 22px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:15px}.brand{font-size:13px;letter-spacing:.16em;color:var(--cyan);font-weight:800}.top h1{font-size:25px;margin:5px 0 0;letter-spacing:-.04em}.pill{border:1px solid #274b43;border-radius:99px;background:#10221d;color:var(--green);padding:7px 11px;font-size:12px}.layout{display:grid;grid-template-columns:250px 1fr;gap:24px;padding:23px 0 50px}.side,.card{background:linear-gradient(150deg,#111722,#0d1118);border:1px solid var(--line);border-radius:17px}.side{padding:17px;height:max-content}.eyebrow{font-size:11px;text-transform:uppercase;letter-spacing:.14em;color:#6f7b8c;font-weight:700;margin:4px 8px 10px}.nav{padding:10px 9px;border-radius:10px;color:#b5bdca;font-size:14px}.nav.active{background:#17252a;color:var(--green)}.nav b{color:#737f91;font-size:11px;margin-right:9px}.notice{font-size:12px;color:var(--muted);border-top:1px solid var(--line);margin-top:16px;padding:15px 7px 2px}.main{min-width:0}.hero{display:flex;align-items:end;justify-content:space-between;margin:2px 0 15px}.hero h2{font-size:21px;margin:0;letter-spacing:-.03em}.hero p{margin:4px 0 0;color:var(--muted);font-size:13px}.card{padding:20px;margin-bottom:16px}.formgrid{display:grid;grid-template-columns:1fr auto;gap:10px}.label{display:block;font-weight:650;font-size:13px;margin-bottom:7px}.input{width:100%;border:1px solid #313a4a;background:#090d13;color:var(--text);border-radius:10px;padding:12px 13px;font:inherit;outline:none}.input:focus{border-color:#4d9890;box-shadow:0 0 0 3px #2a827324}.btn{border:0;border-radius:10px;background:var(--green);color:#0a1710;font-weight:800;padding:0 20px;font:inherit;cursor:pointer}.btn:disabled{opacity:.55}.opts{display:flex;align-items:center;gap:9px;margin-top:14px;color:#bbc4d2;font-size:13px}.opts input{accent-color:#a8f0bd;width:16px;height:16px}.warning{color:#e2bd84;font-size:12px;background:#291f12;border:1px solid #49391f;padding:10px 12px;border-radius:9px;margin-top:13px}.modules{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:17px}.module{border:1px solid var(--line);background:#0d121a;border-radius:12px;padding:13px}.module small{display:block;color:#7e8999;font-size:10px;letter-spacing:.1em}.module strong{font-size:13px}.module span{display:block;color:var(--muted);font-size:11px;margin-top:3px}.result-head{display:flex;justify-content:space-between;align-items:center}.result-head h3{margin:0;font-size:16px}.summary{display:flex;gap:7px;flex-wrap:wrap;margin:14px 0}.count{border:1px solid var(--line);background:#0a0f15;padding:5px 9px;border-radius:8px;font-size:12px}.count b{margin-left:4px}.finding{padding:13px 0;border-top:1px solid var(--line);display:grid;grid-template-columns:76px 1fr;gap:10px}.sev{height:max-content;text-align:center;border-radius:6px;padding:3px 5px;font-size:10px;font-weight:800;text-transform:uppercase}.sev.high,.sev.critical{color:#ff9696;background:#3a1c22}.sev.medium{color:#ffd28e;background:#352a18}.sev.low{color:#9ce9b0;background:#17291f}.sev.info{color:#94b9ff;background:#172138}.finding strong{font-size:13px}.finding p{margin:3px 0;color:#aab3c1;font-size:12px}.empty{color:var(--muted);padding:18px 0}.muted{font-size:12px;color:var(--muted)}.footer{text-align:center;color:#646f7f;font-size:11px;padding:4px 0 25px}
@media(max-width:760px){.layout{grid-template-columns:1fr;gap:13px}.side{display:none}.modules{grid-template-columns:repeat(2,1fr)}.top h1{font-size:21px}.formgrid{grid-template-columns:1fr}.btn{padding:11px}.hero{align-items:start;flex-direction:column;gap:5px}.wrap{width:min(100% - 24px,1120px)}}
</style></head><body><div class="wrap"><header class="top"><div><div class="brand">SECURITY GUARD / BUG HUNTER</div><h1>Authorized Assessment</h1></div><span class="pill">● LOCAL · SCOPE-LOCKED</span></header><div class="layout"><aside class="side"><div class="eyebrow">Platform modules</div><div class="nav active"><b>01</b> Reconnaissance</div><div class="nav"><b>02</b> Web vulnerability scanner</div><div class="nav"><b>03</b> Authentication security</div><div class="nav"><b>04</b> Database security</div><div class="nav"><b>05</b> API security</div><div class="nav"><b>06</b> RCA engine</div><div class="nav"><b>07</b> Vulnerability intelligence</div><div class="nav"><b>08</b> Bug bounty manager</div><div class="nav"><b>09</b> Security dashboard</div><div class="notice">Requests are limited to exact origins in <code>scope.json</code>. No crawling, brute force, data extraction, or destructive tests.</div></aside><main class="main"><div class="hero"><div><h2>Security dashboard</h2><p>Low-impact checks for assets you own or have written permission to test.</p></div></div><section class="modules"><div class="module"><small>01 · DISCOVERY</small><strong>Reconnaissance</strong><span>HTTP response & tech hints</span></div><div class="module"><small>02 · WEB</small><strong>Vulnerability scanner</strong><span>Headers & cookie flags</span></div><div class="module"><small>03 · DATA LEAK</small><strong>Exposure detector</strong><span>Secret markers, values redacted</span></div><div class="module"><small>04 · SQLi</small><strong>Safe error-signal probe</strong><span>Single-quote, no extraction</span></div></section><section class="card"><form id="scanform"><label class="label" for="target">Target URL <span class="muted">(must match an authorized origin)</span></label><div class="formgrid"><input class="input" id="target" type="url" placeholder="https://example.org/" required><button class="btn" id="submit">Run assessment →</button></div><label class="opts"><input id="sqli" type="checkbox"> Include low-impact SQL error-signal check</label><div class="warning">Only scan systems you own or are explicitly authorized to test. SQLi check sends a quote variation to up to six URL query parameters. It does not extract data or test forms.</div></form></section><section class="card"><div class="result-head"><h3 id="resulttitle">Latest assessment</h3><span class="muted" id="status">No scan run yet</span></div><div id="results" class="empty">Run an assessment to see findings and remediation guidance.</div></section></main></div><div class="footer">Security Guard · Built for responsible, scoped testing · Reports are stored locally in ./reports</div></div>
<script>
const form=document.querySelector('#scanform'),button=document.querySelector('#submit'),results=document.querySelector('#results'),statusEl=document.querySelector('#status');
form.addEventListener('submit',async e=>{e.preventDefault();button.disabled=true;button.textContent='Scanning…';statusEl.textContent='Checking scope';results.className='empty';results.textContent='Running a small number of requests…';try{const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:document.querySelector('#target').value,sqli:document.querySelector('#sqli').checked})});const d=await r.json();if(!r.ok)throw new Error(d.error||'Scan failed');document.querySelector('#resulttitle').textContent=d.target;statusEl.textContent=`HTTP ${d.status} · ${new Date(d.checked_at).toLocaleString()}`;const order=['critical','high','medium','low','info'];let out='<div class="summary">'+order.map(k=>`<span class="count">${k}<b>${d.summary[k]||0}</b></span>`).join('')+'</div>';if(!d.findings.length)out+='<div class="empty">No findings in the checks performed.</div>';for(const f of d.findings){out+=`<article class="finding"><span class="sev ${f.severity}">${f.severity}</span><div><strong>${esc(f.title)}</strong><p>${esc(f.detail)}</p><p><b>Next step:</b> ${esc(f.recommendation)}</p></div></article>`}results.className='';results.innerHTML=out}catch(e){results.className='empty';results.textContent=e.message;statusEl.textContent='Assessment stopped'}finally{button.disabled=false;button.textContent='Run assessment →'}});
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
</script></body></html>'''

class DashboardHandler(BaseHTTPRequestHandler):
    allowed: set[str] = set()
    def log_message(self, fmt, *args):
        print("[dashboard] " + (fmt % args))
    def do_GET(self):
        if self.path != "/":
            self.send_error(404); return
        body = HTML.encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.send_header("X-Content-Type-Options", "nosniff"); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        if self.path != "/api/scan":
            self.send_json(404, {"error": "Not found"}); return
        # Bound the dashboard to local clients even if a caller tampers with Host headers.
        host = self.headers.get("Host", "").split(":", 1)[0].strip("[]").lower()
        if host not in ("localhost", "127.0.0.1", "::1"):
            self.send_json(403, {"error": "Dashboard accepts local requests only."}); return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 8192: raise GuardError("Request too large.")
            data = json.loads(self.rfile.read(length) or b"{}")
            target = validate_target(str(data.get("target", "")), self.allowed)
            result = scan(target, self.allowed, bool(data.get("sqli", False)))
            path = save_report(result); result["report"] = path.name
            self.send_json(200, result)
        except (GuardError, ValueError, json.JSONDecodeError) as e:
            self.send_json(400, {"error": str(e)})
        except Exception as e:
            self.send_json(500, {"error": f"Unexpected scan error: {e}"})
    def send_json(self, status: int, data: dict[str, Any]):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body)


def clear_screen() -> None:
    """Clear the terminal before drawing a menu or selected screen."""
    if os.name == "nt":
        os.system("cls")
    else:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def wait_for_enter(message: str = "Tekan Enter untuk kembali ke menu utama...") -> None:
    try:
        input(message)
    except EOFError:
        pass


def print_banner() -> None:
    print("╔══════════════════════════════════════════════╗")
    print("║          SECURITY GUARD · BUG HUNTER         ║")
    print("║       Authorized testing only · Scope lock   ║")
    print("╚══════════════════════════════════════════════╝")


def configure_scope_interactive(scope_path: Path) -> set[str]:
    """Create a local allowlist after an explicit authorization acknowledgement."""
    print_banner()
    print("SETUP SCOPE — daftarkan hanya origin yang secara tertulis boleh Anda uji.")
    print("Contoh: https://staging.example.org, http://127.0.0.1:8000")
    raw = input("Origin yang diizinkan (pisahkan dengan koma): ").strip()
    origins: list[str] = []
    for item in raw.split(","):
        value = item.strip()
        if not value:
            continue
        normalized = origin_of(value)
        parsed = urllib.parse.urlsplit(value)
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise GuardError(f"Masukkan origin saja, tanpa path/query: {value}")
        origins.append(normalized)
    origins = sorted(set(origins))
    if not origins:
        raise GuardError("Scope tidak dibuat: masukkan setidaknya satu origin.")
    print("\nOrigin yang akan disimpan:")
    for origin in origins:
        print(f"  - {origin}")
    if input("Apakah Anda punya izin tertulis untuk semua origin ini? [y/N]: ").strip().lower() not in ("y", "yes"):
        raise GuardError("Scope tidak disimpan karena izin tidak dikonfirmasi.")
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    scope_path.write_text(json.dumps({"authorized_origins": origins}, indent=2) + "\n", encoding="utf-8")
    print(f"Scope tersimpan: {scope_path}")
    return set(origins)


def get_interactive_scope(scope_path: Path) -> set[str]:
    try:
        return load_scope(scope_path)
    except GuardError as initial_error:
        print(f"Scope belum siap: {initial_error}")
        if input("Atur scope sekarang? [y/N]: ").strip().lower() not in ("y", "yes"):
            raise initial_error
        return configure_scope_interactive(scope_path)


def interactive_scan(scope_path: Path, do_sqli: bool) -> None:
    print_banner()
    try:
        allowed = get_interactive_scope(scope_path)
        print(f"Scope file: {scope_path}")
        target = input("Target URL (contoh https://staging.example.org/path): ").strip()
        target = validate_target(target, allowed)
        if input("Apakah Anda memiliki izin tertulis untuk menguji target ini? [y/N]: ").strip().lower() not in ("y", "yes"):
            print("Dibatalkan. Jangan menguji sistem tanpa izin tertulis.")
            return
        if do_sqli and input("Konfirmasi izin eksplisit untuk probe SQLi aktif? [y/N]: ").strip().lower() not in ("y", "yes"):
            print("Pemeriksaan SQLi dibatalkan.")
            return
        print("\nMemulai pemeriksaan terbatas...")
        result = scan(target, allowed, do_sqli)
        path = save_report(result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        print(f"\nLaporan tersimpan: {path.relative_to(APP_DIR)}")
    except (GuardError, OSError) as e:
        print(f"Tidak dapat menjalankan scan: {e}")
    except (EOFError, KeyboardInterrupt):
        print("\nScan dibatalkan.")


def launch_dashboard(scope_path: Path, allowed: set[str], host: str = "127.0.0.1", port: int = 8765) -> None:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise GuardError("Dashboard hanya boleh bind ke loopback.")
    if not 1 <= port <= 65535:
        raise GuardError("Port tidak valid.")
    DashboardHandler.allowed = allowed
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    print_banner()
    print(f"Dashboard aktif: http://{host}:{port}")
    print(f"Scope: {scope_path} ({len(allowed)} origin berizin)")
    print("Tekan Ctrl+C untuk menghentikan dashboard.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard dihentikan.")
    finally:
        server.server_close()


def show_usage(scope_path: Path) -> None:
    print_banner()
    print("PANDUAN CEPAT")
    print("- Jika scope belum ada, pilih menu 4 untuk membuatnya dengan wizard.")
    print("- Daftarkan hanya origin yang tercantum dalam izin tertulis Anda.")
    print("- Target di luar scope akan ditolak; dashboard bind lokal di port 8765.")
    print(f"\nLokasi scope aktif: {scope_path}")
    print("\nMenu: 1) Web + data leak  2) SQLi signal  3) Dashboard  4) Atur scope  5) Panduan  0) Keluar")


def interactive_menu(scope_path: Path = DEFAULT_SCOPE) -> int:
    """Interactive terminal UI used when the script is launched without subcommands."""
    while True:
        clear_screen()
        print_banner()
        print("MENU UTAMA")
        print("  1) Web scanner + deteksi indikasi kebocoran data")
        print("  2) SQLi signal check (terbatas, butuh izin eksplisit)")
        print("  3) Buka dashboard lokal")
        print("  4) Atur/buat scope yang diizinkan")
        print("  5) Panduan penggunaan")
        print("  0) Keluar")
        try:
            choice = input("\nPilih menu [0-5]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nKeluar dari Security Guard.")
            return 0

        # Clear immediately after every selection so each screen is uncluttered.
        clear_screen()
        if choice == "0":
            print("Security Guard ditutup.")
            return 0
        if choice in ("1", "2"):
            interactive_scan(scope_path, do_sqli=(choice == "2"))
            wait_for_enter()
        elif choice == "3":
            try:
                allowed = get_interactive_scope(scope_path)
                print_banner()
                print(f"Scope aktif: {scope_path}")
                if input("Pastikan semua origin di scope punya izin tertulis. Lanjutkan? [y/N]: ").strip().lower() not in ("y", "yes"):
                    print("Dashboard tidak dijalankan.")
                else:
                    port_text = input("Port dashboard [8765]: ").strip()
                    launch_dashboard(scope_path, allowed, port=int(port_text or "8765"))
            except (GuardError, ValueError, OSError) as e:
                print(f"Tidak dapat membuka dashboard: {e}")
            except (EOFError, KeyboardInterrupt):
                print("\nDashboard dibatalkan.")
            wait_for_enter()
        elif choice == "4":
            try:
                configure_scope_interactive(scope_path)
            except (GuardError, ValueError, OSError) as e:
                print(f"Scope tidak dapat disiapkan: {e}")
            except (EOFError, KeyboardInterrupt):
                print("\nSetup scope dibatalkan.")
            wait_for_enter()
        elif choice == "5":
            show_usage(scope_path)
            wait_for_enter()
        else:
            print("Pilihan tidak dikenal.")
            wait_for_enter()


def main(argv: list[str] | None = None) -> int:
    # No-argument launch opens the interactive menu instead of argparse's missing-command error.
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        return interactive_menu()

    parser = argparse.ArgumentParser(description="Security Guard — scoped, low-impact web security checks")
    parser.add_argument("--scope", type=Path, default=DEFAULT_SCOPE, help=f"authorized origin list (default: {DEFAULT_SCOPE.name})")
    sub = parser.add_subparsers(dest="command", required=True)
    pscan = sub.add_parser("scan", help="run one scoped HTTP assessment")
    pscan.add_argument("target", help="full target URL")
    pscan.add_argument("--authorized", action="store_true", help="acknowledge written authorization (required)")
    pscan.add_argument("--sqli", action="store_true", help="include limited non-destructive quote/error-signature check")
    pscan.add_argument("--confirm-active", action="store_true", help="confirm permission for active SQLi signal checks (required with --sqli)")
    pdash = sub.add_parser("dashboard", help="start local web dashboard")
    pdash.add_argument("--authorized", action="store_true", help="acknowledge that scope file contains only authorized origins (required)")
    pdash.add_argument("--host", default="127.0.0.1", help="dashboard bind address; only loopback is supported")
    pdash.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    try:
        allowed = load_scope(args.scope)
        if args.command == "scan":
            if not args.authorized:
                raise GuardError("Required: --authorized (confirm you have permission to test the scoped target).")
            if args.sqli and not args.confirm_active:
                raise GuardError("SQLi signal checks require --confirm-active as a separate authorization acknowledgement.")
            result = scan(args.target, allowed, args.sqli)
            path = save_report(result)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            print(f"\nReport saved: {path.relative_to(APP_DIR)}")
        else:
            if not args.authorized:
                raise GuardError("Required: --authorized (confirm all scope entries have written permission).")
            launch_dashboard(args.scope, allowed, args.host, args.port)
        return 0
    except GuardError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
