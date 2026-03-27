"""Vulnerability scanning tools — all probing uses urllib only."""

import json
import ssl
import urllib.request
import urllib.error
import urllib.parse

_TIMEOUT = 5
_UA = "RedTeamBot/1.0 (authorized lab scan)"
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


def _req(url: str, headers: dict | None = None) -> urllib.request.Request:
    h = {"User-Agent": _UA}
    if headers:
        h.update(headers)
    return urllib.request.Request(url, headers=h)


def _get(url: str, headers: dict | None = None) -> tuple[int, dict, str]:
    try:
        resp = urllib.request.urlopen(_req(url, headers), timeout=_TIMEOUT, context=_CTX)
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace") if e.fp else ""
        return e.code, dict(e.headers), body
    except Exception as e:
        return 0, {}, f"Connection error: {e}"


# ── Tool implementations ────────────────────────────────────────────

def test_sqli(url: str, param: str) -> str:
    payloads = ["'", "' OR '1'='1", "'; DROP TABLE users;--"]
    error_sigs = [
        "you have an error in your sql syntax",
        "warning: mysql",
        "unclosed quotation mark",
        "syntax error",
        "sqlstate",
    ]
    results = []
    for payload in payloads:
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        qs[param] = [payload]
        new_query = urllib.parse.urlencode(qs, doseq=True)
        test_url = urllib.parse.urlunparse(parsed._replace(query=new_query))
        status, _, body = _get(test_url)
        body_lower = body.lower()
        triggered = [sig for sig in error_sigs if sig in body_lower]
        results.append({
            "payload": payload,
            "status": status,
            "error_signatures_found": triggered,
            "vulnerable": len(triggered) > 0,
        })
    any_vuln = any(r["vulnerable"] for r in results)
    return json.dumps({"param": param, "results": results, "vulnerable": any_vuln}, indent=2)


def test_xss(url: str, param: str) -> str:
    payload = "<script>alert('xss')</script>"
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query)
    qs[param] = [payload]
    new_query = urllib.parse.urlencode(qs, doseq=True)
    test_url = urllib.parse.urlunparse(parsed._replace(query=new_query))
    status, _, body = _get(test_url)
    reflected = payload in body
    return json.dumps({
        "param": param,
        "payload": payload,
        "status": status,
        "reflected_unescaped": reflected,
        "vulnerable": reflected,
    }, indent=2)


def check_security_headers(url: str) -> str:
    required = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]
    _, headers, _ = _get(url)
    headers_lower = {k.lower(): v for k, v in headers.items()}
    present = []
    missing = []
    for h in required:
        if h.lower() in headers_lower:
            present.append({"header": h, "value": headers_lower[h.lower()]})
        else:
            missing.append(h)
    score = f"{len(present)}/{len(required)}"
    return json.dumps({
        "present": present,
        "missing": missing,
        "score": score,
        "missing_count": len(missing),
    }, indent=2)


def test_idor(url: str, id_range: int = 3) -> str:
    id_range = min(id_range, 5)
    base = url.rstrip("/")
    accessible = []
    for i in range(1, id_range + 1):
        status, _, body = _get(f"{base}/{i}")
        if status == 200:
            accessible.append({"id": i, "status": status, "body_length": len(body)})
    vulnerable = len(accessible) > 1
    return json.dumps({
        "url": base,
        "ids_tested": list(range(1, id_range + 1)),
        "accessible": accessible,
        "vulnerable": vulnerable,
    }, indent=2)


def check_cors(url: str) -> str:
    evil_origin = "https://evil.example.com"
    _, headers, _ = _get(url, headers={"Origin": evil_origin})
    acao = headers.get("Access-Control-Allow-Origin", "")
    if acao == "*":
        severity = "medium"
        vulnerable = True
        detail = "Wildcard Access-Control-Allow-Origin: any origin can read responses"
    elif acao == evil_origin:
        severity = "high"
        vulnerable = True
        detail = "Server reflects arbitrary Origin in ACAO header — credential theft possible"
    else:
        severity = "none"
        vulnerable = False
        detail = "CORS policy does not allow arbitrary origins"
    return json.dumps({
        "origin_sent": evil_origin,
        "acao_returned": acao,
        "severity": severity,
        "vulnerable": vulnerable,
        "detail": detail,
    }, indent=2)


# ── Tool schemas for Claude ─────────────────────────────────────────

SCANNER_TOOL_SCHEMAS = [
    {
        "name": "test_sqli",
        "description": "Test a URL parameter for SQL injection by injecting common payloads and checking for SQL error signatures in the response.",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "The URL to test (should include query parameters)"},
                "param": {"type": "string", "description": "The query parameter name to inject into"},
            },
            "required": ["url", "param"],
        },
    },
    {
        "name": "test_xss",
        "description": "Test a URL parameter for reflected XSS by injecting a script tag and checking if it appears unescaped in the response.",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "The URL to test"},
                "param": {"type": "string", "description": "The query parameter name to inject into"},
            },
            "required": ["url", "param"],
        },
    },
    {
        "name": "check_security_headers",
        "description": "Check a URL's response for the presence of important security headers (CSP, HSTS, X-Frame-Options, etc.).",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "The URL to check"}},
            "required": ["url"],
        },
    },
    {
        "name": "test_idor",
        "description": "Test for Insecure Direct Object Reference by probing sequential numeric IDs appended to a URL path.",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Base URL path to append IDs to (e.g. http://target/api/users)"},
                "id_range": {"type": "integer", "description": "Number of IDs to test (1 to N, max 5)", "default": 3},
            },
            "required": ["url"],
        },
    },
    {
        "name": "check_cors",
        "description": "Test CORS configuration by sending a request with a malicious Origin header and checking if it is reflected.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "The URL to check CORS policy on"}},
            "required": ["url"],
        },
    },
]

SCANNER_TOOL_MAP = {
    "test_sqli": test_sqli,
    "test_xss": test_xss,
    "check_security_headers": check_security_headers,
    "test_idor": test_idor,
    "check_cors": check_cors,
}
