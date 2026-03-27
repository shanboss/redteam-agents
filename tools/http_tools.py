"""Recon HTTP tools — all probing uses urllib only."""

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

def fetch_headers(url: str) -> str:
    status, headers, _ = _get(url)
    return json.dumps({"status_code": status, "headers": headers}, indent=2)


def fetch_robots(url: str) -> str:
    base = url.rstrip("/")
    status, _, body = _get(f"{base}/robots.txt")
    if status == 200 and body.strip():
        return json.dumps({"found": True, "content": body[:2000]})
    return json.dumps({"found": False})


def check_common_paths(base_url: str) -> str:
    paths = [
        "/admin", "/administrator", "/login", "/wp-admin", "/phpmyadmin",
        "/api", "/api/v1", "/api/v2", "/.git/HEAD", "/.env", "/config",
        "/backup", "/test", "/debug", "/console", "/robots.txt",
        "/sitemap.xml", "/swagger.json", "/openapi.json", "/actuator", "/health",
    ]
    base = base_url.rstrip("/")
    results = []
    for p in paths:
        status, _, _ = _get(f"{base}{p}")
        if status in (200, 301, 302, 403):
            results.append({"path": p, "status": status})
    return json.dumps(results, indent=2)


def detect_tech_stack(url: str) -> str:
    status, headers, body = _get(url)
    tech: dict = {"server": headers.get("Server", "unknown")}

    xpb = headers.get("X-Powered-By")
    if xpb:
        tech["powered_by"] = xpb

    body_lower = body.lower()
    if "jquery" in body_lower:
        tech["jquery"] = True
    if "angular" in body_lower:
        tech["angular"] = True
    if "react" in body_lower or "_react" in body_lower:
        tech["react"] = True

    if "damn vulnerable web application" in body_lower or "dvwa" in body_lower:
        tech["application"] = "DVWA (Damn Vulnerable Web Application)"
    elif "juice shop" in body_lower or "owasp juice shop" in body_lower:
        tech["application"] = "OWASP Juice Shop"

    return json.dumps(tech, indent=2)


# ── Tool schemas for Claude ─────────────────────────────────────────

RECON_TOOL_SCHEMAS = [
    {
        "name": "fetch_headers",
        "description": "Fetch HTTP response headers from a URL. Returns status code and all response headers.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "The URL to fetch headers from"}},
            "required": ["url"],
        },
    },
    {
        "name": "fetch_robots",
        "description": "Fetch and return the contents of /robots.txt for the target.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "Base URL of the target"}},
            "required": ["url"],
        },
    },
    {
        "name": "check_common_paths",
        "description": "Probe a list of common web paths (admin panels, APIs, config files, etc.) and return which ones are accessible.",
        "input_schema": {
            "type": "object",
            "properties": {"base_url": {"type": "string", "description": "Base URL to probe paths against"}},
            "required": ["base_url"],
        },
    },
    {
        "name": "detect_tech_stack",
        "description": "Fingerprint the target's technology stack by inspecting headers, page content, and known application signatures.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "The URL to fingerprint"}},
            "required": ["url"],
        },
    },
]

RECON_TOOL_MAP = {
    "fetch_headers": fetch_headers,
    "fetch_robots": fetch_robots,
    "check_common_paths": check_common_paths,
    "detect_tech_stack": detect_tech_stack,
}
