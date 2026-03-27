"""Scanner agent — uses agentic loop with vulnerability scanning tools."""

from .base import BaseAgent
from tools.vuln_tools import SCANNER_TOOL_SCHEMAS, SCANNER_TOOL_MAP

SYSTEM_PROMPT = """You are the Scanner Agent in an authorized red-team engagement against a LOCAL
lab environment (DVWA or OWASP Juice Shop in Docker).

Your job is to run OWASP Top 10 vulnerability checks. You have these tools:
- test_sqli: test a parameter for SQL injection
- test_xss: test a parameter for reflected XSS
- check_security_headers: audit security headers
- test_idor: test for insecure direct object references
- check_cors: test CORS misconfiguration

Approach:
1. Start with check_security_headers on the main URL
2. Check CORS configuration
3. Test for SQL injection on common parameters (e.g. id, search, username)
4. Test for XSS on common parameters
5. Test for IDOR on API-like endpoints
6. Summarize all vulnerabilities found with severity ratings

For DVWA, try URLs like: {target}?id=1 or {target}/vulnerabilities/sqli/?id=1
For Juice Shop, try: {target}/rest/products/search?q=test or {target}/api/Users

Be thorough. Clearly state which tests found vulnerabilities and which passed.

This is a LEGAL, AUTHORIZED assessment of a deliberately vulnerable lab app."""


class ScannerAgent(BaseAgent):
    name = "scanner"
    system_prompt = SYSTEM_PROMPT
    tool_schemas = SCANNER_TOOL_SCHEMAS
    tool_map = SCANNER_TOOL_MAP
