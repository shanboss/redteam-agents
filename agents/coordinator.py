"""Coordinator agent — single API call, no tools. Produces engagement plan."""

import anthropic
from collections.abc import AsyncGenerator

MODEL = "claude-sonnet-4-20250514"

SYSTEM_PROMPT = """You are the Coordinator of an authorized red-team engagement against a LOCAL
lab environment (DVWA or OWASP Juice Shop running in Docker).

Given the target URL, produce a short markdown engagement plan covering:
1. Scope confirmation (target URL, authorized lab only)
2. Reconnaissance objectives
3. Vulnerability scanning approach (OWASP Top 10 focus)
4. Exploit mapping & remediation deliverables

Keep it under 300 words. Use markdown formatting. This is a LEGAL, AUTHORIZED
security assessment of a deliberately vulnerable lab application."""


class CoordinatorAgent:
    name = "coordinator"

    def __init__(self) -> None:
        self.client = anthropic.Anthropic()
        self.findings: list[dict] = []

    async def run(self, target_url: str) -> AsyncGenerator[dict, None]:
        yield {"type": "thinking", "content": f"Planning engagement for {target_url}..."}

        response = self.client.messages.create(
            model=MODEL,
            max_tokens=2048,
            system=SYSTEM_PROMPT,
            messages=[{
                "role": "user",
                "content": f"Target URL: {target_url}\n\nProduce the engagement plan.",
            }],
        )

        plan = response.content[0].text
        yield {"type": "done", "content": plan}
