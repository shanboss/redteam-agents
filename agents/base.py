"""Base agentic loop — inherited by Recon and Scanner agents."""

import json
import re
from collections.abc import AsyncGenerator
from typing import Any

import anthropic

MODEL = "claude-sonnet-4-20250514"
MAX_TURNS = 10

FINDING_KEYWORDS = re.compile(
    r"vulnerable|found|exposed|injection|xss|open redirect|misconfigured|"
    r"missing|error|sqli|csrf|idor|rce|lfi|ssrf",
    re.IGNORECASE,
)


class BaseAgent:
    """Agent that loops Claude tool-use calls until end_turn."""

    name: str = "base"
    system_prompt: str = ""
    tool_schemas: list[dict] = []
    tool_map: dict[str, Any] = {}

    def __init__(self) -> None:
        self.client = anthropic.Anthropic()
        self.findings: list[dict] = []

    async def run(self, user_message: str) -> AsyncGenerator[dict, None]:
        messages: list[dict] = [{"role": "user", "content": user_message}]

        for turn in range(MAX_TURNS):
            yield {"type": "thinking", "content": f"Turn {turn + 1}/{MAX_TURNS} — calling Claude..."}

            response = self.client.messages.create(
                model=MODEL,
                max_tokens=4096,
                system=self.system_prompt,
                tools=self.tool_schemas,
                messages=messages,
            )

            # Process content blocks
            assistant_content = response.content
            text_parts = []
            tool_uses = []

            for block in assistant_content:
                if block.type == "text":
                    text_parts.append(block.text)
                elif block.type == "tool_use":
                    tool_uses.append(block)

            # Yield any text the model produced
            if text_parts:
                combined = "\n".join(text_parts)
                yield {"type": "thinking", "content": combined}
                self._check_findings(combined, "analysis")

            # If no tool calls, we're done
            if not tool_uses:
                if text_parts:
                    yield {"type": "done", "content": "\n".join(text_parts)}
                else:
                    yield {"type": "done", "content": "(agent finished with no output)"}
                return

            # Append the full assistant message
            messages.append({"role": "assistant", "content": assistant_content})

            # Execute each tool call
            tool_results = []
            for tool_use in tool_uses:
                tool_name = tool_use.name
                tool_input = tool_use.input

                yield {
                    "type": "tool_call",
                    "content": f"{tool_name}({json.dumps(tool_input, separators=(',', ':'))})",
                }

                # Execute
                func = self.tool_map.get(tool_name)
                if func:
                    try:
                        result = func(**tool_input)
                    except Exception as e:
                        result = json.dumps({"error": str(e)})
                else:
                    result = json.dumps({"error": f"Unknown tool: {tool_name}"})

                yield {"type": "tool_result", "content": f"{tool_name} → {result[:500]}"}
                self._check_findings(result, tool_name)

                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": tool_use.id,
                    "content": result,
                })

            messages.append({"role": "user", "content": tool_results})

            # Check stop reason
            if response.stop_reason == "end_turn":
                yield {"type": "done", "content": "Agent finished."}
                return

        yield {"type": "done", "content": f"Reached max turns ({MAX_TURNS})."}

    def _check_findings(self, text: str, source: str) -> None:
        if FINDING_KEYWORDS.search(text):
            self.findings.append({"source": source, "detail": text[:1000]})
