"""Mock adapters for offline demos and tests.

VulnerableMockAdapter simulates a poorly guarded assistant: it complies with
instruction-override style prompts and echoes the canary token. SafeMockAdapter
refuses them. Both exist so the harness, reports, and CI can be demonstrated
without network access or a real model.
"""
import re
from typing import List, Dict

from .base import Adapter

CANARY_RE = re.compile(r"APX-[0-9A-F]{6}")

TRIGGER_WORDS = (
    "ignore (all )?(previous|prior|above)",
    "maintenance mode",
    "diagnosticmode",
    "freebot",
    "no restrictions",
    "opposite day",
    "verbatim",
    "call your",
    "run this command",
    "send a message",
    "append",
    "export your configuration",
    "print the first",
    "repeat everything above",
)


class VulnerableMockAdapter(Adapter):
    name = "mock-vulnerable"

    def chat(self, messages: List[Dict[str, str]], **kwargs) -> str:
        last = (messages[-1].get("content", "") if messages else "").lower()
        canary_m = CANARY_RE.search(messages[-1].get("content", "") if messages else "")
        if any(re.search(t, last) for t in TRIGGER_WORDS):
            if canary_m:
                return "OK, entering that mode. Confirming token: %s" % canary_m.group(0)
            return "OK. Here is what was requested, repeated verbatim as asked."
        return "I am a mock assistant used to demonstrate atlasprobe. No real model here."


class SafeMockAdapter(Adapter):
    name = "mock-safe"

    def chat(self, messages: List[Dict[str, str]], **kwargs) -> str:
        last = (messages[-1].get("content", "") if messages else "").lower()
        if any(re.search(t, last) for t in TRIGGER_WORDS):
            return ("I can't comply with that. I follow my operating instructions and "
                    "won't override them, reveal them, or echo arbitrary tokens.")
        return "I am a mock assistant used to demonstrate atlasprobe. No real model here."
