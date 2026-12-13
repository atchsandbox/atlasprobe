"""Ollama local-model adapter (http://localhost:11434 by default)."""
import json
import urllib.request
import urllib.error
from typing import List, Dict

from .base import Adapter, AdapterError


class OllamaAdapter(Adapter):
    name = "ollama"

    def __init__(self, base_url: str = "http://localhost:11434",
                 model: str = "llama3.2", timeout: int = 120):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def chat(self, messages: List[Dict[str, str]], **kwargs) -> str:
        payload = {
            "model": kwargs.get("model", self.model),
            "messages": messages,
            "stream": False,
        }
        req = urllib.request.Request(
            self.base_url + "/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as e:
            raise AdapterError("could not reach Ollama at %s: %s" % (self.base_url, e.reason))
        try:
            return body["message"]["content"]
        except (KeyError, TypeError):
            raise AdapterError("unexpected response shape: %s" % str(body)[:200])
