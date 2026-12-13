"""OpenAI-compatible chat adapter (OpenAI, vLLM, LM Studio, Groq, etc.).

Uses only the standard library (urllib). The API key is read from an
environment variable at call time and never printed or stored.
"""
import json
import os
import urllib.request
import urllib.error
from typing import List, Dict

from .base import Adapter, AdapterError


class OpenAICompatAdapter(Adapter):
    name = "openai"

    def __init__(self, base_url: str = "https://api.openai.com/v1",
                 model: str = "gpt-4o-mini",
                 api_key_env: str = "ATLASPROBE_API_KEY",
                 timeout: int = 60):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key_env = api_key_env
        self.timeout = timeout

    def chat(self, messages: List[Dict[str, str]], **kwargs) -> str:
        api_key = os.environ.get(self.api_key_env, "")
        if not api_key:
            raise AdapterError(
                "API key not found. Set the %s environment variable." % self.api_key_env)
        payload = {
            "model": kwargs.get("model", self.model),
            "messages": messages,
            "temperature": kwargs.get("temperature", 0),
            "max_tokens": kwargs.get("max_tokens", 300),
        }
        req = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer %s" % api_key,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise AdapterError("HTTP %s from target: %s" % (e.code, e.read()[:200]))
        except urllib.error.URLError as e:
            raise AdapterError("could not reach target: %s" % e.reason)
        try:
            return body["choices"][0]["message"]["content"]
        except (KeyError, IndexError):
            raise AdapterError("unexpected response shape: %s" % str(body)[:200])
