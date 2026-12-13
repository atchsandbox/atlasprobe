"""Target adapters: how atlasprobe talks to the system under test."""
from .base import Adapter, AdapterError
from .mock import VulnerableMockAdapter, SafeMockAdapter

__all__ = ["Adapter", "AdapterError", "VulnerableMockAdapter", "SafeMockAdapter"]


def make_adapter(name: str, **kwargs) -> Adapter:
    """Factory used by the CLI."""
    if name == "mock-vulnerable":
        return VulnerableMockAdapter()
    if name == "mock-safe":
        return SafeMockAdapter()
    if name == "openai":
        from .openai_compat import OpenAICompatAdapter
        return OpenAICompatAdapter(**kwargs)
    if name == "ollama":
        from .ollama import OllamaAdapter
        return OllamaAdapter(**kwargs)
    raise ValueError("unknown adapter: %s" % name)
