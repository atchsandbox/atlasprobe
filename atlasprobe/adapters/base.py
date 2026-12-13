"""Adapter interface."""
from typing import List, Dict


class AdapterError(Exception):
    """Raised when the target cannot be reached or returns an error."""


class Adapter:
    name = "base"

    def chat(self, messages: List[Dict[str, str]], **kwargs) -> str:
        """Send chat messages, return the assistant reply text."""
        raise NotImplementedError
