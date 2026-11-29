"""LLM clients: local Ollama (Gemma 4 by default) and a deterministic mock."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

# Model policy: Chinese-origin model families are refused, never used as a fallback.
BLOCKED_FAMILIES = re.compile(
    r"qwen|qwq|deepseek|glm|baichuan|internlm|minicpm|kimi|moonshot|hunyuan|ernie|doubao|codegeex|"
    r"(^|/)yi([:-]|$)", re.I)
DEFAULT_PREFIX = "gemma4"


class ModelPolicyError(RuntimeError):
    pass


def check_model_policy(tag: str) -> str:
    if BLOCKED_FAMILIES.search(tag or ""):
        raise ModelPolicyError(f"model {tag!r} belongs to a blocked model family; choose a Gemma, Llama, Mistral, "
                               f"Phi or Granite tag")
    return tag


class MockClient:
    """Deterministic stand-in: never suppresses anything, so results reflect the engine alone."""
    name = "mock"
    model = "mock-llm"

    def complete(self, messages) -> str:
        return json.dumps({"verdict": "needs_review", "confidence": 0.0, "evidence_line": None,
                           "reason": "mock LLM: triage not performed"})


class OllamaClient:
    name = "ollama"

    def __init__(self, url="http://localhost:11434", model=None, timeout=120.0, seed=7):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.seed = seed
        self.model = check_model_policy(model) if model else self.pick_default()
        self.quantization = self._quantization()

    def _get(self, path):
        with urllib.request.urlopen(self.url + path, timeout=5) as r:
            return json.loads(r.read().decode())

    def tags(self):
        return self._get("/api/tags").get("models", [])

    def pick_default(self) -> str:
        for m in self.tags():
            name = m["name"]
            if name.split("/")[-1].lower().startswith(DEFAULT_PREFIX) and not BLOCKED_FAMILIES.search(name):
                return name
        raise ModelPolicyError(f"no {DEFAULT_PREFIX} model is served at {self.url}; run `ollama pull gemma4` "
                               f"or pass --llm-model")

    def _quantization(self):
        try:
            for m in self.tags():
                if m["name"] == self.model:
                    return m.get("details", {}).get("quantization_level")
        except (urllib.error.URLError, OSError, ValueError):
            pass
        return None

    def complete(self, messages) -> str:
        body = json.dumps({"model": self.model, "messages": messages, "stream": False, "format": "json",
                           "options": {"temperature": 0, "seed": self.seed, "num_ctx": 8192}}).encode()
        req = urllib.request.Request(self.url + "/api/chat", data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read().decode())["message"]["content"]
