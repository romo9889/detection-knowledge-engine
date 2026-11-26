"""Language-model clients. Two implementations behind one tiny protocol.

`OllamaClient` talks to a locally-running Ollama instance. `TemplateClient`
produces a summary by formatting retrieved documents with no model at all.

The fallback is not a placeholder -- it is a design decision. The system
must be fully usable with the AI switched off, because the AI is an
accelerant, not a dependency. If Ollama is not running, triage continues:
the analyst still gets the alert, the playbook, the contacts and the
buttons, just without prose tying them together. Any architecture where a
model outage blocks incident response has put the model in the wrong place.

A second consequence worth stating: because the fallback output is
deterministic, the test suite asserts on assistant behaviour without
needing a model, a network call or a recorded fixture.
"""

from __future__ import annotations

import os
from typing import Protocol, runtime_checkable

import httpx

DEFAULT_MODEL = "llama3.2"
DEFAULT_HOST = "http://localhost:11434"
DEFAULT_TIMEOUT = 30.0


@runtime_checkable
class LLMClient(Protocol):
    """Text in, text out. Deliberately the narrowest possible interface.

    No tool calling, no function schema, no streaming callbacks: the model
    is given a prompt and returns a string that gets displayed. There is
    nothing in this contract through which a model could invoke anything,
    which is how the "AI cannot execute" guarantee is enforced at the type
    level rather than by reviewing prompt text.
    """

    name: str

    def generate(self, prompt: str) -> str: ...

    def available(self) -> bool: ...


class TemplateClient:
    """Deterministic, model-free summariser.

    Used when no LLM is reachable. Produces a structured digest of exactly
    the retrieved text -- it cannot add information, which makes it
    incapable of hallucinating by construction. Lower fluency, zero risk.
    """

    name = "template (no model)"

    def generate(self, prompt: str) -> str:
        # The assistant passes the already-assembled context block as the
        # prompt body; the template client simply returns the human-readable
        # section of it rather than interpreting anything.
        marker = "### CONTEXT"
        if marker in prompt:
            return prompt.split(marker, 1)[1].strip()
        return prompt.strip()

    def available(self) -> bool:
        return True


class OllamaClient:
    """Local Ollama HTTP client.

    Local by default on purpose: alert payloads contain IAM ARNs, pod
    names, internal IPs and account identifiers. Sending that to a hosted
    API would mean exporting incident data to a third party during an
    active incident. Keeping inference on the analyst's machine makes the
    data-handling story trivial to explain to a reviewer.
    """

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        host: str = DEFAULT_HOST,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.model = model
        self.host = host.rstrip("/")
        self.timeout = timeout
        self.name = f"ollama:{model}"

    def available(self) -> bool:
        try:
            response = httpx.get(f"{self.host}/api/tags", timeout=2.0)
            return response.status_code == 200
        except httpx.HTTPError:
            return False

    def generate(self, prompt: str) -> str:
        response = httpx.post(
            f"{self.host}/api/generate",
            json={
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                # Low temperature: this is a summarisation task over supplied
                # documents, not a creative one. Sampling variance here shows
                # up as an analyst getting a different explanation of the same
                # alert on a page refresh, which erodes trust in the output.
                "options": {"temperature": 0.2},
            },
            timeout=self.timeout,
        )
        response.raise_for_status()
        return str(response.json().get("response", "")).strip()


def client_from_env() -> LLMClient:
    """Pick a client from environment variables, degrading quietly.

    `AI_ENABLED=false` forces the template client. Otherwise Ollama is
    probed once at startup and used only if it actually answers -- an
    unreachable model falls back rather than raising, because a missing
    model must never be the reason an alert cannot be triaged.
    """
    if os.environ.get("AI_ENABLED", "true").lower() in {"false", "0", "no"}:
        return TemplateClient()

    ollama = OllamaClient(
        model=os.environ.get("OLLAMA_MODEL", DEFAULT_MODEL),
        host=os.environ.get("OLLAMA_HOST", DEFAULT_HOST),
    )
    if ollama.available():
        return ollama
    return TemplateClient()
