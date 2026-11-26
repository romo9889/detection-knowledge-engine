"""The two paths that touch the outside world: the model HTTP call and
real command execution. Both are exercised with the outside world stubbed.
"""

from __future__ import annotations

import subprocess

import httpx
import pytest

from detection_engine.actions.registry import execute_action
from detection_engine.ai.llm import OllamaClient


class _Response:
    def __init__(self, payload: dict[str, object], status: int = 200) -> None:
        self._payload = payload
        self.status_code = status

    def json(self) -> dict[str, object]:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("error", request=None, response=None)  # type: ignore[arg-type]


def test_ollama_posts_the_prompt_and_returns_the_text(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_post(url: str, **kwargs: object) -> _Response:
        captured["url"] = url
        captured["json"] = kwargs["json"]
        return _Response({"response": "  A privileged pod was created.  "})

    monkeypatch.setattr(httpx, "post", fake_post)

    client = OllamaClient(model="llama3.2", host="http://localhost:11434")
    assert client.generate("my prompt") == "A privileged pod was created."
    assert captured["url"] == "http://localhost:11434/api/generate"

    body = captured["json"]
    assert isinstance(body, dict)
    assert body["model"] == "llama3.2"
    assert body["prompt"] == "my prompt"
    assert body["stream"] is False
    # Low temperature: the same alert must not be explained differently on
    # a page refresh, or the analyst stops trusting the output.
    assert body["options"] == {"temperature": 0.2}


def test_ollama_trailing_slash_in_host_is_normalised(monkeypatch) -> None:
    seen: list[str] = []
    monkeypatch.setattr(httpx, "get", lambda url, **kw: (seen.append(url), _Response({}))[1])

    OllamaClient(host="http://localhost:11434/").available()
    assert seen == ["http://localhost:11434/api/tags"]


def test_ollama_reports_available_on_a_200(monkeypatch) -> None:
    monkeypatch.setattr(httpx, "get", lambda url, **kw: _Response({}, status=200))
    assert OllamaClient().available() is True

    monkeypatch.setattr(httpx, "get", lambda url, **kw: _Response({}, status=500))
    assert OllamaClient().available() is False


def test_ollama_missing_response_field_yields_empty_string(monkeypatch) -> None:
    """Which the assistant then treats as a degraded response rather than
    showing the analyst a blank panel."""
    monkeypatch.setattr(httpx, "post", lambda url, **kw: _Response({}))
    assert OllamaClient().generate("p") == ""


def test_client_from_env_uses_ollama_when_it_answers(monkeypatch) -> None:
    from detection_engine.ai import llm as llm_module

    monkeypatch.setenv("AI_ENABLED", "true")
    monkeypatch.setenv("OLLAMA_MODEL", "mistral")
    monkeypatch.setattr(llm_module.OllamaClient, "available", lambda self: True)

    client = llm_module.client_from_env()
    assert isinstance(client, llm_module.OllamaClient)
    assert client.name == "ollama:mistral"


def test_live_execution_runs_the_command_without_a_shell(monkeypatch) -> None:
    """The decisive property: `subprocess.run` is called with an argv list
    and no `shell=True`, so a parameter can never become a command."""
    captured: dict[str, object] = {}

    def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
        captured["command"] = command
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, stdout="node/n1 cordoned\n", stderr="")

    monkeypatch.setenv("ACTIONS_DRY_RUN", "false")
    monkeypatch.setattr("detection_engine.actions.registry.shutil.which", lambda _: "/bin/kubectl")
    monkeypatch.setattr(subprocess, "run", fake_run)

    result = execute_action("cordon_node", {"node": "n1; rm -rf /"})

    assert result.succeeded is True
    assert result.dry_run is False
    assert "cordoned" in result.output
    assert captured["command"] == ["kubectl", "cordon", "n1; rm -rf /"]
    assert "shell" not in captured["kwargs"]


def test_live_execution_reports_a_nonzero_exit(monkeypatch) -> None:
    monkeypatch.setenv("ACTIONS_DRY_RUN", "false")
    monkeypatch.setattr("detection_engine.actions.registry.shutil.which", lambda _: "/bin/kubectl")
    monkeypatch.setattr(
        subprocess, "run",
        lambda command, **kw: subprocess.CompletedProcess(command, 1, "", "not found"),
    )

    result = execute_action("cordon_node", {"node": "n1"})
    assert result.succeeded is False
    assert "not found" in result.output


def test_live_execution_times_out_cleanly(monkeypatch) -> None:
    """A hung remediation command must not hang the API worker forever."""
    def boom(command, **kwargs):  # type: ignore[no-untyped-def]
        raise subprocess.TimeoutExpired(command, 60)

    monkeypatch.setenv("ACTIONS_DRY_RUN", "false")
    monkeypatch.setattr("detection_engine.actions.registry.shutil.which", lambda _: "/bin/kubectl")
    monkeypatch.setattr(subprocess, "run", boom)

    result = execute_action("cordon_node", {"node": "n1"})
    assert result.succeeded is False
    assert "timed out" in result.output


@pytest.mark.parametrize("flag", ["false", "0", "no", "FALSE"])
def test_dry_run_disable_accepts_common_spellings(monkeypatch, flag: str) -> None:
    from detection_engine.actions.registry import dry_run_enabled

    monkeypatch.setenv("ACTIONS_DRY_RUN", flag)
    assert dry_run_enabled() is False
