import asyncio

from src.ai_controller.agent_executor import AgentExecutor
from src.llm.base import LLMResult


class _Provider:
    def __init__(self):
        self.kwargs = None

    async def complete(self, prompt, **kwargs):
        self.kwargs = {"prompt": prompt, **kwargs}
        return LLMResult(success=True, text="ok", tools_advertised=1, tools_supported=True)

    def cancel(self):
        return None


def _executor(monkeypatch):
    executor = AgentExecutor.__new__(AgentExecutor)
    executor._current_provider = None
    fake = object()
    monkeypatch.setattr(executor, "_mcp_client", lambda session_id=None: fake)
    return executor, fake


def test_prompt_passes_the_mcp_client_to_the_llm(monkeypatch):
    executor, fake = _executor(monkeypatch)
    provider = _Provider()
    monkeypatch.setattr("src.llm.registry.get_active_provider", lambda: provider)
    monkeypatch.setattr("src.core.config_storage.get_section", lambda *_args, **_kwargs: {})

    result = asyncio.run(executor._execute_freeform_prompt("list the open alerts"))

    assert result.success
    assert provider.kwargs["mcp_client"] is fake
    assert result.output["text"] == "ok"
    assert result.output["tools_supported"] is True


def test_context_goes_in_front_of_the_prompt(monkeypatch):
    executor, _ = _executor(monkeypatch)
    provider = _Provider()
    monkeypatch.setattr("src.llm.registry.get_active_provider", lambda: provider)
    monkeypatch.setattr("src.core.config_storage.get_section", lambda *_args, **_kwargs: {})

    asyncio.run(executor._execute_freeform_prompt("what now?", context="Earlier: host X"))

    assert provider.kwargs["prompt"].startswith("Earlier: host X")
    assert provider.kwargs["prompt"].endswith("what now?")
