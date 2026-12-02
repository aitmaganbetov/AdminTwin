"""Подписочные каналы Claude Agent SDK / Codex CLI (§6.2 b, §6.7, §6.8) — без сети и CLI."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from admintwin_ai.classification import DataClass, TaskClass
from admintwin_ai.config import AIConfig, build_registry
from admintwin_ai.errors import (
    CapabilityNotSupportedError,
    ProviderConfigError,
    ProviderRateLimitedError,
    ProviderRequestError,
    ProviderUnavailableError,
)
from admintwin_ai.providers import (
    ChatMessage,
    CompletionRequest,
    ConnectionMode,
    ToolCall,
    ToolSpec,
)
from admintwin_ai.providers.claude.subscription import ClaudeAgentSDKRunner, _apply_result
from admintwin_ai.providers.openai.codex import CodexCLIRunner, parse_events
from admintwin_ai.providers.subscription import (
    RateLimitState,
    SubscriptionCall,
    SubscriptionProvider,
    SubscriptionReply,
    render_prompt,
)
from admintwin_ai.routing.router import Router, RouteStatus, RoutingRequest, TenantAIPolicy

CONFIG = Path(__file__).resolve().parents[1] / "config" / "model-profiles.subscription.example.yaml"


class FakeRunner:
    def __init__(self, *replies: SubscriptionReply) -> None:
        self.replies = list(replies)
        self.calls: list[SubscriptionCall] = []

    def __call__(self, call: SubscriptionCall) -> SubscriptionReply:
        self.calls.append(call)
        return self.replies.pop(0) if self.replies else SubscriptionReply(text="ok")


class NoSecrets:
    def resolve(self, ref: str) -> str:
        raise AssertionError(f"secret {ref} must not be resolved")


def _config() -> AIConfig:
    import yaml
    return AIConfig.model_validate(yaml.safe_load(CONFIG.read_text(encoding="utf-8")))


def _req(**kw: Any) -> CompletionRequest:
    base: dict[str, Any] = {"model": "claude-sonnet-5-5", "system": "sys",
                            "messages": [ChatMessage(role="user", content="hi")]}
    base.update(kw)
    return CompletionRequest.model_validate(base)


def _provider(runner: FakeRunner, now: list[float] | None = None) -> SubscriptionProvider:
    from admintwin_ai.providers.claude import CLAUDE_MODE_CAPABILITIES
    clock = (lambda: now[0]) if now is not None else time.time
    return SubscriptionProvider("claude-sub", kind="claude",
                                capabilities=CLAUDE_MODE_CAPABILITIES[ConnectionMode.SUBSCRIPTION],
                                runner=runner, clock=clock)


# --- конфигурация и feature flag ---------------------------------------------------------------


def test_feature_flag_off_disables_subscription_profiles_without_secrets() -> None:
    reg = build_registry(_config(), NoSecrets(), clients={"claude-api": object()})
    assert reg.get("claude-sub").enabled is False
    assert reg.get("codex-sub").enabled is False
    assert reg.get("claude-api-economy").enabled is True
    provider = reg.provider_for("claude-sub")
    assert provider.mode is ConnectionMode.SUBSCRIPTION
    assert provider.health().ok is False
    with pytest.raises(ProviderUnavailableError, match="disabled"):
        provider.complete(_req())


def test_feature_flag_on_uses_runner() -> None:
    runner = FakeRunner(SubscriptionReply(text="answer", input_tokens=10, output_tokens=3,
                                          model="claude-sonnet-5-5", stop_reason="end_turn"))
    reg = build_registry(_config(), NoSecrets(),
                         clients={"claude-api": object(), "claude-sub-acme": runner,
                                  "codex-sub-acme": FakeRunner()},
                         subscription_enabled=True)
    assert reg.get("claude-sub").enabled is True
    result = reg.provider_for("claude-sub").complete(_req(params={"effort": "medium"}))
    assert result.text == "answer" and result.usage.total == 13
    assert result.provider == "claude-sub-acme" and result.finish_reason == "stop"
    assert runner.calls[0].system == "sys" and runner.calls[0].params == {"effort": "medium"}


def test_subscription_profile_requires_owner_tenant() -> None:
    cfg = _config()
    cfg.profiles["claude-sub"].pop("owner_tenant_id")
    with pytest.raises(ProviderConfigError, match="owner_tenant_id"):
        build_registry(cfg, NoSecrets(), clients={"claude-api": object()})


def test_runner_credentials_are_required() -> None:
    with pytest.raises(ProviderConfigError, match="setup-token"):
        ClaudeAgentSDKRunner("c")
    with pytest.raises(ProviderConfigError, match="codex login"):
        CodexCLIRunner("o", codex_home=None)


# --- маршрутизация: только собственный tenant (§6.7, §6.8) ----------------------------------------


def _route(tenant: TenantAIPolicy) -> RoutingRequest:
    return RoutingRequest(tenant=tenant, agent_id="commander", primary_profile="claude-sub",
                          secondary_profile="claude-api-economy",
                          data_class=DataClass.INTERNAL, task_class=TaskClass.SUMMARIZE)


def test_subscription_is_routed_only_for_owner_tenant() -> None:
    reg = build_registry(_config(), NoSecrets(),
                         clients={"claude-api": object(), "claude-sub-acme": FakeRunner(),
                                  "codex-sub-acme": FakeRunner()},
                         subscription_enabled=True)
    router = Router(reg)
    own = router.decide(_route(TenantAIPolicy(tenant_id="acme", subscription_allowed=True)))
    other = router.decide(_route(TenantAIPolicy(tenant_id="globex", subscription_allowed=True)))
    not_allowed = router.decide(_route(TenantAIPolicy(tenant_id="acme")))
    assert own.status is RouteStatus.ROUTE and own.candidates[0].profile_id == "claude-sub"
    for d in (other, not_allowed):
        assert [c.profile_id for c in d.candidates] == ["claude-api-economy"]
        assert any(r.outcome == "skip_subscription_not_owned" for r in d.reasons)


# --- провайдер: capabilities, лимиты, ошибки ------------------------------------------------------


def test_tool_calls_are_emulated_with_text_protocol() -> None:
    runner = FakeRunner(SubscriptionReply(text=(
        'Проверю метрики.\n<tool_call>{"name": "metrics.query", '
        '"arguments": {"asset_id": "a1"}}</tool_call>\n'
        "<tool_call>not json</tool_call>")))
    p = _provider(runner)
    tool = ToolSpec(name="metrics.query", description="q", input_schema={"type": "object"})
    res = p.tool_call(_req(tools=[tool]))
    assert res.finish_reason == "tool_calls" and res.text == "Проверю метрики."
    assert res.tool_calls[0].name == "metrics.query"
    assert res.tool_calls[0].arguments == {"asset_id": "a1"} and not res.tool_calls[0].malformed
    assert res.tool_calls[1].malformed
    system = runner.calls[0].system or ""
    assert system.startswith("sys") and "metrics.query" in system and "<tool_call>" in system


def test_tool_history_is_rendered_for_next_turn() -> None:
    runner = FakeRunner(SubscriptionReply(text="Причина: диск заполнен."))
    p = _provider(runner)
    tool = ToolSpec(name="metrics.query", description="q", input_schema={"type": "object"})
    res = p.complete(_req(tools=[tool], messages=[
        ChatMessage(role="user", content="почему упал сервис?"),
        ChatMessage(role="assistant", tool_calls=[
            ToolCall(id="c1", name="metrics.query", arguments={"asset_id": "a1"})]),
        ChatMessage(role="tool", tool_call_id="c1", content='{"disk": 100}'),
    ]))
    assert res.finish_reason == "stop" and res.tool_calls == []
    prompt = runner.calls[0].prompt
    call = '<tool_call>{"name": "metrics.query", "arguments": {"asset_id": "a1"}}</tool_call>'
    assert call in prompt
    assert "<tool_result id='c1'>" in prompt and '{"disk": 100}' in prompt


def test_structured_output_is_extracted() -> None:
    runner = FakeRunner(SubscriptionReply(text='Вот ответ:\n```json\n{"cause": "disk"}\n```'))
    res = _provider(runner).complete(_req(response_schema={"type": "object"}))
    assert res.text == '{"cause": "disk"}'
    assert "JSON Schema" in (runner.calls[0].system or "")


def test_embeddings_are_refused() -> None:
    with pytest.raises(CapabilityNotSupportedError):
        _provider(FakeRunner()).embed(["x"], model="m")


def test_rate_limit_is_tracked_and_short_circuits_until_reset() -> None:
    now = [1000.0]
    runner = FakeRunner(
        SubscriptionReply(text="ok", rate_limit=RateLimitState(
            status="allowed_warning", utilization=0.9, resets_at=1600.0, window="five_hour")),
        SubscriptionReply(error_kind="rate_limit", error_detail="limit",
                          rate_limit=RateLimitState(status="rejected", resets_at=1600.0)),
    )
    p = _provider(runner, now)
    p.complete(_req())
    state = p.limit_state()
    assert state is not None and state.status == "allowed_warning" and state.utilization == 0.9
    with pytest.raises(ProviderRateLimitedError) as exc:
        p.complete(_req())
    assert exc.value.retry_after_s == pytest.approx(600.0)
    # до сброса окна — отказ без обращения к CLI (маршрутизатор сразу уходит на fallback)
    with pytest.raises(ProviderRateLimitedError):
        p.complete(_req())
    assert len(runner.calls) == 2
    assert p.health().ok is False
    now[0] = 1601.0
    assert p.complete(_req()).text == "ok"
    assert len(runner.calls) == 3


@pytest.mark.parametrize(("kind", "expected"), [
    ("auth", ProviderRequestError), ("billing", ProviderRequestError),
    ("invalid_request", ProviderRequestError), ("server_error", ProviderUnavailableError),
    ("unknown", ProviderUnavailableError),
])
def test_reply_errors_are_translated(kind: str, expected: type[Exception]) -> None:
    p = _provider(FakeRunner(SubscriptionReply.model_validate({"error_kind": kind})))
    with pytest.raises(expected):
        p.complete(_req())


def test_stream_yields_text_then_final() -> None:
    events = list(_provider(FakeRunner(SubscriptionReply(text="hello"))).stream(_req()))
    assert [e.type for e in events] == ["text_delta", "final"]
    assert events[1].result is not None and events[1].result.text == "hello"


def test_render_prompt_flattens_dialog() -> None:
    assert render_prompt([ChatMessage(role="user", content="q")]) == "q"
    text = render_prompt([ChatMessage(role="user", content="q1"),
                          ChatMessage(role="assistant", content="a1"),
                          ChatMessage(role="user", content="q2")])
    assert "<user>\nq1\n</user>" in text and "<assistant>\na1\n</assistant>" in text
    assert text.endswith("<user>\nq2\n</user>")


# --- Claude Agent SDK ---------------------------------------------------------------------------


def test_claude_runner_env_never_uses_platform_api_key() -> None:
    runner = ClaudeAgentSDKRunner("c", oauth_token="sk-ant-oat-test", config_dir="/tmp/acme")
    env = runner.env(SubscriptionCall(model="m", prompt="p", max_tokens=1234))
    assert env["ANTHROPIC_API_KEY"] == "" and env["ANTHROPIC_AUTH_TOKEN"] == ""
    assert env["CLAUDE_CODE_OAUTH_TOKEN"] == "sk-ant-oat-test"
    assert env["CLAUDE_CONFIG_DIR"] == "/tmp/acme"
    assert env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] == "1234"


def test_claude_runner_with_sdk_messages(monkeypatch: pytest.MonkeyPatch) -> None:
    sdk = pytest.importorskip("claude_agent_sdk")
    seen: dict[str, Any] = {}

    async def fake_query(*, prompt: str, options: Any) -> AsyncIterator[Any]:
        seen["prompt"], seen["options"] = prompt, options
        yield sdk.RateLimitEvent(rate_limit_info=sdk.RateLimitInfo(
            status="allowed_warning", resets_at=2000, rate_limit_type="five_hour",
            utilization=0.8), uuid="u", session_id="s")
        yield sdk.AssistantMessage(content=[sdk.TextBlock(text="partial")],
                                   model="claude-sonnet-5-5")
        yield sdk.ResultMessage(subtype="success", duration_ms=1, duration_api_ms=1,
                                is_error=False, num_turns=1, session_id="s",
                                stop_reason="end_turn", result="final answer",
                                usage={"input_tokens": 5, "cache_read_input_tokens": 2,
                                       "output_tokens": 7})

    monkeypatch.setattr(sdk, "query", fake_query)
    runner = ClaudeAgentSDKRunner("c", oauth_token="tok")
    reply = runner(SubscriptionCall(model="claude-sonnet-5-5", system="sys", prompt="hi",
                                    max_tokens=100, params={"effort": "low"}))
    assert reply.text == "final answer" and reply.input_tokens == 7 and reply.output_tokens == 7
    assert reply.error_kind is None
    assert reply.rate_limit is not None and reply.rate_limit.status == "allowed_warning"
    opts = seen["options"]
    assert opts.tools == [] and opts.max_turns == 1 and opts.setting_sources == []
    assert opts.strict_mcp_config is True and opts.mcp_servers == {}
    assert opts.system_prompt == "sys" and opts.effort == "low"
    assert opts.env["ANTHROPIC_API_KEY"] == ""


def test_claude_runner_result_error_is_a_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    sdk = pytest.importorskip("claude_agent_sdk")

    async def fake_query(*, prompt: str, options: Any) -> AsyncIterator[Any]:
        yield sdk.AssistantMessage(content=[sdk.TextBlock(text="x")], model="<synthetic>",
                                   error="authentication_failed")
        raise sdk.ResultError("failed", data={"subtype": "success", "api_error_status": 401,
                                              "result": "OAuth access token is invalid"})

    monkeypatch.setattr(sdk, "query", fake_query)
    reply = ClaudeAgentSDKRunner("c", oauth_token="bad")(
        SubscriptionCall(model="claude-sonnet-5-5", prompt="hi", max_tokens=10))
    assert reply.error_kind == "auth" and reply.model == "claude-sonnet-5-5"
    p = _provider(FakeRunner(reply))
    with pytest.raises(ProviderRequestError) as exc:
        p.complete(_req())
    assert exc.value.status_code == 401


@pytest.mark.parametrize(("status", "kind"), [(429, "rate_limit"), (401, "auth"),
                                              (400, "invalid_request"), (529, "server_error")])
def test_claude_result_errors(status: int, kind: str) -> None:
    reply = SubscriptionReply()
    _apply_result(reply, SimpleNamespace(usage=None, stop_reason=None, is_error=True,
                                         result="boom", api_error_status=status, errors=None,
                                         subtype="success"))
    assert reply.error_kind == kind and reply.error_detail == "boom"


# --- Codex CLI ----------------------------------------------------------------------------------


def test_codex_events_are_parsed() -> None:
    reply = SubscriptionReply()
    parse_events([
        '{"type":"thread.started","thread_id":"x"}',
        "not json",
        '{"type":"item.completed","item":{"type":"reasoning","text":"think"}}',
        '{"type":"item.completed","item":{"type":"agent_message","text":"done"}}',
        '{"type":"turn.completed","usage":{"input_tokens":11,"output_tokens":4}}',
    ], reply)
    assert reply.text == "done" and reply.input_tokens == 11 and reply.output_tokens == 4
    limited = SubscriptionReply()
    parse_events(['{"type":"turn.failed","error":{"message":"You have hit your usage limit"}}'],
                 limited)
    assert limited.error_kind == "rate_limit"
    assert limited.rate_limit is not None and limited.rate_limit.status == "rejected"


def test_codex_command_and_env_are_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-platform")
    monkeypatch.setenv("ADMINTWIN_SERVICE_TOKEN", "secret-token-123456")
    runner = CodexCLIRunner("o", codex_home="/var/lib/codex/acme")
    env = runner.env()
    assert env["CODEX_HOME"] == "/var/lib/codex/acme"
    assert "OPENAI_API_KEY" not in env and "ADMINTWIN_SERVICE_TOKEN" not in env
    cmd = runner.command(SubscriptionCall(model="gpt-5.1-codex", prompt="p", max_tokens=10,
                                          params={"effort": "high"}), "/tmp/wd")
    assert cmd[:3] == ["codex", "exec", "--json"]
    sandbox = cmd.index("--sandbox")
    assert cmd[sandbox + 1] == "read-only"
    assert "model_reasoning_effort=high" in cmd and cmd[-1] == "-"
