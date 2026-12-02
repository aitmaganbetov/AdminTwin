"""Подписка Claude через официальный Claude Agent SDK (§6.2 вариант b).

Учётные данные — только самого клиента (Enterprise, ADR-007):

* ``oauth_token_ref`` — долгоживущий OAuth-токен подписки, выпущенный клиентом
  командой ``claude setup-token`` (передаётся CLI как ``CLAUDE_CODE_OAUTH_TOKEN``);
* либо ``config_dir`` — каталог Claude Code (``CLAUDE_CONFIG_DIR``), в котором
  клиент выполнил ``claude /login``; у каждого tenant — свой каталог.

Чтобы запрос не был молча оплачен API-ключом платформы, ``ANTHROPIC_API_KEY`` /
``ANTHROPIC_AUTH_TOKEN`` в окружении CLI обнуляются. Канал работает как «чистая»
модель: встроенные инструменты, MCP, пользовательские/проектные настройки CLI
отключены, один ход (``max_turns=1``), рабочий каталог — пустой временный.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import shutil
import tempfile
from collections.abc import Coroutine
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from admintwin_ai.errors import ProviderConfigError, ProviderUnavailableError
from admintwin_ai.providers.subscription import (
    ErrorKind,
    RateLimitState,
    SubscriptionCall,
    SubscriptionReply,
)

_SDK_ERRORS: dict[str, ErrorKind] = {
    "authentication_failed": "auth",
    "billing_error": "billing",
    "rate_limit": "rate_limit",
    "invalid_request": "invalid_request",
    "server_error": "server_error",
    "unknown": "unknown",
}


def run_coro_sync[T](coro: Coroutine[Any, Any, T]) -> T:
    """Синхронный вызов корутины из любого потока (провайдеры — синхронные)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    # Поток уже крутит event loop — выполняем в отдельном потоке со своим loop.
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class ClaudeAgentSDKRunner:
    """``SubscriptionRunner`` поверх ``claude_agent_sdk.query``."""

    def __init__(
        self,
        provider_id: str,
        *,
        oauth_token: str | None = None,
        config_dir: str | None = None,
        cli_path: str | None = None,
        timeout_s: float = 300.0,
    ) -> None:
        if not oauth_token and not config_dir:
            raise ProviderConfigError(
                f"claude subscription provider '{provider_id}' needs oauth_token_ref "
                "(token from `claude setup-token`) or config_dir (after `claude /login`)")
        self._provider_id = provider_id
        self._oauth_token = oauth_token
        self._config_dir = config_dir
        self._cli_path = cli_path
        self._timeout_s = timeout_s

    def probe(self) -> tuple[bool, str]:
        """CLI доступен (встроенный в SDK или ``cli_path``) и учётные данные заданы."""
        try:
            import claude_agent_sdk  # noqa: F401
        except ImportError:
            return False, ("claude-agent-sdk is not installed "
                           "(pip install 'admintwin-ai[subscription]')")
        if self._cli_path and shutil.which(self._cli_path) is None \
                and not Path(self._cli_path).exists():
            return False, f"claude CLI not found at {self._cli_path}"
        if self._config_dir and not self._oauth_token and not Path(self._config_dir).is_dir():
            return False, "config_dir does not exist: run `claude /login` with CLAUDE_CONFIG_DIR"
        return True, ""

    def env(self, call: SubscriptionCall) -> dict[str, str]:
        env = {
            # не подхватывать API-ключ платформы: запрос идёт только по подписке клиента
            "ANTHROPIC_API_KEY": "",
            "ANTHROPIC_AUTH_TOKEN": "",
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(call.max_tokens),
            "DISABLE_TELEMETRY": "1",
            "DISABLE_AUTOUPDATER": "1",
        }
        if self._oauth_token:
            env["CLAUDE_CODE_OAUTH_TOKEN"] = self._oauth_token
        if self._config_dir:
            env["CLAUDE_CONFIG_DIR"] = self._config_dir
        return env

    def __call__(self, call: SubscriptionCall) -> SubscriptionReply:
        try:
            return run_coro_sync(asyncio.wait_for(self._run(call), timeout=self._timeout_s))
        except TimeoutError as exc:
            raise ProviderUnavailableError(
                f"claude subscription call timed out after {self._timeout_s:.0f}s",
                provider=self._provider_id) from exc

    async def _run(self, call: SubscriptionCall) -> SubscriptionReply:
        try:
            import claude_agent_sdk as sdk
        except ImportError as exc:
            raise ProviderConfigError(
                "claude-agent-sdk is not installed: pip install 'admintwin-ai[subscription]'"
            ) from exc

        reply = SubscriptionReply(model=call.model)
        texts: list[str] = []
        with tempfile.TemporaryDirectory(prefix="admintwin-claude-") as workdir:
            options = sdk.ClaudeAgentOptions(
                model=None if call.model == "default" else call.model,
                system_prompt=call.system or "",
                tools=[],                 # встроенные инструменты CLI выключены
                allowed_tools=[],
                mcp_servers={},
                strict_mcp_config=True,   # игнорировать .mcp.json/плагины хоста
                setting_sources=[],       # не читать пользовательские/проектные настройки
                max_turns=1,
                permission_mode="dontAsk",
                cwd=workdir,
                cli_path=self._cli_path,
                env=self.env(call),
                effort=call.params.get("effort"),
                stderr=lambda _line: None,
            )
            try:
                async for msg in sdk.query(prompt=call.prompt, options=options):
                    if isinstance(msg, sdk.AssistantMessage):
                        if msg.parent_tool_use_id is None:
                            texts.extend(b.text for b in msg.content
                                         if isinstance(b, sdk.TextBlock))
                        if msg.model and msg.model != "<synthetic>":
                            reply.model = msg.model
                        if msg.stop_reason:
                            reply.stop_reason = msg.stop_reason
                        if msg.error:
                            reply.error_kind = _SDK_ERRORS.get(msg.error, "unknown")
                    elif isinstance(msg, sdk.RateLimitEvent):
                        info = msg.rate_limit_info
                        reply.rate_limit = RateLimitState(
                            status=info.status if info.status in (
                                "allowed", "allowed_warning", "rejected") else "unknown",
                            utilization=info.utilization,
                            resets_at=float(info.resets_at) if info.resets_at else None,
                            window=info.rate_limit_type,
                        )
                    elif isinstance(msg, sdk.ResultMessage):
                        _apply_result(reply, msg)
            except sdk.ResultError as exc:
                # CLI сообщил итог с ошибкой (обычно ResultMessage уже разобран выше)
                # и завершился с ненулевым кодом — это ответ провайдера, а не сбой CLI.
                if reply.error_kind is None:
                    _apply_result(reply, SimpleNamespace(
                        usage=None, stop_reason=None, is_error=True, result=exc.result,
                        api_error_status=exc.api_error_status, errors=exc.errors,
                        subtype=exc.subtype))
            except sdk.CLINotFoundError as exc:
                raise ProviderConfigError(f"claude CLI not found: {exc}") from exc
            except sdk.ClaudeSDKError as exc:
                raise ProviderUnavailableError(f"claude CLI failed: {type(exc).__name__}",
                                               provider=self._provider_id) from exc
        if not reply.text:
            reply.text = "".join(texts)
        if reply.error_kind is None and reply.rate_limit is not None \
                and reply.rate_limit.status == "rejected":
            reply.error_kind = "rate_limit"
        return reply


def _apply_result(reply: SubscriptionReply, msg: Any) -> None:
    usage = msg.usage or {}
    reply.input_tokens = (int(usage.get("input_tokens", 0) or 0)
                          + int(usage.get("cache_creation_input_tokens", 0) or 0)
                          + int(usage.get("cache_read_input_tokens", 0) or 0))
    reply.output_tokens = int(usage.get("output_tokens", 0) or 0)
    if msg.stop_reason:
        reply.stop_reason = msg.stop_reason
    if not msg.is_error:
        if msg.result:
            reply.text = msg.result
        return
    status = msg.api_error_status
    if reply.error_kind is None:
        if status == 429:
            reply.error_kind = "rate_limit"
        elif status in (401, 403):
            reply.error_kind = "auth"
        elif status is not None and 400 <= status < 500:
            reply.error_kind = "invalid_request"
        else:
            reply.error_kind = "server_error"
    errors = "; ".join(msg.errors or [])
    reply.error_detail = errors or (msg.result or msg.subtype or "")
