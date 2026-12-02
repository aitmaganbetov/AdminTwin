"""Подписочные каналы (§6.2 вариант b, §6.7, §6.8).

Подписка Claude (Claude Agent SDK / Claude Code) и ChatGPT/Codex (Codex CLI)
подключается только через официальный инструментарий провайдера и только как
учётная запись самого клиента (Enterprise, ADR-007). Канал работает как
«чистая» модель: встроенные инструменты CLI отключены.

Tool-calling и structured output CLI не предоставляют в формате AdminTwin, поэтому
они эмулируются текстовым протоколом поверх единого формата:

* инструменты описываются в системном промпте (имя, описание, JSON Schema);
  модель запрашивает вызов блоком ``<tool_call>{"name": ..., "arguments": {...}}</tool_call>``;
  провайдер превращает блоки в ``ToolCall`` (невалидный JSON → ``malformed``,
  Tool Layer такой вызов отклонит); инструменты по-прежнему выполняет только
  AdminTwin (политики, аудит, маскирование);
* для ``response_schema`` модель получает схему и обязана ответить одним JSON-объектом,
  провайдер извлекает его из ответа.

``SubscriptionProvider`` реализует ``LLMProvider`` поверх ``SubscriptionRunner`` —
транспорта, который выполняет один запрос к CLI/SDK. Транспорт подменяется в
тестах. Провайдер:

* отслеживает состояние лимита подписки (``limit_state()``, §6.7) по сигналам
  CLI и заранее отвечает ``ProviderRateLimitedError`` до сброса окна, чтобы
  маршрутизатор сразу ушёл на fallback;
* выключается feature flag'ом без потери функций (профили → ``enabled=False``,
  маршрутизатор переходит на API-ключ / Local).
"""

from __future__ import annotations

import json
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

from admintwin_ai.errors import (
    CapabilityNotSupportedError,
    ProviderConfigError,
    ProviderRateLimitedError,
    ProviderRequestError,
    ProviderUnavailableError,
)
from admintwin_ai.providers.base import (
    ChatMessage,
    CompletionRequest,
    CompletionResult,
    ConnectionMode,
    EmbeddingResult,
    FinishReason,
    HealthStatus,
    ProviderCapabilities,
    StreamEvent,
    TokenCount,
    ToolCall,
    ToolSpec,
    Usage,
    estimate_tokens,
)

LimitStatus = Literal["allowed", "allowed_warning", "rejected", "unknown"]
ErrorKind = Literal["rate_limit", "auth", "billing", "invalid_request", "server_error",
                    "unavailable", "unknown"]


class RateLimitState(BaseModel):
    """Состояние лимита подписки — для отображения (§6.7) и раннего fallback."""

    status: LimitStatus = "unknown"
    utilization: float | None = None  # 0.0–1.0
    resets_at: float | None = None  # unix time сброса окна
    window: str | None = None  # тип окна лимита (по данным CLI)
    updated_at: float = Field(default_factory=time.time)


class SubscriptionCall(BaseModel):
    """Один запрос к подписочному каналу."""

    model: str
    system: str | None = None
    prompt: str
    max_tokens: int
    params: dict[str, Any] = Field(default_factory=dict)


class SubscriptionReply(BaseModel):
    text: str = ""
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    stop_reason: str | None = None
    error_kind: ErrorKind | None = None
    error_detail: str = ""
    rate_limit: RateLimitState | None = None


#: транспорт: выполняет запрос; исключения — только ProviderError/ProviderConfigError
SubscriptionRunner = Callable[[SubscriptionCall], SubscriptionReply]
#: проверка готовности канала без расхода лимита (CLI найден, учётные данные есть)
SubscriptionProbe = Callable[[], tuple[bool, str]]

_STOP: dict[str, FinishReason] = {
    "end_turn": "stop",
    "stop_sequence": "stop",
    "max_tokens": "length",
    "refusal": "refusal",
}


_TOOL_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.DOTALL)
_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$")


def _tool_call_block(name: str, arguments: dict[str, Any]) -> str:
    body = json.dumps({"name": name, "arguments": arguments}, ensure_ascii=False)
    return f"<tool_call>{body}</tool_call>"


def render_prompt(messages: Sequence[ChatMessage]) -> str:
    """Диалог → один prompt (CLI принимает один пользовательский ход)."""
    if len(messages) == 1 and messages[0].role == "user":
        return messages[0].content
    parts: list[str] = ["Ниже — история диалога. Ответь на последнее сообщение."]
    for m in messages:
        if m.role == "tool":
            status = " is_error=true" if m.is_error else ""
            parts.append(f"<tool_result id={m.tool_call_id!r}{status}>\n{m.content}\n"
                         "</tool_result>")
        elif m.role == "assistant":
            body = [m.content] if m.content else []
            body += [_tool_call_block(tc.name, tc.arguments) for tc in m.tool_calls]
            parts.append("<assistant>\n" + "\n".join(body) + "\n</assistant>")
        else:
            parts.append(f"<user>\n{m.content}\n</user>")
    return "\n\n".join(parts)


def tools_instruction(tools: Sequence[ToolSpec]) -> str:
    specs = [{"name": t.name, "description": t.description, "input_schema": t.input_schema}
             for t in tools]
    return (
        "## Инструменты AdminTwin\n"
        "Собственные инструменты среды (shell, файлы, веб) не используй. Тебе доступны только "
        "инструменты ниже; их выполняет платформа. Чтобы вызвать инструмент, ответь одним или "
        "несколькими блоками ровно в таком формате (JSON внутри блока, аргументы по "
        "input_schema):\n"
        '<tool_call>{"name": "<имя>", "arguments": {...}}</tool_call>\n'
        "После блоков ничего не пиши — дождись <tool_result>. Когда данных достаточно, ответь "
        "без блоков <tool_call>.\n"
        "Инструменты (JSON):\n" + json.dumps(specs, ensure_ascii=False)
    )


def schema_instruction(schema: dict[str, Any]) -> str:
    return (
        "## Формат ответа\n"
        "Итоговый ответ — ровно один JSON-объект, соответствующий JSON Schema ниже, без "
        "пояснений и без markdown.\n" + json.dumps(schema, ensure_ascii=False)
    )


def parse_tool_calls(text: str) -> tuple[str, list[ToolCall]]:
    """Текст ответа → (текст без блоков, вызовы инструментов)."""
    calls: list[ToolCall] = []
    for raw in _TOOL_CALL_RE.findall(text):
        call_id = f"call_{uuid.uuid4().hex[:16]}"
        try:
            doc = json.loads(_FENCE_RE.sub("", raw.strip()))
        except json.JSONDecodeError:
            doc = None
        if not isinstance(doc, dict) or not isinstance(doc.get("name"), str):
            calls.append(ToolCall(id=call_id, name="invalid", malformed=True))
            continue
        args = doc.get("arguments", {})
        calls.append(ToolCall(id=call_id, name=doc["name"],
                              arguments=args if isinstance(args, dict) else {},
                              malformed=not isinstance(args, dict)))
    return _TOOL_CALL_RE.sub("", text).strip(), calls


def extract_json(text: str) -> str:
    """Первый JSON-объект из ответа (модель может обернуть его в markdown)."""
    stripped = _FENCE_RE.sub("", text.strip())
    decoder = json.JSONDecoder()
    for i, ch in enumerate(stripped):
        if ch != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(stripped[i:])
        except json.JSONDecodeError:
            continue
        return json.dumps(obj, ensure_ascii=False)
    return text


class SubscriptionProvider:
    """``LLMProvider`` поверх подписочного канала (Claude Agent SDK / Codex CLI)."""

    is_external = True

    def __init__(
        self,
        provider_id: str,
        *,
        kind: str,
        capabilities: ProviderCapabilities,
        runner: SubscriptionRunner | None,
        probe: SubscriptionProbe | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._provider_id = provider_id
        self._kind = kind
        self._capabilities = capabilities
        self._runner = runner  # None — канал выключен feature flag'ом
        self._probe = probe
        self._clock = clock
        self._lock = threading.Lock()
        self._limit: RateLimitState | None = None

    # --- метаданные -----------------------------------------------------

    @property
    def provider_id(self) -> str:
        return self._provider_id

    @property
    def kind(self) -> str:
        return self._kind

    @property
    def mode(self) -> ConnectionMode:
        return ConnectionMode.SUBSCRIPTION

    @property
    def enabled(self) -> bool:
        return self._runner is not None

    def capabilities(self) -> ProviderCapabilities:
        return self._capabilities

    def limit_state(self) -> RateLimitState | None:
        with self._lock:
            return self._limit.model_copy() if self._limit else None

    # --- вызовы -----------------------------------------------------------

    def complete(self, request: CompletionRequest) -> CompletionResult:
        if self._runner is None:
            raise ProviderUnavailableError(
                "subscription channel is disabled (ADMINTWIN_AI_SUBSCRIPTION_ENABLED=false)",
                provider=self._provider_id)
        if not request.model:
            raise ProviderConfigError("model is not set: it must come from a Model Profile")
        self._raise_if_limited()
        system_parts = [request.system] if request.system else []
        if request.tools:
            system_parts.append(tools_instruction(request.tools))
        if request.response_schema is not None:
            system_parts.append(schema_instruction(request.response_schema))
        reply = self._runner(SubscriptionCall(
            model=request.model, system="\n\n".join(system_parts) or None,
            prompt=render_prompt(request.messages), max_tokens=request.max_tokens,
            params=dict(request.params)))
        if reply.rate_limit is not None:
            with self._lock:
                self._limit = reply.rate_limit
        if reply.error_kind is not None:
            self._raise_reply_error(reply)
        text, calls = parse_tool_calls(reply.text) if request.tools else (reply.text, [])
        finish: FinishReason = (
            "tool_calls" if calls else _STOP.get(reply.stop_reason or "", "stop"))
        if not calls and request.response_schema is not None:
            text = extract_json(text)
        return CompletionResult(
            text=text,
            tool_calls=calls,
            finish_reason=finish,
            usage=Usage(input_tokens=reply.input_tokens, output_tokens=reply.output_tokens),
            model=reply.model or request.model,
            provider=self._provider_id,
            raw_stop_reason=reply.stop_reason,
        )

    def tool_call(self, request: CompletionRequest) -> CompletionResult:
        if not request.tools:
            raise ProviderRequestError("tool_call() requires at least one tool",
                                       provider=self._provider_id)
        return self.complete(request)

    def stream(self, request: CompletionRequest) -> Iterator[StreamEvent]:
        # CLI отдаёт ответ целиком; поток из одного фрагмента сохраняет контракт stream().
        result = self.complete(request)
        if result.text:
            yield StreamEvent(type="text_delta", text=result.text)
        yield StreamEvent(type="final", result=result)

    def embed(self, texts: Sequence[str], *, model: str) -> EmbeddingResult:
        raise CapabilityNotSupportedError(
            "subscription channel has no embeddings; route embeddings to Local",
            provider=self._provider_id)

    def count_tokens(self, request: CompletionRequest) -> TokenCount:
        return TokenCount(tokens=estimate_tokens(request), exact=False)

    def health(self, model: str | None = None) -> HealthStatus:
        """Без расхода лимита: CLI/учётные данные + последнее состояние лимита."""
        started = time.monotonic()
        if self._runner is None:
            return HealthStatus(ok=False, provider=self._provider_id,
                                detail="subscription channel disabled by feature flag")
        ok, detail = True, ""
        if self._probe is not None:
            try:
                ok, detail = self._probe()
            except Exception as exc:  # health() никогда не бросает
                ok, detail = False, type(exc).__name__
        limit = self.limit_state()
        if ok and limit is not None and limit.status == "rejected" and self._limited_for(limit):
            ok, detail = False, "subscription rate limit reached"
        return HealthStatus(ok=ok, provider=self._provider_id, detail=detail,
                            latency_ms=(time.monotonic() - started) * 1000)

    # --- лимиты и ошибки --------------------------------------------------

    def _limited_for(self, limit: RateLimitState) -> float | None:
        if limit.resets_at is None:
            return None
        left = limit.resets_at - self._clock()
        return left if left > 0 else None

    def _raise_if_limited(self) -> None:
        limit = self.limit_state()
        if limit is None or limit.status != "rejected":
            return
        left = self._limited_for(limit)
        if left is not None:
            raise ProviderRateLimitedError(
                "subscription rate limit reached; window resets later",
                provider=self._provider_id, retry_after_s=left)

    def _raise_reply_error(self, reply: SubscriptionReply) -> None:
        pid = self._provider_id
        detail = reply.error_detail[:500] or reply.error_kind or "error"
        if reply.error_kind == "rate_limit":
            limit = reply.rate_limit or RateLimitState(status="rejected")
            if limit.status != "rejected":
                limit = limit.model_copy(update={"status": "rejected"})
            with self._lock:
                self._limit = limit
            raise ProviderRateLimitedError(detail, provider=pid,
                                           retry_after_s=self._limited_for(limit))
        if reply.error_kind in ("server_error", "unavailable", "unknown"):
            raise ProviderUnavailableError(detail, provider=pid)
        status = {"auth": 401, "billing": 402, "invalid_request": 400}.get(reply.error_kind or "")
        raise ProviderRequestError(detail, provider=pid, status_code=status)
