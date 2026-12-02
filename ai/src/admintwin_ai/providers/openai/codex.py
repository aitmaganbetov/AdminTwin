"""Подписка ChatGPT/Codex через официальный Codex CLI (§6.2 вариант b).

Клиент входит своей учётной записью: ``CODEX_HOME=<codex_home> codex login``
(у каждого tenant — свой ``codex_home``). Запрос выполняется как
``codex exec --json`` в пустом временном каталоге с песочницей ``read-only``;
окружение CLI минимальное (без ключей и токенов платформы), ``OPENAI_API_KEY``
не передаётся — оплата только по подписке клиента.

Формат событий ``--json`` (JSONL): ``item.completed`` с ``item.type ==
"agent_message"`` — текст ответа; ``turn.completed.usage`` — токены;
``turn.failed`` / ``error`` — ошибка. Формат CLI помечен провайдером как
развивающийся — неизвестные события игнорируются.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from admintwin_ai.errors import ProviderConfigError, ProviderUnavailableError
from admintwin_ai.providers.subscription import (
    ErrorKind,
    RateLimitState,
    SubscriptionCall,
    SubscriptionReply,
)

#: переменные окружения, которые нужны CLI для работы (остальное — не передаётся)
_PASS_ENV = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TEMP", "TMP", "LANG", "LC_ALL",
             "APPDATA", "LOCALAPPDATA", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE")


def classify_error(message: str) -> ErrorKind:
    low = message.lower()
    if "rate limit" in low or "usage limit" in low or "429" in low or "too many requests" in low:
        return "rate_limit"
    if "unauthorized" in low or "401" in low or "login" in low or "not logged in" in low:
        return "auth"
    if "400" in low or "invalid" in low or "unsupported model" in low:
        return "invalid_request"
    return "server_error"


def parse_events(lines: list[str], reply: SubscriptionReply) -> None:
    messages: list[str] = []
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev: dict[str, Any] = json.loads(line)
        except json.JSONDecodeError:
            continue
        etype = ev.get("type")
        if etype == "item.completed":
            item = ev.get("item") or {}
            if item.get("type") in ("agent_message", "assistant_message") and item.get("text"):
                messages.append(str(item["text"]))
        elif etype == "turn.completed":
            usage = ev.get("usage") or {}
            reply.input_tokens += int(usage.get("input_tokens", 0) or 0)
            reply.output_tokens += int(usage.get("output_tokens", 0) or 0)
            reply.stop_reason = "end_turn"
        elif etype in ("turn.failed", "error"):
            err = ev.get("error") if etype == "turn.failed" else ev
            msg = str((err or {}).get("message", "")) if isinstance(err, dict) else str(err)
            reply.error_kind = classify_error(msg)
            reply.error_detail = msg
            if reply.error_kind == "rate_limit":
                reply.rate_limit = RateLimitState(status="rejected")
    if messages:
        reply.text = messages[-1]  # последнее сообщение агента — итоговый ответ


class CodexCLIRunner:
    """``SubscriptionRunner`` поверх ``codex exec --json``."""

    def __init__(
        self,
        provider_id: str,
        *,
        codex_home: str | None,
        cli_path: str | None = None,
        timeout_s: float = 300.0,
    ) -> None:
        if not codex_home:
            raise ProviderConfigError(
                f"openai subscription provider '{provider_id}' needs codex_home "
                "(directory where the customer ran `codex login`)")
        self._provider_id = provider_id
        self._codex_home = codex_home
        self._cli = cli_path or "codex"
        self._timeout_s = timeout_s

    def probe(self) -> tuple[bool, str]:
        if shutil.which(self._cli) is None and not Path(self._cli).exists():
            return False, f"codex CLI not found ({self._cli}); install @openai/codex"
        if not (Path(self._codex_home) / "auth.json").exists():
            return False, "not logged in: run `codex login` with CODEX_HOME set to codex_home"
        return True, ""

    def command(self, call: SubscriptionCall, workdir: str) -> list[str]:
        cmd = [self._cli, "exec", "--json", "--skip-git-repo-check",
               "--sandbox", "read-only", "--cd", workdir]
        if call.model and call.model != "default":  # default — модель подписки по умолчанию
            cmd += ["--model", call.model]
        effort = call.params.get("effort")
        if effort:
            cmd += ["-c", f"model_reasoning_effort={effort}"]
        cmd.append("-")  # prompt из stdin
        return cmd

    def env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k in _PASS_ENV}
        env["CODEX_HOME"] = self._codex_home
        return env

    def __call__(self, call: SubscriptionCall) -> SubscriptionReply:
        prompt = call.prompt if not call.system else (
            f"<instructions>\n{call.system}\n</instructions>\n\n{call.prompt}")
        reply = SubscriptionReply(model=call.model)
        with tempfile.TemporaryDirectory(prefix="admintwin-codex-") as workdir:
            try:
                proc = subprocess.run(  # noqa: S603 - фиксированный argv, без shell
                    self.command(call, workdir), input=prompt, capture_output=True,
                    text=True, encoding="utf-8", timeout=self._timeout_s, env=self.env(),
                    cwd=workdir, check=False)
            except FileNotFoundError as exc:
                raise ProviderConfigError(f"codex CLI not found: {self._cli}") from exc
            except subprocess.TimeoutExpired as exc:
                raise ProviderUnavailableError(
                    f"codex subscription call timed out after {self._timeout_s:.0f}s",
                    provider=self._provider_id) from exc
        parse_events(proc.stdout.splitlines(), reply)
        if proc.returncode != 0 and reply.error_kind is None:
            tail = (proc.stderr or "").strip()[-500:]
            reply.error_kind = classify_error(tail)
            reply.error_detail = tail or f"codex exited with {proc.returncode}"
        return reply
