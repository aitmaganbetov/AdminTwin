"""Вход в подписку из панели через официальный CLI (без терминала у Tenant Admin).

Оркестратор сам запускает вход CLI в отдельном каталоге учётных данных tenant:

* Claude — ``claude auth login --claudeai`` с ``CLAUDE_CONFIG_DIR=<каталог>``: CLI печатает
  ссылку авторизации; после входа страница Claude показывает код ``…#…``, который Tenant Admin
  вставляет в панель — оркестратор передаёт его в stdin CLI. Если браузер открыт на той же
  машине, что и оркестратор, CLI завершает вход сам (локальный callback) — код не нужен.
  CLI хранит OAuth-сессию в каталоге и сам обновляет токен.
* ChatGPT/Codex — ``codex login --device-auth`` с ``CODEX_HOME=<каталог>``: CLI печатает
  ссылку и одноразовый код; после подтверждения в браузере CLI пишет ``auth.json`` и
  завершается.

Используются только штатные команды CLI; учётные данные не покидают каталог (0700). Процесс
входа живёт в памяти одного экземпляра оркестратора (не дольше ``LOGIN_TTL_S``).
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Literal, Protocol

LoginKind = Literal["claude", "openai"]

#: сколько ждать входа пользователя (device code Codex живёт 15 минут)
LOGIN_TTL_S = 15 * 60

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
# ссылка принимается только целиком (за ней пробел/перевод строки): вывод CLI приходит частями
_URL = re.compile(r"https://[^\s\"'<>\x1b]+(?=\s)")
_DEVICE_CODE = re.compile(r"\b[A-Z0-9]{4}-[A-Z0-9]{4,8}(?=\s)")
_OUTPUT_CAP = 32_000

_PASS_ENV = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "LANG",
             "LC_ALL", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "COMSPEC", "PATHEXT",
             "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS")


class LoginProcess(Protocol):
    """Запущенный вход CLI (подменяется в тестах)."""

    def url(self) -> str | None: ...
    def user_code(self) -> str | None: ...
    def submit(self, code: str) -> None: ...
    def wait(self, timeout_s: float) -> int | None: ...
    def poll(self) -> int | None: ...
    def tail(self) -> str: ...
    def cancel(self) -> None: ...


class LoginLauncher(Protocol):
    def __call__(self, kind: LoginKind, home: Path) -> LoginProcess: ...


def clean(text: str) -> str:
    return _ANSI.sub("", text).replace("\r", "")


def parse_login_output(kind: LoginKind, text: str) -> tuple[str | None, str | None]:
    """(ссылка, одноразовый код) из вывода CLI."""
    text = clean(text)
    url_m = _URL.search(text)
    url = url_m.group(0).rstrip(".,;)") if url_m else None
    code = None
    if kind == "openai":
        after = text[url_m.end():] if url_m else text
        code_m = _DEVICE_CODE.search(after)
        code = code_m.group(0) if code_m else None
    return url, code


def bundled_claude_cli() -> str | None:
    """CLI, встроенный в claude-agent-sdk (extra ``subscription``), иначе ``claude`` из PATH."""
    try:
        import claude_agent_sdk
    except ImportError:
        return shutil.which("claude")
    name = "claude.exe" if os.name == "nt" else "claude"
    path = Path(claude_agent_sdk.__file__).parent / "_bundled" / name
    return str(path) if path.exists() else shutil.which("claude")


class CLILoginProcess:
    def __init__(self, kind: LoginKind, argv: list[str], env: dict[str, str], cwd: Path) -> None:
        self._kind = kind
        self._buf = ""
        self._lock = threading.Lock()
        self._proc = subprocess.Popen(  # noqa: S603 - фиксированный argv, без shell
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=env, cwd=str(cwd))
        self._reader = threading.Thread(target=self._read, daemon=True,
                                        name=f"sub-login-{kind}")
        self._reader.start()

    def _read(self) -> None:
        out = self._proc.stdout
        if out is None:
            return
        while True:
            chunk = out.read1(4096) if hasattr(out, "read1") else out.read(4096)
            if not chunk:
                return
            with self._lock:
                self._buf = (self._buf + chunk.decode("utf-8", "replace"))[-_OUTPUT_CAP:]

    def _text(self) -> str:
        with self._lock:
            return self._buf

    def url(self) -> str | None:
        return parse_login_output(self._kind, self._text())[0]

    def user_code(self) -> str | None:
        return parse_login_output(self._kind, self._text())[1]

    def submit(self, code: str) -> None:
        stdin = self._proc.stdin
        if stdin is None or self._proc.poll() is not None:
            raise RuntimeError("login process is not waiting for a code")
        stdin.write((code + "\n").encode("utf-8"))
        stdin.flush()

    def wait(self, timeout_s: float) -> int | None:
        try:
            return self._proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            return None

    def poll(self) -> int | None:
        return self._proc.poll()

    def tail(self) -> str:
        """Последнее сообщение CLI (без приглашения ввода) — для ошибки в панели."""
        lines = [ln.strip() for ln in clean(self._text()).splitlines() if ln.strip()]
        return lines[-1].rsplit("> ", 1)[-1][:400] if lines else ""

    def cancel(self) -> None:
        if self._proc.poll() is None:
            self._proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                self._proc.wait(timeout=5)


class CLILoginLauncher:
    def __init__(self, *, claude_cli: str | None = None, codex_cli: str | None = None) -> None:
        self._claude_cli = claude_cli
        self._codex_cli = codex_cli

    def __call__(self, kind: LoginKind, home: Path) -> LoginProcess:
        env = {k: v for k, v in os.environ.items() if k in _PASS_ENV}
        env["BROWSER"] = "none"  # оркестратор — сервер: ссылку открывает браузер админа
        env["NO_COLOR"] = "1"
        if kind == "claude":
            cli = self._claude_cli or bundled_claude_cli()
            if not cli:
                raise FileNotFoundError(
                    "claude CLI not found: pip install 'admintwin-ai[subscription]' "
                    "or set ADMINTWIN_AI_CLAUDE_CLI")
            argv = [cli, "auth", "login", "--claudeai"]
            env.update(CLAUDE_CONFIG_DIR=str(home), ANTHROPIC_API_KEY="",
                       ANTHROPIC_AUTH_TOKEN="", DISABLE_AUTOUPDATER="1")
        else:
            cli = shutil.which(self._codex_cli or "codex") or self._codex_cli
            if not cli or not Path(cli).exists():
                raise FileNotFoundError(
                    "codex CLI not found: npm i -g @openai/codex or set ADMINTWIN_AI_CODEX_CLI")
            argv = [cli, "login", "--device-auth"]
            env["CODEX_HOME"] = str(home)
        return CLILoginProcess(kind, argv, env, home)
