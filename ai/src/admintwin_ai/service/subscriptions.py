"""Подписки, подключаемые Tenant Admin из панели (§6.2 b, §6.7, §6.8).

Tenant Admin подключает собственную подписку одним из способов:

* **вход из панели** (основной): оркестратор запускает штатный вход CLI
  (``claude auth login`` / ``codex login --device-auth``, см. ``sublogin.py``), панель
  показывает ссылку (и код), админ входит в свой аккаунт в браузере — учётные данные CLI
  остаются в каталоге tenant на стороне оркестратора;
* **вставка учётных данных**: Claude — токен из ``claude setup-token``; ChatGPT/Codex —
  содержимое ``~/.codex/auth.json`` после ``codex login``.

Менеджер проверяет их пробным запросом, регистрирует провайдер и профиль
``owner_tenant_id=<tenant>`` в реестре на лету и ставит профиль первым в маршрутизации
задач этого tenant. Подписка одного tenant другим недоступна (маршрутизатор сверяет
владельца). Глобальный выключатель — ``ADMINTWIN_AI_SUBSCRIPTION_ENABLED`` (release gate
ADR-007); политика tenant ``subscription_allowed: false`` запрещает подключение.

Хранение: ``ADMINTWIN_AI_SUBSCRIPTION_DIR`` — каталог (права 0700/0600) с метаданными
``state.json`` и секретами по tenant; без него — временный каталог процесса (после
перезапуска подписку нужно подключить заново). В production каталог — том с шифрованием
или заменяется Vault-резолвером. Секреты наружу не отдаются никогда (только подсказка).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import shutil
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from admintwin_ai.errors import ProviderConfigError, ProviderError, ProviderRateLimitedError
from admintwin_ai.profiles import ModelProfile, Pricing, ProfileRegistry
from admintwin_ai.providers.base import ChatMessage, CompletionRequest, ConnectionMode
from admintwin_ai.providers.claude import CLAUDE_MODE_CAPABILITIES
from admintwin_ai.providers.claude.subscription import ClaudeAgentSDKRunner
from admintwin_ai.providers.openai import OPENAI_MODE_CAPABILITIES
from admintwin_ai.providers.openai.codex import CodexCLIRunner
from admintwin_ai.providers.subscription import (
    SubscriptionProvider,
    SubscriptionRunner,
)
from admintwin_ai.routing.circuit_breaker import BreakerBoard
from admintwin_ai.routing.router import TenantAIPolicy
from admintwin_ai.service.sublogin import (
    LOGIN_TTL_S,
    CLILoginLauncher,
    LoginLauncher,
    LoginProcess,
)

log = logging.getLogger("admintwin.subscriptions")

SubscriptionKind = Literal["claude", "openai"]
KINDS: tuple[SubscriptionKind, ...] = ("claude", "openai")
#: модель по умолчанию CLI (параметр --model не передаётся)
DEFAULT_MODEL = "default"
CLAUDE_MODELS = ("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5")
EFFORTS = ("low", "medium", "high", "max")

#: фабрика транспорта (подменяется в тестах): (kind, provider_id, secret_path, timeout) → runner;
#: secret_path — файл токена / auth.json либо каталог CLI (вход из панели)
RunnerFactory = Callable[[SubscriptionKind, str, Path, float], SubscriptionRunner]


class SubscriptionError(Exception):
    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail


_MODEL_RE = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$"


class ConnectRequest(BaseModel):
    credential: str = Field(min_length=20, max_length=64_000, repr=False)
    model: str = Field(default=DEFAULT_MODEL, pattern=_MODEL_RE)
    effort: Literal["low", "medium", "high", "max"] | None = None
    verify: bool = True


class LoginStartRequest(BaseModel):
    model: str = Field(default=DEFAULT_MODEL, pattern=_MODEL_RE)
    effort: Literal["low", "medium", "high", "max"] | None = None


class LoginCodeRequest(BaseModel):
    code: str = Field(min_length=8, max_length=4000, repr=False)


LoginStatus = Literal["pending", "connected", "failed", "cancelled", "expired"]


class LoginState(BaseModel):
    kind: SubscriptionKind
    status: LoginStatus = "pending"
    #: ссылка входа CLI (открывается в браузере админа)
    url: str | None = None
    #: одноразовый код device-авторизации (Codex) — ввести на странице по ссылке
    user_code: str | None = None
    #: Claude: страница после входа показывает код, его нужно вставить в панель
    needs_code: bool = False
    started_by: str
    started_at: float = Field(default_factory=time.time)
    expires_at: float
    detail: str = ""


@dataclass
class _Login:
    state: LoginState
    process: LoginProcess
    home: Path
    model: str
    effort: str | None
    timer: threading.Timer | None = None


class TestResult(BaseModel):
    ok: bool
    detail: str = ""
    at: float = Field(default_factory=time.time)
    latency_ms: float = 0.0


class Connection(BaseModel):
    tenant_id: str
    kind: SubscriptionKind
    model: str
    effort: str | None = None
    connected_by: str
    connected_at: float = Field(default_factory=time.time)
    credential_hint: str = ""
    last_test: TestResult | None = None
    #: token — вставленные учётные данные; login — вход CLI из панели
    method: Literal["token", "login"] = "token"
    #: каталог CLI относительно хранилища (для method=login)
    secret: str | None = None


def _tenant_key(tenant_id: str) -> str:
    return hashlib.sha256(tenant_id.encode()).hexdigest()[:16]


def profile_id(tenant_id: str, kind: SubscriptionKind) -> str:
    return f"sub-{kind}-{_tenant_key(tenant_id)}"


def _write_secret(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)


def make_runner_factory(*, claude_cli: str | None = None,
                        codex_cli: str | None = None) -> RunnerFactory:
    def factory(kind: SubscriptionKind, provider_id: str, secret_path: Path,
                timeout_s: float) -> SubscriptionRunner:
        if kind == "claude":
            if secret_path.is_dir():  # вход из панели: OAuth-сессия CLI в CLAUDE_CONFIG_DIR
                return ClaudeAgentSDKRunner(provider_id, config_dir=str(secret_path),
                                            cli_path=claude_cli, timeout_s=timeout_s)
            token = secret_path.read_text(encoding="utf-8").strip()
            return ClaudeAgentSDKRunner(provider_id, oauth_token=token, cli_path=claude_cli,
                                        timeout_s=timeout_s)
        home = secret_path if secret_path.is_dir() else secret_path.parent
        return CodexCLIRunner(provider_id, codex_home=str(home), cli_path=codex_cli,
                              timeout_s=timeout_s)
    return factory


default_runner_factory = make_runner_factory()


class SubscriptionManager:
    def __init__(self, registry: ProfileRegistry, breakers: BreakerBoard, *, enabled: bool,
                 store_dir: str | None, base_policy: Callable[[str], TenantAIPolicy],
                 runner_factory: RunnerFactory = default_runner_factory,
                 login_launcher: LoginLauncher | None = None,
                 timeout_s: float = 300.0) -> None:
        self._registry = registry
        self._breakers = breakers
        self.enabled = enabled
        self._base_policy = base_policy
        self._runner_factory = runner_factory
        self._timeout_s = timeout_s
        self._lock = threading.RLock()
        self._connections: dict[tuple[str, str], Connection] = {}
        self._logins: dict[tuple[str, str], _Login] = {}
        self._launcher: LoginLauncher = login_launcher or CLILoginLauncher()
        self.persistent = bool(store_dir)
        if store_dir:
            self._dir = Path(store_dir)
            self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        else:
            self._dir = Path(tempfile.mkdtemp(prefix="admintwin-subscriptions-"))
        if enabled:
            self._load()

    # --- политика tenant ----------------------------------------------------------------

    def policy(self, tenant_id: str) -> TenantAIPolicy:
        base = self._base_policy(tenant_id)
        if not self.enabled or base.subscription_allowed is False:
            return base
        subs = tuple(profile_id(tenant_id, k) for k in KINDS
                     if (tenant_id, k) in self._connections)
        if not subs:
            return base
        return base.model_copy(update={"subscription_allowed": True,
                                       "subscription_profiles": subs})

    def _check_allowed(self, tenant_id: str) -> None:
        if not self.enabled:
            raise SubscriptionError(409, "conflict",
                                    "subscription channels are disabled by the platform "
                                    "(ADMINTWIN_AI_SUBSCRIPTION_ENABLED=false, ADR-007)")
        if self._base_policy(tenant_id).subscription_allowed is False:
            raise SubscriptionError(403, "forbidden",
                                    "subscription channels are forbidden by the tenant AI policy")

    # --- операции -----------------------------------------------------------------------

    def list(self, tenant_id: str) -> dict[str, Any]:
        items = []
        for kind in KINDS:
            conn = self._connections.get((tenant_id, kind))
            item: dict[str, Any] = {"kind": kind, "connected": conn is not None}
            if conn is not None:
                pid = profile_id(tenant_id, kind)
                provider = self._registry.provider_for(pid) if pid in self._registry else None
                limit = provider.limit_state() if isinstance(provider,
                                                              SubscriptionProvider) else None
                item.update(conn.model_dump(exclude={"tenant_id"}))
                item["profile"] = pid
                item["limit"] = limit.model_dump() if limit is not None else None
                item["circuit"] = self._breakers.snapshot().get(pid, "closed")
            login = self._logins.get((tenant_id, kind))
            if login is not None:
                self._advance(tenant_id, login)
                item["login"] = login.state.model_dump()
            items.append(item)
        policy = self._base_policy(tenant_id)
        return {"enabled": self.enabled, "allowed": policy.subscription_allowed is not False,
                "persistent": self.persistent, "claude_models": list(CLAUDE_MODELS),
                "efforts": list(EFFORTS), "items": items}

    def connect(self, tenant_id: str, kind: SubscriptionKind, body: ConnectRequest,
                actor: str) -> dict[str, Any]:
        self._check_allowed(tenant_id)
        credential = body.credential.strip()
        if kind == "openai":
            try:
                doc = json.loads(credential)
            except json.JSONDecodeError:
                doc = None
            if not isinstance(doc, dict):
                raise SubscriptionError(422, "invalid-params",
                                        "paste the content of ~/.codex/auth.json (JSON object)")
            hint = "auth.json"
        else:
            if any(c.isspace() for c in credential):
                raise SubscriptionError(422, "invalid-params",
                                        "paste the token printed by `claude setup-token`")
            hint = f"…{credential[-4:]}"
        with self._lock:
            secret = self._secret_path(tenant_id, kind)
            previous = secret.read_text(encoding="utf-8") if secret.exists() else None
            _write_secret(secret, credential)
            conn = Connection(tenant_id=tenant_id, kind=kind, model=body.model,
                              effort=body.effort, connected_by=actor, credential_hint=hint)
            try:
                self._activate(conn)
            except ProviderConfigError as exc:
                self._restore(tenant_id, kind, secret, previous)
                raise SubscriptionError(422, "invalid-params", str(exc)) from exc
            if body.verify:
                result = self.test(tenant_id, kind, _conn=conn)
                if not result.ok and not result.detail.startswith("rate_limited"):
                    self._restore(tenant_id, kind, secret, previous)
                    raise SubscriptionError(422, "invalid-params",
                                            f"subscription check failed: {result.detail}")
            old = self._connections.get((tenant_id, kind))
            self._connections[(tenant_id, kind)] = conn
            self._save()
            if old is not None and old.method == "login":
                shutil.rmtree(self._storage_of(old), ignore_errors=True)
        log.warning("subscription connected", extra={"tenant_id": tenant_id, "kind": kind,
                                                      "actor": actor})
        return self.list(tenant_id)

    def disconnect(self, tenant_id: str, kind: SubscriptionKind, actor: str) -> dict[str, Any]:
        self.cancel_login(tenant_id, kind)
        with self._lock:
            conn = self._connections.pop((tenant_id, kind), None)
            self._registry.unregister(profile_id(tenant_id, kind))
            shutil.rmtree(self._secret_path(tenant_id, kind).parent, ignore_errors=True)
            if conn is not None:
                shutil.rmtree(self._storage_of(conn), ignore_errors=True)
            self._save()
        log.warning("subscription disconnected", extra={"tenant_id": tenant_id, "kind": kind,
                                                         "actor": actor})
        return self.list(tenant_id)

    def test(self, tenant_id: str, kind: SubscriptionKind, *,
             _conn: Connection | None = None) -> TestResult:
        conn = _conn or self._connections.get((tenant_id, kind))
        if conn is None:
            raise SubscriptionError(404, "not-found", "subscription is not connected")
        pid = profile_id(tenant_id, kind)
        provider = self._registry.provider_for(pid)
        profile = self._registry.get(pid)
        started = time.monotonic()
        try:
            res = provider.complete(CompletionRequest(
                model=profile.model, max_tokens=64, params=dict(profile.params),
                messages=[ChatMessage(role="user", content="Reply with the single word OK.")]))
            result = TestResult(ok=True, detail=f"model {res.model}".strip())
        except ProviderRateLimitedError as exc:
            result = TestResult(ok=False, detail=f"rate_limited: {str(exc)[:200]}")
        except (ProviderError, ProviderConfigError) as exc:
            result = TestResult(ok=False, detail=f"{type(exc).__name__}: {str(exc)[:300]}")
        result.latency_ms = (time.monotonic() - started) * 1000
        conn.last_test = result
        if _conn is None:
            self._save()
        return result

    # --- вход CLI из панели ---------------------------------------------------------------

    def start_login(self, tenant_id: str, kind: SubscriptionKind, body: LoginStartRequest,
                    actor: str, *, url_wait_s: float = 20.0) -> LoginState:
        """Запустить вход CLI; вернуть ссылку (и код) для браузера Tenant Admin."""
        self._check_allowed(tenant_id)
        self.cancel_login(tenant_id, kind)
        home = self._dir / _tenant_key(tenant_id) / f"{kind}-login-{secrets.token_hex(6)}"
        home.mkdir(parents=True, mode=0o700)
        try:
            process = self._launcher(kind, home)
        except (FileNotFoundError, OSError) as exc:
            shutil.rmtree(home, ignore_errors=True)
            raise SubscriptionError(409, "conflict", f"cannot start login: {exc}") from exc
        deadline = time.monotonic() + url_wait_s
        while time.monotonic() < deadline:
            url = process.url()
            ready = url is not None and (kind == "claude" or process.user_code() is not None)
            if ready or process.poll() is not None:
                break
            time.sleep(0.1)
        url, code = process.url(), process.user_code()
        if url is None:
            detail = process.tail()
            process.cancel()
            shutil.rmtree(home, ignore_errors=True)
            raise SubscriptionError(502, "upstream",
                                    f"{kind} CLI did not print a login link: {detail}".strip())
        state = LoginState(kind=kind, url=url, user_code=code, needs_code=kind == "claude",
                           started_by=actor, expires_at=time.time() + LOGIN_TTL_S)
        login = _Login(state=state, process=process, home=home, model=body.model,
                       effort=body.effort)
        timer = threading.Timer(LOGIN_TTL_S, self._expire, args=(tenant_id, kind, login))
        timer.daemon = True
        login.timer = timer
        with self._lock:
            self._logins[(tenant_id, kind)] = login
        timer.start()
        log.warning("subscription login started", extra={"tenant_id": tenant_id, "kind": kind,
                                                          "actor": actor})
        return state

    def login_status(self, tenant_id: str, kind: SubscriptionKind) -> LoginState:
        login = self._logins.get((tenant_id, kind))
        if login is None:
            raise SubscriptionError(404, "not-found", "no login in progress")
        self._advance(tenant_id, login)
        return login.state

    def submit_login_code(self, tenant_id: str, kind: SubscriptionKind, body: LoginCodeRequest,
                          *, wait_s: float = 90.0) -> LoginState:
        """Claude: передать в CLI код со страницы входа и дождаться завершения входа."""
        login = self._logins.get((tenant_id, kind))
        if login is None:
            raise SubscriptionError(404, "not-found", "no login in progress")
        self._advance(tenant_id, login)
        if login.state.status != "pending":
            return login.state
        code = body.code.strip()
        if any(c.isspace() for c in code):
            raise SubscriptionError(422, "invalid-params",
                                    "paste the code shown after signing in (one line)")
        try:
            login.process.submit(code)
        except (RuntimeError, OSError) as exc:
            raise SubscriptionError(409, "conflict", str(exc)) from exc
        login.process.wait(wait_s)
        self._advance(tenant_id, login)
        return login.state

    def cancel_login(self, tenant_id: str, kind: SubscriptionKind) -> None:
        with self._lock:
            login = self._logins.pop((tenant_id, kind), None)
        if login is None:
            return
        if login.timer is not None:
            login.timer.cancel()
        login.process.cancel()
        if login.state.status != "connected":
            shutil.rmtree(login.home, ignore_errors=True)
            if login.state.status == "pending":
                login.state.status = "cancelled"

    def _expire(self, tenant_id: str, kind: SubscriptionKind, login: _Login) -> None:
        if self._logins.get((tenant_id, kind)) is not login or login.state.status != "pending":
            return
        login.process.cancel()
        login.state.status, login.state.detail = "expired", "login was not completed in time"
        shutil.rmtree(login.home, ignore_errors=True)

    def _advance(self, tenant_id: str, login: _Login) -> None:
        """Перевести вход по завершении процесса CLI: успех → подключение и проверка."""
        with self._lock:
            state = login.state
            if state.status != "pending":
                return
            if time.time() > state.expires_at:
                login.process.cancel()
                state.status, state.detail = "expired", "login was not completed in time"
                shutil.rmtree(login.home, ignore_errors=True)
                return
            rc = login.process.poll()
            if rc is None:
                return
            if rc != 0:
                state.status = "failed"
                state.detail = login.process.tail() or f"CLI exited with {rc}"
                shutil.rmtree(login.home, ignore_errors=True)
                return
            if login.timer is not None:
                login.timer.cancel()
            try:
                self._install_login(tenant_id, login)
            except SubscriptionError as exc:
                state.status, state.detail = "failed", exc.detail
                shutil.rmtree(login.home, ignore_errors=True)
                return
            state.status, state.detail = "connected", ""

    def _install_login(self, tenant_id: str, login: _Login) -> None:
        kind = login.state.kind
        if kind == "openai" and not (login.home / "auth.json").exists():
            raise SubscriptionError(422, "invalid-params",
                                    "codex login finished without auth.json")
        conn = Connection(tenant_id=tenant_id, kind=kind, model=login.model,
                          effort=login.effort, connected_by=login.state.started_by,
                          credential_hint="CLI login", method="login",
                          secret=login.home.relative_to(self._dir).as_posix())
        old = self._connections.get((tenant_id, kind))
        try:
            self._activate(conn)
        except ProviderConfigError as exc:
            self._reactivate(tenant_id, kind, old)
            raise SubscriptionError(422, "invalid-params", str(exc)) from exc
        result = self.test(tenant_id, kind, _conn=conn)
        if not result.ok and not result.detail.startswith("rate_limited"):
            self._reactivate(tenant_id, kind, old)
            raise SubscriptionError(422, "invalid-params",
                                    f"subscription check failed: {result.detail}")
        self._connections[(tenant_id, kind)] = conn
        self._save()
        if old is not None:
            shutil.rmtree(self._storage_of(old), ignore_errors=True)
        log.warning("subscription connected", extra={"tenant_id": tenant_id, "kind": kind,
                                                      "actor": conn.connected_by,
                                                      "method": "login"})

    def _reactivate(self, tenant_id: str, kind: SubscriptionKind,
                    old: Connection | None) -> None:
        if old is not None:
            self._activate(old)
        else:
            self._registry.unregister(profile_id(tenant_id, kind))

    # --- внутреннее ---------------------------------------------------------------------

    def _secret_path(self, tenant_id: str, kind: SubscriptionKind) -> Path:
        base = self._dir / _tenant_key(tenant_id) / kind
        return base / ("token" if kind == "claude" else "auth.json")

    def _activate(self, conn: Connection) -> None:
        pid = profile_id(conn.tenant_id, conn.kind)
        runner = self._runner_factory(conn.kind, pid, self._secret_of(conn), self._timeout_s)
        caps = (CLAUDE_MODE_CAPABILITIES if conn.kind == "claude"
                else OPENAI_MODE_CAPABILITIES)[ConnectionMode.SUBSCRIPTION]
        probe = getattr(runner, "probe", None)
        provider = SubscriptionProvider(pid, kind=conn.kind, capabilities=caps, runner=runner,
                                        probe=probe if callable(probe) else None)
        profile = ModelProfile(id=pid, provider=pid, model=conn.model,
                               params={"effort": conn.effort} if conn.effort else {},
                               max_output_tokens=16000, pricing=Pricing(),
                               owner_tenant_id=conn.tenant_id)
        self._registry.register(profile, provider)
        self._breakers.get(pid).record_success()  # новый токен — сбросить старый circuit

    def _secret_of(self, conn: Connection) -> Path:
        if conn.secret:
            return self._dir / conn.secret
        return self._secret_path(conn.tenant_id, conn.kind)

    def _storage_of(self, conn: Connection) -> Path:
        return self._dir / conn.secret if conn.secret else self._secret_of(conn).parent

    def _restore(self, tenant_id: str, kind: SubscriptionKind, secret: Path,
                 previous: str | None) -> None:
        """Откат неудачной вставки учётных данных к прежнему подключению (если было)."""
        old = self._connections.get((tenant_id, kind))
        if old is not None and old.method == "token" and previous is not None:
            _write_secret(secret, previous)
        else:
            shutil.rmtree(secret.parent, ignore_errors=True)
        if old is not None:
            self._activate(old)
        else:
            self._registry.unregister(profile_id(tenant_id, kind))

    def _save(self) -> None:
        if not self.persistent:
            return
        data = [c.model_dump() for c in self._connections.values()]
        tmp = self._dir / "state.json.tmp"
        _write_secret(tmp, json.dumps(data, ensure_ascii=False, indent=2))
        tmp.replace(self._dir / "state.json")

    def _load(self) -> None:
        state = self._dir / "state.json"
        if not state.exists():
            return
        for raw in json.loads(state.read_text(encoding="utf-8")):
            conn = Connection.model_validate(raw)
            if not self._secret_of(conn).exists():
                continue
            try:
                self._activate(conn)
            except ProviderConfigError as exc:
                log.warning("subscription not restored: %s", exc)
                continue
            self._connections[(conn.tenant_id, conn.kind)] = conn
