"""Вход в подписку из панели: оркестратор запускает вход CLI, админ входит в браузере."""

from __future__ import annotations

import sys
import textwrap
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from admintwin_ai.bus.inprocess import InProcessBus
from admintwin_ai.orchestrator.engine import EngineSettings
from admintwin_ai.providers.subscription import SubscriptionCall, SubscriptionReply
from admintwin_ai.service.app import create_app
from admintwin_ai.service.runtime import Runtime, build_runtime, fake_registry
from admintwin_ai.service.settings import ServiceSettings
from admintwin_ai.service.sublogin import CLILoginProcess, LoginKind, parse_login_output
from admintwin_ai.service.subscriptions import profile_id

from support import TENANT_A
from svc import MVP_PROFILES, TOKEN, CoreMock

H = {"X-AdminTwin-Service-Token": TOKEN}
ADMIN = {**H, "X-AdminTwin-Tenant": TENANT_A, "X-AdminTwin-Actor": "admin-1",
         "X-AdminTwin-Actor-Kind": "user", "X-AdminTwin-Roles": "tenant_admin"}
VIEWER = {**ADMIN, "X-AdminTwin-Actor": "viewer-1", "X-AdminTwin-Roles": "viewer"}
GOOD_CODE = "good-code-123#state-456"


class FakeLogin:
    """Процесс входа CLI: Claude ждёт код в stdin, Codex — подтверждения device-кода."""

    def __init__(self, kind: LoginKind, home: Path) -> None:
        self.kind, self.home = kind, home
        self.rc: int | None = None
        self.cancelled = False
        self.out = "Opening browser…\n"

    def url(self) -> str | None:
        return ("https://claude.ai/oauth/authorize?x=1" if self.kind == "claude"
                else "https://auth.openai.com/codex/device")

    def user_code(self) -> str | None:
        return None if self.kind == "claude" else "ABCD-12345"

    def submit(self, code: str) -> None:
        if code == GOOD_CODE:
            (self.home / ".credentials.json").write_text('{"ok": true}', encoding="utf-8")
            self.rc = 0
        else:
            self.out += "Couldn't log in: That code wasn't accepted."
            self.rc = 1

    def approve(self) -> None:  # пользователь подтвердил device-код (Codex)
        (self.home / "auth.json").write_text('{"tokens": {}}', encoding="utf-8")
        self.rc = 0

    def wait(self, timeout_s: float) -> int | None:
        return self.rc

    def poll(self) -> int | None:
        return self.rc

    def tail(self) -> str:
        return self.out.strip().splitlines()[-1]

    def cancel(self) -> None:
        self.cancelled = True


class Launcher:
    def __init__(self) -> None:
        self.started: list[FakeLogin] = []

    def __call__(self, kind: LoginKind, home: Path) -> FakeLogin:
        proc = FakeLogin(kind, home)
        self.started.append(proc)
        return proc


def runner_factory(kind: str, provider_id: str, secret: Path, timeout_s: float) -> Any:
    def run(call: SubscriptionCall) -> SubscriptionReply:
        if not secret.is_dir() or not any(secret.iterdir()):
            return SubscriptionReply(error_kind="auth", error_detail="not logged in")
        return SubscriptionReply(text="OK", model=f"{kind}-model", input_tokens=3,
                                 output_tokens=1)
    return run


@pytest.fixture
async def env(tmp_path: Path) -> AsyncIterator[tuple[Runtime, httpx.AsyncClient, Launcher]]:
    core = CoreMock()
    launcher = Launcher()
    settings = ServiceSettings(service_token=TOKEN, core_url="http://core.test",
                               engine=EngineSettings(result_grace_s=5.0),
                               subscription_enabled=True,
                               subscription_dir=str(tmp_path / "subs"))
    rt = build_runtime(settings, registry=fake_registry([*MVP_PROFILES, "local-default"]),
                       core_http=core.sync(), core_async=core.async_(), bus=InProcessBus(),
                       subscription_runner_factory=runner_factory,
                       subscription_login_launcher=launcher)
    app = create_app(rt)
    async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://orch") as client:
        yield rt, client, launcher


def _item(doc: dict[str, Any], kind: str) -> dict[str, Any]:
    return next(i for i in doc["items"] if i["kind"] == kind)


async def test_claude_login_from_panel(
        env: tuple[Runtime, httpx.AsyncClient, Launcher]) -> None:
    rt, client, launcher = env
    r = await client.post("/v1/ai/subscriptions/claude/login", headers=ADMIN,
                          json={"model": "claude-sonnet-5-5", "effort": "high"})
    assert r.status_code == 200, r.text
    st = r.json()
    assert st["status"] == "pending" and st["needs_code"] is True
    assert st["url"].startswith("https://claude.ai/oauth/authorize")

    # зритель видит, что вход идёт, но не ссылку
    r = await client.get("/v1/ai/subscriptions", headers=VIEWER)
    assert _item(r.json(), "claude")["login"]["url"] is None

    r = await client.post("/v1/ai/subscriptions/claude/login/code", headers=ADMIN,
                          json={"code": "wrong-code#zzz"})
    assert r.json()["status"] == "failed" and "wasn't accepted" in r.json()["detail"]
    assert profile_id(TENANT_A, "claude") not in rt.profiles

    await client.post("/v1/ai/subscriptions/claude/login", headers=ADMIN, json={})
    r = await client.post("/v1/ai/subscriptions/claude/login/code", headers=ADMIN,
                          json={"code": GOOD_CODE})
    assert r.json()["status"] == "connected", r.text
    pid = profile_id(TENANT_A, "claude")
    assert rt.profiles.get(pid).owner_tenant_id == TENANT_A
    assert rt.subscriptions.policy(TENANT_A).subscription_profiles == (pid,)

    r = await client.get("/v1/ai/subscriptions", headers=ADMIN)
    item = _item(r.json(), "claude")
    assert item["connected"] and item["method"] == "login"
    assert item["last_test"]["ok"] is True and item["connected_by"] == "user:admin-1"

    home = launcher.started[-1].home
    r = await client.delete("/v1/ai/subscriptions/claude", headers=ADMIN)
    assert not _item(r.json(), "claude")["connected"] and not home.exists()


async def test_codex_device_login_and_restart(
        env: tuple[Runtime, httpx.AsyncClient, Launcher], tmp_path: Path) -> None:
    rt, client, launcher = env
    r = await client.post("/v1/ai/subscriptions/openai/login", headers=ADMIN, json={})
    st = r.json()
    assert st["user_code"] == "ABCD-12345" and st["needs_code"] is False
    r = await client.get("/v1/ai/subscriptions/openai/login", headers=ADMIN)
    assert r.json()["status"] == "pending"

    launcher.started[-1].approve()
    r = await client.get("/v1/ai/subscriptions/openai/login", headers=ADMIN)
    assert r.json()["status"] == "connected"
    assert profile_id(TENANT_A, "openai") in rt.profiles

    # после перезапуска подключение восстанавливается из каталога CLI
    restarted = build_runtime(
        ServiceSettings(service_token=TOKEN, core_url="http://core.test",
                        subscription_enabled=True, subscription_dir=str(tmp_path / "subs")),
        registry=fake_registry([*MVP_PROFILES, "local-default"]), core_http=CoreMock().sync(),
        core_async=CoreMock().async_(), bus=InProcessBus(),
        subscription_runner_factory=runner_factory, subscription_login_launcher=Launcher())
    assert profile_id(TENANT_A, "openai") in restarted.profiles


async def test_login_cancel_and_roles(env: tuple[Runtime, httpx.AsyncClient, Launcher]) -> None:
    _, client, launcher = env
    r = await client.post("/v1/ai/subscriptions/claude/login", headers=VIEWER, json={})
    assert r.status_code == 403
    r = await client.get("/v1/ai/subscriptions/claude/login", headers=ADMIN)
    assert r.status_code == 404

    await client.post("/v1/ai/subscriptions/claude/login", headers=ADMIN, json={})
    proc = launcher.started[-1]
    r = await client.delete("/v1/ai/subscriptions/claude/login", headers=ADMIN)
    assert r.status_code == 200 and proc.cancelled and not proc.home.exists()
    assert "login" not in _item(r.json(), "claude")

    # повторный старт отменяет предыдущий незавершённый вход
    await client.post("/v1/ai/subscriptions/openai/login", headers=ADMIN, json={})
    first = launcher.started[-1]
    await client.post("/v1/ai/subscriptions/openai/login", headers=ADMIN, json={})
    assert first.cancelled


def test_parse_login_output() -> None:
    claude = ("Opening browser to sign in…\nIf the browser didn't open, visit:\n"
              "https://claude.ai/oauth/authorize?code=true&x=1\nPaste code here if prompted > ")
    assert parse_login_output("claude", claude) == (
        "https://claude.ai/oauth/authorize?code=true&x=1", None)
    codex = ("WARNING: proceeding\n1. Open this link\n"
             "   \x1b[94mhttps://auth.openai.com/codex/device\x1b[0m\n\n"
             "2. Enter this one-time code \x1b[90m(expires in 15 minutes)\x1b[0m\n"
             "   \x1b[94mD9RC-U1NB5\x1b[0m\n")
    assert parse_login_output("openai", codex) == (
        "https://auth.openai.com/codex/device", "D9RC-U1NB5")


def test_cli_login_process_reads_link_and_passes_code(tmp_path: Path) -> None:
    """Настоящий подпроцесс: ссылка без перевода строки в конце, код — через stdin."""
    script = tmp_path / "fake_cli.py"
    script.write_text(textwrap.dedent("""
        import sys, pathlib
        sys.stdout.write("visit:\\nhttps://claude.ai/oauth/authorize?a=1\\nPaste code > ")
        sys.stdout.flush()
        code = sys.stdin.readline().strip()
        if code == "abc#def":
            pathlib.Path(".credentials.json").write_text("{}")
            print("Login successful")
            sys.exit(0)
        print("Couldn't log in")
        sys.exit(1)
    """), encoding="utf-8")
    proc = CLILoginProcess("claude", [sys.executable, str(script)], {}, tmp_path)
    for _ in range(100):
        if proc.url():
            break
        proc.wait(0.05)
    assert proc.url() == "https://claude.ai/oauth/authorize?a=1"
    proc.submit("abc#def")
    assert proc.wait(10) == 0
    assert (tmp_path / ".credentials.json").exists()
