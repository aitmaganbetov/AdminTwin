"""Подписки, подключаемые Tenant Admin из панели: HTTP API оркестратора, хранение, маршрутизация."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from admintwin_ai.bus.inprocess import InProcessBus
from admintwin_ai.classification import DataClass, TaskClass
from admintwin_ai.orchestrator.engine import EngineSettings
from admintwin_ai.providers.subscription import SubscriptionCall, SubscriptionReply
from admintwin_ai.routing.router import RouteStatus, RoutingRequest
from admintwin_ai.service.app import create_app
from admintwin_ai.service.runtime import Runtime, build_runtime, fake_registry
from admintwin_ai.service.settings import ServiceSettings
from admintwin_ai.service.subscriptions import profile_id

from support import TENANT_A, TENANT_B
from svc import MVP_PROFILES, TOKEN, CoreMock

H = {"X-AdminTwin-Service-Token": TOKEN}
ADMIN_A = {**H, "X-AdminTwin-Tenant": TENANT_A, "X-AdminTwin-Actor": "admin-1",
           "X-AdminTwin-Actor-Kind": "user", "X-AdminTwin-Roles": "tenant_admin"}
VIEWER_A = {**ADMIN_A, "X-AdminTwin-Actor": "viewer-1", "X-AdminTwin-Roles": "viewer"}
ADMIN_B = {**ADMIN_A, "X-AdminTwin-Tenant": TENANT_B, "X-AdminTwin-Actor": "admin-2"}
TOKEN_CLAUDE = "sk-ant-oat01-" + "x" * 40


class Runners:
    """Фабрика фейковых транспортов: ответ задаётся по секрету (токену)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, SubscriptionCall]] = []

    def __call__(self, kind: str, provider_id: str, secret: Path, timeout_s: float) -> Any:
        def run(call: SubscriptionCall) -> SubscriptionReply:
            self.calls.append((provider_id, call))
            if "bad" in secret.read_text(encoding="utf-8"):
                return SubscriptionReply(error_kind="auth", error_detail="token is invalid")
            return SubscriptionReply(text="OK", model=f"{kind}-model", input_tokens=3,
                                     output_tokens=1)
        return run


def runtime(tmp_path: Path, *, enabled: bool = True,
            runners: Runners | None = None) -> Runtime:
    core = CoreMock()
    settings = ServiceSettings(service_token=TOKEN, core_url="http://core.test",
                               engine=EngineSettings(result_grace_s=5.0),
                               subscription_enabled=enabled,
                               subscription_dir=str(tmp_path / "subs"))
    return build_runtime(settings, registry=fake_registry([*MVP_PROFILES, "local-default"]),
                         core_http=core.sync(), core_async=core.async_(), bus=InProcessBus(),
                         subscription_runner_factory=runners or Runners())


async def _client(rt: Runtime) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(rt)
    async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://orch") as client:
        yield client


@pytest.fixture
async def rt_client(tmp_path: Path) -> AsyncIterator[tuple[Runtime, httpx.AsyncClient]]:
    rt = runtime(tmp_path)
    async for c in _client(rt):
        yield rt, c


def _item(doc: dict[str, Any], kind: str) -> dict[str, Any]:
    return next(i for i in doc["items"] if i["kind"] == kind)


async def test_admin_connects_claude_subscription(
        rt_client: tuple[Runtime, httpx.AsyncClient]) -> None:
    rt, client = rt_client
    r = await client.get("/v1/ai/subscriptions", headers=VIEWER_A)
    assert r.status_code == 200
    assert r.json()["enabled"] is True and _item(r.json(), "claude")["connected"] is False

    r = await client.put("/v1/ai/subscriptions/claude", headers=ADMIN_A,
                         json={"credential": TOKEN_CLAUDE, "model": "claude-sonnet-5-5",
                               "effort": "medium"})
    assert r.status_code == 200, r.text
    item = _item(r.json(), "claude")
    assert item["connected"] is True and item["credential_hint"] == "…xxxx"
    assert item["last_test"]["ok"] is True and item["connected_by"] == "user:admin-1"
    assert TOKEN_CLAUDE not in r.text  # секрет наружу не отдаётся

    pid = profile_id(TENANT_A, "claude")
    assert rt.profiles.get(pid).owner_tenant_id == TENANT_A
    # задачи tenant A идут сначала через его подписку; tenant B подписку A не видит
    pol_a, pol_b = rt.subscriptions.policy(TENANT_A), rt.subscriptions.policy(TENANT_B)
    assert pol_a.subscription_profiles == (pid,) and pol_b.subscription_profiles == ()
    for pol, first in ((pol_a, pid), (pol_b, "claude-primary")):
        d = rt.router.decide(RoutingRequest(
            tenant=pol, agent_id="linux-admin", primary_profile="claude-primary",
            secondary_profile="openai-secondary", data_class=DataClass.INTERNAL,
            task_class=TaskClass.RCA))
        assert d.status is RouteStatus.ROUTE and d.candidates[0].profile_id == first

    r = await client.get("/v1/ai/subscriptions", headers=ADMIN_B)
    assert _item(r.json(), "claude")["connected"] is False

    r = await client.post("/v1/ai/subscriptions/claude/test", headers=ADMIN_A)
    assert r.status_code == 200 and r.json()["ok"] is True

    r = await client.delete("/v1/ai/subscriptions/claude", headers=ADMIN_A)
    assert r.status_code == 200 and _item(r.json(), "claude")["connected"] is False
    assert pid not in rt.profiles
    assert rt.subscriptions.policy(TENANT_A).subscription_profiles == ()


async def test_only_tenant_admin_can_manage(rt_client: tuple[Runtime, httpx.AsyncClient]) -> None:
    _, client = rt_client
    r = await client.put("/v1/ai/subscriptions/claude", headers=VIEWER_A,
                         json={"credential": TOKEN_CLAUDE})
    assert r.status_code == 403
    service = {**ADMIN_A, "X-AdminTwin-Actor-Kind": "service"}
    r = await client.put("/v1/ai/subscriptions/claude", headers=service,
                         json={"credential": TOKEN_CLAUDE})
    assert r.status_code == 403
    r = await client.put("/v1/ai/subscriptions/gemini", headers=ADMIN_A,
                         json={"credential": TOKEN_CLAUDE})
    assert r.status_code == 404


async def test_invalid_credentials_are_rejected(
        rt_client: tuple[Runtime, httpx.AsyncClient], tmp_path: Path) -> None:
    rt, client = rt_client
    r = await client.put("/v1/ai/subscriptions/claude", headers=ADMIN_A,
                         json={"credential": "sk-ant-oat01-bad-" + "y" * 30})
    assert r.status_code == 422 and "token is invalid" in r.json()["detail"]
    assert profile_id(TENANT_A, "claude") not in rt.profiles
    assert not any(p.name == "token" for p in (tmp_path / "subs").rglob("*"))

    r = await client.put("/v1/ai/subscriptions/openai", headers=ADMIN_A,
                         json={"credential": "this is not an auth.json file at all"})
    assert r.status_code == 422 and "auth.json" in r.json()["detail"]


async def test_codex_auth_json_is_stored_as_codex_home(
        rt_client: tuple[Runtime, httpx.AsyncClient], tmp_path: Path) -> None:
    _, client = rt_client
    auth = json.dumps({"tokens": {"access_token": "a" * 30, "refresh_token": "r" * 30}})
    r = await client.put("/v1/ai/subscriptions/openai", headers=ADMIN_A,
                         json={"credential": auth, "verify": False})
    assert r.status_code == 200, r.text
    stored = list((tmp_path / "subs").rglob("auth.json"))
    assert len(stored) == 1 and json.loads(stored[0].read_text(encoding="utf-8"))["tokens"]
    assert _item(r.json(), "openai")["model"] == "default"


async def test_connections_survive_restart(tmp_path: Path) -> None:
    rt = runtime(tmp_path)
    async for client in _client(rt):
        r = await client.put("/v1/ai/subscriptions/claude", headers=ADMIN_A,
                             json={"credential": TOKEN_CLAUDE})
        assert r.status_code == 200
    restarted = runtime(tmp_path)
    pid = profile_id(TENANT_A, "claude")
    assert pid in restarted.profiles
    assert restarted.subscriptions.policy(TENANT_A).subscription_profiles == (pid,)
    state = (tmp_path / "subs" / "state.json").read_text(encoding="utf-8")
    assert TOKEN_CLAUDE not in state


async def test_feature_flag_off_refuses_connect(tmp_path: Path) -> None:
    async for client in _client(runtime(tmp_path, enabled=False)):
        r = await client.get("/v1/ai/subscriptions", headers=VIEWER_A)
        assert r.json()["enabled"] is False
        r = await client.put("/v1/ai/subscriptions/claude", headers=ADMIN_A,
                             json={"credential": TOKEN_CLAUDE})
        assert r.status_code == 409
