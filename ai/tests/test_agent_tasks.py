"""Задачи из рабочих вкладок агентов (kind=agent): работу выполняет именно выбранный агент, контекст
содержит идентификатор объекта, проверки по объектам видны в задаче, список фильтруется по агенту и
объекту; неизвестный агент отклоняется."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import httpx

from admintwin_ai.service.app import create_app
from admintwin_ai.service.runtime import Runtime

from support import TENANT_A
from svc import TOKEN, golden, make_runtime

H = {"X-AdminTwin-Service-Token": TOKEN, "X-AdminTwin-Tenant": TENANT_A,
     "X-AdminTwin-Actor": "user-1", "X-AdminTwin-Actor-Kind": "user"}
CASE = golden("http502-upstream-oom-002")
DOCKER = "12e621bb-3b4e-5745-b8e8-60f8b71b1ecd"
LB = "fdaa4124-2613-5c10-b22c-49651b66c4fd"


async def _client(rt: Runtime) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(rt)
    async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://orch") as client:
        yield client


async def _done(client: httpx.AsyncClient, tid: str) -> dict[str, Any]:
    async with asyncio.timeout(20):
        while True:
            body: dict[str, Any] = (await client.get(f"/v1/tasks/{tid}", headers=H)).json()
            if body["status"] in {"completed", "failed", "blocked", "cancelled", "timed_out"}:
                return body
            await asyncio.sleep(0.01)


async def test_task_goes_to_the_selected_agent_with_the_selected_object() -> None:
    rt, _ = make_runtime(case=CASE)
    async for client in _client(rt):
        r = await client.post("/v1/tasks", headers=H, json={
            "kind": "agent", "agent_id": "devops-engineer", "tenant_id": TENANT_A,
            "objective": "Почему контейнер перезапускается?", "scope": {"asset_ids": [DOCKER]}})
        assert r.status_code == 202, r.text
        tid = r.json()["task_id"]
        body = await _done(client, tid)
        assert body["kind"] == "agent" and body["target_agent"] == "devops-engineer"
        assert body["scope"]["asset_ids"] == [DOCKER]
        # Работал только выбранный специалист (без подключения агентов по правилам).
        assert [c["agent_id"] for c in body["children"]] == ["devops-engineer"]
        assert body["agents"] == ["devops-engineer"]
        checked = {(c["agent"], c["asset_id"]) for c in body["checks"]}
        assert ("ai-commander", DOCKER) in checked  # контекст выбранного объекта
        child_checks = body["children"][0]["checks"]
        assert child_checks and all(c["agent"] == "devops-engineer" for c in child_checks)
        assert any(c["asset_id"] == DOCKER for c in child_checks)
        assert body["result"] is not None

        # Фильтры списка для вкладки агента и истории объекта.
        r = await client.post("/v1/tasks", headers=H, json={
            "kind": "rca", "tenant_id": TENANT_A, "objective": "HTTP 502",
            "scope": {"asset_ids": [LB, DOCKER]}})
        other = r.json()["task_id"]
        await _done(client, other)
        mine = (await client.get("/v1/tasks", headers=H,
                                 params={"agent_id": "devops-engineer"})).json()
        assert [t["task_id"] for t in mine["items"]] == [tid]
        cmd = (await client.get("/v1/tasks", headers=H, params={"agent_id": "ai-commander"})).json()
        assert [t["task_id"] for t in cmd["items"]] == [other]
        by_lb = (await client.get("/v1/tasks", headers=H, params={"asset_id": LB})).json()
        assert [t["task_id"] for t in by_lb["items"]] == [other]
        by_docker = (await client.get("/v1/tasks", headers=H, params={"asset_id": DOCKER})).json()
        assert {t["task_id"] for t in by_docker["items"]} == {tid, other}


async def test_commander_tab_runs_full_coordination() -> None:
    rt, _ = make_runtime(case=CASE)
    async for client in _client(rt):
        r = await client.post("/v1/tasks", headers=H, json={
            "kind": "agent", "agent_id": "ai-commander", "tenant_id": TENANT_A,
            "objective": "Выясни, почему сервис возвращает HTTP 502", "scope": {"asset_ids": [LB]}})
        body = await _done(client, r.json()["task_id"])
        assert body["target_agent"] == "ai-commander"
        assert len(body["children"]) >= 2  # Commander распределил подзадачи по правилам
        assert body["result"]["conclusion"]


async def test_unknown_agent_is_rejected() -> None:
    rt, _ = make_runtime(case=CASE)
    async for client in _client(rt):
        for agent in ("no-such-agent", None):
            payload: dict[str, Any] = {"kind": "agent", "tenant_id": TENANT_A, "objective": "x"}
            if agent:
                payload["agent_id"] = agent
            r = await client.post("/v1/tasks", headers=H, json=payload)
            assert r.status_code == 422
