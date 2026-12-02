"""Запрос сведений («покажи нагрузку») — сводка текущих значений, а не RCA с гипотезами."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from admintwin_ai.orchestrator.context import infer_intent
from admintwin_ai.service.app import create_app
from admintwin_ai.service.runtime import Runtime

from support import TENANT_A
from svc import TOKEN, golden, make_runtime

H = {"X-AdminTwin-Service-Token": TOKEN, "X-AdminTwin-Tenant": TENANT_A,
     "X-AdminTwin-Actor": "user-1", "X-AdminTwin-Actor-Kind": "user"}
CASE = golden("http502-upstream-oom-002")
DOCKER = "12e621bb-3b4e-5745-b8e8-60f8b71b1ecd"
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("text", "intent"), [
    ("процессор озу диск нагрузку покажи", "report"),
    ("какой статус сервиса nginx", "report"),
    ("show cpu and memory usage", "report"),
    ("Почему контейнер перезапускается?", "diagnose"),
    ("покажи, почему упал сервис", "diagnose"),
    ("HTTP 502 на балансировщике", "diagnose"),
    ("диск заполнен", "diagnose"),
    ("Проверь сервер", "diagnose"),
    ("подними ВМ web-03: 4 vCPU, 8 ГБ, диск 60 ГБ, ubuntu", "change"),
    ("установи nginx на ebook", "change"),
    ("create a vm with 2 cores", "change"),
    ("почему не создаётся ВМ, ошибка клонирования", "diagnose"),
])
def test_infer_intent(text: str, intent: str) -> None:
    assert infer_intent(text, incident_id=None, explicit_alert=None) == intent


def test_incident_or_alert_is_always_diagnosis() -> None:
    assert infer_intent("покажи нагрузку", incident_id="i-1", explicit_alert=None) == "diagnose"
    assert infer_intent("покажи нагрузку", incident_id=None,
                        explicit_alert="high_cpu") == "diagnose"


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


async def test_status_request_returns_summary_not_rca() -> None:
    rt, _ = make_runtime(case=CASE)
    async for client in _client(rt):
        r = await client.post("/v1/tasks", headers=H, json={
            "kind": "agent", "agent_id": "devops-engineer", "tenant_id": TENANT_A,
            "objective": "покажи нагрузку и состояние контейнера",
            "scope": {"asset_ids": [DOCKER]}})
        assert r.status_code == 202, r.text
        body = await _done(client, r.json()["task_id"])
        result = body["result"]
        assert body["status"] == "completed", body
        assert result["intent"] == "report" and result["status"] == "completed"
        # Вывод — ответ агента, а не «неопределённость: разрыв confidence …»
        assert result["conclusion"].startswith("devops-engineer:")
        assert "неопределённость" not in result["conclusion"]
        assert result["uncertainty_check"] is None


def test_metric_names_are_documented_for_agents() -> None:
    contract = json.loads((ROOT / "tools/read/metrics.query.json").read_text(encoding="utf-8"))
    hint = contract["input_schema"]["properties"]["metric"]["description"]
    prompt = (ROOT / "agents/prompts/linux-admin-v1.md").read_text(encoding="utf-8")
    for name in ("node_cpu_usage_percent", "node_memory_used_percent", "node_disk_used_percent"):
        assert name in hint and name in prompt
    assert "node_cpu_used_percent" not in hint + prompt


async def test_report_selects_agents_by_object_not_by_words() -> None:
    """«диск» в запросе сводки не подключает DBA к Linux-хосту без PostgreSQL."""
    case = golden("disk-logrotate-failure-002")
    rt, _ = make_runtime(case=case)
    async for client in _client(rt):
        r = await client.post("/v1/tasks", headers=H, json={
            "kind": "agent", "agent_id": "ai-commander", "tenant_id": TENANT_A,
            "objective": "процессор озу диск нагрузку покажи",
            "scope": {"asset_ids": list(case.input["scope"])}})
        body = await _done(client, r.json()["task_id"])
        assert body["result"]["intent"] == "report"
        assert [c["agent_id"] for c in body["children"]] == ["linux-admin"], body["children"]


async def test_change_request_returns_proposal_summary_not_rca() -> None:
    rt, _ = make_runtime(case=CASE)
    async for client in _client(rt):
        r = await client.post("/v1/tasks", headers=H, json={
            "kind": "agent", "agent_id": "devops-engineer", "tenant_id": TENANT_A,
            "objective": "запусти контейнер заново", "scope": {"asset_ids": [DOCKER]}})
        body = await _done(client, r.json()["task_id"])
        result = body["result"]
        assert result["intent"] == "change", result
        assert "неопределённость" not in result["conclusion"]
        assert result["uncertainty_check"] is None
