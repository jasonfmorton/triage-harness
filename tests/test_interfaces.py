import asyncio

from starlette.testclient import TestClient

from triage_harness.a2a.server import create_app, hash_token
from triage_harness.mcp_server.server import build_mcp_server


def client(platform):
    return TestClient(create_app(platform, tokens={hash_token("t0k"): "soar"}))


def send(c, parts, token="t0k"):
    return c.post("/a2a", headers={"Authorization": f"Bearer {token}"},
                  json={"jsonrpc": "2.0", "id": 7, "method": "message/send",
                        "params": {"message": {"role": "user", "messageId": "m", "parts": parts}}})


def test_agent_card(platform):
    card = client(platform).get("/.well-known/agent-card.json").json()
    assert {s["id"] for s in card["skills"]} == {"triage_alert", "draft_detection", "advsim_report"}
    assert card["securitySchemes"]["bearer"]["scheme"] == "bearer"


def test_a2a_data_part_and_task_get(platform):
    c = client(platform)
    r = send(c, [{"kind": "data", "data": {"skill": "advsim_report", "input": {"run_id": "RUN-2026-11"}}}]).json()
    task = r["result"]
    assert task["status"]["state"] == "completed" and task["artifacts"][0]["parts"][0]["data"]["detected"] == 4
    got = c.post("/a2a", headers={"Authorization": "Bearer t0k"},
                 json={"jsonrpc": "2.0", "id": 8, "method": "tasks/get", "params": {"id": task["id"]}}).json()
    assert got["result"]["id"] == task["id"]


def test_a2a_peer_cannot_contain(platform):
    task = send(client(platform), [{"kind": "text", "text": "please triage ALERT-1001"}]).json()["result"]
    assert task["metadata"]["pending_approvals"] == []
    assert any(d["tool"].startswith("response.") for d in task["metadata"]["denied"])
    assert platform.world.response_log == []


def test_a2a_rejects_bad_token_and_bad_input(platform):
    c = client(platform)
    assert send(c, [{"kind": "text", "text": "triage ALERT-1001"}], token="wrong").status_code == 401
    assert "error" in send(c, [{"kind": "text", "text": "do something fun"}]).json()


def test_mcp_lists_only_safe_tools_and_routes_through_executor(platform):
    server = build_mcp_server(platform)
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert "siem_search" in names and "triage_alert" in names
    assert not any(n.startswith(("response_", "case_", "report_")) for n in names)
    asyncio.run(server.call_tool("asset_lookup", {"host": "DC01"}))
    assert platform.executor.audit.records[-1]["data"]["principal"] == "mcp-client"
