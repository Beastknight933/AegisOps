"""Tests for the SQLite-backed Local Zep v4 Memory Server."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from services.local_zep_memory.server import create_app


def test_zep_v4_memory_lifecycle_and_recall(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "zep.sqlite")
    client = TestClient(app)

    # 1. Lookup non-existent user -> 404
    r_lookup = client.post("/users/lookup", json={"user_id": "tenant:agent:user1"})
    assert r_lookup.status_code == 404

    # 2. Create user
    r_create = client.post(
        "/users",
        json={"user_id": "tenant:agent:user1", "first_name": "user1", "metadata": {"scope_type": "agent"}},
    )
    assert r_create.status_code == 200
    user_uuid = r_create.json()["uuid"]

    # 3. Create thread + add messages
    r_thread = client.post("/threads", json={"user_uuid": user_uuid})
    assert r_thread.status_code == 200
    thread_uuid = r_thread.json()["uuid"]

    r_add = client.post(
        f"/threads/{thread_uuid}/messages",
        json={
            "messages": [
                {
                    "role": "assistant",
                    "name": "aegisops-sre",
                    "content": "Resolved payment-service ZeroDivisionError in tax_calculator.py via hotfix.",
                    "metadata": {"session_id": "sess-1", "last_turn_id": "turn-1"},
                }
            ]
        },
    )
    assert r_add.status_code == 200

    r_msgs = client.get(f"/threads/{thread_uuid}/messages?page_size=5&order=desc")
    assert r_msgs.status_code == 200
    assert len(r_msgs.json()["items"]) == 1

    # 4. Add episode (memory_add) and verify /api/v4 prefix parity
    r_ep = client.post(
        f"/api/v4/graphs/{user_uuid}/episodes",
        json={
            "type": "text",
            "data": "user1 asked to remember: payment-service B2B tax-exempt ZeroDivisionError in tax_calculator.py",
        },
    )
    assert r_ep.status_code == 200

    # 5. Search edges (memory_search) & user node summary (SessionStartMemoryLoader)
    r_search = client.post(
        f"/graphs/{user_uuid}/search/edges?page_size=5",
        json={"query": "payment-service ZeroDivisionError"},
    )
    assert r_search.status_code == 200
    facts = [item["fact"] for item in r_search.json()["items"]]
    assert any("tax_calculator.py" in f for f in facts)

    r_node = client.get(f"/users/{user_uuid}/node")
    assert r_node.status_code == 200
    assert "ZeroDivisionError" in r_node.json()["summary"]
