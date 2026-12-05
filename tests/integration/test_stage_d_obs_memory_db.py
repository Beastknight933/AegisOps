"""Stage D integration test: authenticated Streamable HTTP Observability MCP + Supabase Postgres memory."""

from __future__ import annotations

import json
import socket
import threading
import time
from uuid import UUID, uuid4

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
import pytest
from sqlalchemy import text
import uvicorn

from aegisops.core.config import Settings
from aegisops.database.session import DatabaseManager
from aegisops.models.enums import Severity
from aegisops.models.incident import Incident
from mcp_servers.common import read_state, update_state
from mcp_servers.observability_mcp.server import create_app as create_obs_app


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.asyncio
async def test_observability_mcp_live_streamable_http_and_supabase_memory() -> None:
    cfg = Settings(aegisops_env="test")
    original_state = read_state()
    suffix = uuid4().hex[:10]
    incident_id = uuid4()
    fp_id_to_delete: UUID | None = None

    # Create a real parent incident row in Supabase PostgreSQL for memory persistence FK.
    db = DatabaseManager(cfg)
    try:
        async with db.session_factory() as session:
            inc = Incident(
                id=incident_id,
                external_alert_id=f"ALT-STAGED-{suffix}",
                correlation_id=f"corr-staged-{suffix}",
                service_name="payment-service",
                severity=Severity.CRITICAL.value,
                status="INVESTIGATING",
                title=f"Stage D B2B ZeroDivisionError spike ({suffix})",
                alert_payload={"http_500_error_rate_pct": 14.5, "stage": "D"},
            )
            session.add(inc)
            await session.commit()
    finally:
        await db.close()

    port = _free_port()
    obs_server = uvicorn.Server(
        uvicorn.Config(create_obs_app(cfg), host="127.0.0.1", port=port, log_level="error")
    )
    t_obs = threading.Thread(target=obs_server.run, daemon=True)
    t_obs.start()

    try:
        for _ in range(50):
            if obs_server.started:
                break
            time.sleep(0.1)
        assert obs_server.started, "Observability MCP uvicorn server failed to start"

        base_url = f"http://127.0.0.1:{port}"
        mcp_url = f"{base_url}/mcp"

        # 1. Unauthenticated /mcp client is blocked with HTTP 401
        async with httpx.AsyncClient() as anon_client:
            r_unauth = await anon_client.post(mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert r_unauth.status_code == 401

        # 2. Authenticated Streamable HTTP MCP client invokes failover + Postgres memory tools
        update_state({"metrics_503_fault": True})
        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {cfg.resolved_mcp_token()}"}
        ) as auth_client:
            async with streamable_http_client(mcp_url, http_client=auth_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools_res = await session.list_tools()
                    by_name = {t.name: t for t in tools_res.tools}
                    assert {
                        "query_live_metrics",
                        "get_log_archive_info",
                        "get_rotated_log_archive",
                        "search_incident_memory",
                        "save_incident_memory",
                        "list_active_alerts",
                        "get_service_health",
                    } <= set(by_name)
                    assert by_name["search_incident_memory"].annotations.read_only_hint is True
                    assert by_name["save_incident_memory"].annotations.destructive_hint is False

                    # Configurable 503 failure in live metrics -> archived log failover
                    metrics_err = await session.call_tool("query_live_metrics", {"service": "payment-service"})
                    assert metrics_err.is_error is True
                    assert "503" in metrics_err.content[0].text

                    archive_res = await session.call_tool("get_log_archive_info", {"service": "payment-service"})
                    archive_payload = json.loads(archive_res.content[0].text)
                    assert archive_payload["archives"][0]["line_count"] == 6800

                    # Save verified memory twice -> verifies Postgres persistence & occurrence recurrence count
                    trace = (
                        'File "src/payment_service/invoice_api.py", line 29, in handle_calculate_tax\n'
                        'File "src/payment_service/tax_calculator.py", line 48, in calculate_invoice_tax\n'
                        f'ZeroDivisionError: float division by zero ({suffix})'
                    )
                    save_args = {
                        "source_incident_id": str(incident_id),
                        "service": "payment-service",
                        "exception_type": "ZeroDivisionError",
                        "module_path": "src/payment_service/tax_calculator.py",
                        "function_name": "calculate_invoice_tax",
                        "line_number": 48,
                        "normalized_trace": trace,
                        "root_cause_summary": f"Unguarded division by taxable_subtotal when tax-exempt B2B order has zero taxable subtotal ({suffix})",
                        "verified_fix_summary": "Guard effective_tax_share division with taxable_subtotal > 0 check and return 0.0",
                        "resolution_outcome": "HOTFIX_APPLIED",
                        "tags": ["ZeroDivisionError", "b2b", f"tag-{suffix}"],
                        "confidence_score": 0.96,
                    }
                    r_save_1 = await session.call_tool("save_incident_memory", save_args)
                    assert r_save_1.is_error is False, r_save_1.content[0].text
                    d_save_1 = json.loads(r_save_1.content[0].text)
                    assert d_save_1["created"] is True
                    assert d_save_1["occurrence_count"] >= 1
                    fp_id_to_delete = UUID(d_save_1["fingerprint_id"])
                    occ_1 = d_save_1["occurrence_count"]

                    r_save_2 = await session.call_tool("save_incident_memory", save_args)
                    assert r_save_2.is_error is False
                    d_save_2 = json.loads(r_save_2.content[0].text)
                    assert d_save_2["created"] is False
                    assert d_save_2["occurrence_count"] == occ_1 + 1

                    # Query historical memory -> matches saved entry with advisory_only=True
                    r_search_hit = await session.call_tool(
                        "search_incident_memory",
                        {
                            "service": "payment-service",
                            "query": f"ZeroDivisionError taxable_subtotal {suffix}",
                            "exception_type": "ZeroDivisionError",
                            "limit": 5,
                        },
                    )
                    assert r_search_hit.is_error is False
                    d_hit = json.loads(r_search_hit.content[0].text)
                    assert d_hit["cache_hit"] is True
                    assert len(d_hit["matches"]) >= 1
                    top_match = d_hit["matches"][0]
                    assert top_match["advisory_only"] is True
                    assert top_match["occurrence_count"] == occ_1 + 1
                    assert suffix in top_match["root_cause_summary"]

                    # Unrelated query -> zero noisy leakage
                    r_search_miss = await session.call_tool(
                        "search_incident_memory",
                        {
                            "service": "payment-service",
                            "query": "kubernetes etcd raft quorum split brain",
                            "limit": 5,
                        },
                    )
                    assert r_search_miss.is_error is False
                    d_miss = json.loads(r_search_miss.content[0].text)
                    assert d_miss["cache_hit"] is False
                    assert d_miss["matches"] == []
    finally:
        obs_server.should_exit = True
        t_obs.join(timeout=3)
        update_state({"metrics_503_fault": original_state.get("metrics_503_fault", True)})
        db_cleanup = DatabaseManager(cfg)
        try:
            async with db_cleanup.engine.begin() as conn:
                try:
                    await conn.execute(
                        text("DELETE FROM aegisops.incidents WHERE id = :id"),
                        {"id": incident_id},
                    )
                    if fp_id_to_delete is not None:
                        await conn.execute(
                            text("DELETE FROM aegisops.stack_trace_fingerprints WHERE id = :fp_id"),
                            {"fp_id": fp_id_to_delete},
                        )
                except Exception:
                    pass
        finally:
            await db_cleanup.close()
