"""Stage B Supabase PostgreSQL integration tests for incident lifecycle & dedup."""

from __future__ import annotations

import json
import time
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import text

from aegisops.api.app import create_app
from aegisops.core.config import Settings
from aegisops.core.security import Role, issue_access_token, sign_webhook_payload
from aegisops.database.session import DatabaseManager


@pytest.mark.asyncio
async def test_incident_ingest_dedup_lifecycle_and_events_postgres() -> None:
    cfg = Settings(aegisops_env="test")
    app = create_app(cfg)
    op_jwt = issue_access_token(cfg, subject_id="sre-op-stage-b", role=Role.OPERATOR)
    viewer_jwt = issue_access_token(cfg, subject_id="sre-viewer-stage-b", role=Role.VIEWER)

    unique_suffix = uuid4().hex[:10]
    ext_1 = f"ALT-STAGEB-{unique_suffix}-1"
    ext_2 = f"ALT-STAGEB-{unique_suffix}-2"
    corr_id = f"corr-stageb-{unique_suffix}"
    endpoint = f"/api/v1/invoices/calculate-tax/{unique_suffix}"
    created_ids: list[UUID] = []

    db_cleanup = DatabaseManager(cfg)
    try:
        async with db_cleanup.engine.begin() as conn:
            await conn.execute(
                text("DELETE FROM aegisops.incidents WHERE external_alert_id LIKE 'ALT-STAGEB-%'")
            )
    finally:
        await db_cleanup.close()

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                # 1. Primary trigger ingestion via signed HMAC webhook
                alert_payload = {
                    "external_alert_id": ext_1,
                    "service_name": "payment-service",
                    "metric": "http_500_error_rate_pct",
                    "current_value": 14.8,
                    "threshold": 10.0,
                    "impacted_endpoint": endpoint,
                    "correlation_id": corr_id,
                    "summary": "HTTP 500 spike (14.8% > 10% SLO)",
                }
                raw_body = json.dumps(alert_payload).encode("utf-8")
                sig = sign_webhook_payload(
                    cfg.resolved_webhook_secret(), int(time.time()), raw_body
                )
                r1 = await client.post(
                    "/api/v1/incidents/alerts",
                    headers={
                        "X-AegisOps-Signature": sig,
                        "Content-Type": "application/json",
                    },
                    content=raw_body,
                )
                assert r1.status_code == 201, r1.text
                d1 = r1.json()
                assert d1["created"] is True
                assert d1["duplicate_suppressed"] is False
                assert d1["primary_slo_breached"] is True
                assert d1["incident"]["severity"] == "CRITICAL"
                assert d1["incident"]["status"] == "OPEN"
                assert d1["incident"]["correlation_id"] == corr_id
                inc_id = UUID(d1["incident"]["id"])
                created_ids.append(inc_id)

                # 2. Exact external_alert_id replay -> deduplicated (HTTP 200)
                r_replay = await client.post(
                    "/api/v1/incidents/alerts",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json=alert_payload,
                )
                assert r_replay.status_code == 200
                assert r_replay.json()["created"] is False
                assert r_replay.json()["duplicate_suppressed"] is True
                assert r_replay.json()["incident"]["id"] == str(inc_id)

                # 3. Semantic duplicate (new alert ID, same service+endpoint while OPEN)
                dup_payload = dict(alert_payload)
                dup_payload["external_alert_id"] = ext_2
                dup_payload["current_value"] = 16.2
                r_sem = await client.post(
                    "/api/v1/incidents/alerts",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json=dup_payload,
                )
                assert r_sem.status_code == 200
                assert r_sem.json()["created"] is False
                assert r_sem.json()["duplicate_suppressed"] is True
                assert r_sem.json()["incident"]["id"] == str(inc_id)

                # 4. Illegal transition OPEN -> REMEDIATED rejected (409)
                r_illegal = await client.patch(
                    f"/api/v1/incidents/{inc_id}",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json={"status": "REMEDIATED", "reason": "Skip workflow"},
                )
                assert r_illegal.status_code == 409

                # 5. Legal lifecycle: OPEN -> INVESTIGATING -> ESCALATED -> CLOSED
                for target_status in ("INVESTIGATING", "ESCALATED", "CLOSED"):
                    r_patch = await client.patch(
                        f"/api/v1/incidents/{inc_id}",
                        headers={"Authorization": f"Bearer {op_jwt}"},
                        json={"status": target_status, "reason": f"Move to {target_status}"},
                    )
                    assert r_patch.status_code == 200, r_patch.text
                    assert r_patch.json()["status"] == target_status
                    if target_status == "CLOSED":
                        assert r_patch.json()["resolved_at"] is not None

                # 6. Viewer can inspect incident detail & ordered event timeline
                r_detail = await client.get(
                    f"/api/v1/incidents/{inc_id}",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                )
                assert r_detail.status_code == 200
                events = r_detail.json()["events"]
                assert len(events) >= 6
                event_types = [e["event_type"] for e in events]
                assert event_types[0] == "ALERT_INGESTED"
                assert "DUPLICATE_ALERT_RECEIVED" in event_types
                assert "DUPLICATE_ALERT_SUPPRESSED" in event_types
                assert event_types[-1] == "STATUS_TRANSITION"
    finally:
        if created_ids:
            db = DatabaseManager(cfg)
            try:
                async with db.engine.begin() as conn:
                    for inc_id in created_ids:
                        try:
                            await conn.execute(
                                text("DELETE FROM aegisops.incidents WHERE id = :id"),
                                {"id": inc_id},
                            )
                        except Exception:
                            # Least-privilege runtime role may disallow DELETE cleanly.
                            pass
            finally:
                await db.close()
