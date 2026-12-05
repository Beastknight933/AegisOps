"""Stage B unit tests: severity classifier, state machine, and API RBAC/HMAC validation."""

from __future__ import annotations

import json
import time

import httpx
from pydantic import SecretStr
import pytest

from aegisops.api.app import create_app
from aegisops.core.config import Settings
from aegisops.core.exceptions import ConflictError
from aegisops.core.security import Role, issue_access_token, sign_webhook_payload
from aegisops.models.enums import IncidentStatus, Severity
from aegisops.services.incident_service import IncidentStateMachine, SeverityClassifier


def test_severity_classifier_primary_trigger_and_tiers() -> None:
    sev, breached = SeverityClassifier.classify(
        service_name="payment-service",
        metric="http_500_error_rate_pct",
        current_value=14.8,
        threshold=10.0,
    )
    assert sev == Severity.CRITICAL
    assert breached is True

    sev_503, breached_503 = SeverityClassifier.classify(
        service_name="payment-service",
        metric="metrics_upstream_503",
        current_value=1.0,
        threshold=1.0,
    )
    assert sev_503 == Severity.HIGH
    assert breached_503 is False

    sev_low, breached_low = SeverityClassifier.classify(
        service_name="payment-service",
        metric="latency_p99_ms",
        current_value=45.0,
        threshold=120.0,
    )
    assert sev_low == Severity.LOW
    assert breached_low is False


def test_incident_state_machine_enforces_legal_transitions() -> None:
    IncidentStateMachine.validate_transition(IncidentStatus.OPEN, IncidentStatus.INVESTIGATING)
    IncidentStateMachine.validate_transition(
        IncidentStatus.AWAITING_APPROVAL, IncidentStatus.REMEDIATED
    )
    with pytest.raises(ConflictError):
        IncidentStateMachine.validate_transition(IncidentStatus.OPEN, IncidentStatus.REMEDIATED)
    with pytest.raises(ConflictError):
        IncidentStateMachine.validate_transition(IncidentStatus.CLOSED, IncidentStatus.INVESTIGATING)


@pytest.mark.asyncio
async def test_incident_endpoints_reject_unauthenticated_and_viewer_mutations() -> None:
    cfg = Settings(
        _env_file=None,
        aegisops_env="test",
        database_url=SecretStr("postgresql+asyncpg://aegisops:bad@127.0.0.1:59999/aegisops"),
    )
    app = create_app(cfg)
    viewer_jwt = issue_access_token(cfg, subject_id="viewer-1", role=Role.VIEWER)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_unauth = await client.post(
                "/api/v1/incidents/alerts",
                json={
                    "external_alert_id": "ALT-UNAUTH-1",
                    "service_name": "payment-service",
                    "current_value": 14.8,
                },
            )
            assert r_unauth.status_code == 401

            r_viewer = await client.post(
                "/api/v1/incidents",
                headers={"Authorization": f"Bearer {viewer_jwt}"},
                json={"service_name": "payment-service", "title": "Manual outage"},
            )
            assert r_viewer.status_code == 403

            bad_body = json.dumps(
                {
                    "external_alert_id": "ALT-BAD-HMAC",
                    "service_name": "payment-service",
                    "current_value": 14.8,
                }
            ).encode()
            r_bad_sig = await client.post(
                "/api/v1/incidents/alerts",
                headers={
                    "X-AegisOps-Signature": sign_webhook_payload("wrong-secret", int(time.time()), bad_body),
                    "Content-Type": "application/json",
                },
                content=bad_body,
            )
            assert r_bad_sig.status_code == 401
