"""Phase 3 unit tests: TrueForge v0.188.0 adapter, model routing, and role contracts."""

from __future__ import annotations

import json
from uuid import uuid4

import httpx
import pytest

from aegisops.agents.roles import (
    ForensicsInvestigatorInput,
    OrchestratorInput,
    SandboxVerifierInput,
    build_forensics_delegation_prompt,
    build_orchestrator_manifest,
    build_sandbox_verifier_delegation_prompt,
)
from aegisops.core.config import Settings
from aegisops.core.exceptions import UpstreamUnavailableError
from aegisops.integrations.trueforge_client import (
    FALLBACK_GROQ_MODEL,
    FALLBACK_OLLAMA_MODEL,
    PRIMARY_GEMINI_MODEL,
    TrueForgeAdapter,
    select_model_route,
)


def test_select_model_route_enforces_3_to_10_auto_rule_and_fallback() -> None:
    cfg = Settings(aegisops_env="test")

    # 3 models -> type='auto' with Gemini 2.5 Flash primary first
    plan_auto = select_model_route(
        cfg,
        [FALLBACK_OLLAMA_MODEL, FALLBACK_GROQ_MODEL, PRIMARY_GEMINI_MODEL],
    )
    assert plan_auto.mode == "auto"
    assert plan_auto.selected_model == PRIMARY_GEMINI_MODEL
    assert plan_auto.candidate_models[0] == PRIMARY_GEMINI_MODEL
    assert plan_auto.manifest["type"] == "auto"

    # Fewer than 3 models -> must use type='fixed' per AutoModel.d.mts (3..10 rule)
    plan_fallback = select_model_route(cfg, [FALLBACK_GROQ_MODEL, FALLBACK_OLLAMA_MODEL])
    assert plan_fallback.mode == "fixed"
    assert plan_fallback.selected_model == FALLBACK_GROQ_MODEL
    assert plan_fallback.manifest["type"] == "fixed"

    # Zero models -> graceful UpstreamUnavailableError
    with pytest.raises(UpstreamUnavailableError):
        select_model_route(cfg, [])


def test_role_prompts_and_orchestrator_manifest_use_trueforge_capabilities() -> None:
    manifest = build_orchestrator_manifest(
        model_manifest={"type": "fixed", "name": PRIMARY_GEMINI_MODEL},
        sandbox_enabled=True,
        memory_enabled=True,
        attach_skills=True,
    )
    assert manifest["config"]["dynamic_sub_agents"]["enabled"] is True
    assert manifest["config"]["memory"]["enabled"] is True
    assert manifest["config"]["context_management"]["compaction"]["enabled"] is True
    assert manifest["config"]["context_management"]["large_tool_response"]["enabled"] is True

    git_mcp = next(m for m in manifest["mcp_servers"] if m["name"] == "git-deploy-mcp")
    assert git_mcp["preload"] is False
    assert git_mcp["require_approval_for_tools"] == [
        "apply_verified_hotfix",
        "execute_service_rollback",
    ]
    assert [s["name"] for s in manifest["skills"]] == [
        "log-forensics",
        "sandbox-repro",
        "incident-brief",
    ]

    _ = OrchestratorInput(
        incident_id=uuid4(),
        external_alert_id="ALT-1",
        correlation_id="corr-1",
        service_name="payment-service",
        severity="CRITICAL",
        alert_summary="HTTP 500 > 10%",
    )
    f_prompt = build_forensics_delegation_prompt(
        ForensicsInvestigatorInput(
            service_name="payment-service",
            incident_id="ALT-1",
            correlation_id="corr-1",
            advisory_memory_hint="Prior ZeroDivisionError",
        )
    )
    assert "log-forensics/SKILL.md" in f_prompt
    assert "503" in f_prompt

    s_prompt = build_sandbox_verifier_delegation_prompt(
        SandboxVerifierInput(
            service_name="payment-service",
            incident_id="ALT-1",
            failing_location="src/payment_service/tax_calculator.py:48",
            top_exception="ZeroDivisionError",
            blame_commit_sha="a" * 40,
        )
    )
    assert "sandbox-repro/SKILL.md" in s_prompt
    assert "FAILS pre-fix" in s_prompt


@pytest.mark.asyncio
async def test_trueforge_adapter_contracts_and_sse_streaming() -> None:
    captured_requests: list[tuple[str, str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode()) if request.content else {}
        captured_requests.append((request.method, request.url.path, body))
        if request.url.path == "/api/v1/models":
            return httpx.Response(200, json={"data": [{"name": PRIMARY_GEMINI_MODEL}]})
        if request.url.path == "/api/v1/settings/mcp-servers":
            return httpx.Response(200, json={"ok": True})
        if request.url.path == "/api/v1/sessions":
            return httpx.Response(200, json={"data": {"id": "sess-123"}})
        if request.url.path == "/api/v1/sessions/sess-123/turns":
            sse_payload = (
                'data: {"type":"turn.created","id":"turn-1"}\n\n'
                'data: {"type":"tool.approval_required","threadId":"th-1","toolCalls":[{"id":"tc-1"}]}\n\n'
                "data: [DONE]\n\n"
            ).encode()
            return httpx.Response(
                200,
                content=sse_payload,
                headers={"Content-Type": "text/event-stream"},
            )
        if request.url.path == "/api/v1/sessions/sess-123/turns/turn-1/events":
            return httpx.Response(200, json={"data": {"accepted": True}})
        return httpx.Response(503, json={"error": "unavailable"})

    cfg = Settings(aegisops_env="test", trueforge_base_url="http://mock-tf")
    adapter = TrueForgeAdapter(cfg, transport=httpx.MockTransport(handler))

    await adapter.register_mcp_server(
        name="git-deploy-mcp",
        url="http://127.0.0.1:8793/mcp",
        description="Git deploy MCP",
        bearer_token="mcp-secret-token",
    )
    mcp_put = captured_requests[-1][2]
    assert mcp_put["manifest"]["auth"]["type"] == "header"
    assert mcp_put["manifest"]["auth"]["headers"]["Authorization"] == "Bearer mcp-secret-token"

    sess = await adapter.create_session(agent_name="aegisops-sre", title="Test")
    assert sess["id"] == "sess-123"

    events = [ev async for ev in adapter.stream_turn(session_id="sess-123", prompt="Check alert")]
    assert [e["type"] for e in events] == ["turn.created", "tool.approval_required"]

    await adapter.submit_tool_approval(
        session_id="sess-123",
        turn_id="turn-1",
        thread_id="th-1",
        tool_call_id="tc-1",
        allow=True,
        reason="Human verified",
    )
    ev_req = captured_requests[-1][2]["events"][0]
    assert ev_req["type"] == "user.tool_approval"
    assert ev_req["approval"]["decision"] == "allow"

    with pytest.raises(UpstreamUnavailableError):
        await adapter.healthz()
