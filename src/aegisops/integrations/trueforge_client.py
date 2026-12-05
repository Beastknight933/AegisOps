"""Verified HTTP/SSE adapter for TrueForge Server (`@truefoundry/trueforge-sdk@0.188.0`)."""

from __future__ import annotations

from collections.abc import AsyncIterator
import json
import logging
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field

from aegisops.core.config import Settings
from aegisops.core.exceptions import UpstreamUnavailableError

logger = logging.getLogger(__name__)

PRIMARY_GEMINI_MODEL = "google-gemini/gemini-2-5-flash"
FALLBACK_GROQ_MODEL = "groq/llama-3-3-70b-versatile"
FALLBACK_OLLAMA_MODEL = "ollama/ollama-local"


class ModelRoutePlan(BaseModel):
    """Resolved TrueForge model manifest respecting AutoModel (3..10) vs FixedModel constraints."""

    model_config = ConfigDict(extra="forbid")

    mode: str
    selected_model: str
    candidate_models: list[str] = Field(default_factory=list)
    manifest: dict[str, Any]


def select_model_route(
    settings: Settings,
    available_models: list[str],
) -> ModelRoutePlan:
    """Choose Gemini 2.5 Flash primary with Groq/Ollama fallback under Round-1 allowlist.

    Per `@truefoundry/trueforge-sdk@0.188.0` (`AutoModel.d.mts`), `type="auto"` requires
    3 to 10 candidate models; with fewer than 3 live providers, emit `type="fixed"`.
    """
    preferred_order = [
        settings.aegisops_primary_model.strip(),
        PRIMARY_GEMINI_MODEL,
        FALLBACK_GROQ_MODEL,
        FALLBACK_OLLAMA_MODEL,
    ]
    dedup_available = [m for m in available_models if isinstance(m, str) and m.strip()]
    ordered_candidates: list[str] = []
    for candidate in [*preferred_order, *dedup_available]:
        if candidate and candidate in dedup_available and candidate not in ordered_candidates:
            ordered_candidates.append(candidate)

    if not ordered_candidates:
        raise UpstreamUnavailableError(
            "No inference models available in TrueForge (/api/v1/models); configure GEMINI_API_KEY, GROQ_API_KEY, or Ollama."
        )

    primary = ordered_candidates[0]
    if 3 <= len(ordered_candidates) <= 10:
        return ModelRoutePlan(
            mode="auto",
            selected_model=primary,
            candidate_models=ordered_candidates[:10],
            manifest={
                "type": "auto",
                "candidate_models": ordered_candidates[:10],
            },
        )
    return ModelRoutePlan(
        mode="fixed",
        selected_model=primary,
        candidate_models=ordered_candidates,
        manifest={
            "type": "fixed",
            "name": primary,
            "params": {"temperature": 0.1, "max_tokens": 4096},
        },
    )


class TrueForgeAdapter:
    """Thin isolation layer around TrueForge Server REST + SSE APIs (v0.188.0)."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._base_url = settings.trueforge_base_url.rstrip("/")
        token = (
            settings.trueforge_token.get_secret_value().strip()
            if settings.trueforge_token is not None
            else ""
        )
        self._headers: dict[str, str] = {"Content-Type": "application/json"}
        if token:
            self._headers["Authorization"] = f"Bearer {token}"
        self._transport = transport
        self._timeout = timeout_seconds

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._base_url,
            headers=self._headers,
            transport=self._transport,
            timeout=self._timeout,
        )

    async def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        try:
            async with self._client() as client:
                resp = await client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise UpstreamUnavailableError(
                f"TrueForge unreachable at {self._base_url}{path}: {exc}"
            ) from exc
        if resp.status_code >= 500:
            raise UpstreamUnavailableError(
                f"TrueForge returned {resp.status_code} on {method} {path}: {resp.text[:300]}"
            )
        if resp.status_code >= 400:
            raise ValueError(
                f"TrueForge rejected {method} {path} ({resp.status_code}): {resp.text[:300]}"
            )
        return resp.json() if resp.content else {}

    async def healthz(self) -> dict[str, Any]:
        return await self._request("GET", "/healthz")

    async def get_capabilities(self) -> dict[str, Any]:
        data = await self._request("GET", "/api/v1/capabilities")
        return data.get("data", data)

    async def list_models(self) -> list[str]:
        data = await self._request("GET", "/api/v1/models")
        items = data.get("data", [])
        return [str(m["name"]) for m in items if isinstance(m, dict) and m.get("name")]

    async def register_mcp_server(
        self,
        *,
        name: str,
        url: str,
        description: str,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        manifest: dict[str, Any] = {
            "type": "remote",
            "name": name,
            "url": url,
            "description": description,
        }
        if bearer_token:
            manifest["auth"] = {
                "type": "header",
                "headers": {"Authorization": f"Bearer {bearer_token}"},
            }
        return await self._request(
            "PUT", "/api/v1/settings/mcp-servers", json={"manifest": manifest}
        )

    async def upsert_agent(
        self,
        *,
        name: str,
        description: str,
        manifest: dict[str, Any],
    ) -> dict[str, Any]:
        listed = await self._request("GET", "/api/v1/agents")
        existing = next(
            (
                a
                for a in listed.get("data", [])
                if isinstance(a, dict) and a.get("name") == name
            ),
            None,
        )
        if existing is not None:
            res = await self._request(
                "PATCH",
                f"/api/v1/agents/{existing['id']}",
                json={"description": description, "manifest": manifest},
            )
            return res.get("data", res)
        res = await self._request(
            "POST",
            "/api/v1/agents",
            json={"name": name, "description": description, "manifest": manifest},
        )
        return res.get("data", res)

    async def create_session(
        self,
        *,
        agent_name: str,
        title: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        res = await self._request(
            "POST",
            "/api/v1/sessions",
            json={
                "agent": {"name": agent_name},
                "title": title,
                "metadata": metadata or {},
            },
        )
        return res.get("data", res)

    async def create_turn(
        self,
        *,
        session_id: str,
        prompt: str,
        previous_turn_id: str = "auto",
        stream: bool = False,
    ) -> dict[str, Any]:
        res = await self._request(
            "POST",
            f"/api/v1/sessions/{session_id}/turns",
            json={
                "input": [{"type": "user.message", "content": prompt}],
                "previous_turn_id": previous_turn_id,
                "stream": stream,
            },
        )
        return res.get("data", res)

    async def stream_turn(
        self,
        *,
        session_id: str,
        prompt: str,
        previous_turn_id: str = "auto",
    ) -> AsyncIterator[dict[str, Any]]:
        """Yield parsed SSE JSON events from TrueForge `POST /sessions/{id}/turns` (`stream=true`)."""
        try:
            async with self._client() as client:
                async with client.stream(
                    "POST",
                    f"/api/v1/sessions/{session_id}/turns",
                    json={
                        "input": [{"type": "user.message", "content": prompt}],
                        "previous_turn_id": previous_turn_id,
                        "stream": True,
                    },
                ) as resp:
                    if resp.status_code >= 400:
                        body = await resp.aread()
                        raise UpstreamUnavailableError(
                            f"TrueForge turn stream failed ({resp.status_code}): {body.decode(errors='replace')[:300]}"
                        )
                    async for line in resp.aiter_lines():
                        if not line.startswith("data:"):
                            continue
                        raw = line[5:].strip()
                        if not raw or raw == "[DONE]":
                            continue
                        try:
                            yield json.loads(raw)
                        except json.JSONDecodeError:
                            continue
        except httpx.HTTPError as exc:
            raise UpstreamUnavailableError(f"TrueForge SSE stream error: {exc}") from exc

    async def submit_tool_approval(
        self,
        *,
        session_id: str,
        turn_id: str,
        thread_id: str,
        tool_call_id: str,
        allow: bool,
        reason: str = "",
    ) -> dict[str, Any]:
        """Deliver `user.tool_approval` decision matching `UserToolApprovalInputEvent.d.mts`."""
        approval_payload: dict[str, Any] = {"decision": "allow" if allow else "deny"}
        if reason:
            approval_payload["reason"] = reason
        res = await self._request(
            "POST",
            f"/api/v1/sessions/{session_id}/turns/{turn_id}/events",
            json={
                "events": [
                    {
                        "type": "user.tool_approval",
                        "threadId": thread_id,
                        "toolCallId": tool_call_id,
                        "approval": approval_payload,
                    }
                ]
            },
        )
        return res.get("data", res)

    async def list_turn_events(self, *, session_id: str, turn_id: str) -> list[dict[str, Any]]:
        res = await self._request("GET", f"/api/v1/sessions/{session_id}/turns/{turn_id}/events")
        return list(res.get("data", []))
