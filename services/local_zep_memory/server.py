"""SQLite-backed self-hosted Zep v4-compatible memory server (port 8794).

Implements the exact REST endpoints invoked by TrueForge's `ZepMemoryProvider`
(`@getzep/zep-cloud` v4):
  - POST /users/lookup
  - POST /users
  - GET  /users/{user_uuid}/node
  - POST /threads
  - POST /threads/{thread_uuid}/messages
  - GET  /threads/{thread_uuid}/messages
  - POST /graphs/{graph_uuid}/episodes
  - POST /graphs/{graph_uuid}/search/edges

Allows TrueForge's native `memory_search`, `memory_add`, and `SessionStartMemoryLoader`
to work end-to-end across runs at $0.00 with zero external cloud keys.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any
import uuid

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

ROOT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = ROOT_DIR / ".aegisops" / "runtime" / "local_zep_memory.sqlite"
_DB_LOCK = threading.Lock()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tokenize(text: str) -> set[str]:
    return {tok for tok in re.findall(r"[a-z0-9_.-]+", text.lower()) if len(tok) >= 2}


class LocalZepStore:
    """Thread-safe SQLite store backing users, threads, messages, episodes, and edges."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or Path(os.environ.get("AEGISOPS_ZEP_DB", str(DEFAULT_DB_PATH)))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with _DB_LOCK, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    uuid TEXT PRIMARY KEY,
                    user_id TEXT UNIQUE NOT NULL,
                    first_name TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS threads (
                    uuid TEXT PRIMARY KEY,
                    user_uuid TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS messages (
                    uuid TEXT PRIMARY KEY,
                    thread_uuid TEXT NOT NULL,
                    role TEXT,
                    name TEXT,
                    content TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    reference_time TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS edges (
                    uuid TEXT PRIMARY KEY,
                    graph_uuid TEXT NOT NULL,
                    fact TEXT NOT NULL,
                    source_description TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    valid_at TEXT NOT NULL,
                    invalid_at TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )

    def reset(self) -> None:
        with _DB_LOCK, self._connect() as conn:
            conn.executescript("DELETE FROM edges; DELETE FROM messages; DELETE FROM threads; DELETE FROM users;")

    def lookup_user(self, user_id: str) -> dict[str, Any] | None:
        with _DB_LOCK, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            return self._user_dict(row) if row else None

    def create_user(self, user_id: str, first_name: str | None, metadata: dict[str, Any] | None) -> dict[str, Any]:
        with _DB_LOCK, self._connect() as conn:
            existing = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if existing:
                return self._user_dict(existing)
            user_uuid = str(uuid.uuid4())
            created_at = _utc_now_iso()
            conn.execute(
                "INSERT INTO users (uuid, user_id, first_name, metadata_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (user_uuid, user_id, first_name, json.dumps(metadata or {}), created_at),
            )
            row = conn.execute("SELECT * FROM users WHERE uuid = ?", (user_uuid,)).fetchone()
            assert row is not None
            return self._user_dict(row)

    def get_user_node(self, user_uuid: str) -> dict[str, Any] | None:
        with _DB_LOCK, self._connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE uuid = ?", (user_uuid,)).fetchone()
            if not user:
                return None
            edges = conn.execute(
                "SELECT uuid, fact, valid_at FROM edges WHERE graph_uuid = ? AND invalid_at IS NULL ORDER BY created_at DESC LIMIT 12",
                (user_uuid,),
            ).fetchall()
            summary = "\n".join(f"- {edge['fact']}" for edge in edges)
            return {
                "uuid": user_uuid,
                "user_uuid": user_uuid,
                "graph_uuid": user_uuid,
                "name": user["user_id"],
                "summary": summary,
                "episode_uuids": [edge["uuid"] for edge in edges],
                "episode_uuids_truncated": False,
                "created_at": user["created_at"],
            }

    def create_thread(self, user_uuid: str) -> dict[str, Any]:
        with _DB_LOCK, self._connect() as conn:
            thread_uuid = str(uuid.uuid4())
            now = _utc_now_iso()
            conn.execute(
                "INSERT INTO threads (uuid, user_uuid, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (thread_uuid, user_uuid, now, now),
            )
            return {
                "uuid": thread_uuid,
                "thread_id": thread_uuid,
                "user_uuid": user_uuid,
                "graph_uuid": user_uuid,
                "created_at": now,
                "updated_at": now,
            }

    def add_messages(self, thread_uuid: str, messages: list[dict[str, Any]], ignore_roles: list[str] | None = None) -> list[str] | None:
        ignored = set(ignore_roles or [])
        with _DB_LOCK, self._connect() as conn:
            thread = conn.execute("SELECT * FROM threads WHERE uuid = ?", (thread_uuid,)).fetchone()
            if not thread:
                return None
            uuids: list[str] = []
            now = _utc_now_iso()
            for msg in messages:
                msg_uuid = str(uuid.uuid4())
                content = str(msg.get("content", "")).strip()
                role = msg.get("role")
                meta = msg.get("metadata") or {}
                ref_time = msg.get("reference_time") or msg.get("referenceTime") or now
                conn.execute(
                    "INSERT INTO messages (uuid, thread_uuid, role, name, content, metadata_json, reference_time, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (msg_uuid, thread_uuid, role, msg.get("name"), content, json.dumps(meta), ref_time, now),
                )
                uuids.append(msg_uuid)
                # Extract salient SRE incident facts from non-ignored exchanges automatically.
                if role not in ignored and any(
                    kw in content.lower()
                    for kw in ("root cause", "zerodivisionerror", "hotfix", "rollback", "payment-service", "tax_calculator")
                ):
                    snippet = content.replace("\n", " ").strip()[:320]
                    self._insert_edge(
                        conn,
                        graph_uuid=thread["user_uuid"],
                        fact=f"Prior session trace: {snippet}",
                        source_description="exchange_ingest",
                        metadata=meta,
                        valid_at=ref_time,
                    )
            conn.execute("UPDATE threads SET updated_at = ? WHERE uuid = ?", (now, thread_uuid))
            return uuids

    def list_messages(self, thread_uuid: str, page_size: int = 20, order: str = "desc") -> dict[str, Any] | None:
        direction = "DESC" if order.lower() == "desc" else "ASC"
        with _DB_LOCK, self._connect() as conn:
            thread = conn.execute("SELECT * FROM threads WHERE uuid = ?", (thread_uuid,)).fetchone()
            if not thread:
                return None
            rows = conn.execute(
                f"SELECT * FROM messages WHERE thread_uuid = ? ORDER BY created_at {direction} LIMIT ?",
                (thread_uuid, page_size),
            ).fetchall()
            items = [
                {
                    "uuid": r["uuid"],
                    "thread_uuid": r["thread_uuid"],
                    "role": r["role"],
                    "name": r["name"],
                    "content": r["content"],
                    "metadata": json.loads(r["metadata_json"]),
                    "reference_time": r["reference_time"],
                    "created_at": r["created_at"],
                    "processed": True,
                }
                for r in rows
            ]
            return {"items": items, "next_cursor": None, "total_size": len(items)}

    def add_episode(
        self,
        graph_uuid: str,
        data: str,
        source_description: str | None = None,
        reference_time: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        # Clean the TrueForge prefix ("<subject> asked to remember: ...") for crisp recall.
        cleaned = re.sub(r"^[^:]+ asked to remember:\s*", "", data.strip())
        valid_at = reference_time or _utc_now_iso()
        with _DB_LOCK, self._connect() as conn:
            ep_uuid = self._insert_edge(
                conn,
                graph_uuid=graph_uuid,
                fact=cleaned,
                source_description=source_description or "memory_add",
                metadata=metadata or {},
                valid_at=valid_at,
            )
            return {
                "episode": {
                    "uuid": ep_uuid,
                    "content": cleaned,
                    "created_at": valid_at,
                }
            }

    def search_edges(self, graph_uuid: str, query: str, page_size: int = 8) -> dict[str, Any]:
        q_tokens = _tokenize(query)
        with _DB_LOCK, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM edges WHERE graph_uuid = ? AND invalid_at IS NULL ORDER BY created_at DESC",
                (graph_uuid,),
            ).fetchall()
        scored: list[tuple[float, sqlite3.Row]] = []
        for idx, row in enumerate(rows):
            f_tokens = _tokenize(row["fact"])
            overlap = len(q_tokens & f_tokens)
            # Always keep recent facts discoverable even for broad queries.
            score = overlap * 10.0 + max(0.0, 1.0 - idx * 0.05)
            if not q_tokens or overlap > 0 or idx < page_size:
                scored.append((score, row))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        items = [
            {
                "uuid": r["uuid"],
                "graph_uuid": r["graph_uuid"],
                "user_uuid": r["graph_uuid"],
                "fact": r["fact"],
                "valid_at": r["valid_at"],
                "invalid_at": r["invalid_at"],
                "created_at": r["created_at"],
                "score": round(score, 3),
            }
            for score, r in scored[:page_size]
        ]
        return {"items": items, "next_cursor": None, "total_size": len(items)}

    def list_all_facts(self) -> list[dict[str, Any]]:
        with _DB_LOCK, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT e.uuid, u.user_id, e.fact, e.source_description, e.valid_at, e.created_at
                FROM edges e
                LEFT JOIN users u ON u.uuid = e.graph_uuid
                WHERE e.invalid_at IS NULL
                ORDER BY e.created_at DESC
                LIMIT 50
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def _insert_edge(
        self,
        conn: sqlite3.Connection,
        *,
        graph_uuid: str,
        fact: str,
        source_description: str,
        metadata: dict[str, Any],
        valid_at: str,
    ) -> str:
        existing = conn.execute(
            "SELECT uuid FROM edges WHERE graph_uuid = ? AND fact = ? AND invalid_at IS NULL",
            (graph_uuid, fact),
        ).fetchone()
        if existing:
            return str(existing["uuid"])
        edge_uuid = str(uuid.uuid4())
        now = _utc_now_iso()
        conn.execute(
            "INSERT INTO edges (uuid, graph_uuid, fact, source_description, metadata_json, valid_at, invalid_at, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
            (edge_uuid, graph_uuid, fact, source_description, json.dumps(metadata), valid_at, now),
        )
        return edge_uuid

    @staticmethod
    def _user_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "uuid": row["uuid"],
            "user_id": row["user_id"],
            "first_name": row["first_name"],
            "graph_uuid": row["uuid"],
            "metadata": json.loads(row["metadata_json"]),
            "created_at": row["created_at"],
        }


def create_app(db_path: Path | None = None) -> FastAPI:
    from aegisops.core.config import get_settings

    store = LocalZepStore(db_path=db_path)
    app = FastAPI(title="AegisOps Local Zep v4 Memory Server")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_settings().allowed_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {"ok": True, "provider": "local-zep-v4", "facts": len(store.list_all_facts())}

    @app.get("/api/memories")
    async def api_memories() -> dict[str, Any]:
        return {"facts": store.list_all_facts()}

    @app.delete("/api/memories")
    async def api_clear_memories() -> dict[str, Any]:
        store.reset()
        return {"ok": True}

    zep_router = APIRouter()

    @zep_router.post("/users/lookup")
    async def lookup_user(request: Request) -> dict[str, Any]:
        body = await request.json()
        user_id = body.get("user_id")
        if not user_id:
            raise HTTPException(status_code=400, detail="user_id required")
        user = store.lookup_user(user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        return user

    @zep_router.post("/users")
    async def create_user(request: Request) -> dict[str, Any]:
        body = await request.json()
        user_id = body.get("user_id")
        if not user_id:
            raise HTTPException(status_code=400, detail="user_id required")
        return store.create_user(
            user_id=user_id,
            first_name=body.get("first_name"),
            metadata=body.get("metadata"),
        )

    @zep_router.get("/users/{user_uuid}/node")
    async def get_user_node(user_uuid: str) -> dict[str, Any]:
        node = store.get_user_node(user_uuid)
        if not node:
            raise HTTPException(status_code=404, detail="User node not found")
        return node

    @zep_router.post("/threads")
    async def create_thread(request: Request) -> dict[str, Any]:
        body = await request.json()
        user_uuid = body.get("user_uuid")
        if not user_uuid:
            raise HTTPException(status_code=400, detail="user_uuid required")
        return store.create_thread(user_uuid)

    @zep_router.post("/threads/{thread_uuid}/messages")
    async def add_messages(thread_uuid: str, request: Request) -> dict[str, Any]:
        body = await request.json()
        uuids = store.add_messages(
            thread_uuid=thread_uuid,
            messages=body.get("messages", []),
            ignore_roles=body.get("ignore_roles"),
        )
        if uuids is None:
            raise HTTPException(status_code=404, detail="Thread not found")
        return {"message_uuids": uuids}

    @zep_router.get("/threads/{thread_uuid}/messages")
    async def list_messages(
        thread_uuid: str,
        page_size: int = Query(default=20, ge=1, le=200),
        order: str = Query(default="desc"),
    ) -> dict[str, Any]:
        res = store.list_messages(thread_uuid=thread_uuid, page_size=page_size, order=order)
        if res is None:
            raise HTTPException(status_code=404, detail="Thread not found")
        return res

    @zep_router.post("/graphs/{graph_uuid}/episodes")
    async def add_episode(graph_uuid: str, request: Request) -> dict[str, Any]:
        body = await request.json()
        data = body.get("data", "")
        if not data:
            raise HTTPException(status_code=400, detail="data required")
        return store.add_episode(
            graph_uuid=graph_uuid,
            data=data,
            source_description=body.get("source_description"),
            reference_time=body.get("reference_time"),
            metadata=body.get("metadata"),
        )

    @zep_router.post("/graphs/{graph_uuid}/search/edges")
    async def search_edges(
        graph_uuid: str,
        request: Request,
        page_size: int = Query(default=8, ge=1, le=50),
    ) -> dict[str, Any]:
        body = await request.json()
        query = body.get("query", "")
        return store.search_edges(graph_uuid=graph_uuid, query=query, page_size=page_size)

    app.include_router(zep_router)
    app.include_router(zep_router, prefix="/api/v4")

    return app


if __name__ == "__main__":
    port = int(os.environ.get("LOCAL_ZEP_PORT", "8794"))
    host = os.environ.get("AEGISOPS_HOST", "127.0.0.1")
    uvicorn.run(create_app(), host=host, port=port, log_level="info")
