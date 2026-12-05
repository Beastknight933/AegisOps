"""Supabase PostgreSQL-backed stack-trace fingerprinting, FTS search, recurrence, and memory service."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
from uuid import UUID

from sqlalchemy import desc, func, literal, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.core.exceptions import NotFoundError
from aegisops.models.incident import Incident
from aegisops.models.memory import IncidentMemory, StackTraceFingerprint
from aegisops.models.remediation import PatchCandidate, PatchVerification
from aegisops.schemas.memory import (
    FingerprintSummary,
    IncidentRecurrenceResponse,
    MemoryMatchItem,
    MemorySaveInput,
    MemorySaveResponse,
    MemorySearchResponse,
    MemoryVerificationEvidence,
)

_HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
_LINE_PATH_RE = re.compile(r'File "([^"]+)", line \d+, in ([A-Za-z0-9_]+)')
_NUMERIC_ID_RE = re.compile(r"\b(?:INV|ALT|corr)[-_A-Za-z0-9]*\b")
_WS_RE = re.compile(r"\s+")


class StackTraceNormalizer:
    """Produces deterministic canonical trace signatures across changing timestamps/IDs."""

    @classmethod
    def normalize(
        cls,
        *,
        service_name: str,
        exception_type: str,
        module_path: str,
        function_name: str,
        raw_trace: str,
    ) -> str:
        cleaned = _HEX_ADDR_RE.sub("<HEX>", raw_trace.strip())
        cleaned = _NUMERIC_ID_RE.sub("<ID>", cleaned)
        cleaned = _LINE_PATH_RE.sub(r'File "\1", in \2', cleaned)
        cleaned = _WS_RE.sub(" ", cleaned).strip()
        return f"{service_name}|{exception_type}|{module_path}|{function_name}|{cleaned}"

    @classmethod
    def fingerprint_sha256(
        cls,
        *,
        service_name: str,
        exception_type: str,
        module_path: str,
        function_name: str,
        raw_trace: str,
    ) -> tuple[str, str]:
        normalized = cls.normalize(
            service_name=service_name,
            exception_type=exception_type,
            module_path=module_path,
            function_name=function_name,
            raw_trace=raw_trace,
        )
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        return digest, normalized


class IncidentMemoryService:
    """Persists stack-trace fingerprints, recurrence, verification evidence, and verified fixes."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def _upsert_fingerprint_for_incident(
        self,
        *,
        incident: Incident,
        service_name: str,
        exception_type: str,
        module_path: str,
        function_name: str,
        line_number: int,
        raw_trace: str,
    ) -> StackTraceFingerprint:
        fp_sha, normalized = StackTraceNormalizer.fingerprint_sha256(
            service_name=service_name,
            exception_type=exception_type,
            module_path=module_path,
            function_name=function_name,
            raw_trace=raw_trace,
        )
        fp = await self._session.scalar(
            select(StackTraceFingerprint)
            .where(StackTraceFingerprint.fingerprint_sha256 == fp_sha)
            .with_for_update()
        )
        now = datetime.now(timezone.utc)
        if fp is None:
            fp = StackTraceFingerprint(
                fingerprint_sha256=fp_sha,
                service_name=service_name,
                exception_type=exception_type,
                module_path=module_path,
                function_name=function_name,
                line_number=line_number,
                normalized_trace=normalized,
                occurrence_count=1,
                first_seen_at=now,
                last_seen_at=now,
            )
            self._session.add(fp)
            await self._session.flush()
        else:
            fp.occurrence_count += 1
            fp.last_seen_at = now
            await self._session.flush()

        if incident.fingerprint_id is None:
            incident.fingerprint_id = fp.id
            await self._session.flush()
        return fp

    async def record_occurrence(
        self,
        *,
        source_incident_id: UUID,
        service_name: str,
        exception_type: str,
        module_path: str,
        function_name: str,
        line_number: int,
        raw_trace: str,
    ) -> FingerprintSummary:
        """Record or increment stack-trace recurrence for an incident before fix completion."""
        incident = await self._session.scalar(
            select(Incident).where(Incident.id == source_incident_id)
        )
        if incident is None:
            raise NotFoundError(
                f"Cannot record fingerprint: incident '{source_incident_id}' not found."
            )
        fp = await self._upsert_fingerprint_for_incident(
            incident=incident,
            service_name=service_name,
            exception_type=exception_type,
            module_path=module_path,
            function_name=function_name,
            line_number=line_number,
            raw_trace=raw_trace,
        )
        return FingerprintSummary(
            fingerprint_id=fp.id,
            fingerprint_sha256=fp.fingerprint_sha256,
            service_name=fp.service_name,
            exception_type=fp.exception_type,
            module_path=fp.module_path,
            function_name=fp.function_name,
            line_number=fp.line_number,
            occurrence_count=fp.occurrence_count,
            first_seen_at=fp.first_seen_at,
            last_seen_at=fp.last_seen_at,
        )

    async def _load_verification_map(
        self, incident_ids: list[UUID]
    ) -> dict[UUID, MemoryVerificationEvidence]:
        """Batch-load best/latest test verification evidence per incident (no N+1 queries)."""
        if not incident_ids:
            return {}
        stmt = (
            select(PatchCandidate, PatchVerification)
            .join(
                PatchVerification,
                PatchVerification.patch_candidate_id == PatchCandidate.id,
            )
            .where(PatchCandidate.incident_id.in_(set(incident_ids)))
            .order_by(
                desc(PatchVerification.full_suite_passed_post_fix),
                desc(PatchVerification.verified_at),
            )
        )
        rows = (await self._session.execute(stmt)).all()
        mapping: dict[UUID, MemoryVerificationEvidence] = {}
        for cand, verif in rows:
            if cand.incident_id not in mapping:
                mapping[cand.incident_id] = MemoryVerificationEvidence(
                    patch_candidate_id=cand.id,
                    patch_sha256=cand.patch_sha256,
                    verifier_type=verif.verifier_type,
                    baseline_passed=verif.baseline_passed,
                    repro_failed_pre_fix=verif.repro_failed_pre_fix,
                    full_suite_passed_post_fix=verif.full_suite_passed_post_fix,
                    passed_tests=verif.passed_tests,
                    total_tests=verif.total_tests,
                    failed_tests=verif.failed_tests,
                    verified_at=verif.verified_at,
                )
        return mapping

    async def save_memory(self, payload: MemorySaveInput) -> MemorySaveResponse:
        """Upsert stack trace fingerprint (incrementing recurrence) and save incident memory."""
        incident = await self._session.scalar(
            select(Incident).where(Incident.id == payload.source_incident_id)
        )
        if incident is None:
            raise NotFoundError(
                f"Cannot save memory: incident '{payload.source_incident_id}' not found."
            )

        fp = await self._upsert_fingerprint_for_incident(
            incident=incident,
            service_name=payload.service_name,
            exception_type=payload.exception_type,
            module_path=payload.module_path,
            function_name=payload.function_name,
            line_number=payload.line_number,
            raw_trace=payload.normalized_trace,
        )

        normalized_tags = sorted({t.strip().lower() for t in payload.tags if t.strip()})
        existing_mem = await self._session.scalar(
            select(IncidentMemory).where(
                IncidentMemory.fingerprint_id == fp.id,
                IncidentMemory.source_incident_id == payload.source_incident_id,
            )
        )
        created = existing_mem is None
        if existing_mem is None:
            mem = IncidentMemory(
                fingerprint_id=fp.id,
                source_incident_id=payload.source_incident_id,
                service_name=payload.service_name,
                root_cause_summary=payload.root_cause_summary,
                verified_fix_summary=payload.verified_fix_summary,
                resolution_outcome=payload.resolution_outcome.value,
                tags=normalized_tags,
                confidence_score=payload.confidence_score,
            )
            self._session.add(mem)
            await self._session.flush()
            await self._session.refresh(mem)
        else:
            existing_mem.root_cause_summary = payload.root_cause_summary
            existing_mem.verified_fix_summary = payload.verified_fix_summary
            existing_mem.resolution_outcome = payload.resolution_outcome.value
            existing_mem.tags = normalized_tags
            existing_mem.confidence_score = payload.confidence_score
            await self._session.flush()
            await self._session.refresh(existing_mem)
            mem = existing_mem

        verif_map = await self._load_verification_map([payload.source_incident_id])
        return MemorySaveResponse(
            memory_id=mem.id,
            fingerprint_id=fp.id,
            fingerprint_sha256=fp.fingerprint_sha256,
            occurrence_count=fp.occurrence_count,
            created=created,
            has_verification_evidence=payload.source_incident_id in verif_map,
        )

    async def search_memory(
        self,
        *,
        service_name: str,
        query: str,
        exception_type: str | None = None,
        limit: int = 5,
    ) -> MemorySearchResponse:
        """Query PostgreSQL FTS + token/fingerprint matches strictly above zero relevance."""
        clean_query = query.strip()
        q_tokens = {
            tok
            for tok in re.findall(r"[a-z0-9_.-]+", clean_query.lower())
            if len(tok) >= 2
        }

        regcfg = text("'english'::regconfig")
        doc_vec = func.to_tsvector(
            regcfg,
            func.coalesce(IncidentMemory.root_cause_summary, text("''::text"))
            .op("||")(text("' '::text"))
            .op("||")(func.coalesce(IncidentMemory.verified_fix_summary, text("''::text"))),
        )
        ts_query = func.plainto_tsquery(regcfg, clean_query) if clean_query else None
        fts_rank_expr = func.ts_rank_cd(doc_vec, ts_query) if ts_query is not None else literal(0.0)

        stmt = (
            select(IncidentMemory, StackTraceFingerprint, fts_rank_expr.label("fts_rank"))
            .join(
                StackTraceFingerprint,
                IncidentMemory.fingerprint_id == StackTraceFingerprint.id,
            )
            .where(IncidentMemory.service_name == service_name)
        )
        if exception_type:
            stmt = stmt.where(
                func.lower(StackTraceFingerprint.exception_type) == exception_type.strip().lower()
            )
        stmt = stmt.order_by(desc("fts_rank"), desc(IncidentMemory.created_at)).limit(100)
        rows = (await self._session.execute(stmt)).all()

        scored: list[tuple[float, IncidentMemory, StackTraceFingerprint]] = []
        for mem, fp, fts_rank in rows:
            haystack = " ".join(
                [
                    mem.root_cause_summary,
                    mem.verified_fix_summary,
                    fp.exception_type,
                    fp.module_path,
                    fp.function_name,
                    " ".join(mem.tags or []),
                ]
            ).lower()
            doc_tokens = set(re.findall(r"[a-z0-9_.-]+", haystack))
            overlap = len(q_tokens & doc_tokens)
            exact_exc = bool(
                exception_type and fp.exception_type.lower() == exception_type.strip().lower()
            )
            fts_val = float(fts_rank or 0.0)

            if not q_tokens and exact_exc:
                score = mem.confidence_score
            elif overlap > 0 or fts_val > 0.0:
                token_ratio = (overlap / max(1, len(q_tokens))) if q_tokens else 0.0
                score = min(1.0, token_ratio * 0.55 + min(1.0, fts_val) * 0.2 + mem.confidence_score * 0.25)
            elif exact_exc:
                score = 0.25 + (mem.confidence_score * 0.25)
            else:
                continue
            scored.append((round(min(1.0, score), 4), mem, fp))

        scored.sort(key=lambda item: (item[0], item[1].created_at), reverse=True)
        top_scored = scored[:limit]
        verif_map = await self._load_verification_map([mem.source_incident_id for _, mem, _ in top_scored])

        matches = [
            MemoryMatchItem(
                memory_id=mem.id,
                fingerprint_id=fp.id,
                fingerprint_sha256=fp.fingerprint_sha256,
                source_incident_id=mem.source_incident_id,
                service_name=mem.service_name,
                exception_type=fp.exception_type,
                module_path=fp.module_path,
                function_name=fp.function_name,
                line_number=fp.line_number,
                occurrence_count=fp.occurrence_count,
                root_cause_summary=mem.root_cause_summary,
                verified_fix_summary=mem.verified_fix_summary,
                resolution_outcome=mem.resolution_outcome,
                tags=list(mem.tags or []),
                confidence_score=mem.confidence_score,
                relevance_score=score,
                verification_evidence=verif_map.get(mem.source_incident_id),
                created_at=mem.created_at,
            )
            for score, mem, fp in top_scored
        ]
        return MemorySearchResponse(
            service_name=service_name,
            query=query,
            cache_hit=len(matches) > 0,
            matches=matches,
        )

    async def list_fingerprints(
        self, *, service_name: str | None = None, limit: int = 20
    ) -> list[FingerprintSummary]:
        stmt = select(StackTraceFingerprint)
        if service_name:
            stmt = stmt.where(StackTraceFingerprint.service_name == service_name.strip())
        stmt = stmt.order_by(
            desc(StackTraceFingerprint.occurrence_count),
            desc(StackTraceFingerprint.last_seen_at),
        ).limit(max(1, min(limit, 100)))
        rows = list((await self._session.scalars(stmt)).all())
        return [
            FingerprintSummary(
                fingerprint_id=fp.id,
                fingerprint_sha256=fp.fingerprint_sha256,
                service_name=fp.service_name,
                exception_type=fp.exception_type,
                module_path=fp.module_path,
                function_name=fp.function_name,
                line_number=fp.line_number,
                occurrence_count=fp.occurrence_count,
                first_seen_at=fp.first_seen_at,
                last_seen_at=fp.last_seen_at,
            )
            for fp in rows
        ]

    async def get_fingerprint_recurrence(
        self, fingerprint_sha256: str
    ) -> IncidentRecurrenceResponse:
        fp = await self._session.scalar(
            select(StackTraceFingerprint).where(
                StackTraceFingerprint.fingerprint_sha256 == fingerprint_sha256.strip().lower()
            )
        )
        if fp is None:
            raise NotFoundError(
                f"Stack trace fingerprint '{fingerprint_sha256}' not found."
            )

        linked_incidents = list(
            (
                await self._session.scalars(
                    select(Incident.id)
                    .where(Incident.fingerprint_id == fp.id)
                    .order_by(desc(Incident.detected_at))
                )
            ).all()
        )
        mem_rows = list(
            (
                await self._session.scalars(
                    select(IncidentMemory)
                    .where(IncidentMemory.fingerprint_id == fp.id)
                    .order_by(desc(IncidentMemory.created_at))
                )
            ).all()
        )
        all_inc_ids = list({*linked_incidents, *(m.source_incident_id for m in mem_rows)})
        verif_map = await self._load_verification_map(all_inc_ids)

        entries = [
            MemoryMatchItem(
                memory_id=mem.id,
                fingerprint_id=fp.id,
                fingerprint_sha256=fp.fingerprint_sha256,
                source_incident_id=mem.source_incident_id,
                service_name=mem.service_name,
                exception_type=fp.exception_type,
                module_path=fp.module_path,
                function_name=fp.function_name,
                line_number=fp.line_number,
                occurrence_count=fp.occurrence_count,
                root_cause_summary=mem.root_cause_summary,
                verified_fix_summary=mem.verified_fix_summary,
                resolution_outcome=mem.resolution_outcome,
                tags=list(mem.tags or []),
                confidence_score=mem.confidence_score,
                relevance_score=1.0,
                verification_evidence=verif_map.get(mem.source_incident_id),
                created_at=mem.created_at,
            )
            for mem in mem_rows
        ]
        return IncidentRecurrenceResponse(
            fingerprint=FingerprintSummary(
                fingerprint_id=fp.id,
                fingerprint_sha256=fp.fingerprint_sha256,
                service_name=fp.service_name,
                exception_type=fp.exception_type,
                module_path=fp.module_path,
                function_name=fp.function_name,
                line_number=fp.line_number,
                occurrence_count=fp.occurrence_count,
                first_seen_at=fp.first_seen_at,
                last_seen_at=fp.last_seen_at,
            ),
            linked_incident_ids=linked_incidents,
            memory_entries=entries,
        )
