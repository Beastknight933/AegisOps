"""Compile concise sub-2-minute SRE incident reports from Supabase PostgreSQL evidence."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from uuid import UUID

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.core.exceptions import NotFoundError
from aegisops.core.logging import redact_sensitive_text
from aegisops.models.agent_run import AgentRun, AgentStep
from aegisops.models.incident import Incident, IncidentEvent
from aegisops.models.memory import IncidentMemory, StackTraceFingerprint
from aegisops.models.observability import IncidentReport, ServiceHealthCheck
from aegisops.models.remediation import (
    ApprovalDecision,
    ApprovalRequest,
    GitCommit,
    PatchCandidate,
    PatchVerification,
    RemediationExecution,
)
from aegisops.schemas.report import (
    IncidentReportResponse,
    ReportApprovalSummary,
    ReportBlameCommit,
    ReportIncidentMetadata,
    ReportMemoryMatch,
    ReportPatchReference,
    ReportRemediationOutcome,
    ReportServiceHealth,
    ReportStackTraceEvidence,
    ReportTestResults,
    ReportTimelineEntry,
    StructuredIncidentBrief,
)

MAX_DIFF_EXCERPT_CHARS = 700
MAX_TRACE_EXCERPT_CHARS = 400
MAX_STDOUT_EXCERPT_CHARS = 300


def _excerpt(value: str | None, limit: int) -> str | None:
    if not value:
        return None
    cleaned = redact_sensitive_text(value.strip())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit].rstrip() + "\n... [truncated]"


def _summarize_event_payload(payload: dict) -> str:
    if not payload:
        return "State event recorded"
    safe = {k: v for k, v in payload.items() if k not in {"approval_token", "token", "secret"}}
    text = redact_sensitive_text(json.dumps(safe, default=str))
    return text[:180] + ("..." if len(text) > 180 else "")


def estimate_read_seconds(markdown_body: str) -> int:
    """Compute bounded reading duration (200 WPM, strictly <= 120s)."""
    words = max(1, len(markdown_body.split()))
    return max(5, min(120, round((words / 200.0) * 60)))


class IncidentBriefCompiler:
    """Compiles evidence-bound structured + Markdown incident briefs in Supabase Postgres."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def compile_and_store(
        self,
        incident_id: UUID,
        *,
        regenerate: bool = False,
    ) -> IncidentReportResponse:
        """Assemble or fetch an actionable sub-2-minute brief for `incident_id`."""
        incident = await self._session.scalar(select(Incident).where(Incident.id == incident_id))
        if incident is None:
            raise NotFoundError(f"Incident '{incident_id}' not found.")

        if not regenerate:
            cached = await self._session.scalar(
                select(IncidentReport)
                .where(IncidentReport.incident_id == incident_id)
                .order_by(desc(IncidentReport.generated_at))
                .limit(1)
            )
            if cached is not None:
                return IncidentReportResponse(
                    id=cached.id,
                    incident_id=cached.incident_id,
                    run_id=cached.run_id,
                    brief_version=cached.brief_version,
                    structured_brief=StructuredIncidentBrief.model_validate(
                        cached.structured_brief
                    ),
                    markdown_body=cached.markdown_body,
                    estimated_read_seconds=cached.estimated_read_seconds,
                    generated_at=cached.generated_at,
                    reused_cached=True,
                )

        events = list(
            (
                await self._session.scalars(
                    select(IncidentEvent)
                    .where(IncidentEvent.incident_id == incident_id)
                    .order_by(IncidentEvent.occurred_at.asc())
                )
            ).all()
        )

        blame = (
            await self._session.scalar(
                select(GitCommit).where(GitCommit.id == incident.suspect_commit_id)
            )
            if incident.suspect_commit_id
            else None
        )
        fingerprint = (
            await self._session.scalar(
                select(StackTraceFingerprint).where(
                    StackTraceFingerprint.id == incident.fingerprint_id
                )
            )
            if incident.fingerprint_id
            else None
        )

        latest_run = await self._session.scalar(
            select(AgentRun)
            .where(AgentRun.incident_id == incident_id)
            .order_by(desc(AgentRun.created_at))
            .limit(1)
        )
        steps: list[AgentStep] = []
        if latest_run is not None:
            steps = list(
                (
                    await self._session.scalars(
                        select(AgentStep)
                        .where(AgentStep.run_id == latest_run.id)
                        .order_by(AgentStep.step_seq.asc())
                    )
                ).all()
            )

        patch_cand = await self._session.scalar(
            select(PatchCandidate)
            .where(PatchCandidate.incident_id == incident_id)
            .order_by(desc(PatchCandidate.created_at))
            .limit(1)
        )
        patch_verif = (
            await self._session.scalar(
                select(PatchVerification)
                .where(PatchVerification.patch_candidate_id == patch_cand.id)
                .order_by(
                    desc(PatchVerification.full_suite_passed_post_fix),
                    desc(PatchVerification.verified_at),
                )
                .limit(1)
            )
            if patch_cand is not None
            else None
        )

        approval_req = await self._session.scalar(
            select(ApprovalRequest)
            .where(ApprovalRequest.incident_id == incident_id)
            .order_by(desc(ApprovalRequest.created_at))
            .limit(1)
        )
        approval_dec = (
            await self._session.scalar(
                select(ApprovalDecision).where(
                    ApprovalDecision.approval_request_id == approval_req.id
                )
            )
            if approval_req is not None
            else None
        )

        remediation = await self._session.scalar(
            select(RemediationExecution)
            .where(RemediationExecution.incident_id == incident_id)
            .order_by(desc(RemediationExecution.executed_at))
            .limit(1)
        )

        health_check = None
        if remediation is not None and remediation.post_health_check_id is not None:
            health_check = await self._session.scalar(
                select(ServiceHealthCheck).where(
                    ServiceHealthCheck.id == remediation.post_health_check_id
                )
            )
        if health_check is None:
            health_check = await self._session.scalar(
                select(ServiceHealthCheck)
                .where(ServiceHealthCheck.incident_id == incident_id)
                .order_by(desc(ServiceHealthCheck.checked_at))
                .limit(1)
            )

        memory_rows: list[tuple[IncidentMemory, StackTraceFingerprint]] = []
        mem_stmt = (
            select(IncidentMemory, StackTraceFingerprint)
            .join(
                StackTraceFingerprint,
                IncidentMemory.fingerprint_id == StackTraceFingerprint.id,
            )
            .where(IncidentMemory.service_name == incident.service_name)
        )
        if fingerprint is not None:
            mem_stmt = mem_stmt.where(IncidentMemory.fingerprint_id == fingerprint.id)
        mem_stmt = mem_stmt.order_by(desc(IncidentMemory.created_at)).limit(5)
        memory_rows = list((await self._session.execute(mem_stmt)).all())

        duration_s: int | None = None
        if incident.resolved_at is not None and incident.detected_at is not None:
            duration_s = max(0, int((incident.resolved_at - incident.detected_at).total_seconds()))

        meta = ReportIncidentMetadata(
            incident_id=incident.id,
            external_alert_id=incident.external_alert_id,
            correlation_id=incident.correlation_id,
            service_name=incident.service_name,
            severity=incident.severity,
            status=incident.status,
            title=redact_sensitive_text(incident.title),
            detected_at=incident.detected_at,
            resolved_at=incident.resolved_at,
            duration_seconds=duration_s,
        )

        timeline = [
            ReportTimelineEntry(
                occurred_at=evt.occurred_at,
                event_type=evt.event_type,
                actor_type=evt.actor_type,
                actor_id=evt.actor_id,
                summary=_summarize_event_payload(evt.payload),
            )
            for evt in events[:12]
        ]

        blame_model = (
            ReportBlameCommit(
                commit_sha=blame.commit_sha,
                short_sha=blame.short_sha,
                author_name=blame.author_name,
                commit_message=redact_sensitive_text(blame.commit_message),
                is_baseline_good=blame.is_baseline_good,
                committed_at=blame.committed_at,
            )
            if blame is not None
            else None
        )

        stack_model = (
            ReportStackTraceEvidence(
                fingerprint_id=fingerprint.id,
                fingerprint_sha256=fingerprint.fingerprint_sha256,
                exception_type=fingerprint.exception_type,
                module_path=fingerprint.module_path,
                function_name=fingerprint.function_name,
                line_number=fingerprint.line_number,
                occurrence_count=fingerprint.occurrence_count,
                normalized_trace_excerpt=_excerpt(
                    fingerprint.normalized_trace, MAX_TRACE_EXCERPT_CHARS
                ),
            )
            if fingerprint is not None
            else None
        )

        patch_model = (
            ReportPatchReference(
                patch_candidate_id=patch_cand.id,
                patch_sha256=patch_cand.patch_sha256,
                status=patch_cand.status,
                changed_files=list(patch_cand.changed_files or []),
                unified_diff_excerpt=_excerpt(
                    patch_cand.unified_diff, MAX_DIFF_EXCERPT_CHARS
                ),
            )
            if patch_cand is not None
            else None
        )

        test_model = (
            ReportTestResults(
                verifier_type=patch_verif.verifier_type,
                container_image_digest=patch_verif.container_image_digest,
                baseline_passed=patch_verif.baseline_passed,
                repro_failed_pre_fix=patch_verif.repro_failed_pre_fix,
                full_suite_passed_post_fix=patch_verif.full_suite_passed_post_fix,
                passed_tests=patch_verif.passed_tests,
                total_tests=patch_verif.total_tests,
                failed_tests=patch_verif.failed_tests,
                duration_ms=patch_verif.duration_ms,
                stdout_excerpt=_excerpt(patch_verif.stdout_excerpt, MAX_STDOUT_EXCERPT_CHARS),
            )
            if patch_verif is not None
            else None
        )

        approval_model = (
            ReportApprovalSummary(
                approval_request_id=approval_req.id,
                requested_action=approval_req.requested_action,
                request_status=approval_req.status,
                decision=approval_dec.decision if approval_dec else None,
                operator_id=approval_dec.operator_id if approval_dec else None,
                operator_role=approval_dec.operator_role if approval_dec else None,
                reason=redact_sensitive_text(approval_dec.reason) if approval_dec else None,
                token_consumed=approval_dec.token_consumed if approval_dec else None,
                decided_at=approval_dec.decided_at if approval_dec else None,
            )
            if approval_req is not None
            else None
        )

        remediation_model = (
            ReportRemediationOutcome(
                execution_id=remediation.id,
                action_type=remediation.action_type,
                status=remediation.status,
                target_commit_sha=remediation.target_commit_sha,
                resulting_commit_sha=remediation.resulting_commit_sha,
                executed_at=remediation.executed_at,
            )
            if remediation is not None
            else None
        )

        health_model = (
            ReportServiceHealth(
                status=health_check.status,
                error_rate_pct=health_check.error_rate_pct,
                head_commit_sha=health_check.head_commit_sha,
                checked_at=health_check.checked_at,
            )
            if health_check is not None
            else None
        )

        memory_matches = [
            ReportMemoryMatch(
                memory_id=mem.id,
                source_incident_id=mem.source_incident_id,
                fingerprint_sha256=fp.fingerprint_sha256,
                occurrence_count=fp.occurrence_count,
                root_cause_summary=redact_sensitive_text(mem.root_cause_summary),
                verified_fix_summary=redact_sensitive_text(mem.verified_fix_summary),
                resolution_outcome=mem.resolution_outcome,
            )
            for mem, fp in memory_rows
        ]

        root_cause_text = self._build_root_cause_summary(
            incident=incident,
            fingerprint=fingerprint,
            blame=blame,
            memory_matches=memory_matches,
        )
        investigation_summary = self._build_investigation_summary(
            latest_run=latest_run,
            steps=steps,
            events=events,
            patch_verif=patch_verif,
            health_check=health_check,
        )

        brief = StructuredIncidentBrief(
            incident_metadata=meta,
            timeline=timeline,
            root_cause=root_cause_text,
            blame_commit=blame_model,
            stack_trace_evidence=stack_model,
            investigation_summary=investigation_summary,
            patch_diff_reference=patch_model,
            test_results=test_model,
            approval_decision=approval_model,
            remediation_outcome=remediation_model,
            final_service_health=health_model,
            historical_memory_matches=memory_matches,
        )

        markdown_body = self._render_markdown(brief)
        read_seconds = estimate_read_seconds(markdown_body)
        run_id_val = latest_run.id if latest_run is not None else None

        existing_for_run = (
            await self._session.scalar(
                select(IncidentReport).where(IncidentReport.run_id == run_id_val)
            )
            if run_id_val is not None
            else None
        )

        if existing_for_run is not None:
            existing_for_run.structured_brief = brief.model_dump(mode="json")
            existing_for_run.markdown_body = markdown_body
            existing_for_run.estimated_read_seconds = read_seconds
            existing_for_run.generated_at = datetime.now(timezone.utc)
            await self._session.flush()
            await self._session.refresh(existing_for_run)
            report_row = existing_for_run
        else:
            report_row = IncidentReport(
                incident_id=incident.id,
                run_id=run_id_val,
                brief_version="1.0",
                structured_brief=brief.model_dump(mode="json"),
                markdown_body=markdown_body,
                estimated_read_seconds=read_seconds,
            )
            self._session.add(report_row)
            await self._session.flush()
            await self._session.refresh(report_row)

        return IncidentReportResponse(
            id=report_row.id,
            incident_id=report_row.incident_id,
            run_id=report_row.run_id,
            brief_version=report_row.brief_version,
            structured_brief=brief,
            markdown_body=report_row.markdown_body,
            estimated_read_seconds=report_row.estimated_read_seconds,
            generated_at=report_row.generated_at,
            reused_cached=False,
        )

    def _build_root_cause_summary(
        self,
        *,
        incident: Incident,
        fingerprint: StackTraceFingerprint | None,
        blame: GitCommit | None,
        memory_matches: list[ReportMemoryMatch],
    ) -> str:
        if memory_matches:
            primary_rc = memory_matches[0].root_cause_summary
        elif fingerprint is not None:
            primary_rc = (
                f"{fingerprint.exception_type} at {fingerprint.module_path}:{fingerprint.line_number} "
                f"in {fingerprint.function_name}() (seen {fingerprint.occurrence_count}x)."
            )
        else:
            primary_rc = f"Alert '{incident.title}' on {incident.service_name} (stack trace not yet fingerprinted)."

        if blame is not None:
            return redact_sensitive_text(
                f"{primary_rc} Blame commit {blame.short_sha} ({blame.author_name}): {blame.commit_message}"
            )
        return redact_sensitive_text(primary_rc)

    def _build_investigation_summary(
        self,
        *,
        latest_run: AgentRun | None,
        steps: list[AgentStep],
        events: list[IncidentEvent],
        patch_verif: PatchVerification | None,
        health_check: ServiceHealthCheck | None,
    ) -> str:
        parts: list[str] = []
        if latest_run is not None:
            step_names = [s.step_type for s in steps[-5:]]
            parts.append(
                f"Run status={latest_run.status}, telemetry={latest_run.telemetry_status}, "
                f"steps={len(steps)} ({', '.join(step_names) if step_names else 'none'})."
            )
        else:
            parts.append(f"Recorded {len(events)} incident timeline event(s).")

        if patch_verif is not None:
            parts.append(
                f"Sandbox ({patch_verif.verifier_type}) proved pre_fix_fail={patch_verif.repro_failed_pre_fix} -> "
                f"post_fix={patch_verif.passed_tests}/{patch_verif.total_tests} passed."
            )
        if health_check is not None:
            parts.append(
                f"Post-check health={health_check.status} (error_rate={health_check.error_rate_pct}%)."
            )
        return redact_sensitive_text(" ".join(parts))

    def _render_markdown(self, brief: StructuredIncidentBrief) -> str:
        meta = brief.incident_metadata
        blame_line = (
            f"`{brief.blame_commit.short_sha}` by {brief.blame_commit.author_name}"
            if brief.blame_commit
            else "UNAVAILABLE"
        )
        stack_line = (
            f"`{brief.stack_trace_evidence.exception_type}` at "
            f"`{brief.stack_trace_evidence.module_path}:{brief.stack_trace_evidence.line_number}` "
            f"(count={brief.stack_trace_evidence.occurrence_count})"
            if brief.stack_trace_evidence
            else "UNAVAILABLE"
        )
        verif_line = (
            f"repro_fail={brief.test_results.repro_failed_pre_fix} -> "
            f"{brief.test_results.passed_tests}/{brief.test_results.total_tests} passed "
            f"({brief.test_results.verifier_type})"
            if brief.test_results
            else "UNAVAILABLE"
        )
        approval_line = (
            f"{brief.approval_decision.decision or brief.approval_decision.request_status} "
            f"by `{brief.approval_decision.operator_id or 'pending'}` "
            f"({brief.approval_decision.requested_action})"
            if brief.approval_decision
            else "NONE"
        )
        outcome_line = (
            f"{brief.remediation_outcome.action_type} -> {brief.remediation_outcome.status}"
            if brief.remediation_outcome
            else "NONE"
        )
        health_line = (
            f"**{brief.final_service_health.status}** ({brief.final_service_health.error_rate_pct}% 500s, head `{brief.final_service_health.head_commit_sha}`)"
            if brief.final_service_health
            else "UNAVAILABLE"
        )
        mem_line = (
            f"{len(brief.historical_memory_matches)} advisory match(es); top=`{brief.historical_memory_matches[0].fingerprint_sha256[:12]}`"
            if brief.historical_memory_matches
            else "No prior match"
        )

        lines = [
            f"## AegisOps SRE Incident Brief — {meta.external_alert_id}",
            "",
            f"**Summary:** {meta.title}",
            "",
            "| Field | Evidence |",
            "| :--- | :--- |",
            f"| **Service / Severity** | `{meta.service_name}` / **{meta.severity}** ({meta.status}) |",
            f"| **Correlation ID** | `{meta.correlation_id}` |",
            f"| **Blame Commit** | {blame_line} |",
            f"| **Stack Trace** | {stack_line} |",
            f"| **Sandbox Verification** | {verif_line} |",
            f"| **Human Approval** | {approval_line} |",
            f"| **Remediation Outcome** | {outcome_line} |",
            f"| **Final Service Health** | {health_line} |",
            f"| **Memory Matches** | {mem_line} |",
            "",
            "### Root Cause & Investigation",
            f"{brief.root_cause[:260]}",
            "",
            f"{brief.investigation_summary[:240]}",
        ]

        if brief.patch_diff_reference and brief.patch_diff_reference.patch_sha256:
            lines.extend(
                [
                    "",
                    f"### Patch Reference (`{brief.patch_diff_reference.patch_sha256[:12]}`)",
                    f"Files: {', '.join(brief.patch_diff_reference.changed_files) or 'none'}",
                ]
            )
            if brief.patch_diff_reference.unified_diff_excerpt:
                excerpt_lines = brief.patch_diff_reference.unified_diff_excerpt.splitlines()[:8]
                lines.append("```diff")
                lines.extend(excerpt_lines)
                lines.append("```")

        if brief.timeline:
            lines.extend(["", "### Key Timeline"])
            for entry in brief.timeline[:5]:
                lines.append(
                    f"- `{entry.occurred_at.strftime('%H:%M:%SZ')}` **{entry.event_type}** ({entry.actor_id})"
                )

        return redact_sensitive_text("\n".join(lines))
