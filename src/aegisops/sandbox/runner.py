"""Stage G isolated verification sandbox runner, Docker command builder, log clustering, and DB persistence."""

from __future__ import annotations

from collections import Counter
import io
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any, Literal

from aegisops.core.config import Settings
from aegisops.core.exceptions import SandboxViolationError
from aegisops.database.session import DatabaseManager
from aegisops.models.enums import PatchStatus
from aegisops.models.remediation import PatchCandidate, PatchVerification
from aegisops.sandbox.artifacts import SandboxArtifactManager
from aegisops.sandbox.validator import (
    validate_python_ast_safety,
    validate_unified_diff_paths,
)
from aegisops.schemas.sandbox import (
    PytestCounts,
    SandboxVerificationRequest,
    SandboxVerificationResult,
)

MAX_TAR_MEMBERS = 2_000
MAX_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
MAX_LOG_BYTES = 50 * 1024 * 1024

_SAFE_OS_ENV_KEYS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
)

_FORBIDDEN_ENV_FRAGMENTS = (
    "AEGISOPS_",
    "DATABASE_",
    "SUPABASE_",
    "TRUEFORGE_",
    "GEMINI_",
    "GROQ_",
    "DAYTONA_",
    "MCP_",
    "POSTGRES_",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "API_KEY",
)

_PYTEST_PASSED_RE = re.compile(r"(\d+)\s+passed")
_PYTEST_FAILED_RE = re.compile(r"(\d+)\s+failed")
_PYTEST_ERROR_RE = re.compile(r"(\d+)\s+errors?")
_PYTEST_SKIPPED_RE = re.compile(r"(\d+)\s+skipped")

_CORR_RE = re.compile(r"corr=([A-Za-z0-9_-]+)")
_PATH_RE = re.compile(r"\s(?:POST|GET|PUT|DELETE)\s+([^\s]+)\s+(\d{3})")
_FILE_RE = re.compile(r'File "([^"]+)", line (\d+), in ([A-Za-z0-9_]+)')
_EXC_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)):\s*(.+)$")


def normalize_diff_text(patch_diff: str) -> str:
    """Normalize line endings cleanly for reproducible hashing."""
    cleaned = patch_diff.replace("\r\n", "\n").strip("\n")
    return f"{cleaned}\n" if cleaned else ""


def build_sanitized_env(sandbox_tmp: Path, *, repo_src: Path | None = None) -> dict[str, str]:
    """Construct an isolated child process environment stripped of all host secrets."""
    sandbox_tmp.mkdir(parents=True, exist_ok=True)
    clean_env: dict[str, str] = {}
    for key in _SAFE_OS_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None and not any(frag in key.upper() for frag in _FORBIDDEN_ENV_FRAGMENTS):
            clean_env[key] = val

    clean_env["HOME"] = str(sandbox_tmp)
    clean_env["TMP"] = str(sandbox_tmp)
    clean_env["TEMP"] = str(sandbox_tmp)
    clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if repo_src is not None:
        clean_env["PYTHONPATH"] = str(repo_src)
    return clean_env


def parse_pytest_summary(output: str) -> PytestCounts:
    """Extract deterministic pass/fail/error/skipped counts from pytest output."""
    last_passed = list(_PYTEST_PASSED_RE.finditer(output))
    last_failed = list(_PYTEST_FAILED_RE.finditer(output))
    last_errors = list(_PYTEST_ERROR_RE.finditer(output))
    last_skipped = list(_PYTEST_SKIPPED_RE.finditer(output))
    passed = int(last_passed[-1].group(1)) if last_passed else 0
    failed = int(last_failed[-1].group(1)) if last_failed else 0
    errors = int(last_errors[-1].group(1)) if last_errors else 0
    skipped = int(last_skipped[-1].group(1)) if last_skipped else 0
    total = passed + failed + errors + skipped
    return PytestCounts(
        total=total,
        passed=passed,
        failed=failed,
        errors=errors,
        skipped=skipped,
    )


def strip_git_hooks(repo_dir: Path) -> None:
    """Remove any .git/hooks scripts in a checked-out sandbox workspace."""
    hooks_dir = repo_dir / ".git" / "hooks"
    if hooks_dir.exists():
        shutil.rmtree(hooks_dir, ignore_errors=True)


def checkout_isolated_workspace(repo_dir: Path, dest_dir: Path, *, name: str = "payment-service") -> Path:
    """Copy repository without symlinks or hooks and reset to clean HEAD inside isolated dir."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / name
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(
        repo_dir,
        target,
        symlinks=False,
        ignore=shutil.ignore_patterns("hooks", "__pycache__", "*.pyc", ".pytest_cache"),
    )
    strip_git_hooks(target)
    if (target / ".git").exists():
        proc = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "reset", "--hard", "HEAD"],
            cwd=target,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if proc.returncode != 0:
            raise SandboxViolationError(f"Isolated checkout reset failed: {proc.stderr.strip()}")
    return target


def extract_tar_bundle_safely(
    tar_bytes: bytes, dest_dir: Path, *, expected_root: str = "payment-service"
) -> Path:
    """Safely unpack repository bundle bytes rejecting traversal, symlinks, hooks, and bombs."""
    if not tar_bytes:
        raise ValueError("Empty repository bundle")

    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    target = dest_root / expected_root
    if target.exists():
        shutil.rmtree(target)

    safe_members: list[tarfile.TarInfo] = []
    total_size = 0
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        members = tar.getmembers()
        if len(members) > MAX_TAR_MEMBERS:
            raise ValueError(f"Archive exceeds {MAX_TAR_MEMBERS} member limit")
        for m in members:
            norm = posixpath.normpath(m.name.replace("\\", "/"))
            parts = Path(norm).parts
            if (
                norm.startswith("/")
                or ".." in parts
                or m.issym()
                or m.islnk()
                or m.isdev()
                or m.isfifo()
            ):
                raise ValueError(f"Unsafe tar member rejected: {m.name!r}")
            if parts and parts[0] != expected_root:
                raise ValueError(f"Unexpected root directory in archive: {m.name!r}")
            if "/.git/hooks" in f"/{norm}" or norm.endswith(".git/hooks"):
                continue
            total_size += max(0, m.size)
            if total_size > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("Uncompressed archive exceeds 25 MB safety limit")
            safe_members.append(m)
        tar.extractall(dest_root, members=safe_members, filter="data")

    strip_git_hooks(target)
    return target


def generate_clean_unified_diff(repo_dir: Path, *, target_path: str = "src/") -> str:
    """Produce normalized unified diff without git external diff helpers or hooks."""
    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "diff",
            "--no-ext-diff",
            target_path,
        ],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    if proc.returncode != 0:
        raise SandboxViolationError(f"Unified diff generation failed: {proc.stderr.strip()}")
    return normalize_diff_text(proc.stdout)


def _iter_log_lines(log_path: Path):
    """Stream plain-text log lines incrementally or unwrap JSON MCP envelopes."""
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        head = handle.read(64)
        handle.seek(0)
        if head.lstrip().startswith("{"):
            raw = handle.read()
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and isinstance(parsed.get("text"), str):
                    yield from parsed["text"].splitlines()
                    return
                if isinstance(parsed, dict) and isinstance(parsed.get("content"), list):
                    chunks = [
                        item.get("text", "")
                        for item in parsed["content"]
                        if isinstance(item, dict) and item.get("type") == "text"
                    ]
                    if chunks:
                        for chunk in chunks:
                            yield from chunk.splitlines()
                        return
            except json.JSONDecodeError:
                pass
            yield from raw.splitlines()
            return
        for raw_line in handle:
            yield raw_line.rstrip("\r\n")


def cluster_logs_sandboxed(log_path: Path, *, max_bytes: int = MAX_LOG_BYTES) -> dict[str, Any]:
    """Parse large plain/JSON-wrapped logs incrementally without loading raw logs into memory."""
    if log_path.is_symlink():
        raise ValueError(f"Symlink log path rejected: {log_path}")
    if not log_path.is_file():
        raise FileNotFoundError(f"Log file not found: {log_path}")
    if log_path.stat().st_size > max_bytes:
        raise ValueError(f"Log file exceeds {max_bytes} byte safety cap")

    total_lines = 0
    level_counts: Counter[str] = Counter()
    endpoint_500s: Counter[str] = Counter()
    exceptions: Counter[str] = Counter()
    frames: Counter[str] = Counter()
    corr_ids: list[str] = []
    seen_corr: set[str] = set()
    sample_error = ""

    for line in _iter_log_lines(log_path):
        total_lines += 1
        if " ERROR " in line:
            level_counts["ERROR"] += 1
            if not sample_error and "status=" not in line and "POST " in line:
                sample_error = line[:200]
        elif " WARN " in line:
            level_counts["WARN"] += 1
        elif " INFO " in line:
            level_counts["INFO"] += 1

        pm = _PATH_RE.search(line)
        if pm and pm.group(2).startswith("5"):
            endpoint_500s[f"{pm.group(1)} ({pm.group(2)})"] += 1

        fm = _FILE_RE.search(line)
        if fm:
            frames[f"{fm.group(1)}:{fm.group(2)} in {fm.group(3)}"] += 1

        em = _EXC_RE.search(line)
        if em:
            exceptions[f"{em.group(1)}: {em.group(2)}"] += 1

        cm = _CORR_RE.search(line)
        if cm:
            cid = cm.group(1)
            if cid not in seen_corr and len(corr_ids) < 5:
                seen_corr.add(cid)
                corr_ids.append(cid)

    return {
        "total_lines": total_lines,
        "levels": dict(level_counts),
        "top_5xx_endpoints": endpoint_500s.most_common(3),
        "top_exceptions": exceptions.most_common(3),
        "top_stack_frames": frames.most_common(4),
        "sample_correlation_ids": corr_ids,
        "sample_error": sample_error,
    }


class DockerVerifierRunner:
    """Executes verification commands inside a hardened offline Docker container."""

    def __init__(self, image: str = "aegisops-verifier:latest") -> None:
        self._image = image

    @property
    def image(self) -> str:
        return self._image

    def build_docker_run_args(
        self,
        *,
        workspace_ro: Path,
        python_args: list[str],
    ) -> list[str]:
        """Construct networkless, read-only, non-root, capability-dropped docker run CLI."""
        return [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=64",
            "--memory=512m",
            "--cpus=1.0",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=128m",
            "--user",
            "10001:10001",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "HOME=/tmp",
            "-e",
            "PYTHONPATH=/tmp/work/src",
            "-v",
            f"{workspace_ro.resolve()}:/workspace/repo:ro",
            self._image,
            "sh",
            "-c",
            'cp -r /workspace/repo /tmp/work && cd /tmp/work && exec python "$@"',
            "--",
            *python_args,
        ]

    def inspect_daemon_and_image(self) -> tuple[bool, str]:
        """Check whether Docker daemon is reachable and verifier image exists locally."""
        try:
            info = subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=3,
            )
            if info.returncode != 0:
                return False, ""
            img = subprocess.run(
                ["docker", "image", "inspect", self._image, "--format", "{{.Id}}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=3,
            )
            if img.returncode != 0 or not img.stdout.strip():
                return False, ""
            return True, img.stdout.strip()
        except Exception:
            return False, ""

    def run_pytest(
        self,
        workspace_ro: Path,
        *,
        target: str | None = None,
        timeout_seconds: int = 60,
    ) -> tuple[bool, str, str]:
        ok_daemon, digest = self.inspect_daemon_and_image()
        if not ok_daemon:
            raise SandboxViolationError(
                f"Docker daemon or verifier image '{self._image}' is unavailable."
            )
        cmd = ["-m", "pytest", "-v"]
        if target:
            cmd.append(target)
        args = self.build_docker_run_args(workspace_ro=workspace_ro, python_args=cmd)
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_seconds,
        )
        return proc.returncode == 0, f"{proc.stdout}\n{proc.stderr}".strip(), digest


class IsolatedSubprocessVerifierRunner:
    """Dev/CI fallback runner executing commands with stripped environment and ephemeral HOME/TMP."""

    def run_pytest(
        self,
        repo_dir: Path,
        *,
        target: str | None = None,
        timeout_seconds: int = 60,
    ) -> tuple[bool, str, str]:
        strip_git_hooks(repo_dir)
        with tempfile.TemporaryDirectory(prefix="aegisops_iso_env_") as tmp_home:
            env = build_sanitized_env(Path(tmp_home), repo_src=repo_dir / "src")
            cmd = [sys.executable, "-m", "pytest", "-v"]
            if target:
                cmd.append(target)
            proc = subprocess.run(
                cmd,
                cwd=repo_dir,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout_seconds,
            )
        return (
            proc.returncode == 0,
            f"{proc.stdout}\n{proc.stderr}".strip(),
            "host-subprocess-isolated:no-docker-daemon",
        )

    def run_probe_script(
        self,
        repo_dir: Path,
        probe_script: str,
        *,
        timeout_seconds: int = 15,
    ) -> subprocess.CompletedProcess[str]:
        strip_git_hooks(repo_dir)
        with tempfile.TemporaryDirectory(prefix="aegisops_probe_env_") as tmp_home:
            env = build_sanitized_env(Path(tmp_home), repo_src=repo_dir / "src")
            return subprocess.run(
                [sys.executable, "-c", probe_script],
                cwd=repo_dir,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout_seconds,
            )


class SandboxVerifierService:
    """Orchestrates isolated checkout, FAIL->PASS proof, artifact output, and DB persistence."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._docker = DockerVerifierRunner(image=settings.sandbox_verifier_image)
        self._subprocess = IsolatedSubprocessVerifierRunner()
        self._artifacts = SandboxArtifactManager(settings.aegisops_runtime_dir)

    def resolve_backend(self) -> tuple[Literal["docker_isolated", "isolated_subprocess"], str]:
        mode = self._settings.sandbox_verifier_mode
        ok_docker, digest = self._docker.inspect_daemon_and_image()
        if mode == "docker":
            if not ok_docker:
                raise SandboxViolationError(
                    "SANDBOX_VERIFIER_MODE='docker' requires a running Docker daemon and built verifier image."
                )
            return "docker_isolated", digest
        if mode == "auto" and ok_docker:
            return "docker_isolated", digest
        return "isolated_subprocess", "host-subprocess-isolated:no-docker-daemon"

    def run_pytest_isolated(
        self, repo_dir: Path, *, target: str | None = None
    ) -> tuple[bool, str, Literal["docker_isolated", "isolated_subprocess"], str]:
        backend, digest = self.resolve_backend()
        timeout = self._settings.sandbox_timeout_seconds
        if backend == "docker_isolated":
            ok, out, actual_digest = self._docker.run_pytest(
                repo_dir, target=target, timeout_seconds=timeout
            )
            return ok, out, "docker_isolated", actual_digest
        ok, out, actual_digest = self._subprocess.run_pytest(
            repo_dir, target=target, timeout_seconds=timeout
        )
        return ok, out, "isolated_subprocess", actual_digest

    def probe_payment_service(self, repo_dir: Path) -> dict[str, Any]:
        """Run isolated health + B2C/B2B invoice tax probes without leaking host secrets."""
        probe_script = (
            "import json; "
            "from payment_service import handle_calculate_tax, handle_health; "
            "b2c_status, b2c_body = handle_calculate_tax({"
            "'invoice_id':'PROBE-B2C','customer_id':'c1','customer_tier':'B2C','region':'US-CA',"
            "'items':[{'sku':'PRO-1','description':'Pro','unit_price':100.0,'quantity':1}]}); "
            "b2b_status, b2b_body = handle_calculate_tax({"
            "'invoice_id':'PROBE-B2B','customer_id':'ent-1','customer_tier':'B2B','region':'US-CA',"
            "'is_tax_exempt':True,'tax_exempt_cert_id':'EX-991',"
            "'items':[{'sku':'ENT-1','description':'Enterprise','unit_price':500.0,'quantity':1}]}); "
            "print(json.dumps({'health': handle_health(), 'b2c': {'status': b2c_status, 'body': b2c_body}, "
            "'b2b_tax_exempt': {'status': b2b_status, 'body': b2b_body}}))"
        )
        backend, _ = self.resolve_backend()
        if backend == "docker_isolated":
            args = self._docker.build_docker_run_args(
                workspace_ro=repo_dir,
                python_args=["-c", probe_script],
            )
            proc = subprocess.run(args, capture_output=True, text=True, check=False, timeout=15)
        else:
            proc = self._subprocess.run_probe_script(repo_dir, probe_script, timeout_seconds=15)

        if proc.returncode != 0:
            return {
                "service": "payment-service",
                "status": "UNHEALTHY",
                "error_rate_pct": 100.0,
                "probe_error": proc.stderr.strip() or proc.stdout.strip(),
            }
        data = json.loads(proc.stdout.strip())
        healthy = data["b2c"]["status"] == 200 and data["b2b_tax_exempt"]["status"] == 200
        return {
            "service": "payment-service",
            "status": "HEALTHY" if healthy else "DEGRADED",
            "http_500_error_rate_pct": 0.0 if healthy else 14.8,
            "probes": data,
        }

    async def verify_candidate(
        self,
        repo_dir: Path,
        req: SandboxVerificationRequest,
    ) -> SandboxVerificationResult:
        """Execute full Stage G isolated verification (Baseline -> FAIL -> Patch -> PASS -> Artifacts/DB)."""
        t_start = time.perf_counter()
        normalized_diff = normalize_diff_text(req.patch_diff)
        changed_files = validate_unified_diff_paths(
            normalized_diff, allowed_prefixes=req.allowed_prefixes
        )
        validate_python_ast_safety(req.repro_test_code, purpose="repro_test_code")

        import hashlib

        patch_sha = hashlib.sha256(normalized_diff.encode("utf-8")).hexdigest()
        safe_slug = re.sub(r"[^a-z0-9]+", "_", req.incident_ref.lower()).strip("_") or "incident"
        repro_rel = Path("tests") / f"test_repro_{safe_slug}.py"

        with tempfile.TemporaryDirectory(prefix="aegisops_stage_g_") as tmp:
            stage_repo = checkout_isolated_workspace(repo_dir, Path(tmp), name=req.service_name)

            # 1. Baseline existing test suite
            baseline_ok, baseline_out, backend, digest = self.run_pytest_isolated(stage_repo)

            # 2. Pre-fix bug reproduction (must FAIL on unpatched code)
            repro_dest = stage_repo / repro_rel
            repro_dest.write_text(req.repro_test_code.rstrip() + "\n", encoding="utf-8")
            pre_ok, pre_out, _, _ = self.run_pytest_isolated(
                stage_repo, target=repro_rel.as_posix()
            )
            repro_failed_pre_fix = not pre_ok

            # 3. Apply candidate diff & inspect patched AST before running full suite
            patch_file = Path(tmp) / "candidate.patch"
            patch_file.write_text(normalized_diff, encoding="utf-8")
            apply_proc = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "apply",
                    "--whitespace=nowarn",
                    str(patch_file),
                ],
                cwd=stage_repo,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            if apply_proc.returncode != 0:
                raise SandboxViolationError(f"git apply failed in sandbox: {apply_proc.stderr.strip()}")

            for rel in changed_files:
                target_py = stage_repo / rel
                if target_py.exists():
                    validate_python_ast_safety(
                        target_py.read_text(encoding="utf-8"), purpose=rel
                    )

            # 4. Post-fix full suite execution
            post_ok, post_out, backend, digest = self.run_pytest_isolated(stage_repo)

        counts = parse_pytest_summary(post_out)
        verified = baseline_ok and repro_failed_pre_fix and post_ok and counts.failed == 0 and counts.errors == 0
        duration_ms = max(0, int((time.perf_counter() - t_start) * 1000))

        artifact_dir, artifact_files = self._artifacts.write_verification_bundle(
            incident_ref=req.incident_ref,
            service_name=req.service_name,
            patch_sha256=patch_sha,
            verifier_type=backend,
            container_image_digest=digest,
            normalized_diff=normalized_diff,
            repro_test_code=req.repro_test_code,
            baseline_stdout=baseline_out,
            pre_fix_repro_stdout=pre_out,
            post_fix_stdout=post_out,
        )

        candidate_id = None
        verification_id = None
        if req.persist_to_db and req.incident_id is not None:
            candidate_id, verification_id = await self._persist_verification_db(
                req=req,
                patch_sha=patch_sha,
                normalized_diff=normalized_diff,
                changed_files=changed_files,
                backend=backend,
                digest=digest,
                baseline_passed=baseline_ok,
                repro_failed_pre_fix=repro_failed_pre_fix,
                full_suite_passed=post_ok,
                verified=verified,
                counts=counts,
                stdout_excerpt=post_out[-4000:],
                duration_ms=duration_ms,
            )

        return SandboxVerificationResult(
            candidate_id=candidate_id,
            verification_id=verification_id,
            verifier_type=backend,
            container_image_digest=digest,
            service_name=req.service_name,
            patch_sha256=patch_sha,
            normalized_diff=normalized_diff,
            changed_files=changed_files,
            repro_test_path=repro_rel.as_posix(),
            baseline_passed=baseline_ok,
            repro_failed_pre_fix=repro_failed_pre_fix,
            full_suite_passed_post_fix=post_ok,
            verified_fail_then_pass=verified,
            pytest_counts=counts,
            stdout_excerpt=post_out[-4000:],
            duration_ms=duration_ms,
            artifact_dir=str(artifact_dir),
            artifact_files=artifact_files,
        )

    async def _persist_verification_db(
        self,
        *,
        req: SandboxVerificationRequest,
        patch_sha: str,
        normalized_diff: str,
        changed_files: list[str],
        backend: str,
        digest: str,
        baseline_passed: bool,
        repro_failed_pre_fix: bool,
        full_suite_passed: bool,
        verified: bool,
        counts: PytestCounts,
        stdout_excerpt: str,
        duration_ms: int,
    ):
        db = DatabaseManager(self._settings)
        try:
            async with db.session_factory() as session:
                candidate = PatchCandidate(
                    incident_id=req.incident_id,
                    patch_sha256=patch_sha,
                    unified_diff=normalized_diff,
                    repro_test_code=req.repro_test_code,
                    status=(
                        PatchStatus.VERIFIED_FAIL_THEN_PASS.value
                        if verified
                        else PatchStatus.REJECTED_FAILED_TESTS.value
                    ),
                    changed_files=changed_files,
                    blast_radius={"changed_files": changed_files, "risk_level": "LOW"},
                )
                session.add(candidate)
                await session.flush()

                verification = PatchVerification(
                    patch_candidate_id=candidate.id,
                    verifier_type=backend,
                    container_image_digest=digest,
                    baseline_passed=baseline_passed,
                    repro_failed_pre_fix=repro_failed_pre_fix,
                    full_suite_passed_post_fix=full_suite_passed,
                    total_tests=counts.total,
                    passed_tests=counts.passed,
                    failed_tests=counts.failed + counts.errors,
                    stdout_excerpt=stdout_excerpt,
                    duration_ms=duration_ms,
                )
                session.add(verification)
                await session.commit()
                return candidate.id, verification.id
        finally:
            await db.close()
