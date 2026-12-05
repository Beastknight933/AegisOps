"""Bounded verification artifact persistence with path-traversal and size controls."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re

from aegisops.schemas.sandbox import ArtifactManifest

_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")
MAX_ARTIFACT_LOG_CHARS = 32_000


def _sanitize_segment(value: str, *, fallback: str = "unknown") -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", value.strip()).strip("._-")
    return (cleaned[:64] or fallback)


class SandboxArtifactManager:
    """Stores reproducible patch diffs, repro tests, logs, and manifests cleanly."""

    def __init__(self, runtime_dir: Path) -> None:
        self._root = (runtime_dir.resolve() / "artifacts")
        self._root.mkdir(parents=True, exist_ok=True)

    @property
    def root_dir(self) -> Path:
        return self._root

    def write_verification_bundle(
        self,
        *,
        incident_ref: str,
        service_name: str,
        patch_sha256: str,
        verifier_type: str,
        container_image_digest: str,
        normalized_diff: str,
        repro_test_code: str,
        baseline_stdout: str,
        pre_fix_repro_stdout: str,
        post_fix_stdout: str,
    ) -> tuple[Path, dict[str, str]]:
        inc_seg = _sanitize_segment(incident_ref, fallback="incident")
        sha_seg = _sanitize_segment(patch_sha256[:16], fallback="patch")
        bundle_dir = (self._root / inc_seg / sha_seg).resolve()
        if self._root not in bundle_dir.parents:
            raise ValueError("Resolved artifact path escaped sandbox artifact root")
        bundle_dir.mkdir(parents=True, exist_ok=True)

        written: dict[str, str] = {}
        payloads = {
            "patch.diff": normalized_diff,
            "repro_test.py": repro_test_code.rstrip() + "\n",
            "baseline_pytest.log": baseline_stdout[-MAX_ARTIFACT_LOG_CHARS:],
            "prefx_repro.log": pre_fix_repro_stdout[-MAX_ARTIFACT_LOG_CHARS:],
            "postfx_pytest.log": post_fix_stdout[-MAX_ARTIFACT_LOG_CHARS:],
        }
        for filename, content in payloads.items():
            dest = bundle_dir / filename
            if dest.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink artifact {dest}")
            dest.write_text(content, encoding="utf-8")
            written[filename] = str(dest)

        manifest = ArtifactManifest(
            incident_ref=incident_ref,
            service_name=service_name,
            patch_sha256=patch_sha256,
            verifier_type=verifier_type,
            container_image_digest=container_image_digest,
            verified_at=datetime.now(timezone.utc),
            files=written,
        )
        manifest_path = bundle_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest.model_dump(mode="json"), indent=2),
            encoding="utf-8",
        )
        written["manifest.json"] = str(manifest_path)
        return bundle_dir, written
