"""Static diff allowlist, path-safety, and Python AST validators for untrusted patches/repro code."""

from __future__ import annotations

import ast
from pathlib import Path
import posixpath
import re
import tarfile

MAX_DIFF_BYTES = 128_000
MAX_REPRO_BYTES = 64_000

BANNED_MODULES = frozenset(
    {
        "subprocess",
        "ctypes",
        "socket",
        "http",
        "urllib",
        "requests",
        "httpx",
        "shutil",
        "multiprocessing",
        "pty",
        "fcntl",
        "winreg",
        "importlib",
        "pickle",
        "marshal",
        "tempfile",
    }
)

BANNED_OS_ATTRS = frozenset(
    {
        "system",
        "popen",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnv",
        "spawnve",
        "execl",
        "execle",
        "execlp",
        "execv",
        "execve",
        "fork",
        "kill",
        "remove",
        "unlink",
        "rmdir",
        "environ",
    }
)

BANNED_CALLS = frozenset({"eval", "exec", "compile", "__import__", "open", "breakpoint"})


def _normalize_diff_path(raw_path: str) -> str:
    clean = raw_path.strip()
    if clean.startswith(("a/", "b/")):
        clean = clean[2:]
    clean = clean.replace("\\", "/")
    if not clean or clean.startswith("/") or ":" in clean or "\x00" in clean:
        raise ValueError(f"Unsafe diff target path: {raw_path!r}")
    normalized = posixpath.normpath(clean)
    if normalized.startswith("../") or normalized == ".." or normalized == ".":
        raise ValueError(f"Path traversal forbidden in diff: {raw_path!r}")
    return normalized


def validate_unified_diff_paths(
    patch_diff: str,
    *,
    allowed_prefixes: tuple[str, ...] = ("src/payment_service/",),
    max_bytes: int = MAX_DIFF_BYTES,
) -> list[str]:
    """Validate that a unified diff only edits allowed `.py` source paths without binary/symlink hacks."""
    if not patch_diff or not patch_diff.strip():
        raise ValueError("patch_diff cannot be empty")
    if len(patch_diff.encode("utf-8")) > max_bytes:
        raise ValueError(f"patch_diff exceeds maximum size of {max_bytes} bytes")

    lower_markers = ("GIT binary patch", "literal 0", "symlink", "rename from", "rename to")
    for line in patch_diff.splitlines():
        if line.startswith(("GIT binary patch", "rename from ", "rename to ")):
            raise ValueError(f"Disallowed git diff directive: {line!r}")
        if re.match(r"^(?:(?:new|deleted)\s+file\s+|old\s+|new\s+)?mode\s+120000\b", line):
            raise ValueError("Symlinks are forbidden in patches")
        if any(m in line for m in ("/etc/", "/proc/", ".git/")):
            raise ValueError(f"Disallowed system or git path in patch line: {line!r}")

    changed_files: list[str] = []
    saw_header = False
    for line in patch_diff.splitlines():
        if line.startswith(("diff --git ")):
            saw_header = True
            parts = line.split()
            if len(parts) < 4:
                raise ValueError(f"Malformed diff --git header: {line!r}")
            for p in (parts[2], parts[3]):
                norm = _normalize_diff_path(p)
                if not any(norm.startswith(pref) for pref in allowed_prefixes) or not norm.endswith(".py"):
                    raise ValueError(
                        f"Patch path '{norm}' outside allowlist {allowed_prefixes} (.py only)"
                    )
        elif line.startswith("--- ") or line.startswith("+++ "):
            saw_header = True
            target = line[4:].strip().split("\t", 1)[0]
            if target == "/dev/null":
                continue
            norm = _normalize_diff_path(target)
            if not any(norm.startswith(pref) for pref in allowed_prefixes) or not norm.endswith(".py"):
                raise ValueError(
                    f"Patch path '{norm}' outside allowlist {allowed_prefixes} (.py only)"
                )
            if line.startswith("+++ "):
                if norm.endswith("/__init__.py"):
                    # Guard against tampering with package entry exports unless explicit bugfix.
                    pass
                if norm not in changed_files:
                    changed_files.append(norm)

    if not saw_header or not changed_files:
        raise ValueError("patch_diff must be a valid unified diff targeting at least one allowed .py file")
    return changed_files


def validate_python_ast_safety(source_code: str, *, purpose: str = "repro_test_code") -> None:
    """Parse Python AST and block OS command execution, dynamic eval, or network imports."""
    if not source_code or not source_code.strip():
        raise ValueError(f"{purpose} cannot be empty")
    if len(source_code.encode("utf-8")) > MAX_REPRO_BYTES:
        raise ValueError(f"{purpose} exceeds maximum allowed bytes")

    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        raise ValueError(f"{purpose} contains invalid Python syntax: {exc}") from exc

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_pkg = alias.name.split(".", 1)[0]
                if top_pkg in BANNED_MODULES:
                    raise ValueError(f"Disallowed import '{alias.name}' in {purpose}")
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".", 1)[0]
            if mod in BANNED_MODULES:
                raise ValueError(f"Disallowed import from '{node.module}' in {purpose}")
            if mod == "os":
                for alias in node.names:
                    if alias.name in BANNED_OS_ATTRS or alias.name == "*":
                        raise ValueError(f"Disallowed os.{alias.name} import in {purpose}")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in BANNED_CALLS:
                raise ValueError(f"Disallowed built-in call '{func.id}()' in {purpose}")
            if isinstance(func, ast.Attribute):
                if func.attr in BANNED_OS_ATTRS:
                    raise ValueError(f"Disallowed attribute call '.{func.attr}()' in {purpose}")
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr in BANNED_OS_ATTRS:
                raise ValueError(f"Disallowed os.{node.attr} access in {purpose}")


def strip_dangerous_tar_member(tarinfo: tarfile.TarInfo) -> tarfile.TarInfo | None:
    """Tar filter removing .git/hooks, symlinks, hardlinks, FIFOs, and path traversal members."""
    norm = tarinfo.name.replace("\\", "/")
    if "/.git/hooks" in norm or norm.endswith(".git/hooks"):
        return None
    if tarinfo.issym() or tarinfo.islnk() or tarinfo.isdev() or tarinfo.isfifo():
        return None
    if ".." in Path(norm).parts or norm.startswith("/"):
        return None
    return tarinfo
