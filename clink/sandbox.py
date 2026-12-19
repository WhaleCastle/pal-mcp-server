"""Folder sandbox for clink CLI runs (macOS ``sandbox-exec``).

A CLI client whose configuration has a ``sandbox`` block runs inside a macOS
Seatbelt profile that denies reading file contents (and writing) under every
``deny_read`` root, except:

* the folder under review (the clink call's ``working_directory``), which the
  CLI may read and write, and
* each file the call names in ``absolute_file_paths``, which it may read.

The rule is enforced by the kernel, so it holds for every tool the CLI has
(file reads, shell commands, sub-processes), also when the CLI itself skips
its own permission prompts. Paths outside the deny roots are unaffected, so the
CLI still reads its own configuration and credentials in its home folder.

When a call names no ``working_directory``, the CLI runs in a fresh empty
temporary folder and can read only the files the call names.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

SANDBOX_EXEC = "/usr/bin/sandbox-exec"

# Operations denied under a deny root. Metadata (stat) stays allowed so that
# path resolution of the folder under review keeps working; directory listings
# and file contents are file-read-data, so they are denied.
_DENIED_OPERATIONS = "file-read-data file-read-xattr file-write*"


class SandboxError(ValueError):
    """Raised when a sandboxed call is asked for a folder it may not use."""


def expand_root(raw: str) -> Path:
    """Expand ``~`` and environment variables, and resolve symlinks."""

    return Path(os.path.realpath(os.path.expandvars(os.path.expanduser(raw))))


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def validate_working_directory(raw: str, deny_roots: Sequence[Path]) -> Path:
    """Return the resolved folder under review, or raise ``SandboxError``.

    The folder must be an absolute path to an existing directory, and must not
    be a deny root itself or contain one (passing ``~/DevProjects`` would
    otherwise reopen every project).
    """

    if not raw or not os.path.isabs(raw):
        raise SandboxError("working_directory must be an absolute path")
    path = Path(os.path.realpath(raw))
    if not path.is_dir():
        raise SandboxError(f"working_directory is not an existing folder: {raw}")
    home = Path(os.path.realpath(Path.home()))
    if path == Path("/") or path == home or _is_within(home, path):
        raise SandboxError("working_directory may not be the home folder or one of its parents")
    for root in deny_roots:
        if _is_within(root, path):
            raise SandboxError(
                f"working_directory {raw} contains the protected folder {root}; "
                "pass the folder under review itself (for example a clean clone)"
            )
    return path


def _quote(path: Path | str) -> str:
    text = str(path)
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_profile(
    deny_roots: Iterable[Path],
    *,
    allow_dirs: Iterable[Path] = (),
    allow_files: Iterable[Path] = (),
) -> str:
    """Build a Seatbelt profile. Later rules win, so allows follow the denies."""

    deny_roots = [Path(p) for p in deny_roots]
    lines = ["(version 1)", "(allow default)"]
    if deny_roots:
        filters = " ".join(f"(subpath {_quote(root)})" for root in deny_roots)
        lines.append(f"(deny {_DENIED_OPERATIONS} {filters})")
    dirs = [Path(p) for p in allow_dirs]
    if dirs:
        filters = " ".join(f"(subpath {_quote(d)})" for d in dirs)
        lines.append(f"(allow {_DENIED_OPERATIONS} {filters})")
    files = [Path(p) for p in allow_files]
    if files:
        filters = " ".join(f"(literal {_quote(f)})" for f in files)
        lines.append(f"(allow file-read-data file-read-xattr {filters})")
    return "\n".join(lines) + "\n"


def resolve_allowed_files(files: Sequence[str]) -> list[Path]:
    """Resolve the call's file paths; both the given and the real path are allowed."""

    allowed: list[Path] = []
    for raw in files:
        if not raw:
            continue
        given = Path(os.path.abspath(os.path.expanduser(raw)))
        real = Path(os.path.realpath(given))
        for candidate in (given, real):
            if candidate not in allowed:
                allowed.append(candidate)
    return allowed


def sandbox_available() -> bool:
    return sys.platform == "darwin" and os.path.exists(SANDBOX_EXEC)


def wrap_command(command: Sequence[str], profile: str) -> list[str]:
    """Prefix ``command`` with ``sandbox-exec -p <profile>``."""

    if not sandbox_available():
        raise SandboxError(
            "this CLI client is configured with a sandbox, which needs macOS sandbox-exec; "
            "refusing to run it without one"
        )
    return [SANDBOX_EXEC, "-p", profile, *command]
