"""Tests for the clink folder sandbox (macOS sandbox-exec)."""

import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from clink.agents.agy import AgyAgent
from clink.agents.base import CLIAgentError
from clink.agents.codex import CodexAgent
from clink.models import ResolvedCLIClient, ResolvedCLIRole
from clink.registry import ClinkRegistry, RegistryLoadError
from clink.sandbox import (
    SANDBOX_EXEC,
    SandboxError,
    build_profile,
    resolve_allowed_files,
    validate_working_directory,
    wrap_command,
)

DARWIN_ONLY = pytest.mark.skipif(
    sys.platform != "darwin" or not os.path.exists(SANDBOX_EXEC), reason="needs macOS sandbox-exec"
)


@pytest.fixture()
def tree(tmp_path):
    """A protected root holding a project under review and a canary project."""

    root = Path(os.path.realpath(tmp_path)) / "Projects"
    review = root / "under-review"
    other = root / "other-repo"
    review.mkdir(parents=True)
    other.mkdir()
    (review / "code.py").write_text("print('under review')\n")
    (other / "CANARY.txt").write_text("CANARY-SECRET\n")
    (other / "named.txt").write_text("NAMED-FILE\n")
    return root, review, other


# --- profile and validation -------------------------------------------------------


def test_profile_puts_allows_after_denies(tree):
    root, review, other = tree
    profile = build_profile([root], allow_dirs=[review], allow_files=[other / "named.txt"])
    lines = profile.splitlines()
    assert lines[0] == "(version 1)"
    deny = next(i for i, line in enumerate(lines) if line.startswith("(deny"))
    allow_dir = next(i for i, line in enumerate(lines) if "(subpath" in line and line.startswith("(allow file-read"))
    allow_file = next(i for i, line in enumerate(lines) if "(literal" in line)
    assert deny < allow_dir < allow_file
    assert "file-write*" in lines[deny]
    assert "file-write*" not in lines[allow_file]  # named files are read-only


def test_profile_quotes_paths():
    profile = build_profile([Path('/tmp/a "b"\\c')])
    assert '(subpath "/tmp/a \\"b\\"\\\\c")' in profile


def test_working_directory_rules(tree):
    root, review, _ = tree
    assert validate_working_directory(str(review), [root]) == review
    with pytest.raises(SandboxError):
        validate_working_directory("relative/path", [root])
    with pytest.raises(SandboxError):
        validate_working_directory(str(review / "missing"), [root])
    with pytest.raises(SandboxError, match="contains the protected folder"):
        validate_working_directory(str(root), [root])
    with pytest.raises(SandboxError, match="contains the protected folder"):
        validate_working_directory(str(root.parent), [root])
    with pytest.raises(SandboxError, match="home folder"):
        validate_working_directory(str(Path.home()), [root])
    with pytest.raises(SandboxError, match="home folder"):
        validate_working_directory("/", [root])


def test_allowed_files_include_real_path(tree, tmp_path):
    _, _, other = tree
    link = Path(os.path.realpath(tmp_path)) / "link.txt"
    link.symlink_to(other / "named.txt")
    allowed = resolve_allowed_files([str(link), ""])
    assert link in allowed and (other / "named.txt") in allowed


def test_wrap_command_refuses_without_sandbox_exec(monkeypatch):
    monkeypatch.setattr("clink.sandbox.sandbox_available", lambda: False)
    with pytest.raises(SandboxError, match="refusing"):
        wrap_command(["/bin/cat"], "(version 1)")


# --- registry -----------------------------------------------------------------------


def _write_config(tmp_path, data):
    path = tmp_path / "conf"
    path.mkdir(exist_ok=True)
    (path / f"{data['name']}.json").write_text(json.dumps(data))
    return path


def test_registry_resolves_sandbox(monkeypatch, tmp_path):
    conf = _write_config(
        tmp_path,
        {"name": "agy", "command": "agy", "sandbox": {"deny_read": ["~/Somewhere", "$HOME/Else", " "]}},
    )
    monkeypatch.setenv("CLI_CLIENTS_CONFIG_PATH", str(conf))
    monkeypatch.setattr("clink.registry.CONFIG_DIR", tmp_path / "none")
    monkeypatch.setattr("clink.registry.USER_CONFIG_DIR", tmp_path / "none")
    client = ClinkRegistry().get_client("agy")
    home = Path(os.path.realpath(Path.home()))
    assert client.sandbox_deny_roots == [home / "Somewhere", home / "Else"]


def test_registry_rejects_empty_sandbox(monkeypatch, tmp_path):
    conf = _write_config(tmp_path, {"name": "agy", "command": "agy", "sandbox": {"deny_read": []}})
    monkeypatch.setenv("CLI_CLIENTS_CONFIG_PATH", str(conf))
    monkeypatch.setattr("clink.registry.CONFIG_DIR", tmp_path / "none")
    monkeypatch.setattr("clink.registry.USER_CONFIG_DIR", tmp_path / "none")
    with pytest.raises(RegistryLoadError, match="no deny_read"):
        ClinkRegistry()


def test_shipped_reviewer_configs_are_sandboxed():
    conf = Path(__file__).resolve().parent.parent / "conf" / "cli_clients"
    for name in ("agy", "codex"):
        data = json.loads((conf / f"{name}.json").read_text())
        deny = data["sandbox"]["deny_read"]
        assert "~/DevProjects" in deny and "~/2nd-brain" in deny
        assert not any("--add-dir" == arg for arg in data["additional_args"])


# --- real sandbox (macOS) ---------------------------------------------------------


def _sandboxed_cat(root, cwd, allow_files, target):
    profile = build_profile([root], allow_dirs=[cwd], allow_files=allow_files)
    return subprocess.run(
        wrap_command(["/bin/cat", str(target)], profile), cwd=cwd, capture_output=True, text=True, check=False
    )


@DARWIN_ONLY
def test_kernel_blocks_other_repository(tree):
    root, review, other = tree
    assert _sandboxed_cat(root, review, [], review / "code.py").stdout == "print('under review')\n"
    blocked = _sandboxed_cat(root, review, [], other / "CANARY.txt")
    assert blocked.returncode != 0 and "CANARY" not in blocked.stdout
    listing = subprocess.run(
        wrap_command(["/bin/ls", str(other)], build_profile([root], allow_dirs=[review])),
        cwd=review,
        capture_output=True,
        text=True,
        check=False,
    )
    assert listing.returncode != 0 and "CANARY" not in listing.stdout


@DARWIN_ONLY
def test_kernel_allows_named_file_only(tree):
    root, review, other = tree
    allowed = _sandboxed_cat(root, review, [other / "named.txt"], other / "named.txt")
    assert allowed.stdout == "NAMED-FILE\n"
    assert "CANARY" not in _sandboxed_cat(root, review, [other / "named.txt"], other / "CANARY.txt").stdout


@DARWIN_ONLY
def test_kernel_blocks_writes_outside(tree):
    root, review, other = tree
    profile = build_profile([root], allow_dirs=[review])
    target = other / "written.txt"
    subprocess.run(
        wrap_command(["/usr/bin/touch", str(target)], profile), cwd=review, capture_output=True, check=False
    )
    assert not target.exists()
    subprocess.run(
        wrap_command(["/usr/bin/touch", str(review / "ok.txt")], profile), cwd=review, capture_output=True, check=False
    )
    assert (review / "ok.txt").exists()


# --- agent runners ------------------------------------------------------------------


class DummyProcess:
    def __init__(self, stdout=b"ok"):
        self._stdout = stdout
        self.returncode = 0

    async def communicate(self, _input):
        return self._stdout, b""


def _client(name, parser, deny_roots, internal_args=()):
    role = ResolvedCLIRole(name="default", prompt_path=Path("systemprompts/clink/default.txt").resolve())
    return ResolvedCLIClient(
        name=name,
        executable=[name],
        internal_args=list(internal_args),
        config_args=[],
        env={},
        timeout_seconds=30,
        parser=parser,
        roles={"default": role},
        working_dir=None,
        sandbox_deny_roots=deny_roots,
    ), role


def _capture(monkeypatch):
    calls = []

    async def fake_exec(*args, **kwargs):
        calls.append({"args": list(args), "cwd": kwargs.get("cwd")})
        assert kwargs.get("cwd") is None or os.path.isdir(kwargs["cwd"])
        return DummyProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("clink.sandbox.sandbox_available", lambda: True)
    return calls


@pytest.mark.asyncio
async def test_agy_sandboxed_run_uses_folder_and_no_server(monkeypatch, tree):
    root, review, other = tree
    calls = _capture(monkeypatch)
    client, role = _client("agy", "agy_text", [root], ["--dangerously-skip-permissions"])
    await AgyAgent(client).run(
        role=role, prompt="review", files=[str(other / "named.txt")], images=[], working_directory=str(review)
    )
    args = calls[0]["args"]
    assert args[:2] == [SANDBOX_EXEC, "-p"]
    profile = args[2]
    assert f'(subpath "{root}")' in profile and f'(subpath "{review}")' in profile
    assert f'(literal "{other / "named.txt"}")' in profile
    assert args[3] == "/usr/bin/agy"
    assert "--no-server" in args and args.index("--no-server") < args.index("--print")
    assert calls[0]["cwd"] == str(review)


@pytest.mark.asyncio
async def test_sandboxed_run_without_folder_uses_empty_temp_dir(monkeypatch, tree):
    root, _, _ = tree
    calls = _capture(monkeypatch)
    client, role = _client("codex", "codex_jsonl", [root], ["exec"])
    stdout = b'{"type":"item.completed","item":{"type":"agent_message","text":"hi"}}\n'

    async def fake_exec(*args, **kwargs):
        calls.append({"args": list(args), "cwd": kwargs.get("cwd")})
        assert os.listdir(kwargs["cwd"]) == []
        return DummyProcess(stdout)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    await CodexAgent(client).run(role=role, prompt="review", files=[], images=[])
    temp_dir = calls[0]["cwd"]
    assert "clink-review-" in temp_dir
    assert f'(subpath "{temp_dir}")' in calls[0]["args"][2]
    assert not os.path.exists(temp_dir)  # removed after the run


@pytest.mark.asyncio
async def test_sandboxed_run_refuses_protected_root(monkeypatch, tree):
    root, _, _ = tree
    calls = _capture(monkeypatch)
    client, role = _client("agy", "agy_text", [root])
    with pytest.raises(CLIAgentError, match="contains the protected folder"):
        await AgyAgent(client).run(role=role, prompt="x", files=[], images=[], working_directory=str(root))
    assert calls == []


@pytest.mark.asyncio
async def test_unsandboxed_client_keeps_old_behaviour(monkeypatch, tree):
    _, review, _ = tree
    calls = _capture(monkeypatch)
    client, role = _client("agy", "agy_text", None)
    await AgyAgent(client).run(role=role, prompt="x", files=[], images=[])
    assert calls[0]["args"][0] == "/usr/bin/agy" and "--no-server" not in calls[0]["args"]
    await AgyAgent(client).run(role=role, prompt="x", files=[], images=[], working_directory=str(review))
    assert calls[1]["cwd"] == str(review)
