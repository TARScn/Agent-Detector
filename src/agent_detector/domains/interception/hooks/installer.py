"""Hook installation: inspect, merge, remove (design section 5.2 / 9).

Rules this module obeys, in order of importance:

1. Never overwrite a user's configuration. Existing hooks, permissions and
   unrelated keys are preserved; only entries we own are touched, and a backup
   is written before the first modification.
2. Never write without being asked. ``apply=False`` (the default everywhere,
   including the API) returns the exact JSON that *would* be written.
3. Never claim protection that is not there: ``inspect`` reports the actual
   state of the config file, so the UI can show 已启用 / 仅审计 / 未安装.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

from hook_bridge import entry as hook_bridge_entry
from agent_detector.infra.config import (HOOK_HTTP_TIMEOUT_SECONDS,
                                         HOOK_RUNTIME_PATH, HOOK_TIMEOUT_SECONDS)
from agent_detector.contracts.enums import HookState
from agent_detector.domains.interception.hooks.base import HookAdapter, HookInstallation, read_config
from agent_detector.domains.interception.hooks.installer_support import count_owned, merge_entry, remove_entry
from agent_detector.domains.interception.hooks.registry import ADAPTERS, get_adapter

# Which hook events each Agent's Phase-1 integration uses. Claude also gets
# PostToolUse: it is the only way to learn whether an allowed call actually ran
# (design section 7: decision=allow != execution_status=success).
HOOK_EVENTS: dict[str, tuple[str, ...]] = {
    "claude_code": ("PreToolUse", "PostToolUse"),
    "cline": ("PreToolUse", "PostToolUse"),
    "codex_cli": ("PreToolUse",),
    "copilot_cli": ("preToolUse", "postToolUse"),
    "cursor": ("beforeShellExecution", "beforeMCPExecution"),
    "kiro_cli": ("PreToolUse", "PostToolUse"),
    "opencode": ("tool.execute.before", "tool.execute.after"),
}

def _http_timeout(outer: float) -> float:
    """Keep the bridge's HTTP timeout below the Agent's outer hook timeout."""
    configured = min(8.0, HOOK_HTTP_TIMEOUT_SECONDS)
    return max(0.5, min(configured, float(outer) - 0.5))


def bridge_argv(*, python: str | None = None, agent_type: str,
                runtime_file: str | None = None,
                timeout: float | None = None) -> list[str]:
    """Argv the Agent runs for each hook event (also used by ``hook doctor``).

    ``-S`` skips site-packages and ``entry.py`` bootstraps the package root,
    which removes the venv import scan from the Agent's tool-call path. The
    runtime descriptor is passed by absolute path so the bridge works from any
    project cwd and survives a service port change without reinstalling.
    """
    interpreter = python or os.getenv("AGENT_DETECTOR_PYTHON") or sys.executable
    entry = Path(hook_bridge_entry.__file__).resolve()
    runtime = Path(runtime_file or HOOK_RUNTIME_PATH).expanduser().resolve()
    outer = HOOK_TIMEOUT_SECONDS if timeout is None else float(timeout)
    return [interpreter, "-S", str(entry), "--agent", agent_type,
            "--runtime-file", str(runtime), "--timeout", f"{_http_timeout(outer):g}"]


def bridge_command(*, python: str | None = None, agent_type: str,
                   runtime_file: str | None = None,
                   timeout: float | None = None) -> str:
    """Command line the Agent will run for each hook event.

    Quoted for both cmd.exe and POSIX shells: the interpreter path is the same
    interpreter that runs the service, so no PATH assumptions are made.
    """
    argv = bridge_argv(python=python, agent_type=agent_type,
                       runtime_file=runtime_file, timeout=timeout)
    if os.name == "nt":
        return subprocess.list2cmdline(argv)
    return " ".join(shlex.quote(part) for part in argv)


def events_for(agent_type: str) -> tuple[str, ...]:
    return HOOK_EVENTS.get(agent_type, ("PreToolUse",))


def _config_defaults(agent_type: str) -> dict:
    # Cursor's hook file carries a schema version; write it on creation only.
    return {"version": 1} if agent_type == "cursor" else {}


def _config_digest(data: dict | None) -> str:
    """Digest only the ``hooks`` section; env/model edits must not reset state."""
    if not isinstance(data, dict):
        return ""
    hooks = data.get("hooks")
    if hooks is None:
        return ""
    normalized = json.dumps(hooks, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=False)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:48]


def _text_digest(text: str) -> str:
    """Digest a generated plugin file; CRLF and LF are the same content."""
    normalized = text.replace("\r\n", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:48]


def _script_digest(scripts: dict[str, str]) -> str:
    """Digest a set of generated hook scripts by event name and body."""
    hasher = hashlib.sha256()
    for event in sorted(scripts):
        hasher.update(event.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(scripts[event].replace("\r\n", "\n").encode("utf-8"))
        hasher.update(b"\0")
    return hasher.hexdigest()[:48]


def _render_script(*, agent_type: str, event: str, python: str | None,
                   runtime_file: str, timeout: float,
                   marker: str) -> str:
    """One executable sh wrapper around the Python bridge.

    Cline spawns the file directly and matches the event from the file name;
    the payload itself has no event name on some versions, so ``--event`` is
    passed explicitly. ``exec`` keeps the process count at one.
    """
    argv = bridge_argv(python=python, agent_type=agent_type,
                       runtime_file=runtime_file, timeout=timeout)
    argv += ["--event", event]
    # Cline runs these through a POSIX shell even on Windows; MSYS/Git Bash
    # accepts C:/... but not C:\..., so normalize the path separators.
    argv = [part.replace("\\", "/") if "\\" in part else part for part in argv]
    return ("#!/bin/sh\n"
            f"# {marker}\n"
            "# Generated by Agent Detector; edits are overwritten on reinstall.\n"
            f"exec {shlex.join(argv)}\n")


def _script_files(adapter: HookAdapter, home: Path | None) -> dict[str, Path]:
    directory = adapter.config_path(home)
    return {event: directory / event
            for event in events_for(adapter.spec.agent_type)}


def _dropin_list_document(adapter: HookAdapter, events: tuple[str, ...],
                          command: str, *, timeout: float,
                          fail_closed: bool) -> dict:
    """Dedicated file whose ``hooks`` key is a trigger list (Kiro v1)."""
    entries = []
    for event in events:
        entry = dict(adapter.install_fragment(
            command, timeout=timeout, fail_closed=fail_closed))
        entry["trigger"] = event
        entry.setdefault("matcher", "*")
        entries.append(entry)
    return {"version": "v1", "hooks": entries}


def _list_hooks(data: dict | None) -> list:
    if not isinstance(data, dict):
        return []
    hooks = data.get("hooks")
    return hooks if isinstance(hooks, list) else []


def inspect(adapter: HookAdapter, home: Path | None = None) -> HookInstallation:
    """Read-only state check of one Agent's hook configuration."""
    path = adapter.config_path(home)
    notes: list[str] = []
    if adapter.spec.config_mode == "script":
        scripts: dict[str, str] = {}
        conflicts: list[str] = []
        for event, file in _script_files(adapter, home).items():
            if not file.exists():
                continue
            try:
                text = file.read_text(encoding="utf-8")
            except OSError as exc:
                conflicts.append(f"无法读取 {file.name}：{exc}")
                continue
            if (adapter.spec.config_marker
                    and adapter.spec.config_marker not in text):
                conflicts.append(f"{file.name} 已存在且不是本工具写入")
                continue
            scripts[event] = text
        expected = len(events_for(adapter.spec.agent_type))
        if conflicts:
            state = HookState.CONFLICT
            notes.extend(conflicts)
        elif not scripts:
            state = HookState.NOT_INSTALLED
        elif len(scripts) < expected:
            state = HookState.PARTIAL
            notes.append(f"仅 {len(scripts)}/{expected} 个事件接入，保护不完整")
        else:
            state = HookState.INSTALLED
        if not adapter.spec.schema_verified:
            notes.append("Hook Schema 未按本机版本核对（待验证）")
        return HookInstallation(
            agent_type=adapter.spec.agent_type,
            display_name=adapter.spec.display_name, config_path=path,
            state=state, support=adapter.spec.support,
            schema_verified=adapter.spec.schema_verified,
            entries=len(scripts),
            config_digest=_script_digest(scripts) if scripts else "",
            notes=notes,
            spec_notes=[adapter.spec.notes] if adapter.spec.notes else [])
    if adapter.spec.config_mode == "dropin_list":
        data, error = read_config(path)
        if error:
            return HookInstallation(
                agent_type=adapter.spec.agent_type,
                display_name=adapter.spec.display_name, config_path=path,
                state=HookState.CONFLICT, support=adapter.spec.support,
                schema_verified=adapter.spec.schema_verified, notes=[error])
        events = events_for(adapter.spec.agent_type)
        hooks = _list_hooks(data)
        owned = [entry for entry in hooks
                 if isinstance(entry, dict)
                 and str(entry.get("trigger")) in events
                 and adapter.owns_entry(entry)]
        foreign = [entry for entry in hooks if entry not in owned]
        if foreign:
            state = HookState.CONFLICT
            notes.append("文件含非本工具写入的 Hook 条目")
        elif not owned:
            state = HookState.NOT_INSTALLED
        elif len(owned) < len(events):
            state = HookState.PARTIAL
            notes.append(f"仅 {len(owned)}/{len(events)} 个事件接入，保护不完整")
        else:
            state = HookState.INSTALLED
        if not adapter.spec.schema_verified:
            notes.append("Hook Schema 未按本机版本核对（待验证）")
        return HookInstallation(
            agent_type=adapter.spec.agent_type,
            display_name=adapter.spec.display_name, config_path=path,
            state=state, support=adapter.spec.support,
            schema_verified=adapter.spec.schema_verified, entries=len(owned),
            config_digest=_config_digest(data) if data else "",
            notes=notes,
            spec_notes=[adapter.spec.notes] if adapter.spec.notes else [])
    if adapter.spec.config_mode == "plugin":
        if not path.exists():
            state = HookState.NOT_INSTALLED
            digest = ""
        else:
            try:
                text = path.read_text(encoding="utf-8")
            except OSError as exc:
                return HookInstallation(
                    agent_type=adapter.spec.agent_type,
                    display_name=adapter.spec.display_name, config_path=path,
                    state=HookState.CONFLICT, support=adapter.spec.support,
                    schema_verified=adapter.spec.schema_verified,
                    notes=[f"无法读取插件：{exc}"])
            if (adapter.spec.config_marker
                    and adapter.spec.config_marker not in text):
                state = HookState.NOT_INSTALLED
                notes.append("同名插件文件存在但不是本工具写入")
                digest = ""
            else:
                state = HookState.INSTALLED
                digest = _text_digest(text)
        if not adapter.spec.schema_verified:
            notes.append("Hook Schema 未按本机版本核对（待验证）")
        return HookInstallation(
            agent_type=adapter.spec.agent_type,
            display_name=adapter.spec.display_name, config_path=path,
            state=state, support=adapter.spec.support,
            schema_verified=adapter.spec.schema_verified,
            entries=1 if state is HookState.INSTALLED else 0,
            config_digest=digest, notes=notes,
            spec_notes=[adapter.spec.notes] if adapter.spec.notes else [])
    data, error = read_config(path)
    if error:
        return HookInstallation(
            agent_type=adapter.spec.agent_type, display_name=adapter.spec.display_name,
            config_path=path, state=HookState.CONFLICT, support=adapter.spec.support,
            schema_verified=adapter.spec.schema_verified, notes=[error])
    assert data is not None
    owned = count_owned(data, events_for(adapter.spec.agent_type), adapter.owns_entry)
    expected = len(events_for(adapter.spec.agent_type))
    if owned == 0:
        state = HookState.NOT_INSTALLED
    elif owned < expected:
        state = HookState.PARTIAL
        notes.append(f"仅 {owned}/{expected} 个事件接入，保护不完整")
    else:
        state = HookState.INSTALLED
    if not adapter.spec.schema_verified:
        notes.append("Hook Schema 未按本机版本核对（待验证）")
    return HookInstallation(
        agent_type=adapter.spec.agent_type, display_name=adapter.spec.display_name,
        config_path=path, state=state, support=adapter.spec.support,
        schema_verified=adapter.spec.schema_verified, entries=owned,
        config_digest=_config_digest(data), notes=notes,
        spec_notes=[adapter.spec.notes] if adapter.spec.notes else [])


def inspect_all(home: Path | None = None) -> list[dict]:
    return [inspect(adapter, home).to_dict() for adapter in ADAPTERS.values()]


def plan(agent_type: str, *, home: Path | None = None,
         python: str | None = None, timeout: float | None = None,
         fail_closed: bool = True) -> dict:
    """Compute the merged configuration without writing anything."""
    adapter = get_adapter(agent_type)
    if adapter is None:
        raise ValueError(f"没有 {agent_type} 的 Hook 适配器")
    path = adapter.config_path(home)
    seconds = HOOK_TIMEOUT_SECONDS if timeout is None else timeout
    runtime_file = str(Path(HOOK_RUNTIME_PATH).expanduser().resolve())
    events = events_for(adapter.spec.agent_type)
    if adapter.spec.config_mode == "plugin":
        existing = (path.read_text(encoding="utf-8")
                    if path.exists() else "")
        if (existing and adapter.spec.config_marker
                and adapter.spec.config_marker not in existing):
            raise ValueError(f"{path} 已存在且不是本工具写入，已中止")
        content = adapter.render_plugin(
            runtime_file=runtime_file, fail_closed=fail_closed,
            timeout=seconds)
        return {"agent_type": adapter.spec.agent_type,
                "config_path": str(path), "command": "", "commands": {},
                "events": list(events), "runtime_file": runtime_file,
                "timeout": seconds, "http_timeout": _http_timeout(seconds),
                "fail_closed": fail_closed, "existing": existing,
                "content": content, "merged": {},
                "changed": content != existing,
                "written": False, "backup": None}
    if adapter.spec.config_mode == "script":
        existing_scripts: dict[str, str] = {}
        for event, file in _script_files(adapter, home).items():
            if not file.exists():
                continue
            text = file.read_text(encoding="utf-8")
            if (adapter.spec.config_marker
                    and adapter.spec.config_marker not in text):
                raise ValueError(
                    f"{file} 已存在且不是本工具写入，已中止")
            existing_scripts[event] = text
        scripts = {
            event: _render_script(
                agent_type=adapter.spec.agent_type, event=event,
                python=python, runtime_file=runtime_file, timeout=seconds,
                marker=adapter.spec.config_marker)
            for event in events}
        command = bridge_command(python=python,
                                 agent_type=adapter.spec.agent_type,
                                 runtime_file=runtime_file, timeout=seconds)
        return {"agent_type": adapter.spec.agent_type,
                "config_path": str(path), "command": command, "commands": {},
                "events": list(events), "runtime_file": runtime_file,
                "timeout": seconds, "http_timeout": _http_timeout(seconds),
                "fail_closed": fail_closed, "existing": existing_scripts,
                "scripts": scripts, "merged": {},
                "changed": any(existing_scripts.get(event) != body
                               for event, body in scripts.items()),
                "written": False, "backup": None}
    data, error = read_config(path)
    if error:
        raise ValueError(f"{path} 无法解析，已中止：{error}")
    command = bridge_command(python=python, agent_type=adapter.spec.agent_type,
                             runtime_file=runtime_file, timeout=seconds)
    if adapter.spec.config_mode == "dropin_list":
        existing = data or {}
        hooks = _list_hooks(existing)
        if hooks and any(not adapter.owns_entry(entry) for entry in hooks):
            raise ValueError(f"{path} 已存在非本工具写入的 Hook，已中止")
        document = _dropin_list_document(
            adapter, events, command, timeout=seconds,
            fail_closed=fail_closed)
        return {"agent_type": adapter.spec.agent_type,
                "config_path": str(path), "command": command,
                "commands": {event: command for event in events},
                "events": list(events), "runtime_file": runtime_file,
                "timeout": seconds, "http_timeout": _http_timeout(seconds),
                "fail_closed": fail_closed, "existing": existing,
                "merged": document, "changed": document != existing,
                "written": False, "backup": None}
    if adapter.spec.config_mode == "dropin":
        # A dedicated file owned by us. Refuse to clobber a same-named file
        # that does not carry our bridge command.
        if data and count_owned(data, events, adapter.owns_entry) == 0:
            raise ValueError(f"{path} 已存在且不是本工具写入，已中止")
        merged: dict = {"version": 1, "hooks": {}}
        commands: dict[str, str] = {}
        for event in events:
            # The real payload has no event name; pass it explicitly so the
            # adapter can tell pre from post.
            event_command = f"{command} --event {event}"
            commands[event] = event_command
            merged["hooks"][event] = [adapter.install_fragment(
                event_command, timeout=seconds, fail_closed=fail_closed)]
    else:
        base = {**_config_defaults(adapter.spec.agent_type), **(data or {})}
        merged = base
        commands = {event: command for event in events}
        for event in events:
            merged = merge_entry(merged, event, adapter.install_fragment(
                command, timeout=seconds, fail_closed=fail_closed),
                adapter.owns_entry)
    return {"agent_type": adapter.spec.agent_type, "config_path": str(path),
            "command": command, "commands": commands, "events": list(events),
            "runtime_file": runtime_file, "timeout": seconds,
            "http_timeout": _http_timeout(seconds),
            "fail_closed": fail_closed, "existing": data or {},
            "merged": merged, "changed": merged != (data or {}),
            # `plan` never writes; these fields exist so callers can treat the
            # dry-run and apply results with one code path.
            "written": False, "backup": None}


def install(agent_type: str, *, home: Path | None = None, apply: bool = False,
            python: str | None = None, timeout: float | None = None,
            fail_closed: bool = True) -> dict:
    """Merge our hook entry into the Agent's config (``apply=True`` writes it)."""
    result = plan(agent_type, home=home, python=python, timeout=timeout,
                  fail_closed=fail_closed)
    result["written"] = False
    result["backup"] = None
    if not apply or not result["changed"]:
        return result
    path = Path(result["config_path"])
    if "scripts" in result:
        path.mkdir(parents=True, exist_ok=True)
        backups: list[str] = []
        installed_adapter = get_adapter(result["agent_type"])
        marker = installed_adapter.spec.config_marker if installed_adapter else ""
        for event, body in result["scripts"].items():
            file = path / event
            if file.exists():
                try:
                    current = file.read_text(encoding="utf-8")
                except OSError as exc:
                    raise ValueError(f"{file} 无法读取，已中止：{exc}") from exc
                if marker and marker not in current:
                    # Re-check at write time: plan() may be stale if the user
                    # created a same-named script in between.
                    raise ValueError(f"{file} 已存在且不是本工具写入，已中止")
                if current == body:
                    os.chmod(file, 0o755)
                    continue
                backup = file.with_name(
                    f"{file.name}.agent-detector.{int(time.time())}.bak")
                shutil.copy2(file, backup)
                backups.append(str(backup))
            _write_text_atomic(file, body)
            os.chmod(file, 0o755)
        result["written"] = True
        result["backup"] = backups or None
        return result
    if "content" in result:
        if path.exists():
            backup = path.with_suffix(
                path.suffix + f".agent-detector.{int(time.time())}.bak")
            shutil.copy2(path, backup)
            result["backup"] = str(backup)
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_text_atomic(path, result["content"])
        result["written"] = True
        return result
    if path.exists():
        backup = path.with_suffix(path.suffix + f".agent-detector.{int(time.time())}.bak")
        shutil.copy2(path, backup)
        result["backup"] = str(backup)
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_atomic(path, result["merged"])
    result["written"] = True
    return result


def uninstall(agent_type: str, *, home: Path | None = None,
              apply: bool = False) -> dict:
    """Remove only the entries Agent Detector wrote."""
    adapter = get_adapter(agent_type)
    if adapter is None:
        raise ValueError(f"没有 {agent_type} 的 Hook 适配器")
    path = adapter.config_path(home)
    if adapter.spec.config_mode == "plugin":
        if not path.exists():
            return {"agent_type": adapter.spec.agent_type,
                    "config_path": str(path), "removed": 0, "merged": {},
                    "changed": False, "written": False}
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"{path} 无法读取，已中止：{exc}") from exc
        if (adapter.spec.config_marker
                and adapter.spec.config_marker not in text):
            return {"agent_type": adapter.spec.agent_type,
                    "config_path": str(path), "removed": 0, "merged": {},
                    "changed": False, "written": False}
        result = {"agent_type": adapter.spec.agent_type,
                  "config_path": str(path), "removed": 1, "merged": {},
                  "changed": True, "written": False}
        if apply:
            path.unlink(missing_ok=True)
            result["written"] = True
        return result
    if adapter.spec.config_mode == "dropin_list":
        data, error = read_config(path)
        if error:
            raise ValueError(f"{path} 无法解析，已中止：{error}")
        if not data:
            return {"agent_type": adapter.spec.agent_type,
                    "config_path": str(path), "removed": 0, "merged": {},
                    "changed": False, "written": False}
        events = events_for(adapter.spec.agent_type)
        hooks = _list_hooks(data)
        remaining_hooks = [
            entry for entry in hooks
            if not (isinstance(entry, dict)
                    and str(entry.get("trigger")) in events
                    and adapter.owns_entry(entry))]
        removed = len(hooks) - len(remaining_hooks)
        remaining = dict(data)
        if remaining_hooks:
            remaining["hooks"] = remaining_hooks
        else:
            remaining.pop("hooks", None)
        if set(remaining) <= {"version"}:
            remaining = {}
        result = {"agent_type": adapter.spec.agent_type,
                  "config_path": str(path), "removed": removed,
                  "merged": remaining, "changed": removed > 0,
                  "written": False}
        if apply and result["changed"]:
            if remaining:
                backup = path.with_suffix(
                    path.suffix + f".agent-detector.{int(time.time())}.bak")
                shutil.copy2(path, backup)
                result["backup"] = str(backup)
                _write_atomic(path, remaining)
            else:
                path.unlink(missing_ok=True)
            result["written"] = True
        return result
    if adapter.spec.config_mode == "script":
        removed = 0
        foreign: list[str] = []
        for event, file in _script_files(adapter, home).items():
            if not file.exists():
                continue
            try:
                text = file.read_text(encoding="utf-8")
            except OSError as exc:
                raise ValueError(f"{file} 无法读取，已中止：{exc}") from exc
            if (adapter.spec.config_marker
                    and adapter.spec.config_marker not in text):
                foreign.append(file.name)
                continue
            if apply:
                file.unlink(missing_ok=True)
            removed += 1
        result = {"agent_type": adapter.spec.agent_type,
                  "config_path": str(path), "removed": removed,
                  "merged": {}, "changed": removed > 0, "written": False}
        if foreign:
            result["notes"] = [f"{name} 不是本工具写入，已保留" for name in foreign]
        if apply and result["changed"]:
            result["written"] = True
        return result
    data, error = read_config(path)
    if error:
        raise ValueError(f"{path} 无法解析，已中止：{error}")
    events = events_for(adapter.spec.agent_type)
    if adapter.spec.config_mode == "dropin":
        if not data:
            return {"agent_type": adapter.spec.agent_type,
                    "config_path": str(path), "removed": 0, "merged": {},
                    "changed": False, "written": False}
        remaining = data
        removed = 0
        for event in events:
            remaining, count = remove_entry(remaining, event,
                                            adapter.owns_entry)
            removed += count
        hooks = remaining.get("hooks")
        if isinstance(hooks, dict) and not hooks:
            remaining.pop("hooks", None)
        if set(remaining) <= {"version"}:
            remaining = {}
        result = {"agent_type": adapter.spec.agent_type,
                  "config_path": str(path), "removed": removed,
                  "merged": remaining, "changed": removed > 0,
                  "written": False}
        if apply and result["changed"]:
            if remaining:
                _write_atomic(path, remaining)
            else:
                path.unlink(missing_ok=True)
            result["written"] = True
        return result
    remaining = data or {}
    removed = 0
    for event in events:
        remaining, count = remove_entry(remaining, event, adapter.owns_entry)
        removed += count
    result = {"agent_type": adapter.spec.agent_type, "config_path": str(path),
              "removed": removed, "merged": remaining,
              "changed": remaining != (data or {}), "written": False}
    if apply and result["changed"]:
        if path.exists():
            backup = path.with_suffix(path.suffix + f".agent-detector.{int(time.time())}.bak")
            shutil.copy2(path, backup)
            result["backup"] = str(backup)
        if remaining:
            _write_atomic(path, remaining)
        else:
            path.unlink(missing_ok=True)
        result["written"] = True
    return result


def config_snippet(agent_type: str, *, python: str | None = None,
                   timeout: float | None = None, fail_closed: bool = True) -> dict:
    """The fragment a user can paste by hand when they prefer to edit configs."""
    adapter = get_adapter(agent_type)
    if adapter is None:
        raise ValueError(f"没有 {agent_type} 的 Hook 适配器")
    seconds = HOOK_TIMEOUT_SECONDS if timeout is None else timeout
    command = bridge_command(python=python, agent_type=adapter.spec.agent_type,
                             timeout=seconds)
    events = events_for(adapter.spec.agent_type)
    runtime_file = str(Path(HOOK_RUNTIME_PATH).expanduser().resolve())
    if adapter.spec.config_mode == "script":
        return {"config_path": str(adapter.config_path()),
                "runtime_file": runtime_file,
                "scripts": {
                    event: _render_script(
                        agent_type=adapter.spec.agent_type, event=event,
                        python=python, runtime_file=runtime_file,
                        timeout=seconds,
                        marker=adapter.spec.config_marker)
                    for event in events}}
    if adapter.spec.config_mode == "plugin":
        return {"config_path": str(adapter.config_path()),
                "runtime_file": runtime_file,
                "content": adapter.render_plugin(
                    runtime_file=runtime_file, fail_closed=fail_closed,
                    timeout=seconds)}
    if adapter.spec.config_mode == "dropin_list":
        return {"config_path": str(adapter.config_path()),
                "runtime_file": runtime_file,
                "document": _dropin_list_document(
                    adapter, events, command, timeout=seconds,
                    fail_closed=fail_closed)}
    if adapter.spec.config_mode == "dropin":
        handlers = {}
        for event in events:
            handlers[event] = [adapter.install_fragment(
                f"{command} --event {event}", timeout=seconds,
                fail_closed=fail_closed)]
        return {"config_path": str(adapter.config_path()),
                "runtime_file": runtime_file,
                "document": {"version": 1, "hooks": handlers}}
    return {"config_path": adapter.spec.config_path,
            "runtime_file": runtime_file,
            "events": {event: [adapter.install_fragment(
                command, timeout=seconds, fail_closed=fail_closed)]
                for event in events}}


def _write_text_atomic(path: Path, text: str) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


def _write_atomic(path: Path, data: dict) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
    os.replace(temp, path)