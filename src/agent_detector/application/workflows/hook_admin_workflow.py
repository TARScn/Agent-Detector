"""Hook configuration management (inspect/plan/install/uninstall)."""
from __future__ import annotations

from agent_detector.application.queries.errors import InvalidQueryError
from agent_detector.application.workflows.hook_doctor import run_doctor
from agent_detector.domains.interception.hooks.installer import (config_snippet,
                                                         events_for,
                                                         inspect_all,
                                                         install, plan,
                                                         uninstall)
from agent_detector.domains.interception.hooks.registry import ADAPTERS


def list_hooks(services) -> dict:
    items = inspect_all()
    for item in items:
        adapter = ADAPTERS.get(item["agent_type"])
        if adapter is not None:
            item["events"] = list(events_for(adapter.spec.agent_type))
            item["docs_url"] = adapter.spec.docs_url
    return {"items": items, "failure_mode": services.hooks.failure_mode,
            "notes": ["Hook 安装在当前用户配置目录内：同权限用户可修改，"
                      "开发验证阶段可接受，企业级需要托管配置与防篡改（设计文档 §11.2）。",
                      "本工具默认只做 dry-run，需显式 apply=true 才会写入配置并备份原文件。"]}


def hook_plan(agent_type: str, *, timeout=None, fail_closed=True,
              python=None) -> dict:
    try:
        return plan(agent_type, timeout=timeout, fail_closed=fail_closed,
                    python=python)
    except ValueError as exc:
        raise InvalidQueryError(str(exc)) from exc


def hook_install(agent_type: str, *, apply: bool = False, timeout=None,
                 fail_closed=True, python=None) -> dict:
    try:
        result = install(agent_type, apply=apply, timeout=timeout,
                         fail_closed=fail_closed, python=python)
    except ValueError as exc:
        raise InvalidQueryError(str(exc)) from exc
    if result.get("written"):
        result["status"] = inspect_all()
        try:
            result["doctor"] = run_doctor(agent_type)
        except Exception as exc:  # a failed self-check must not undo the install
            result["doctor"] = {"ok": False, "error": str(exc)}
    return result


def hook_doctor(agent_type: str) -> dict:
    try:
        return run_doctor(agent_type)
    except Exception as exc:
        raise InvalidQueryError(str(exc)) from exc


def hook_uninstall(agent_type: str, *, apply: bool = False) -> dict:
    try:
        result = uninstall(agent_type, apply=apply)
    except ValueError as exc:
        raise InvalidQueryError(str(exc)) from exc
    if result.get("written"):
        result["status"] = inspect_all()
    return result


def hook_snippet(agent_type: str, *, timeout=None,
                 fail_closed: bool = True) -> dict:
    try:
        return config_snippet(agent_type, timeout=timeout,
                              fail_closed=fail_closed)
    except ValueError as exc:
        raise InvalidQueryError(str(exc)) from exc


__all__ = ["list_hooks", "hook_plan", "hook_install", "hook_uninstall",
           "hook_snippet", "hook_doctor"]
