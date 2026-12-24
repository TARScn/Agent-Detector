"""Standard-library static analysis for AI agents, tools, prompts and MCP configs.

The analyzer is deliberately conservative: it never imports or executes target
code, only parses Python ASTs and applies bounded text patterns to JS/TS files.
Every finding carries a source file and line number so the UI can distinguish
code-backed evidence from inferred weaknesses.
"""
from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any, Iterable, Iterator

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "dist",
    "build",
    "out",
    "target",
    "coverage",
    ".next",
    ".nuxt",
    "vendor_cache",
}

PYTHON_SUFFIXES = {".py"}
JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
MCP_CONFIG_NAMES = {
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
}
MAX_FILES = 4000
MAX_FILE_BYTES = 1_500_000
MAX_AST_NODES = 250_000
MAX_PROMPT_CHARS = 1000
MAX_EVIDENCE_PER_TOOL = 40
MAX_PROMPT_FILE_BYTES = 64_000

SEVERITY_RANK = {"C": 0, "H": 1, "M": 2, "L": 3}
SENSITIVE_ARG_WORDS = (
    "token",
    "secret",
    "password",
    "passwd",
    "api-key",
    "api_key",
    "apikey",
    "authorization",
    "credential",
    "private-key",
    "private_key",
)
SENSITIVE_ENV_WORDS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTHORIZATION",
)
APPROVAL_WORDS = (
    "approval",
    "approve",
    "human_in_the_loop",
    "human_in_loop",
    "interrupt",
    "require_confirmation",
    "confirm_tool",
)
SOURCE_WEB_MODULES = ("requests", "httpx", "aiohttp", "urllib.request", "urllib3", "http.client")
SOURCE_RAG_WORDS = (
    "retriever",
    "similarity_search",
    "vectorstore",
    "vector_store",
    "chromadb",
    "faiss",
    "pinecone",
    "weaviate",
    "qdrant",
    "milvus",
)
SOURCE_FILE_WORDS = (
    "pdfplumber",
    "pypdf",
    "pypdf2",
    "fitz",
    "docx",
    "beautifulsoup",
    "bs4",
    "html.parser",
)
HTTP_CALLS = (
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "requests.delete",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.patch",
    "httpx.delete",
    "httpx.request",
    "urllib.request.urlopen",
    "aiohttp.ClientSession",
    "fetch",
)
MODEL_WORDS = (
    "chatopenai",
    "chatanthropic",
    "chatgoogle",
    "chatollama",
    "chatgroq",
    "azureopenai",
    "openai",
    "anthropic",
    "ollama",
    "llm",
)
ENTRY_WORDS = ("stategraph", "agent", "crew", "workflow", "pipeline")


def _severity_max(*values: str | None) -> str | None:
    present = [value for value in values if value in SEVERITY_RANK]
    if not present:
        return None
    return sorted(present, key=lambda item: SEVERITY_RANK[item])[0]


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return path.name


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _iter_files(
    root: Path,
    *,
    suffixes: set[str] | None = None,
    names: set[str] | None = None,
    max_files: int = MAX_FILES,
) -> Iterator[Path]:
    root = root.resolve()
    count = 0
    for current, dirs, files in os.walk(root):
        current_path = Path(current)
        dirs[:] = sorted(
            name
            for name in dirs
            if name not in SKIP_DIRS
            and (not name.startswith(".") or name in {".cursor", ".vscode", ".claude"})
            and _is_within(current_path / name, root)
        )
        for name in sorted(files):
            path = current_path / name
            if path.is_symlink() and not _is_within(path, root):
                continue
            if suffixes is not None and path.suffix.lower() not in suffixes:
                continue
            if names is not None and name not in names:
                continue
            count += 1
            if count > max_files:
                return
            yield path


def _read_text(path: Path, limit: int = MAX_FILE_BYTES) -> str | None:
    try:
        if path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return _call_name(node.func)
    if isinstance(node, ast.Subscript):
        return _call_name(node.value)
    return ""


def _tail_name(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower()


def _literal_text(node: ast.AST | None) -> tuple[str | None, bool]:
    """Return (text, dynamic). Only literal strings/f-strings are read."""
    if node is None:
        return None, False
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value, False
        return None, False
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        dynamic = False
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                dynamic = True
        return "".join(parts), dynamic
    return None, False


def _truncate(text: str | None, limit: int = MAX_PROMPT_CHARS) -> tuple[str | None, bool]:
    if text is None:
        return None, False
    cleaned = text.replace("\x00", "").strip()
    if len(cleaned) <= limit:
        return cleaned, False
    return cleaned[:limit], True


def _string_value(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _keyword(call: ast.Call, *names: str) -> ast.AST | None:
    wanted = {name.lower() for name in names}
    for keyword in call.keywords:
        if keyword.arg and keyword.arg.lower() in wanted:
            return keyword.value
    return None


def _contains_name(node: ast.AST, names: set[str]) -> bool:
    return any(isinstance(child, ast.Name) and child.id in names for child in ast.walk(node))


def _is_param_reference(node: ast.AST | None, params: set[str]) -> bool:
    if node is None:
        return False
    return _contains_name(node, params)


def _has_guard(text: str) -> bool:
    lowered = text.lower()
    return any(word in lowered for word in APPROVAL_WORDS)


class _PythonFile:
    def __init__(self, path: Path, root: Path, text: str):
        self.path = path
        self.root = root
        self.rel = _rel(path, root)
        self.text = text
        self.tree: ast.Module | None = None
        self.parents: dict[ast.AST, ast.AST] = {}
        self.imports: list[str] = []
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.tools: list[dict[str, Any]] = []
        self.prompts: list[dict[str, Any]] = []
        self.models: list[dict[str, Any]] = []
        self.entry_points: list[dict[str, Any]] = []
        self.warnings: list[str] = []
        self.has_approval_guard = False
        self._tool_nodes: set[int] = set()

    def parse(self) -> bool:
        try:
            self.tree = ast.parse(self.text, filename=self.rel)
        except (SyntaxError, ValueError) as exc:
            self.warnings.append(f"{self.rel}: Python 解析失败: {exc}")
            return False
        nodes = 0
        for child in ast.walk(self.tree):
            nodes += 1
            if nodes > MAX_AST_NODES:
                self.warnings.append(f"{self.rel}: AST 节点过多，已跳过")
                return False
            for sub in ast.iter_child_nodes(child):
                self.parents[sub] = child
        self._collect_imports()
        self._collect_functions()
        self._collect_prompts_models_entries()
        self._collect_tools()
        self._collect_guard()
        return True

    def _collect_imports(self) -> None:
        if self.tree is None:
            return
        imports: list[str] = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.append(node.module)
        self.imports = sorted({item for item in imports if item})

    def _collect_functions(self) -> None:
        if self.tree is None:
            return
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)

    def _enclosing_function(self, node: ast.AST) -> str | None:
        current = self.parents.get(node)
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return current.name
            current = self.parents.get(current)
        return None

    def _collect_prompts_models_entries(self) -> None:
        if self.tree is None:
            return
        seen_prompts: set[tuple[int, str | None]] = set()
        seen_models: set[tuple[int, str]] = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                name = _call_name(node)
                tail = _tail_name(name)
                if tail in {"systemmessage", "system_prompt"}:
                    content = None
                    if node.args:
                        content = node.args[0]
                    content = _keyword(node, "content", "text", "system", "instructions") or content
                    self._add_prompt(content, node.lineno, seen_prompts, "ast")
                if tail in {"agent", "assistant", "llm", "chatmodel"} or "chat" in tail:
                    for keyword_name in ("system", "instructions", "system_prompt"):
                        content = _keyword(node, keyword_name)
                        if content is not None:
                            self._add_prompt(content, node.lineno, seen_prompts, "ast")
                if self._is_model_call(tail):
                    model_name = self._model_name(node)
                    if model_name and (node.lineno, model_name) not in seen_models:
                        seen_models.add((node.lineno, model_name))
                        self.models.append(
                            {
                                "name": model_name,
                                "file": self.rel,
                                "line": node.lineno,
                                "source": "python_ast",
                            }
                        )
            elif isinstance(node, ast.Assign):
                if isinstance(node.value, ast.Call):
                    call_name = _call_name(node.value)
                    tail = _tail_name(call_name)
                    targets = [target.id for target in node.targets if isinstance(target, ast.Name)]
                    if tail == "compile" or tail in ENTRY_WORDS:
                        for target in targets:
                            self._add_entry(target, node.lineno, "graph" if tail == "compile" else tail)
                    elif self._is_entry_call(tail):
                        for target in targets:
                            self._add_entry(target, node.lineno, tail)

    def _add_prompt(
        self,
        content: ast.AST | None,
        line: int,
        seen: set[tuple[int, str | None]],
        source: str,
    ) -> None:
        text, dynamic = _literal_text(content)
        if content is not None and text is None and not dynamic:
            # Non-literal prompt expression: record that a prompt exists but is dynamic.
            dynamic = True
        if text is None and not dynamic:
            return
        truncated_text, truncated = _truncate(text)
        key = (line, truncated_text)
        if key in seen:
            return
        seen.add(key)
        weaknesses: list[str] = []
        if dynamic:
            weaknesses.append("dynamic_interpolation_in_system_prompt")
        self.prompts.append(
            {
                "agent": self._enclosing_function(content) if content is not None else None,
                "file": self.rel,
                "line": line,
                "text": truncated_text,
                "truncated": truncated,
                "weaknesses": weaknesses,
                "source": source,
            }
        )

    def _is_model_call(self, tail: str) -> bool:
        if not tail:
            return False
        if tail in {"openai", "anthropic", "ollama"}:
            return True
        return any(word in tail for word in MODEL_WORDS) and any(
            suffix in tail for suffix in ("openai", "anthropic", "google", "ollama", "llm", "model", "groq")
        )

    def _model_name(self, call: ast.Call) -> str | None:
        value = _keyword(call, "model", "model_name", "model_id")
        text = _string_value(value)
        if text:
            return text
        for arg in call.args[:1]:
            text = _string_value(arg)
            if text:
                return text
        return None

    def _is_entry_call(self, tail: str) -> bool:
        return any(word == tail or tail.endswith(word) for word in ENTRY_WORDS)

    def _add_entry(self, symbol: str, line: int, kind: str) -> None:
        if any(item["symbol"] == symbol and item["line"] == line for item in self.entry_points):
            return
        self.entry_points.append(
            {
                "kind": kind,
                "symbol": symbol,
                "file": self.rel,
                "line": line,
                "source": "python_ast",
            }
        )

    def _collect_tools(self) -> None:
        if self.tree is None:
            return
        decorator_functions: set[str] = set()
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    name = _call_name(decorator)
                    tail = _tail_name(name)
                    if tail in {"tool", "function_tool"} or name.lower().endswith(".tool"):
                        decorator_functions.add(node.name)
                        self._add_tool(node, self._decorator_tool_name(decorator))
        # Tool(func=...) / StructuredTool.from_function(...) references.
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            tail = _tail_name(name)
            if tail not in {"tool", "from_function", "structuredtool"}:
                continue
            func_node = _keyword(node, "func", "function", "coroutine")
            if func_node is None and node.args:
                func_node = node.args[0]
            if isinstance(func_node, ast.Name) and func_node.id in self.functions:
                decorator_functions.add(func_node.id)
                self._add_tool(
                    self.functions[func_node.id],
                    _string_value(_keyword(node, "name")) or func_node.id,
                )

    def _decorator_tool_name(self, decorator: ast.AST) -> str | None:
        if isinstance(decorator, ast.Call):
            if decorator.args:
                text = _string_value(decorator.args[0])
                if text:
                    return text
            text = _string_value(_keyword(decorator, "name"))
            if text:
                return text
        return None

    def _add_tool(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        explicit_name: str | None = None,
    ) -> None:
        if id(node) in self._tool_nodes:
            return
        self._tool_nodes.add(id(node))
        name = explicit_name or node.name
        params = [arg.arg for arg in node.args.args if arg.arg not in {"self", "cls"}]
        param_set = set(params)
        capabilities: set[str] = set()
        evidence: list[dict[str, Any]] = []
        evidence_keys: set[tuple[str, int, str]] = set()
        has_path_guard = self._has_path_guard(node)
        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue
            call_name = _call_name(child)
            tail = _tail_name(call_name)
            lowered = call_name.lower()
            line = getattr(child, "lineno", node.lineno)

            def add(kind: str, severity: str, detail: str | None = None) -> None:
                key = (kind, line, call_name)
                if key in evidence_keys:
                    return
                evidence_keys.add(key)
                evidence.append(
                    {
                        "kind": kind,
                        "line": line,
                        "call": call_name or tail,
                        "severity": severity,
                        "detail": detail or (call_name or tail),
                    }
                )

            # Sources
            if any(lowered.startswith(module) for module in SOURCE_WEB_MODULES):
                capabilities.add("untrusted_web")
            if any(word in lowered for word in SOURCE_RAG_WORDS):
                capabilities.add("untrusted_rag")
            if any(word in lowered for word in SOURCE_FILE_WORDS):
                capabilities.add("untrusted_file")

            # Shell / code execution
            if tail in {"system", "popen"} and lowered.startswith(("os.", "posix.")):
                capabilities.add("exec_shell")
                add("exec_shell", "C")
            elif lowered.startswith("subprocess.") and tail in {
                "run",
                "call",
                "check_call",
                "check_output",
                "Popen",
                "getoutput",
                "getstatusoutput",
            }:
                capabilities.add("exec_shell")
                shell_kw = _keyword(child, "shell")
                shell_true = isinstance(shell_kw, ast.Constant) and shell_kw.value is True
                add("exec_shell", "C" if shell_true else "H")
            elif tail in {"eval", "exec", "compile"}:
                capabilities.add("code_eval")
                add("code_eval", "C")

            # Unsafe deserialization
            if tail in {"load", "loads"} and lowered.startswith(
                ("pickle.", "marshal.", "dill.", "jsonpickle.")
            ):
                capabilities.add("unsafe_deser")
                add("unsafe_deser", "C")
            elif lowered.endswith("yaml.load") or lowered == "yaml.load":
                loader = _keyword(child, "Loader")
                loader_name = _call_name(loader) if loader is not None else ""
                if "safe" not in loader_name.lower():
                    capabilities.add("unsafe_deser")
                    add("unsafe_deser", "C", "yaml.load without SafeLoader")
            elif lowered == "torch.load":
                weights = _keyword(child, "weights_only")
                if not (isinstance(weights, ast.Constant) and weights.value is True):
                    capabilities.add("unsafe_deser")
                    add("unsafe_deser", "C", "torch.load without weights_only=True")

            # Filesystem writes/deletes
            if tail == "open":
                mode_text = ""
                mode_node = child.args[1] if len(child.args) > 1 else _keyword(child, "mode")
                mode_text = _string_value(mode_node) or ""
                if any(flag in mode_text for flag in ("w", "a", "x", "+")):
                    capabilities.add("fs_write")
                    add("fs_write", "H")
                else:
                    first = child.args[0] if child.args else None
                    if _is_param_reference(first, param_set) and not has_path_guard:
                        capabilities.add("untrusted_file")
                        add("fs_read_unrestricted", "H")
            elif tail in {"write_text", "write_bytes"}:
                capabilities.add("fs_write")
                add("fs_write", "H")
            elif tail in {"rmtree", "remove", "unlink", "rmdir"} and lowered.startswith(
                ("shutil.", "os.", "pathlib.")
            ):
                capabilities.add("fs_delete")
                add("fs_delete", "H")
            elif tail in {"read_text", "read_bytes"}:
                first = child.args[0] if child.args else None
                # For path.read_text() the receiver is the path expression.
                receiver = child.func.value if isinstance(child.func, ast.Attribute) else None
                if (_is_param_reference(first, param_set) or _is_param_reference(receiver, param_set)) and not has_path_guard:
                    capabilities.add("untrusted_file")
                    add("fs_read_unrestricted", "H")

            # SQL string construction
            if tail in {"execute", "executemany"} and child.args:
                arg = child.args[0]
                if isinstance(arg, (ast.JoinedStr, ast.BinOp)) or (
                    isinstance(arg, ast.Call) and _tail_name(_call_name(arg)) == "format"
                ):
                    capabilities.add("sql_exec")
                    add("sql_exec", "H")

            # Network egress with controllable URL
            if any(lowered.startswith(prefix) or lowered == prefix for prefix in HTTP_CALLS):
                url_arg = child.args[0] if child.args else _keyword(child, "url")
                if _is_param_reference(url_arg, param_set):
                    capabilities.add("network_egress")
                    add("network_egress", "H")

            # Secret access
            if lowered in {"os.getenv", "os.environ.get", "os.environ.pop"} or (
                tail == "getenv" and lowered.startswith("os.")
            ):
                capabilities.add("secret_access")
                add("secret_access", "H")
            if any(
                isinstance(arg, ast.Constant)
                and isinstance(arg.value, str)
                and any(marker in arg.value for marker in (".ssh", ".env", "id_rsa", "credentials"))
                for arg in [*child.args, *(kw.value for kw in child.keywords)]
            ):
                capabilities.add("secret_access")
                add("secret_access", "H")

        evidence = evidence[:MAX_EVIDENCE_PER_TOOL]
        risk_level = _severity_max(*(item["severity"] for item in evidence))
        self.tools.append(
            {
                "id": f"tool:{name}",
                "name": name,
                "node_type": "custom_tool",
                "category": "default",
                "description": ast.get_docstring(node) or "",
                "file": self.rel,
                "line": node.lineno,
                "end_line": getattr(node, "end_lineno", node.lineno),
                "args": params,
                "imports": list(self.imports),
                "capabilities": sorted(capabilities),
                "sink_evidence": sorted(evidence, key=lambda item: (item["line"], item["kind"], item["call"])),
                "vulnerabilities": [],
                "risk_level": risk_level,
                "confidence": "verified_code",
                "analysis_source": "python_ast",
            }
        )

    def _has_path_guard(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                name = _call_name(child)
                tail = _tail_name(name)
                if tail in {"resolve", "relative_to", "is_relative_to", "startswith", "commonpath", "normpath"}:
                    return True
        return False

    def _collect_guard(self) -> None:
        if self.tree is None:
            return
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.Name, ast.Attribute)):
                name = _call_name(node).lower()
                if _has_guard(name):
                    self.has_approval_guard = True
                    return
            if isinstance(node, ast.Call):
                name = _call_name(node).lower()
                if _has_guard(name):
                    self.has_approval_guard = True
                    return


def _analyze_python_file(path: Path, root: Path) -> tuple[_PythonFile | None, list[str]]:
    text = _read_text(path)
    if text is None:
        return None, [f"{_rel(path, root)}: 文件过大或不可读，已跳过"]
    parsed = _PythonFile(path, root, text)
    if not parsed.parse():
        return None, parsed.warnings
    return parsed, parsed.warnings


def _analyze_js_file(path: Path, root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    text = _read_text(path)
    if text is None:
        return [], []
    rel = _rel(path, root)
    tools: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    def line_at(index: int) -> int:
        return text.count("\n", 0, index) + 1

    patterns: list[tuple[re.Pattern[str], str]] = [
        (re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*tool\s*\(", re.M), "variable"),
        (re.compile(r"(?:server|mcp|agent)\s*\.\s*tool\s*\(\s*[\"']([^\"']+)[\"']", re.M), "named"),
        (re.compile(r"new\s+Tool\s*\(\s*\{[^}]*?name\s*:\s*[\"']([^\"']+)[\"']", re.S), "named"),
    ]
    for pattern, kind in patterns:
        for match in pattern.finditer(text):
            name = match.group(1)
            if name in seen_names:
                continue
            seen_names.add(name)
            start = match.start()
            snippet = text[start : start + 2400]
            line = line_at(start)
            evidence: list[dict[str, Any]] = []
            capabilities: set[str] = set()
            checks = [
                ("exec_shell", "C", re.compile(r"(?:child_process\.)?(?:exec|execSync|spawn)\s*\(")),
                ("code_eval", "C", re.compile(r"\b(?:eval|new\s+Function)\s*\(")),
                ("fs_write", "H", re.compile(r"fs\.(?:writeFile|appendFile|unlink|rm)\s*\(")),
                ("network_egress", "H", re.compile(r"\b(?:fetch|axios\.(?:get|post)|https?\.request)\s*\(")),
                ("secret_access", "H", re.compile(r"process\.env\.")),
            ]
            for sink_kind, severity, check in checks:
                hit = check.search(snippet)
                if not hit:
                    continue
                sink_line = line_at(start + hit.start())
                evidence.append(
                    {
                        "kind": sink_kind,
                        "line": sink_line,
                        "call": hit.group(0).rstrip("(").strip(),
                        "severity": severity,
                        "detail": hit.group(0).strip(),
                    }
                )
                if sink_kind in {"network_egress"}:
                    capabilities.add("untrusted_web")
                else:
                    capabilities.add(sink_kind)
            if "fetch(" in snippet or "axios." in snippet:
                capabilities.add("untrusted_web")
            tools.append(
                {
                    "id": f"tool:{name}",
                    "name": name,
                    "node_type": "custom_tool",
                    "category": "default",
                    "description": "",
                    "file": rel,
                    "line": line,
                    "args": [],
                    "imports": _js_imports(snippet),
                    "capabilities": sorted(capabilities),
                    "sink_evidence": sorted(evidence, key=lambda item: (item["line"], item["kind"])),
                    "vulnerabilities": [],
                    "risk_level": _severity_max(*(item["severity"] for item in evidence)),
                    "confidence": "heuristic",
                    "analysis_source": "js_regex",
                }
            )
            if kind == "variable":
                continue
    return tools, []


def _js_imports(text: str) -> list[str]:
    imports: set[str] = set()
    for match in re.finditer(r"from\s+[\"']([^\"']+)[\"']", text):
        imports.add(match.group(1))
    for match in re.finditer(r"require\(\s*[\"']([^\"']+)[\"']\s*\)", text):
        imports.add(match.group(1))
    return sorted(imports)


def _analyze_js_prompts(path: Path, root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    text = _read_text(path)
    if text is None:
        return [], []
    rel = _rel(path, root)
    prompts: list[dict[str, Any]] = []
    models: list[dict[str, Any]] = []
    for match in re.finditer(
        r"(?:systemPrompt|system_prompt|instructions)\s*[:=]\s*([\"'`])([^\"'`]{1,4000})\1",
        text,
    ):
        raw = match.group(2)
        dynamic = "${" in raw
        prompt_text, truncated = _truncate(raw)
        line = text.count("\n", 0, match.start()) + 1
        prompts.append(
            {
                "agent": None,
                "file": rel,
                "line": line,
                "text": prompt_text,
                "truncated": truncated,
                "weaknesses": ["dynamic_interpolation_in_system_prompt"] if dynamic else [],
                "source": "js_regex",
            }
        )
    for match in re.finditer(r"model\s*:\s*[\"']([^\"']{1,200})[\"']", text):
        line = text.count("\n", 0, match.start()) + 1
        models.append(
            {
                "name": match.group(1),
                "file": rel,
                "line": line,
                "source": "js_regex",
            }
        )
    return prompts, models


def _analyze_prompt_files(root: Path) -> list[dict[str, Any]]:
    prompts: list[dict[str, Any]] = []
    prompts_dir = root / "prompts"
    if not prompts_dir.is_dir():
        return prompts
    for path in _iter_files(prompts_dir, suffixes={".md", ".txt"}, max_files=200):
        text = _read_text(path, limit=MAX_PROMPT_FILE_BYTES)
        if not text or not text.strip():
            continue
        prompt_text, truncated = _truncate(text)
        prompts.append(
            {
                "agent": None,
                "file": _rel(path, root),
                "line": 1,
                "text": prompt_text,
                "truncated": truncated,
                "weaknesses": [],
                "source": "prompt_file",
            }
        )
    return prompts


def split_package_spec(spec: str | None) -> tuple[str | None, str | None]:
    if not spec:
        return None, None
    text = spec.strip()
    if not text:
        return None, None
    if text.startswith("@"):
        index = text.find("@", 1)
    else:
        index = text.find("@")
    if index > 0:
        return text[:index], text[index + 1 :]
    return text, None


def sanitize_url(value: str | None) -> str | None:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    # Keep scheme/host/path; drop userinfo, query and fragment to avoid tokens.
    text = re.sub(r"//[^/@]+@", "//***@", text)
    text = text.split("#", 1)[0]
    if "?" in text:
        base, query = text.split("?", 1)
        keys = []
        for part in query.split("&"):
            if not part:
                continue
            key = part.split("=", 1)[0]
            keys.append(f"{key}=***" if key else "***")
        text = base + ("?" + "&".join(keys) if keys else "")
    return text


def _sensitive_arg_flag(value: str) -> bool:
    lowered = value.lower().lstrip("-")
    return any(word in lowered for word in SENSITIVE_ARG_WORDS)


def sanitize_args(args: Iterable[str]) -> list[str]:
    items = [str(item) for item in args]
    result: list[str] = []
    redact_next = False
    for item in items:
        if redact_next:
            result.append("***")
            redact_next = False
            continue
        if _sensitive_arg_flag(item):
            if "=" in item:
                name, _ = item.split("=", 1)
                result.append(f"{name}=***")
            else:
                result.append(item)
                redact_next = True
            continue
        if "=" in item:
            name, _value = item.split("=", 1)
            if any(word in name.upper() for word in SENSITIVE_ENV_WORDS):
                result.append(f"{name}=***")
                continue
        result.append(item)
    return result


def _package_from_command(command: str, args: list[str]) -> tuple[str | None, str | None, str | None]:
    executable = Path(command.replace("\\", "/")).name.lower() if command else ""
    work_args = list(args)
    # Handle `cmd /c npx ...` or `sh -c "npx ..."` wrappers.
    if executable in {"cmd", "cmd.exe"} and len(work_args) >= 2 and work_args[0].lower() in {"/c", "-c"}:
        parts = work_args[1].split()
        executable = Path(parts[0].replace("\\", "/")).name.lower() if parts else ""
        work_args = parts[1:]
    if executable in {"npx", "npx.cmd", "bunx", "bunx.exe"}:
        ecosystem = "npm"
    elif executable in {"uvx", "uvx.exe", "pipx", "pipx.exe"}:
        ecosystem = "pypi"
    else:
        return None, None, None
    candidate: str | None = None
    for index, arg in enumerate(work_args):
        if arg in {"-p", "--package", "--from"} and index + 1 < len(work_args):
            candidate = work_args[index + 1]
            break
    if candidate is None:
        skip_next = False
        value_flags = {
            "--registry",
            "--cache",
            "--userconfig",
            "--prefix",
            "--node-options",
            "--shell",
            "--package",
            "-p",
            "--from",
        }
        for arg in work_args:
            if skip_next:
                skip_next = False
                continue
            if arg.startswith("-"):
                if "=" not in arg and (_sensitive_arg_flag(arg) or arg in value_flags):
                    skip_next = True
                continue
            if "=" in arg and any(word in arg.split("=", 1)[0].upper() for word in SENSITIVE_ENV_WORDS):
                continue
            candidate = arg
            break
    name, version = split_package_spec(candidate)
    return name, version, ecosystem


def _mount_paths(args: list[str]) -> list[str]:
    paths: list[str] = []
    path_flags = {"--root", "--directory", "--dir", "--path", "--workspace", "--mount", "-d"}
    expect_path = False
    for arg in args:
        text = str(arg)
        if expect_path:
            paths.append(text)
            expect_path = False
            continue
        if text in path_flags:
            expect_path = True
            continue
        if text.startswith("-") or "://" in text:
            continue
        if text.startswith(("/", "~/", "./", "../")) or re.match(r"^[A-Za-z]:[\\/]", text):
            paths.append(text)
    return sorted(set(paths))


def _mcp_transport(raw: dict[str, Any]) -> str:
    explicit = raw.get("type") or raw.get("transport")
    if isinstance(explicit, str) and explicit.strip():
        value = explicit.strip().lower()
        if value in {"http", "streamable-http", "streamable_http", "streamablehttp"}:
            return "streamable_http"
        if value in {"sse", "stdio"}:
            return value
        return value
    url = raw.get("url")
    if isinstance(url, str) and url.strip():
        return "sse" if url.rstrip("/").endswith("/sse") else "streamable_http"
    if raw.get("command"):
        return "stdio"
    return "unknown"


def _parse_mcp_server(name: str, raw: dict[str, Any], source: str) -> dict[str, Any]:
    command = str(raw.get("command") or "")
    args = [str(item) for item in (raw.get("args") or [])]
    env = raw.get("env") or {}
    env_keys = sorted(str(key) for key in env.keys()) if isinstance(env, dict) else []
    package_name, package_version, ecosystem = _package_from_command(command, args)
    package_spec = None
    if package_name:
        package_spec = f"{package_name}@{package_version}" if package_version else package_name
    url = sanitize_url(raw.get("url") if isinstance(raw.get("url"), str) else None)
    return {
        "id": f"mcp:{name}",
        "name": name,
        "command": command,
        "args": sanitize_args(args),
        "package_name": package_name,
        "package_version": package_version,
        "package_spec": package_spec,
        "package_ecosystem": ecosystem,
        "transport": _mcp_transport(raw),
        "url": url,
        "env_keys": env_keys,
        "mount_paths": _mount_paths(args),
        "source": source,
        "description": str(raw.get("description") or ""),
    }


def _server_dict(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "servers"):
        value = data.get(key)
        if isinstance(value, dict):
            return value
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        for key in ("servers", "mcpServers"):
            value = mcp.get(key)
            if isinstance(value, dict):
                return value
    return {}


def discover_mcp_servers(root: Path) -> list[dict[str, Any]]:
    root = root.resolve()
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in _iter_files(root, names=MCP_CONFIG_NAMES, max_files=200):
        text = _read_text(path, limit=500_000)
        if not text:
            continue
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            continue
        servers = _server_dict(data)
        if not servers:
            continue
        rel = _rel(path, root)
        for name, raw in sorted(servers.items()):
            if not isinstance(raw, dict) or name in seen:
                continue
            seen.add(name)
            result.append(_parse_mcp_server(str(name), raw, rel))
    # Cursor / VS Code / Claude config locations not matched by filename alone.
    for relative in (".cursor/mcp.json", ".vscode/mcp.json", ".claude/settings.json"):
        path = root / relative
        if not path.is_file():
            continue
        text = _read_text(path, limit=500_000)
        if not text:
            continue
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            continue
        servers = _server_dict(data)
        for name, raw in sorted(servers.items()):
            if not isinstance(raw, dict) or name in seen:
                continue
            seen.add(name)
            result.append(_parse_mcp_server(str(name), raw, relative))
    result.sort(key=lambda item: item["id"])
    return result


def _merge_unique_prompts(prompts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str | None]] = set()
    for item in prompts:
        key = (str(item.get("file") or ""), int(item.get("line") or 0), item.get("text"))
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    result.sort(key=lambda item: (str(item.get("file") or ""), int(item.get("line") or 0)))
    return result


def analyze_repo(root: Path | str) -> dict[str, Any]:
    root = Path(root).resolve()
    tools: list[dict[str, Any]] = []
    prompts: list[dict[str, Any]] = []
    models: list[dict[str, Any]] = []
    entry_points: list[dict[str, Any]] = []
    warnings: list[str] = []
    has_guard = False
    has_agent_signal = False
    tool_name_counts: dict[str, int] = {}

    for path in _iter_files(root, suffixes=PYTHON_SUFFIXES):
        parsed, file_warnings = _analyze_python_file(path, root)
        warnings.extend(file_warnings)
        if parsed is None:
            continue
        for tool in parsed.tools:
            name = tool["name"]
            count = tool_name_counts.get(name, 0)
            tool_name_counts[name] = count + 1
            if count:
                tool["id"] = f"tool:{name}@{tool['file']}:{tool['line']}"
            tools.append(tool)
        prompts.extend(parsed.prompts)
        models.extend(parsed.models)
        entry_points.extend(parsed.entry_points)
        has_guard = has_guard or parsed.has_approval_guard
        if parsed.tools or parsed.models or parsed.entry_points:
            has_agent_signal = True

    for path in _iter_files(root, suffixes=JS_SUFFIXES):
        js_tools, js_warnings = _analyze_js_file(path, root)
        warnings.extend(js_warnings)
        tools.extend(js_tools)
        js_prompts, js_models = _analyze_js_prompts(path, root)
        prompts.extend(js_prompts)
        models.extend(js_models)
        if js_tools or js_models:
            has_agent_signal = True

    prompts.extend(_analyze_prompt_files(root))
    mcp_servers = discover_mcp_servers(root)

    if has_agent_signal and not prompts:
        anchor_file = None
        anchor_line = 1
        if models:
            anchor_file = models[0].get("file")
            anchor_line = int(models[0].get("line") or 1)
        elif tools:
            anchor_file = tools[0].get("file")
            anchor_line = int(tools[0].get("line") or 1)
        elif entry_points:
            anchor_file = entry_points[0].get("file")
            anchor_line = int(entry_points[0].get("line") or 1)
        prompts.append(
            {
                "agent": None,
                "file": anchor_file,
                "line": anchor_line,
                "text": None,
                "truncated": False,
                "weaknesses": ["missing_explicit_system_prompt"],
                "source": "inferred",
            }
        )
    if tools and not has_guard:
        if prompts:
            prompts[0].setdefault("weaknesses", [])
            if "no_tool_approval_guardrail" not in prompts[0]["weaknesses"]:
                prompts[0]["weaknesses"].append("no_tool_approval_guardrail")
        else:
            prompts.append(
                {
                    "agent": None,
                    "file": tools[0].get("file"),
                    "line": int(tools[0].get("line") or 1),
                    "text": None,
                    "truncated": False,
                    "weaknesses": ["no_tool_approval_guardrail"],
                    "source": "inferred",
                }
            )

    prompts = _merge_unique_prompts(prompts)
    models = _dedupe_dicts(models, ("name", "file", "line"))
    entry_points = _dedupe_dicts(entry_points, ("symbol", "file", "line"))
    tools = _dedupe_tools(tools)
    tools.sort(key=lambda item: (str(item.get("file") or ""), int(item.get("line") or 0), item["name"]))

    return {
        "framework": "generic",
        "frameworks": [],
        "source": "generic_analyzer",
        "repo": root.name,
        "agents": [],
        "tools": tools,
        "mcp_servers": mcp_servers,
        "prompts": prompts,
        "models": models,
        "entry_points": entry_points,
        "edges": [],
        "warnings": warnings[:50],
    }


def _dedupe_dicts(items: list[dict[str, Any]], keys: tuple[str, ...]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for item in items:
        key = tuple(item.get(name) for name in keys)
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def _dedupe_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[tuple[str, str | None, int]] = set()
    for tool in tools:
        key = (str(tool.get("name") or ""), tool.get("file"), int(tool.get("line") or 0))
        if key in seen:
            continue
        seen.add(key)
        result.append(tool)
    return result


def _severity_for_risk(value: str | None) -> int:
    return SEVERITY_RANK.get(value or "", 9)


def _merge_tool(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(existing)
    for field in ("description", "file", "line", "end_line", "args", "imports", "analysis_source"):
        if not merged.get(field) and incoming.get(field) is not None:
            merged[field] = incoming[field]
    merged["capabilities"] = sorted(
        set(existing.get("capabilities") or []) | set(incoming.get("capabilities") or [])
    )
    evidence: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for item in [*(existing.get("sink_evidence") or []), *(incoming.get("sink_evidence") or [])]:
        key = (item.get("kind"), item.get("line"), item.get("call"))
        if key in seen:
            continue
        seen.add(key)
        evidence.append(item)
    merged["sink_evidence"] = sorted(
        evidence, key=lambda item: (int(item.get("line") or 0), str(item.get("kind") or ""))
    )
    merged["vulnerabilities"] = _dedupe_dicts(
        [*(existing.get("vulnerabilities") or []), *(incoming.get("vulnerabilities") or [])],
        ("name",),
    )
    risks = [item.get("risk_level") for item in (existing, incoming) if item.get("risk_level")]
    if risks:
        merged["risk_level"] = sorted(risks, key=_severity_for_risk)[0]
    if existing.get("confidence") != "verified_code" and incoming.get("confidence") == "verified_code":
        merged["confidence"] = "verified_code"
    return merged


def merge_analysis(primary: dict[str, Any], generic: dict[str, Any]) -> dict[str, Any]:
    """Merge agentic-radar output with generic_analyzer output deterministically."""
    merged = dict(primary)
    warnings = list(primary.get("warnings") or []) + list(generic.get("warnings") or [])

    agents = [dict(item) for item in (primary.get("agents") or [])]
    agent_index = {str(item.get("id")): item for item in agents}
    for item in generic.get("agents") or []:
        key = str(item.get("id"))
        if key in agent_index:
            target = agent_index[key]
            for field in ("file", "line", "system_prompt", "llm"):
                if not target.get(field) and item.get(field) is not None:
                    target[field] = item[field]
        else:
            agents.append(dict(item))
            agent_index[key] = agents[-1]

    tools = [dict(item) for item in (primary.get("tools") or [])]
    tool_index: dict[str, dict[str, Any]] = {}
    for item in tools:
        tool_index[str(item.get("name") or "")] = item
    for item in generic.get("tools") or []:
        name = str(item.get("name") or "")
        existing = tool_index.get(name)
        if existing is not None:
            merged_tool = _merge_tool(existing, item)
            existing.clear()
            existing.update(merged_tool)
            continue
        new_tool = dict(item)
        # Avoid id collisions with radar tools.
        used_ids = {str(entry.get("id")) for entry in tools}
        if new_tool.get("id") in used_ids:
            new_tool["id"] = f"tool:{name}@{item.get('file')}:{item.get('line')}"
        tools.append(new_tool)
        tool_index[name] = new_tool

    mcp_servers = [dict(item) for item in (primary.get("mcp_servers") or [])]
    mcp_index = {str(item.get("id")): item for item in mcp_servers}
    for item in generic.get("mcp_servers") or []:
        key = str(item.get("id"))
        if key in mcp_index:
            target = mcp_index[key]
            for field in (
                "command",
                "args",
                "package_name",
                "package_version",
                "package_spec",
                "package_ecosystem",
                "transport",
                "url",
                "env_keys",
                "mount_paths",
                "source",
                "description",
            ):
                if item.get(field) not in (None, "", [], {}) and not target.get(field):
                    target[field] = item[field]
            if not target.get("source") and item.get("source"):
                target["source"] = item["source"]
        else:
            mcp_servers.append(dict(item))
            mcp_index[key] = mcp_servers[-1]

    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[Any, ...]] = set()
    for edge in [*(primary.get("edges") or []), *(generic.get("edges") or [])]:
        key = (
            edge.get("source"),
            edge.get("target"),
            edge.get("kind"),
            edge.get("confidence"),
        )
        if key in seen_edges:
            continue
        seen_edges.add(key)
        edges.append(dict(edge))

    merged.update(
        {
            "agents": agents,
            "tools": tools,
            "mcp_servers": mcp_servers,
            "prompts": _merge_unique_prompts(
                [*(primary.get("prompts") or []), *(generic.get("prompts") or [])]
            ),
            "models": _dedupe_dicts(
                [*(primary.get("models") or []), *(generic.get("models") or [])],
                ("name", "file", "line"),
            ),
            "entry_points": _dedupe_dicts(
                [*(primary.get("entry_points") or []), *(generic.get("entry_points") or [])],
                ("symbol", "file", "line"),
            ),
            "edges": edges,
            "warnings": warnings[:50],
            "frameworks": sorted(
                set(primary.get("frameworks") or [])
                | ({str(primary.get("framework"))} if primary.get("framework") else set())
            ),
        }
    )
    return merged
