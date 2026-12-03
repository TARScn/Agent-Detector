"""stdio MCP process correlation: does a declared server have a live process?

Config discovery proves a client *declares* e.g. ``filesystem`` with some
interpreter command; this module checks whether a matching process is alive
right now and whether an Agent client process sits in its ancestor chain —
the shape ``client → launcher → interpreter → MCP server`` predicts. Command
basenames alone are weak evidence, so the status vocabulary stays honest:
``correlated`` needs the ancestor proof, ``running_unlinked`` means a matching
process exists without one, ``ambiguous`` means several candidates,
``not_running`` means none. A stdio server only runs while its client runs,
so ``not_running`` is informational, never an absence verdict.

Launchers matter: a config command of ``npx``/``uvx``/``bunx`` usually starts
a resident ``node``/``python`` child. Matching therefore looks through the
launcher's argv and a bounded ancestor/descendant window, using non-sensitive
package/entry-script tokens from the config to keep multiple aliases apart.
A ``docker`` launcher is recognized but never claimed as correlated: the
server runs inside the container, outside this host's process tree.

C10: commands/tokens are re-read from the config in memory for matching and
never persisted — the persisted result is statuses and pids only.
"""
from __future__ import annotations

from dataclasses import dataclass

from agent_detector.contracts.models import HostFacts
from agent_detector.domains.discovery.sources.mcp import McpConfigReference

# Ancestor walk depth: client → shell → interpreter → server fits easily.
_MAX_ANCESTORS = 8
_MAX_REFS = 200

# Process names that are meaningful as a stdio MCP process. Wrappers are
# expanded to their resident children; docker is explicitly not expanded
# across the container boundary.
_RESIDENT = {"node", "nodejs", "python", "python3", "python3.10",
             "python3.11", "python3.12", "python3.13", "bun", "deno",
             "java", "ruby"}
_LAUNCHERS = {"npx", "npm", "pnpm", "yarn", "bunx", "uvx", "uv", "docker"}
_WRAPPERS = {"cmd", "powershell", "pwsh"}


@dataclass(frozen=True)
class StdioCorrelation:
    ref: McpConfigReference
    status: str            # correlated / running_unlinked / ambiguous / not_running
    pids: tuple[int, ...] = ()


def correlate_stdio_processes(refs: list[McpConfigReference], facts: HostFacts,
                              agent_pids: set[int],
                              home=None, hints=()) -> list[StdioCorrelation]:
    """Correlate every stdio reference against the process snapshot.

    ``hints`` are the in-memory launch facts produced by
    structured_mcp_extract in the same scan; every stdio ref is expected to
    carry one (a ref without a hint is unreadable this round and reports
    ``not_running``).
    """
    results: list[StdioCorrelation] = []
    stdio_refs = [ref for ref in refs if ref.transport == "stdio"][:_MAX_REFS]
    if not stdio_refs:
        return results

    hint_by_key = {hint.ref_key: hint for hint in (hints or ())}
    processes = {proc.pid: proc for proc in facts.processes}
    index = _ProcessIndex(processes)
    for ref in stdio_refs:
        hint = hint_by_key.get((ref.client, ref.config_path, ref.name))
        if hint is None:
            results.append(StdioCorrelation(ref=ref, status="not_running"))
            continue
        command = _base_name(hint.command)
        candidates = index.candidates(command, hint.tokens)
        if not candidates:
            results.append(StdioCorrelation(ref=ref, status="not_running"))
            continue
        best = max(candidates.values())
        top = sorted(pid for pid, score in candidates.items() if score == best)
        if len(top) > 1:
            # A custom alias often appears verbatim in the command line; use it
            # only to narrow an otherwise tied candidate set.
            name = ref.name.lower()
            narrowed = [pid for pid in top
                        if name in _chain_text(processes[pid])]
            if narrowed:
                top = narrowed
        linked = [pid for pid in top
                  if _has_agent_ancestor(pid, processes, agent_pids)]
        if linked:
            # A docker launcher is visible on the host, but the actual server
            # lives in the container; never turn that into a correlated claim.
            if all(_is_docker_launcher(pid, processes) for pid in linked):
                status = ("running_unlinked" if len(linked) == 1 else "ambiguous")
            else:
                status = "correlated" if len(linked) == 1 else "ambiguous"
            results.append(StdioCorrelation(ref=ref, status=status,
                                            pids=tuple(sorted(linked))))
            continue
        status = "running_unlinked" if len(top) == 1 else "ambiguous"
        results.append(StdioCorrelation(ref=ref, status=status,
                                        pids=tuple(sorted(top))))
    return results


def _base_name(value: str) -> str:
    """Executable basename without a Windows launcher extension, so a config
    command ``node`` matches the process name ``node.exe``."""
    base = value.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def _proc_bases(proc) -> set[str]:
    bases = {_base_name(proc.name)} if proc.name else set()
    if proc.exe:
        bases.add(_base_name(proc.exe))
    if proc.cmdline:
        bases.add(_base_name(str(proc.cmdline[0])))
    return {base for base in bases if base}


def _chain_text(proc) -> str:
    return " ".join(str(part) for part in (proc.cmdline or ())).lower()


class _ProcessIndex:
    """Small in-memory index over one host snapshot."""

    def __init__(self, processes: dict):
        self.processes = processes
        self.children: dict[int, list[int]] = {}
        for pid, proc in processes.items():
            if proc.ppid is not None:
                self.children.setdefault(proc.ppid, []).append(pid)
        self._bases = {pid: _proc_bases(proc) for pid, proc in processes.items()}

    def descendants(self, root: int) -> list[int]:
        found: list[int] = []
        frontier = [root]
        seen = {root}
        for _ in range(_MAX_ANCESTORS):
            next_frontier: list[int] = []
            for pid in frontier:
                for child in self.children.get(pid, ()):
                    if child in seen:
                        continue
                    seen.add(child)
                    found.append(child)
                    next_frontier.append(child)
            frontier = next_frontier
            if not frontier:
                break
        return found

    def candidates(self, command: str, tokens: tuple[str, ...]) -> dict[int, int]:
        """Pid -> score, using direct command matches, launcher expansion and
        package/entry tokens. Only the best-scoring pids are compared later."""
        scores: dict[int, int] = {}
        roots: set[int] = set()
        for pid, bases in self._bases.items():
            if command in bases:
                roots.add(pid)
            elif bases & _WRAPPERS:
                text = _chain_text(self.processes[pid])
                if command in text:
                    roots.add(pid)
        for root in roots:
            resident = [pid for pid in self.descendants(root)
                        if self._bases[pid] & _RESIDENT]
            # Linux execs npx/uvx directly, so the launcher process itself
            # carries the config command as its name. That is not a direct
            # server match: without the ref's package/path tokens every
            # launcher of that kind would tie for every alias (and a
            # token-less canary entry would match all of them).
            direct = (command in self._bases[root]
                      and not (self._bases[root]
                               & (_LAUNCHERS | _WRAPPERS)))
            if resident:
                for pid in resident:
                    hits = len(self._token_set(pid, tokens)
                               | self._token_set(root, tokens))
                    # A wrapper (npx/cmd) must prove the ref's package/entry
                    # token belongs to its child; otherwise every npx alias
                    # would match every other alias's process.
                    if tokens and not direct and hits == 0:
                        continue
                    if direct:
                        score = 100 + hits * 10
                    elif tokens:
                        score = hits * 10 + 1
                    else:
                        score = 3
                    scores[pid] = max(scores.get(pid, 0), score)
                continue
            if tokens and not direct and self._token_hits(root, tokens) == 0:
                continue
            # No resident child: keep the launcher/wrapper as weak evidence,
            # except docker, which can only ever be running_unlinked.
            if direct:
                score = 100
            elif tokens:
                score = self._token_hits(root, tokens) * 10 + 1
            else:
                score = 1
            scores[root] = max(scores.get(root, 0), score)

        for pid, bases in self._bases.items():
            if not (bases & _RESIDENT):
                continue
            hits = self._token_hits(pid, tokens)
            if not hits:
                continue
            scores[pid] = max(scores.get(pid, 0), hits * 10)
        return scores

    def _token_hits(self, pid: int, tokens: tuple[str, ...]) -> int:
        return len(self._token_set(pid, tokens))

    def _token_set(self, pid: int, tokens: tuple[str, ...]) -> set[str]:
        if not tokens:
            return set()
        text = _chain_text(self.processes[pid])
        slash_text = text.replace("\\", "/")
        return {token for token in tokens
                if token in text or token in slash_text
                or token.replace("\\", "/") in slash_text}


def _is_docker_launcher(pid: int, processes: dict) -> bool:
    proc = processes.get(pid)
    if proc is None:
        return False
    bases = _proc_bases(proc)
    if "docker" in bases:
        return True
    # A cmd.exe wrapper around docker.exe carries the launcher in its argv.
    return bool(bases & _WRAPPERS) and "docker" in _chain_text(proc)


def _has_agent_ancestor(pid: int, processes: dict,
                        agent_pids: set[int]) -> bool:
    seen: set[int] = set()
    current = pid
    for _ in range(_MAX_ANCESTORS):
        proc = processes.get(current)
        if proc is None or proc.ppid is None:
            return False
        parent = proc.ppid
        if parent in agent_pids:
            return True
        if parent in seen:  # pid reuse cycle guard
            return False
        seen.add(parent)
        current = parent
    return False
