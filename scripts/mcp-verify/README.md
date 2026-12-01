# MCP verification harness (Windows sandbox)

Local, repeatable validation of MCP config discovery → stdio correlation →
protocol probing → poisoning/drift alerts. It uses a temporary HOME and
loopback targets only: no real Agent config and no outbound network.

## Run

```bash
cd J:\Agent-Detector-mcp-2026
python scripts/mcp-verify/run_verify.py --report mcp-verify-report.md
```

The script prints a truth-ledger table and writes the same Markdown report.
Exit code is non-zero if any truth entry fails.

## Targets

`targets.py` starts real loopback servers for:

- strict `2026-07-28` clean + poisoned/rug-pull target
- `2025-11-25` with session and two-page `tools/list`
- legacy SSE (`2025-06-18`)
- `401`
- plain non-MCP HTTP
- a forwarding proxy to the clean target

Every request is recorded (method + User-Agent). The scanner's UA is
`AgentDetector/0.3`; the report asserts zero `tools/call`.

## Sandbox configs

`run_verify.py` writes temporary configs for Claude Code, Codex CLI, OpenCode
(`mcp.servers`), ZCode (nested `mcp`), VS Code user settings, and Cursor, plus
a project `.vscode/mcp.json` parser assertion. It injects canary credentials
into URL query and stdio args, then searches the SQLite dump and API JSON for
them.

## Truth and metrics

The truth ledger covers 21 references: probe status/protocol/tool counts for
HTTP targets, `correlated` + PID for stdio aliases, `running_unlinked` for the
tree-external process and docker launcher, `not_running` for the canary-only
entry, and `skipped` for disabled/remote entries.

The report includes probe/stdio pass counts, correlated rate, ambiguous count,
poisoning TPR/FPR, scan duration, `tools/call`, canary hits, idempotency, and
the three-scan rug-pull check (`desc_hash` changes, `schema_hash` stable).

## Linux supplement

On the validation VM (`xubuntu@192.168.106.131`), deploy `src/` plus this
directory and run with the existing venv:

```bash
PYTHONPATH=$HOME/agent-detector-mcp-2026/src \
  /home/xubuntu/agent-detector/.venv/bin/python \
  scripts/mcp-verify/linux_verify.py --report ~/mcp-verify-linux.md
```

`linux_verify.py` starts a real container from a local Python image, publishes
`127.0.0.1:18124`, points a temporary Claude config at it, and checks:

- container-published endpoint `verified` on `2026-07-28`, tool list + poisoning
- `DockerPortResolver` maps the published port to the same container ID
- scanner logs contain zero `tools/call`
- canary query is absent from API JSON and SQLite
- Tetragon service is active; socket access is root-only, so event visibility
  is reported separately (`tetragon_events_visible`)

Current Linux result: probe verified, resolver matched, poisoning alert
present, `tools/call=0`, canary=0, `container_attribution=false` (the known
container-entity join gap), Tetragon active but not readable by `xubuntu`.

## Known gaps (reported, not treated as failures)

- Undeclared/shadow MCP is not discovered (config-driven scan).
- Container MCP is not attributed to the container entity; `DockerPortResolver`
  is currently used by netmon only.
- Probe failure overwrites protocol/server identity; last-known + "未复核" is
  not implemented.
- `replay_scan_evidence` replays the asset/claim ledger, not MCP refs/snapshots.
- observations/claims grow per scan by design; refs/snapshots/alerts are the
  idempotent rows.
- The console shows tool count/poison badges, not sanitized descriptions.

## Linux supplement

For container MCP, Docker port attribution and Tetragon, run the same truth
ledger against a Linux VM with Docker. The current harness deliberately keeps
`docker_enabled=False`; add a compose target and a Docker port-join assertion
before claiming container attribution.
