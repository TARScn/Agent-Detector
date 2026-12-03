"""Docker 容器内的 Agent 发现与识别（Docker Core）。

链路（设计第三节）：Docker API 枚举全部容器（含已停止）→ 基础信息采集
（镜像 / 启动命令 / top 进程）→ 候选筛选 → 容器内静态文件与依赖元数据 →
框架与版本识别 → 资产与证据。全程只读 API，绝不 docker exec。

诚实规则在容器场景的延续：

* 依赖命中只证明框架*环境*（INSTALLED）。容器运行且存在进程证据时才由
  detect_frameworks 的"单一框架才挂进程"规则升级 RUNNING；已停止（或拿
  不到进程列表）的容器永不 RUNNING —— 静态指纹能回答"容器里有什么框架"，
  不能证明 Agent 正在执行任务。
* 一个容器是一个项目边界：容器内全部进程归属该应用（类比宿主路径上的
  venv），这是容器场景下进程→项目归属的等价物。
* 版本出处链：已安装包元数据 > 锁定文件 > 声明依赖 > 镜像标签 > UNKNOWN，
  任何一级都读不到就返回 UNKNOWN，绝不猜测。

客户端识别在容器内由通用容器 client 机制承担：client_rule 声明 ``container``
段（npm 全局根 / python 项目根 / 配置文件 / 进程 token / 镜像关键词），本模块
按规则定向只读探测 —— 宿主与容器共用同一条产品规则（OpenClaw、n8n、Dify 均
走此机制）。一个容器可以产出多个框架资产；同一框架出现在多个容器时是彼此
独立的资产（scope 含容器短 ID）。声明 ``compose_scope`` 的产品（多容器部署，
如 Dify）按 compose 项目归并为一个实体资产，避免清单出现多行同名产品。
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import tomllib
from dataclasses import dataclass, field
from importlib.resources import files as resource_files
from pathlib import Path, PurePosixPath

import yaml

from agent_detector.infra.config import (DOCKER_ARCHIVE_BYTE_CAP,
                                        DOCKER_ARCHIVE_TIME_CAP_S,
                                        DOCKER_MAX_CONTAINERS,
                                        DOCKER_READ_MAX_BYTES,
                                        DOCKER_TIMEOUT_S)
from agent_detector.contracts.enums import AssetState, AssetType, EvidenceKind, VersionSource
from agent_detector.contracts.identity import build_asset_id
from agent_detector.contracts.models import (ComponentInfo, DetectedAsset, Evidence, ProcessInfo,
                                        ProjectInfo, VersionInfo)
from agent_detector.contracts.manifest import ContainerProduct
from agent_detector.contracts.security import redact
from agent_detector.infra.docker import client as dockerapi
from agent_detector.domains.discovery.sources.deps import (components_from_lock_text,
                                                   components_from_package_json_text,
                                                   components_from_pyproject_text,
                                                   components_from_requirements_text,
                                                   interest_names,
                                                   metadata_component,
                                                   normalize_name)
from agent_detector.infra.docker.client import (ContainerBrief, DockerStalled,
                                                        DockerUnavailable, TopProcess)
from agent_detector.domains.discovery.sources.frameworks import ApplicationBundle, detect_frameworks
from agent_detector.infra.docker.probe_cache import (
    ProbeCache,
    ProbeCacheStore,
)

logger = logging.getLogger(__name__)

_PACKAGED_HINTS = resource_files("agent_detector.domains.discovery").joinpath("data/docker_hints.yaml")

# 与 data/docker_hints.yaml 保持一致；YAML 不可读时降级到这里（筛选只影响
# 成本，降级为内置默认而不是空集，避免整条通道静默失效）。
_DEFAULT_HINTS: dict[str, set[str]] = {
    "image_keywords": {"agent", "agentic", "langchain", "langgraph", "crewai", "autogen",
                       "openclaw", "claude", "codex", "cursor", "opencode", "hermes",
                       "openai", "anthropic", "llm"},
    "command_tokens": {"langchain", "langgraph", "langgraph_cli", "crewai", "autogen",
                       "openclaw"},
    "runtime_image_bases": {"python", "python3", "node", "nodejs"},
    "runtime_process_names": {"python", "python3", "node", "nodejs", "npm", "npx",
                              "bun", "deno", "uvicorn", "gunicorn"},
}
_NODE_RUNTIME_NAMES = {"node", "nodejs", "npm", "npx", "bun", "deno"}

_PROJECT_ROOT_CANDIDATES = ("/app", "/workspace", "/srv", "/opt/app", "/usr/src/app")
_PYTHON_VERSION_PROBE = tuple(f"3.{minor}" for minor in range(14, 7, -1))
_IMAGE_TAG_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+){0,3})$")
_PYTHON_IN_CMDLINE_RE = re.compile(r"python3\.(\d+)")

_CMDLINE_TEXT_LIMIT = 400

# 已安装(3) > 锁定(2) > 声明(1)，与 deps.scan_project_dependencies 同一出处排序。
_PROVENANCE_RANK = {VersionSource.PACKAGE_METADATA: 3,
                    VersionSource.LOCKED: 2,
                    VersionSource.DECLARED: 1}


@dataclass
class DockerScanOutcome:
    """One docker stage result: bundles + client assets + inventory context."""

    bundles: list[ApplicationBundle] = field(default_factory=list)
    assets: list[DetectedAsset] = field(default_factory=list)  # client assets (e.g. OpenClaw)
    container_links: dict[str, dict] = field(default_factory=dict)
    containers_seen: list[str] = field(default_factory=list)
    candidates_seen: list[str] = field(default_factory=list)
    # compose 项目名，来自 list 层面的标签——深探测失联也成立（T2 降级证据
    # 的依据），而 container_links 只有识别成功才产出。
    projects_seen: set[str] = field(default_factory=set)
    stats: dict = field(default_factory=lambda: {"containers_total": 0, "candidates": 0,
                                                 "agents": 0, "error": None})


def load_docker_hints(data_file: Path | str | None = None) -> dict[str, set[str]]:
    """Candidate-screening hints; a broken YAML degrades to the built-ins."""
    hints = {key: set(values) for key, values in _DEFAULT_HINTS.items()}
    target = Path(data_file) if data_file else Path(str(_PACKAGED_HINTS))
    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeError, yaml.YAMLError):
        logger.warning("docker_hints.yaml unreadable; using built-in hints")
        return hints
    for key in hints:
        values = raw.get(key)
        if isinstance(values, list):
            hints[key] = {str(value).strip().lower() for value in values
                          if str(value).strip()}
    return hints


def scan_docker_agents(framework_rules: list, hostname: str, *,
                       container_products: tuple = (),
                       client_rules: list | tuple = (),
                       client=None,
                       snapshot=None,
                       hints: dict[str, set[str]] | None = None,
                       max_containers: int = DOCKER_MAX_CONTAINERS,
                       read_max_bytes: int = DOCKER_READ_MAX_BYTES,
                       archive_byte_cap: int = DOCKER_ARCHIVE_BYTE_CAP,
                       archive_time_cap: float = DOCKER_ARCHIVE_TIME_CAP_S,
                       probe_cache_store: ProbeCacheStore | None = None,
                       engine_key: str = "local",
                       ) -> DockerScanOutcome:
    """Enumerate every container, screen candidates, identify agents inside.

    Screening runs on the brief (image/command/runtime-from-image) first;
    ``docker top`` is only fetched when the brief misses (to screen process
    tokens) or for candidates (RUNNING claims and process evidence) — the
    daemon-heavy call never runs for plain containers (T3).

    ``probe_cache_store`` enables the T1 content cache: deep ops (archive
    reads, existence probes, site-packages enumeration) are keyed by the
    container image's digest and reused across scans until the TTL lapses.

    ``container_products`` carry the manifest ``container`` sections that
    drive the generic container-client loop. ``snapshot`` is the shared
    per-scan Docker session: when present its cached container list and
    ``docker top`` output replace repeated daemon calls. Daemon/SDK problems
    raise nothing: they degrade into ``stats["error"]`` so the scan continues
    and the inventory's stale verification knows the docker channel said
    nothing this round. A stalled operation (watchdog timeout — npipe reads
    cannot be interrupted) marks the round ``stalled`` and records the
    container in ``stats["degraded"]`` so the inventory can re-confirm what
    the list *did* prove (the container exists) without letting the round
    conclude absence.
    """
    outcome = DockerScanOutcome()
    if client_rules:
        # Transitional bridge: the legacy engine still passes ClientRule
        # objects; the manifest path passes ContainerProduct directly.
        container_products = tuple(container_products) + tuple(
            ContainerProduct(id=rule.id, name=rule.name,
                             asset_type=rule.asset_type,
                             confidence=rule.confidence,
                             container=rule.container)
            for rule in client_rules
            if getattr(rule, "container", None) is not None)
    if client is None:
        try:
            client = dockerapi.build_client(DOCKER_TIMEOUT_S)
        except DockerUnavailable as exc:
            outcome.stats = {"containers_total": 0, "candidates": 0, "agents": 0,
                             "error": str(exc)}
            return outcome
    hints = _with_rule_keywords({key: set(values) for key, values
                                 in (hints or load_docker_hints()).items()},
                                container_products)
    interest = interest_names({name for rule in framework_rules
                               for name in (*rule.dependencies.any,
                                             *rule.dependencies.all)})
    try:
        containers = (snapshot.list_containers() if snapshot is not None
                      else dockerapi.list_all_containers(client,
                                                         max_containers))
    except Exception as exc:
        logger.warning("docker container listing failed: %s", exc)
        outcome.stats = {"containers_total": 0, "candidates": 0, "agents": 0,
                         "error": f"容器枚举失败: {exc}"}
        return outcome

    outcome.containers_seen = [brief.container_id for brief in containers]
    outcome.projects_seen = {
        project for project in
        ((brief.labels or {}).get("com.docker.compose.project", "")
         for brief in containers)
        if project}
    cache_stats: dict[str, int] = {}
    degraded: set[str] = set()
    errors: list[dict] = []
    stalled = False
    for brief in containers:
        # 先用 brief 筛（镜像/命令/镜像基础运行时）：大多数容器在这里就能
        # 定候选，重 daemon 的 docker top 不必为 nginx/redis 之类白跑（T3）。
        reasons = screen_candidate(brief, hints, [])
        top: list[TopProcess] = []
        if not reasons and brief.state == "running":
            try:
                top = _top_processes(snapshot, client, brief.container_id)
            except DockerStalled as exc:
                stalled = True
                degraded.add(brief.container_id)
                errors.append({"container": brief.short_id, "error": str(exc)})
                continue
            except Exception as exc:
                logger.warning("container %s: top failed: %s", brief.short_id, exc)
                top = []
            reasons = screen_candidate(brief, hints, top)
        if not reasons:
            continue
        outcome.candidates_seen.append(brief.container_id)
        if brief.state == "running" and not top:
            # 候选需要活进程表：RUNNING 证据、进程形态的命中理由都出自这里。
            try:
                top = _top_processes(snapshot, client, brief.container_id)
            except DockerStalled as exc:
                # 进程表拿不到：RUNNING 无从谈起。从候选集摘掉，生命周期复核
                # 不得据此判"容器内已卸载"（那是硬删）；整条通道降级为本轮
                # 不作复核（全局守卫保留）。
                stalled = True
                degraded.add(brief.container_id)
                outcome.candidates_seen.remove(brief.container_id)
                errors.append({"container": brief.short_id, "error": str(exc)})
                continue
            except Exception as exc:
                logger.warning("container %s: top failed: %s", brief.short_id, exc)
                top = []
            else:
                reasons = screen_candidate(brief, hints, top)
        try:
            cache = ProbeCache(probe_cache_store, engine_key=engine_key,
                               image_id=brief.image_id,
                               container_id=brief.container_id,
                               stats=cache_stats)
            bundles, clients, links = _identify_container(
                client, brief, top, reasons=reasons, hostname=hostname,
                framework_rules=framework_rules,
                container_products=container_products,
                interest=interest, hints=hints, cache=cache,
                read_max_bytes=read_max_bytes, archive_byte_cap=archive_byte_cap,
                archive_time_cap=archive_time_cap)
        except DockerStalled as exc:
            # 深扫没有真正完成：从候选集摘掉，生命周期复核不得据此判
            # "容器内已卸载"（那是硬删）；整条通道降级为本轮不作复核。
            stalled = True
            degraded.add(brief.container_id)
            outcome.candidates_seen.remove(brief.container_id)
            errors.append({"container": brief.short_id, "error": str(exc)})
            continue
        except Exception as exc:  # per-container isolation, like a detector
            logger.warning("container %s identification failed: %s",
                           brief.short_id, exc)
            errors.append({"container": brief.short_id, "error": str(exc)})
            continue
        outcome.bundles.extend(bundles)
        outcome.assets.extend(clients)
        outcome.container_links.update(links)
    _merge_compose_scope(outcome.assets, outcome.container_links,
                         container_products, hostname)
    outcome.stats = {"containers_total": len(containers),
                     "candidates": len(outcome.candidates_seen),
                     "agents": (sum(len(bundle.frameworks) for bundle in outcome.bundles)
                                + len(outcome.assets)),
                     "container_errors": errors,
                     "degraded": len(degraded),
                     "probe_cache": {"hits": cache_stats.get("hits", 0),
                                     "misses": cache_stats.get("misses", 0),
                                     "stores": cache_stats.get("stores", 0)},
                     "error": ("docker 通道出现失联，本轮容器资产不作生命周期复核"
                               if stalled else None)}
    return outcome


# ---------------------------------------------------------------------------
# Candidate screening: permissive OR — a miss here hides an agent entirely,
# so image/command/process/runtime signals all count and the deep scan in
# the next stage makes the real decision.
# ---------------------------------------------------------------------------

def screen_candidate(brief: ContainerBrief, hints: dict[str, set[str]],
                     top: list[TopProcess]) -> list[str]:
    """Match reasons for one container; empty means "not a candidate"."""
    reasons: list[str] = []
    image = brief.image.lower()
    for keyword in sorted(hints["image_keywords"]):
        if keyword in image:
            reasons.append(f"image~{keyword}")
    command = (brief.command or "").lower()
    for token in sorted(hints["command_tokens"]):
        if token in command:
            reasons.append(f"command~{token}")
    seen_tokens: set[str] = set()
    for proc in top:
        cmdline = proc.cmdline.lower()
        for token in sorted(hints["command_tokens"]):
            if token in cmdline and token not in seen_tokens:
                seen_tokens.add(token)
                reasons.append(f"process~{token}")
    runtime = _runtime_of(brief, top, hints)
    if runtime != "unknown":
        reasons.append(f"runtime:{runtime}")
    return reasons


def _top_processes(snapshot, client, container_id: str) -> list[TopProcess]:
    """One shared top snapshot per container across manifests/providers."""
    if snapshot is not None:
        return snapshot.top(container_id)
    return dockerapi.container_top(client, container_id)


def _with_rule_keywords(hints: dict[str, set[str]],
                        container_products) -> dict[str, set[str]]:
    """Merge every product's ``container.image_keywords`` into screening.

    Manifests know their own container image names (n8n, openclaw, …); the
    generic hint list stays small and the manifests stay the single source.
    """
    for product in container_products:
        spec = product.container
        hints["image_keywords"] |= {keyword.strip().lower()
                                    for keyword in spec.image_keywords
                                    if keyword.strip()}
    return hints


def _image_base(image: str) -> str:
    """Last path segment of the repository, minus tag/digest."""
    repo = image.split("@", 1)[0]
    tail = repo.rsplit("/", 1)[-1]
    return tail.split(":", 1)[0].lower()


def _runtime_of(brief: ContainerBrief, top: list[TopProcess],
                hints: dict[str, set[str]]) -> str:
    for proc in top:
        first = proc.cmdline.split()[0] if proc.cmdline.split() else ""
        base = PurePosixPath(first.replace("\\", "/")).name.lower()
        for name in hints["runtime_process_names"]:
            if base == name or base.startswith(name):
                return "node" if name in _NODE_RUNTIME_NAMES else "python"
    base = _image_base(brief.image)
    if base in hints["runtime_image_bases"]:
        return "node" if base in _NODE_RUNTIME_NAMES else "python"
    return "unknown"


# ---------------------------------------------------------------------------
# Per-container identification
# ---------------------------------------------------------------------------

def _identify_container(client, brief: ContainerBrief, top: list[TopProcess], *,
                        reasons: list[str], hostname: str, framework_rules: list,
                        container_products: tuple,
                        interest: set[str], hints: dict[str, set[str]],
                        read_max_bytes: int, archive_byte_cap: int,
                        archive_time_cap: float,
                        cache: ProbeCache | None = None,
                        ) -> tuple[list[ApplicationBundle], list[DetectedAsset],
                                   dict[str, dict]]:
    if cache is None:
        # 无缓存的调用方（旧测试/直连）拿到一个禁用门面：行为与直连一致。
        cache = ProbeCache(None, engine_key="", image_id="",
                           container_id=brief.container_id)
    try:
        info = dockerapi.inspect_container(client, brief.container_id)
    except Exception as exc:
        logger.debug("container %s: inspect failed: %s", brief.short_id, exc)
        info = {}
    state = info.get("State") or {}
    running = brief.state == "running" and state.get("Running", True)
    started_at = str(state.get("StartedAt") or "")
    workdir = str((info.get("Config") or {}).get("WorkingDir") or "")
    internal_root = workdir or next(
        (path for path in _PROJECT_ROOT_CANDIDATES
         if cache.probe_path(client, brief.container_id, path)), "/")

    # manifest 声明的包根（如 /usr/local/lib/node_modules/n8n）：官方镜像把产品
    # 与依赖树装在 npm 全局布局里，WORKDIR 探测够不着 —— 声明知道在哪。
    package_roots: list[str] = []
    for product in container_products:
        spec = product.container
        package = spec.package or product.id
        for npm_root in spec.npm_roots:
            package_roots.append(f"{npm_root.rstrip('/')}/{package}")

    runtime = _runtime_of(brief, top, hints)
    site_packages = _find_site_packages(client, brief.container_id,
                                        internal_root, top, cache)
    if runtime == "unknown" and site_packages:
        runtime = "python"

    processes_by_pid: dict[int, ProcessInfo] = {}
    for proc in top:
        tokens = proc.cmdline.split()
        exe = tokens[0] if tokens else ""
        processes_by_pid[proc.pid] = ProcessInfo(
            pid=proc.pid, name=PurePosixPath(exe.replace("\\", "/")).name,
            cmdline=tuple(tokens), create_time=None, ppid=proc.ppid,
            exe=exe or None, cwd=None)

    def make_project(root_path: str, project_runtime: str,
                     entry_kind: str) -> ProjectInfo:
        return ProjectInfo(
            project_id="proj-" + hashlib.sha256(
                f"{brief.container_id}|{root_path}".encode("utf-8")).hexdigest()[:12],
            root=f"container:{brief.short_id}{root_path}",
            name=brief.name or brief.short_id,
            runtime=project_runtime,
            pids=tuple(proc.pid for proc in top),
            entry=brief.command or None,
            entry_kind=entry_kind,
            container_id=brief.container_id,
            resolver_status="resolved")

    projects: list[ProjectInfo] = []
    components_by_project: dict[str, list[ComponentInfo]] = {}

    main_project = make_project(internal_root, runtime, "container-command")
    main_components = _best_components(_python_components(
        client, brief, internal_root, site_packages, interest,
        read_max_bytes, archive_byte_cap, archive_time_cap, cache))
    main_components.extend(_best_components(_node_components(
        client, brief, internal_root, interest, read_max_bytes, cache)))
    projects.append(main_project)
    components_by_project[main_project.project_id] = main_components

    for package_root in package_roots:
        # 探 package.json（小文件）而不是目录本身 —— 探大目录会让 daemon
        # 开始生成几百 MB 的 tar，断流检测滞后会拖垮紧随其后的请求。
        if not cache.probe_path(client, brief.container_id,
                                f"{package_root}/package.json"):
            continue
        pkg_project = make_project(package_root, "node", "container-package")
        components_by_project[pkg_project.project_id] = _best_components(
            _node_components(client, brief, package_root, interest,
                             read_max_bytes, cache, interest_probes=True))
        projects.append(pkg_project)

    bundles = detect_frameworks(projects, components_by_project,
                                framework_rules, hostname,
                                processes_by_pid=processes_by_pid)
    if not running or not top:
        _strip_running_claims(bundles, framework_rules)
    _apply_image_tag_version(bundles, brief.image)

    published_ports = {}
    for container_port, bindings in ((info.get("NetworkSettings") or {})
                                     .get("Ports") or {}).items():
        try:
            internal = int(str(container_port).split("/")[0])
        except (TypeError, ValueError):
            continue
        for binding in bindings or []:
            try:
                published_ports[int(binding.get("HostPort"))] = internal
            except (TypeError, ValueError):
                continue
    evidence = _container_evidence(brief, reasons, running, started_at)
    link = {"container_id": brief.container_id, "short_id": brief.short_id,
            "published_ports": published_ports,
            "image": brief.image, "state": brief.state,
            "started_at": started_at, "command": brief.command,
            "compose_project": (brief.labels or {}).get(
                "com.docker.compose.project", ""),
            "processes": {str(proc.pid): proc.cmdline for proc in top}}
    links: dict[str, dict] = {}
    for bundle in bundles:
        bundle.asset.evidence.append(evidence)
        links[bundle.asset.asset_id] = link
        for framework in bundle.frameworks:
            framework.evidence.append(evidence)
            links[framework.asset_id] = link

    clients = _detect_container_clients(client, brief, running, top, hostname,
                                        container_products, read_max_bytes)
    for asset in clients:
        asset.evidence.append(evidence)
        links[asset.asset_id] = link
    return bundles, clients, links


def _python_versions_from_cmdlines(top: list[TopProcess]) -> list[str]:
    found: list[str] = []
    for proc in top:
        for minor in _PYTHON_IN_CMDLINE_RE.findall(proc.cmdline):
            version = f"3.{minor}"
            if version not in found:
                found.append(version)
    return found


def _find_site_packages(client, container_id: str, internal_root: str,
                        top: list[TopProcess], cache: ProbeCache,
                        ) -> str | None:
    """Locate a site-packages directory by existence probes (no readdir).

    Interpreters seen in ``docker top`` name their version, which jumps the
    probe queue; the rest is a fixed, tiny sequence of 404s. venv layout
    first (the env that actually runs), then system prefixes.
    """
    hinted = _python_versions_from_cmdlines(top)
    versions = hinted + [v for v in _PYTHON_VERSION_PROBE if v not in hinted]
    for version in versions:
        bases = (f"{internal_root}/.venv/lib", "/usr/local/lib", "/usr/lib")
        for base in bases:
            candidate = f"{base}/python{version}/site-packages"
            if cache.probe_path(client, container_id, candidate):
                return candidate
    return None


def _python_components(client, brief: ContainerBrief, internal_root: str,
                       site_packages: str | None, interest: set[str],
                       read_max_bytes: int, archive_byte_cap: int,
                       archive_time_cap: float, cache: ProbeCache,
                       ) -> list[ComponentInfo]:
    observed: list[ComponentInfo] = []
    readers = (("pyproject.toml", components_from_pyproject_text),
               ("requirements.txt", components_from_requirements_text),
               ("uv.lock", components_from_lock_text),
               ("poetry.lock", components_from_lock_text))
    for name, parse in readers:
        raw = cache.read_file(
            client, brief.container_id, f"{internal_root}/{name}", read_max_bytes)
        if not raw:
            continue
        source = f"container:{brief.short_id}:{internal_root}/{name}"
        observed.extend(parse(raw.decode("utf-8", "replace"), source, interest))
    if site_packages:
        for name, version, member in cache.iter_dist_metadata(
                client, brief.container_id, site_packages, interest=interest,
                byte_cap=archive_byte_cap, time_cap=archive_time_cap):
            observed.append(ComponentInfo(
                name=name, version=version or "UNKNOWN",
                version_source=VersionSource.PACKAGE_METADATA,
                source_path=f"container:{brief.short_id}:{member}"))
    return observed


def _node_components(client, brief: ContainerBrief, internal_root: str,
                     interest: set[str], read_max_bytes: int,
                     cache: ProbeCache, *,
                     interest_probes: bool = False) -> list[ComponentInfo]:
    observed: list[ComponentInfo] = []
    raw = cache.read_file(
        client, brief.container_id, f"{internal_root}/package.json", read_max_bytes)
    if raw:
        text = raw.decode("utf-8", "replace")
        try:
            data = json.loads(text)
        except ValueError:
            data = {}
        source = f"container:{brief.short_id}:{internal_root}/package.json"
        observed.extend(components_from_package_json_text(text, source, interest))
        declared: list[tuple[str, str]] = []  # (raw npm name, normalized)
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            values = data.get(section)
            if not isinstance(values, dict):
                continue
            for package in values:
                normalized = normalize_name(str(package))
                if normalized in interest:
                    declared.append((str(package), normalized))
        # Installed node metadata: exact paths from the declared names, so each
        # read is one cheap targeted get_archive instead of a tree walk.
        for package, normalized in declared:
            pkg_raw = cache.read_file(
                client, brief.container_id,
                f"{internal_root}/node_modules/{package}/package.json", read_max_bytes)
            if not pkg_raw:
                continue
            try:
                pkg_data = json.loads(pkg_raw.decode("utf-8", "replace"))
            except ValueError:
                continue
            component = metadata_component(
                pkg_data,
                (f"container:{brief.short_id}:{internal_root}"
                 f"/node_modules/{package}/package.json"),
                expected_name=package)
            if component is not None:
                observed.append(component)
    if not interest_probes:
        return observed
    # 兴趣驱动的定向读：npm 的安装路径就是包名，不需要 readdir —— 对兴趣表
    # 里的每个名字直接探测标准提升位置 <root>/node_modules/<name>/package.json
    # （scoped 名自带 @scope/ 前缀，路径成立）。覆盖"宿主产品包内嵌 AI 依赖"
    # 的嵌套提升布局（如 n8n 内嵌 @langchain/core），与声明列表无关。
    base = f"{internal_root.rstrip('/')}/node_modules"
    for name in sorted(interest):
        pkg_raw = cache.read_file(
            client, brief.container_id, f"{base}/{name}/package.json",
            read_max_bytes)
        if not pkg_raw:
            continue
        try:
            pkg_data = json.loads(pkg_raw.decode("utf-8", "replace"))
        except ValueError:
            continue
        component = metadata_component(
            pkg_data,
            f"container:{brief.short_id}:{base}/{name}/package.json",
            expected_name=name)
        if component is not None:
            observed.append(component)
    return observed


def _best_components(observed: list[ComponentInfo]) -> list[ComponentInfo]:
    """Best provenance per package name, mirroring deps.scan_project_dependencies."""
    best: dict[str, ComponentInfo] = {}
    for component in observed:
        current = best.get(component.name)
        if current is None or _PROVENANCE_RANK.get(component.version_source, 0) > \
                _PROVENANCE_RANK.get(current.version_source, 0):
            best[component.name] = component
    return sorted(best.values(), key=lambda item: item.name)


def _strip_running_claims(bundles: list[ApplicationBundle],
                          framework_rules: list) -> None:
    """已停止（或拿不到进程列表）的容器永不携带 RUNNING。"""
    rules_by_id = {rule.id: rule for rule in framework_rules}
    for bundle in bundles:
        bundle.asset.states.discard(AssetState.RUNNING)
        bundle.asset.states.add(AssetState.INSTALLED)
        bundle.asset.running_pids = []
        for framework in bundle.frameworks:
            if AssetState.RUNNING in framework.states:
                framework.states.discard(AssetState.RUNNING)
                rule = rules_by_id.get(framework.detector)
                if rule is not None:
                    framework.confidence = round(max(
                        rule.confidence.base,
                        framework.confidence - rule.confidence.running), 2)
            framework.running_pids = []


def _apply_image_tag_version(bundles: list[ApplicationBundle], image: str) -> None:
    """Lowest-priority version source: the image tag, only for a container
    whose single framework has no better version anywhere."""
    tail = image.rsplit("/", 1)[-1]
    tag = tail.rsplit(":", 1)[1] if ":" in tail else ""
    match = _IMAGE_TAG_VERSION_RE.match(tag)
    if not match:
        return
    for bundle in bundles:
        if len(bundle.frameworks) != 1:
            continue
        framework = bundle.frameworks[0]
        if framework.version.known:
            continue
        framework.version = VersionInfo(match.group(1), VersionSource.IMAGE_TAG, 0.4)


def _container_evidence(brief: ContainerBrief, reasons: list[str], running: bool,
                        started_at: str) -> Evidence:
    return Evidence(
        kind=EvidenceKind.CONTAINER_METADATA,
        summary=f"容器候选 {brief.short_id}（{brief.image}，{brief.state}）",
        detail={"container_id": brief.container_id, "name": brief.name,
                "image": brief.image, "state": brief.state,
                "command": redact(brief.command or "")[:_CMDLINE_TEXT_LIMIT],
                "started_at": started_at, "running": running,
                "match_reasons": reasons},
        confidence=0.75)


def _merge_compose_scope(assets: list[DetectedAsset], links: dict[str, dict],
                         container_products, hostname: str) -> None:
    """compose_scope 规则：同一 compose 项目的多容器合并为一个实体资产。

    n8n 是单容器产品，每容器一资产即实体；Dify 这类多容器部署若按容器
    逐一建资产，清单会出现多行同名产品 —— 违背"一个 Agent 实体一行"的
    口径。合并规则：scope = compose 项目名（com.docker.compose.project
    标签；无标签不合并，退回每容器一资产）。成员的状态/证据/PID 取并集，
    版本取首个已知成员，置信度取成员最大值，主容器取首个有安装证据的
    成员 —— 资产行的 container_id 与生命周期复核都以它为准。成员容器的
    进程与 StartedAt 保留在 link 的 ``containers`` 列表里，实例行仍按
    容器逐一锚定。
    """
    scoped = {product.id for product in container_products
              if product.container.compose_scope}
    if not scoped:
        return
    groups: dict[tuple[str, str], list[DetectedAsset]] = {}
    for asset in list(assets):
        if asset.detector not in scoped:
            continue
        project = (links.get(asset.asset_id) or {}).get("compose_project") or ""
        if project:
            groups.setdefault((asset.detector, project), []).append(asset)
    for (rule_id, project), members in groups.items():
        if len(members) == 1:
            continue  # 单容器部署：合并结果与原资产等价，保持原 asset_id
        primary = next((a for a in members
                        if any(e.kind is EvidenceKind.INSTALL_METADATA
                               for e in a.evidence)), members[0])
        merged = DetectedAsset(
            asset_id=build_asset_id(hostname, rule_id, f"compose:{project}"),
            scope_kind="compose",
            identity_scope=project,
            name=primary.name, asset_type=primary.asset_type,
            states=set().union(*(a.states for a in members)),
            confidence=max(a.confidence for a in members),
            version=next((a.version for a in members if a.version.known),
                         VersionInfo.unknown()),
            evidence=[e for a in members for e in a.evidence],
            running_pids=[pid for a in members for pid in a.running_pids],
            detector=rule_id,
            config_paths=list(dict.fromkeys(p for a in members
                                            for p in a.config_paths)))
        merged_link = dict(links[primary.asset_id])
        merged_link["compose_project"] = project
        merged_link["containers"] = [
            {**links[a.asset_id], "running_pids": list(a.running_pids)}
            for a in members]
        for asset in members:
            assets.remove(asset)
            links.pop(asset.asset_id, None)
        assets.append(merged)
        links[merged.asset_id] = merged_link
        logger.info("container %s..: merged %d containers of compose project "
                    "%r into %s", rule_id, len(members), project, merged.asset_id)


def _pyproject_name_version(text: str) -> tuple[str, str]:
    """(project name, version) from pyproject [project] / [tool.poetry]."""
    try:
        data = tomllib.loads(text)
    except (UnicodeError, ValueError, tomllib.TOMLDecodeError):
        return "", ""
    project = data.get("project") or {}
    poetry = (data.get("tool") or {}).get("poetry") or {}
    name = str(project.get("name") or poetry.get("name") or "")
    version = str(project.get("version") or poetry.get("version") or "")
    return name, version


def _detect_container_clients(client, brief: ContainerBrief, running: bool,
                              top: list[TopProcess], hostname: str,
                              container_products: tuple, read_max_bytes: int
                              ) -> list[DetectedAsset]:
    """通用容器 client 识别：遍历声明了 ``container`` 段的 Manifest 产品。

    证据语义与宿主引擎同构，全部为容器内定向只读：
    * ``<npm_root>/<package>/package.json``（npm 产品，如 n8n）或
      ``<python_root>/pyproject.toml`` 的 [project] version（Python 产品，
      如 Dify 的 /app/api）→ INSTALLED + 版本；
    * ``config_json``（JSON 顶层键名）/ ``config_existing``（存在性探测）
      → CONFIGURED；
    * 容器运行且 top 进程命中 ``process_tokens``（子串匹配，或首段可执行
      名精确相等 —— 覆盖官方镜像把二进制改名为产品名的情况，如 n8n）
      → RUNNING。
    置信度按产品的 ConfidenceSpec 合成；识别不出就不造资产。
    """
    assets: list[DetectedAsset] = []
    for product in container_products:
        spec = product.container
        package = spec.package or product.id
        evidence: list[Evidence] = []
        states: set[AssetState] = set()
        version = ""
        config_paths: list[str] = []
        for py_root in spec.python_roots:
            pyproject_path = f"{py_root.rstrip('/')}/pyproject.toml"
            raw = dockerapi.read_container_file(
                client, brief.container_id, pyproject_path, read_max_bytes)
            if not raw:
                continue
            py_name, py_version = _pyproject_name_version(
                raw.decode("utf-8", "replace"))
            if not py_version:
                continue
            version = py_version
            states.add(AssetState.INSTALLED)
            evidence.append(Evidence(
                kind=EvidenceKind.INSTALL_METADATA,
                summary=f"pyproject {py_name or package}（{py_root}）",
                detail={"path": pyproject_path, "version": py_version},
                confidence=0.9))
            break
        for npm_root in spec.npm_roots:
            package_json_path = f"{npm_root.rstrip('/')}/{package}/package.json"
            raw = dockerapi.read_container_file(
                client, brief.container_id, package_json_path, read_max_bytes)
            if not raw:
                continue
            try:
                data = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                data = {}
            version = str(data.get("version") or "")
            states.add(AssetState.INSTALLED)
            evidence.append(Evidence(
                kind=EvidenceKind.INSTALL_METADATA,
                summary=f"npm 包 {package}（{npm_root}）",
                detail={"path": package_json_path,
                        "version": version or "UNKNOWN"},
                confidence=0.9))
            break
        for probe in spec.config_json:
            raw = dockerapi.read_container_file(
                client, brief.container_id, probe.path, read_max_bytes)
            if not raw:
                continue
            try:
                keys = list((json.loads(raw.decode("utf-8", "replace")) or {}).keys())
            except ValueError:
                keys = []
            hit = [key for key in probe.keys_any if key in keys]
            if not hit:
                continue
            states.add(AssetState.CONFIGURED)
            config_paths.append(probe.path)
            evidence.append(Evidence(
                kind=EvidenceKind.FILE_CONTENT_KEYS,
                summary=f"配置 {probe.path} 含键 {hit}",
                detail={"path": probe.path, "keys": hit},
                confidence=probe.confidence))
        for path in spec.config_existing:
            if not dockerapi.probe_path(client, brief.container_id, path):
                continue
            states.add(AssetState.CONFIGURED)
            config_paths.append(path)
            evidence.append(Evidence(
                kind=EvidenceKind.FILE_METADATA,
                summary=f"状态目录存在：{path}",
                detail={"path": path},
                confidence=0.8))
        running_pids: list[int] = []
        if running:
            tokens = [token.lower() for token in spec.process_tokens]
            for proc in top:
                parts = proc.cmdline.split()
                first = PurePosixPath(
                    (parts[0] if parts else "").replace("\\", "/")).name.lower()
                cmdline = proc.cmdline.lower()
                if any(token == first or token in cmdline for token in tokens):
                    running_pids.append(proc.pid)
        if running_pids:
            states.add(AssetState.RUNNING)
            cmdlines = " ".join(proc.cmdline for proc in top
                                if proc.pid in running_pids)
            evidence.append(Evidence(
                kind=EvidenceKind.PROCESS,
                summary=f"容器进程命中 {product.name}（pid {running_pids}）",
                detail={"pids": running_pids,
                        "cmdline": redact(cmdlines)[:_CMDLINE_TEXT_LIMIT]},
                confidence=0.85))
        if not states:
            continue
        weights = product.confidence
        confidence = round(min(weights.cap, weights.base
                               + (weights.installed
                                  if AssetState.INSTALLED in states else 0.0)
                               + (weights.configured
                                  if AssetState.CONFIGURED in states else 0.0)
                               + (weights.running
                                  if AssetState.RUNNING in states else 0.0)), 2)
        version_info = (VersionInfo(version, VersionSource.PACKAGE_METADATA, 0.9)
                        if version else VersionInfo.unknown())
        assets.append(DetectedAsset(
            asset_id=build_asset_id(hostname, product.id,
                                    f"container:{brief.short_id}"),
            scope_kind="container",
            identity_scope=brief.container_id,
            name=product.name, asset_type=product.asset_type, states=states,
            confidence=confidence, version=version_info, evidence=evidence,
            running_pids=running_pids, detector=product.id,
            config_paths=config_paths))
    return assets
