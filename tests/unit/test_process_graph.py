from agent_detector.domains.monitoring.detection.process_graph import ProcessGraph
from agent_detector.contracts.models import ProcessInfo


def snapshot():
    return [
        ProcessInfo(pid=100, name="codex", cmdline=("codex",), create_time=10.0, ppid=1),
        ProcessInfo(pid=200, name="bash", cmdline=("bash", "-c", "x"),
                    create_time=20.0, ppid=100),
        ProcessInfo(pid=300, name="python3", cmdline=("python3", "t.py"),
                    create_time=30.0, ppid=200),
    ]


def offline_graph(*processes):
    graph = ProcessGraph(live_lookup=lambda pid: None)
    graph.seed(processes or snapshot())
    return graph


def test_ancestors_walk_up_until_parent_is_unknown():
    chain = offline_graph().ancestors_of(300)
    assert [node.pid for node in chain] == [300, 200, 100]
    assert chain[1].name == "bash" and chain[2].name == "codex"


def test_ppid_hint_overrides_stale_link():
    graph = offline_graph(ProcessInfo(pid=500, name="mv", cmdline=("mv",),
                                      create_time=5.0, ppid=999))
    chain = graph.ancestors_of(500, ppid=200)
    assert [node.pid for node in chain] == [500]
    assert chain[0].ppid == 200


def test_unknown_actor_is_synthesized_from_the_hint():
    graph = offline_graph()
    chain = graph.ancestors_of(900, ppid=200)
    assert [node.pid for node in chain] == [900, 200, 100]
    assert chain[0].name == ""  # actor itself was never observed


def test_live_lookup_resolves_reuse_and_fills_gaps():
    live = {77: ProcessInfo(pid=77, name="zsh", cmdline=("zsh",),
                            create_time=7.0, ppid=1)}
    graph = ProcessGraph(live_lookup=lambda pid: live.get(pid))
    graph.seed([ProcessInfo(pid=77, name="stale", cmdline=("stale",),
                            create_time=1.0, ppid=1)])
    node = graph.node(77, verify=True)
    assert node.name == "zsh" and node.create_time == 7.0  # pid reuse detected
    assert graph.node(77).name == "zsh"  # cached afterwards


def test_observe_exec_updates_image_but_keeps_create_time():
    graph = offline_graph(ProcessInfo(pid=42, name="bash", cmdline=("bash",),
                                      create_time=3.0, ppid=7))
    graph.observe_exec(pid=42, ppid=7, name="python3", exe="/usr/bin/python3",
                       argv=("python3", "t.py"))
    node = graph.node(42)
    assert node.name == "python3" and node.exe == "/usr/bin/python3"
    assert node.cmdline == ("python3", "t.py")
    assert node.create_time == 3.0


def test_observe_exec_start_time_mismatch_replaces_instance():
    """A fact whose start instant disagrees with the stored node is a reused
    pid: the fresh instance replaces the node, nothing stale survives."""
    graph = offline_graph(ProcessInfo(pid=42, name="old", cmdline=("old",),
                                      create_time=3.0, ppid=7))
    graph.observe_exec(pid=42, ppid=1, name="new", exec_id="new-image",
                       create_time=300.0)
    node = graph.node(42)
    assert node.name == "new" and node.ppid == 1
    assert node.create_time == 300.0 and node.exec_id == "new-image"
    # matching start time keeps the instance (image update only)
    graph.observe_exec(pid=42, ppid=1, name="newer", create_time=300.5)
    assert graph.node(42).name == "newer" and graph.node(42).create_time == 300.5


def test_seed_merge_keeps_event_fed_identity():
    """Recalibration reseeds from a live snapshot: the same instance keeps its
    event-fed exec_id/container_id; a different start instant is pid reuse and
    the snapshot replaces the node."""
    graph = ProcessGraph(live_lookup=lambda pid: None)
    graph.observe_exec(pid=60, ppid=1, name="python3", exec_id="img-1",
                       container_id="cafe123", create_time=50.0)
    count = graph.seed([ProcessInfo(pid=60, name="python3", cmdline=("python3",),
                                    create_time=50.4, ppid=1),
                        ProcessInfo(pid=61, name="reused", cmdline=("reused",),
                                    create_time=51.0, ppid=1)])
    assert count == 2
    node = graph.node(60)
    assert node.exec_id == "img-1" and node.container_id == "cafe123"
    assert node.create_time == 50.4  # lifecycle refreshed from the live view
    # pid 61 was never seen by events: plain snapshot node
    assert graph.node(61).exec_id is None


def test_seed_carries_cgroup_container_tag_and_snapshot_emits_it():
    """collect_processes tags container processes from /proc cgroup — the tag
    must survive into the node AND the snapshot payload so registry-sourced
    scans keep the host/container dedup working."""
    graph = ProcessGraph(live_lookup=lambda pid: None)
    tagged = ProcessInfo(pid=80, name="gunicorn", cmdline=("gunicorn", "app"),
                         create_time=80.0, ppid=1, container_id="d" * 64)
    graph.seed([tagged])
    assert graph.node(80).container_id == "d" * 64
    rows = graph.snapshot_processes()
    assert rows[0].container_id == "d" * 64


def test_cwd_flows_through_seed_events_and_snapshot():
    """cwd is snapshot-fed only: seed fills it, exec events (which carry no
    cwd) must preserve it, and the snapshot payload emits it — a registry-
    sourced scan then anchors `-m`/server entries exactly like psutil."""
    graph = ProcessGraph(live_lookup=lambda pid: None)
    graph.seed([ProcessInfo(pid=90, name="python3",
                            cmdline=("python3", "-m", "uvicorn", "app:app"),
                            create_time=9.0, ppid=1, cwd="/home/u/my-agent")])
    graph.observe_exec(pid=90, ppid=1, name="python3",
                       argv=("python3", "-m", "uvicorn", "main:app"),
                       exec_id="img-1")
    assert graph.node(90).cwd == "/home/u/my-agent"
    rows = graph.snapshot_processes()
    assert rows[0].cwd == "/home/u/my-agent"


def test_live_refresh_keeps_event_fed_identity():
    """node(verify=True) runs on the attribution hot path for every fact: the
    psutil refresh must merge (lifecycle fields update, event-fed exec_id/
    container_id survive) — overwriting wholesale would strip the identity the
    verify() gate needs and lose the container tag."""
    live = {42: ProcessInfo(pid=42, name="python3",
                            cmdline=("python3", "-m", "app"),
                            create_time=3.0, ppid=7, cwd="/srv/app")}
    graph = ProcessGraph(live_lookup=lambda pid: live.get(pid))
    graph.observe_exec(pid=42, ppid=7, name="python3", exec_id="img-1",
                       container_id="c" * 64, create_time=3.0)
    node = graph.node(42, verify=True)
    assert node.exec_id == "img-1" and node.container_id == "c" * 64
    assert node.cmdline == ("python3", "-m", "app")  # lifecycle refreshed
    assert graph.verify(42, exec_id="img-1") is True
    assert graph.verify(42, exec_id="img-9") is False  # gate stays effective


def test_live_refresh_replaces_reused_pid():
    """A live lookup whose start instant disagrees with the stored node is a
    reused pid: the live instance replaces the node, nothing stale survives."""
    live = {42: ProcessInfo(pid=42, name="next-tenant", cmdline=("next",),
                            create_time=900.0, ppid=1)}
    graph = ProcessGraph(live_lookup=lambda pid: live.get(pid))
    graph.observe_exec(pid=42, ppid=7, name="old", exec_id="img-1",
                       container_id="c" * 64, create_time=3.0)
    node = graph.node(42, verify=True)
    assert node.name == "next-tenant" and node.create_time == 900.0
    assert node.exec_id is None and node.container_id is None


def test_seed_replaces_reused_pid_from_snapshot():
    graph = ProcessGraph(live_lookup=lambda pid: None)
    graph.observe_exec(pid=60, ppid=1, name="python3", exec_id="img-1",
                       create_time=50.0)
    graph.seed([ProcessInfo(pid=60, name="next-tenant", cmdline=("next",),
                            create_time=500.0, ppid=2)])
    node = graph.node(60)
    assert node.name == "next-tenant" and node.exec_id is None
    assert node.create_time == 500.0 and node.ppid == 2


def test_verify_identity_match_and_mismatch():
    graph = offline_graph(ProcessInfo(pid=42, name="bash", cmdline=("bash",),
                                      create_time=3.0, ppid=7))
    assert graph.verify(42, start_time=4.0) is True  # inside tolerance
    assert graph.verify(42, start_time=40.0) is False  # reused pid
    assert graph.verify(42) is None  # nothing to compare
    assert graph.verify(43, start_time=3.0) is None  # node unknown
    graph.observe_exec(pid=42, ppid=7, name="sh", exec_id="img-9")
    assert graph.verify(42, exec_id="img-9") is True
    assert graph.verify(42, exec_id="img-8") is False


def test_exit_tombstones_late_facts_for_the_dead_instance():
    """Kprobe facts for a process can arrive after its exit fact — the
    tombstone must make the registry skip them, then clear for a new exec."""
    graph = ProcessGraph(live_lookup=lambda pid: None)
    graph.observe_exec(pid=70, ppid=1, name="curl", exec_id="img-a")
    assert graph.observe_exit(70, exec_id="img-a") is True
    assert graph.retired(70, exec_id="img-a") is True
    assert graph.retired(70) is False  # unidentifiable fact: permissive
    assert graph.node(70) is None
    graph.observe_exec(pid=70, ppid=1, name="curl2")  # new exec on the pid
    assert graph.node(70).name == "curl2"
    assert graph.retired(70, exec_id="img-a") is False


def test_exit_with_different_exec_id_does_not_evict():
    """A late exit for a recycled pid (old exec_id) must not kill the live
    instance the registry already knows."""
    graph = ProcessGraph(live_lookup=lambda pid: None)
    graph.observe_exec(pid=71, ppid=1, name="live-proc", exec_id="img-live")
    assert graph.observe_exit(71, exec_id="img-old") is False
    assert graph.node(71).name == "live-proc"
    assert graph.observe_exit(71, exec_id="img-live") is True
    assert graph.node(71) is None


def test_recalibration_evicts_pids_the_sweep_no_longer_sees():
    """A lost exit event leaves a ghost in the registry (and in the snapshot
    file scans consume). Full recalibration evicts what the fresh sweep
    cannot see and tombstones it — a late kprobe fact for the dead instance
    must not resurrect it. The startup seed never prunes."""
    graph = ProcessGraph(live_lookup=lambda pid: None)
    graph.observe_exec(pid=70, ppid=1, name="ghost", exec_id="img-a")
    graph.seed([ProcessInfo(pid=71, name="live", cmdline=("live",),
                            create_time=71.0, ppid=1)], prune_absent=True)
    assert graph.node(70) is None  # ghost evicted
    assert graph.node(71).name == "live"
    assert graph.retired(70, exec_id="img-a") is True  # late fact blocked


def test_plain_seed_keeps_absent_pids():
    """Startup/backfill semantics stay permissive: seed without prune_absent
    never drops nodes (replay seeds once, then event facts fill the graph —
    the live host no longer runs those processes by design)."""
    graph = ProcessGraph(live_lookup=lambda pid: None)
    graph.observe_exec(pid=70, ppid=1, name="worker", exec_id="img-a")
    graph.seed([ProcessInfo(pid=71, name="live", cmdline=("live",),
                            create_time=71.0, ppid=1)])
    assert graph.node(70).name == "worker"
    assert graph.node(71).name == "live"


def test_ancestor_chain_respects_depth_cap_and_cycles():
    graph = offline_graph(*[ProcessInfo(pid=pid, name=f"p{pid}",
                                        create_time=float(pid), ppid=pid - 1)
                            for pid in range(1, 30)])
    chain = graph.ancestors_of(29, max_depth=5)
    assert [node.pid for node in chain] == [29, 28, 27, 26, 25]

    looped = offline_graph(ProcessInfo(pid=11, name="a", ppid=12),
                           ProcessInfo(pid=12, name="b", ppid=11))
    assert [node.pid for node in looped.ancestors_of(11)] == [11, 12]


def test_graph_prunes_beyond_capacity():
    graph = ProcessGraph(live_lookup=lambda pid: None, max_nodes=3)
    graph.seed([ProcessInfo(pid=pid, name=f"p{pid}") for pid in range(1, 8)])
    assert len(graph._nodes) == 3  # oldest entries dropped