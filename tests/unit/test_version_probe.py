"""cli_version_probe: gated on passive install evidence, fixed argv from
manifest data, no shell, version taken from the first regex match."""
import sys

from agent_detector.contracts.enums import EvidenceKind, VersionSource
from agent_detector.contracts.manifest import AgentManifest
from agent_detector.contracts.models import HostFacts
from agent_detector.domains.discovery.manifest.runner import ManifestRunner
from agent_detector.domains.discovery.tools.registry import default_registry
from agent_detector.domains.discovery.tools.runtime import ToolRuntime


def probe_manifest(install_path: str, *, body: str = "print('probe v9.9.9 ok')",
                   pattern: str = r"v(\d+\.\d+\.\d+)") -> AgentManifest:
    return AgentManifest.model_validate({
        "kind": "agent_manifest", "id": "probe_test", "name": "Probe Test",
        "asset_type": "AGENT_CLIENT",
        "identity_steps": [{
            "id": "installed", "tool": "fs_stat", "provides": ["installed"],
            "confidence": 0.85,
            "params": {"paths": [install_path], "kind": "any"},
        }],
        "version_steps": [{
            "id": "version", "tool": "cli_version_probe", "when": "installed",
            "provides": ["version"], "source": "installer-metadata",
            "confidence": 0.85,
            "params": {"paths": [sys.executable],
                       "argv": ["-c", body], "pattern": pattern,
                       "timeout_ms": 5000},
        }],
    })


def run(manifest, home):
    runtime = ToolRuntime(hostname="h", facts=HostFacts("h", (), ()), home=home)
    return ManifestRunner(default_registry()).run(manifest, runtime)


def test_version_probe_runs_and_parses_when_installed(tmp_path):
    marker = tmp_path / "marker.txt"
    manifest = probe_manifest(
        sys.executable,
        body=f"open({str(marker)!r}, 'w').write('ran');print('probe v9.9.9 ok')")
    result = run(manifest, tmp_path)
    assert len(result.assets) == 1
    asset = result.assets[0]
    assert asset.version.value == "9.9.9"
    assert asset.version.source is VersionSource.INSTALLER_METADATA
    assert any(e.kind is EvidenceKind.INSTALL_METADATA for e in asset.evidence)
    assert marker.read_text(encoding="utf-8") == "ran"


def test_version_probe_never_runs_without_install_evidence(tmp_path):
    """No passive evidence -> the runner bails before executing anything."""
    marker = tmp_path / "marker.txt"
    manifest = probe_manifest(
        str(tmp_path / "missing.exe"),
        body=f"open({str(marker)!r}, 'w').write('ran');print('v9.9.9')")
    result = run(manifest, tmp_path)
    assert result.assets == []
    assert not marker.exists()


def test_unparsable_version_output_stays_unknown(tmp_path):
    manifest = probe_manifest(sys.executable, body="print('no version here')")
    result = run(manifest, tmp_path)
    assert len(result.assets) == 1
    assert result.assets[0].version.value == "UNKNOWN"