"""Constants, ecosystem names and the AI-BOM data directory layout."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

CDXGEN_PACKAGE = "@cdxgen/cdxgen"
CDXGEN_VERSION = "13.11.0"
CDXGEN_MIN_NODE_MAJOR = 24
OSV_VERSION = "v2.8.0"
AGENTIC_RADAR_VERSION = "0.14.2"

AUTO_UPDATE_INTERVAL_HOURS = 24
SYNC_RETRY_BASE_SECONDS = 3600
SYNC_RETRY_MAX_SECONDS = 6 * 3600
KEEP_RUNS = 5

AUTO_UPDATE_KEY = "auto_update_offline_db"

DEFAULT_OSV_ECOSYSTEMS = (
    "npm",
    "PyPI",
    "Maven",
    "Go",
    "crates.io",
    "NuGet",
    "Packagist",
    "RubyGems",
    "Pub",
    "CRAN",
    "Hackage",
    "Hex",
    "SwiftURL",
    "opam",
    "Julia",
    "GHC",
)

OSV_ECOSYSTEM_ALIASES = {
    "pypi": "PyPI",
    "python": "PyPI",
    "pip": "PyPI",
    "npm": "npm",
    "node": "npm",
    "nodejs": "npm",
    "javascript": "npm",
    "typescript": "npm",
    "js": "npm",
    "ts": "npm",
    "golang": "Go",
    "go": "Go",
    "maven": "Maven",
    "java": "Maven",
    "jvm": "Maven",
    "kotlin": "Maven",
    "scala": "Maven",
    "cargo": "crates.io",
    "crates.io": "crates.io",
    "rust": "crates.io",
    "gem": "RubyGems",
    "rubygems": "RubyGems",
    "ruby": "RubyGems",
    "nuget": "NuGet",
    "dotnet": "NuGet",
    "csharp": "NuGet",
    "c#": "NuGet",
    "composer": "Packagist",
    "packagist": "Packagist",
    "php": "Packagist",
    "pub": "Pub",
    "dart": "Pub",
    "flutter": "Pub",
    "cran": "CRAN",
    "r": "CRAN",
    "hackage": "Hackage",
    "haskell": "Hackage",
    "hex": "Hex",
    "elixir": "Hex",
    "erlang": "Hex",
    "swifturl": "SwiftURL",
    "swift": "SwiftURL",
    "opam": "opam",
    "ocaml": "opam",
    "julia": "Julia",
    "ghc": "GHC",
}


def canonical_osv_ecosystem(value: str | None) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return OSV_ECOSYSTEM_ALIASES.get(text.lower(), text)


def resolve_data_dir(db_path: Path | str) -> Path:
    """Resolve the module data root from the env override or database path."""
    override = os.environ.get("AGENT_DETECTOR_AIBOM_DATA_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path(db_path).expanduser().parent / "aibom"


@dataclass(frozen=True)
class AibomLayout:
    root: Path

    @property
    def config(self) -> Path:
        return self.root / "config.json"

    @property
    def tools(self) -> Path:
        return self.root / "tools"

    @property
    def cdxgen_dir(self) -> Path:
        return self.tools / "cdxgen"

    @property
    def osv_dir(self) -> Path:
        return self.tools / "osv-scanner"

    @property
    def osv_exe(self) -> Path:
        name = "osv-scanner.exe" if os.name == "nt" else "osv-scanner"
        return self.osv_dir / name

    @property
    def venv_dir(self) -> Path:
        return self.root / "venv"

    @property
    def venv_python(self) -> Path:
        relative = "Scripts/python.exe" if os.name == "nt" else "bin/python"
        return self.venv_dir / relative

    @property
    def offline_db(self) -> Path:
        return self.root / "offline-db"

    @property
    def osv_cache(self) -> Path:
        return self.offline_db / "osv-cache"

    @property
    def osv_scalibr(self) -> Path:
        return self.osv_cache / "osv-scalibr"

    def osv_cache_file(self, ecosystem: str) -> Path:
        name = canonical_osv_ecosystem(ecosystem)
        return self.osv_scalibr / name / "all.zip"

    @property
    def kev_file(self) -> Path:
        return self.offline_db / "raw" / "known_exploited_vulnerabilities.json"

    @property
    def sync_meta(self) -> Path:
        return self.offline_db / "sync_meta.json"

    @property
    def sync_state(self) -> Path:
        return self.offline_db / "sync_state.json"

    @property
    def runs(self) -> Path:
        return self.root / "runs"

    @property
    def latest(self) -> Path:
        return self.root / "latest.json"
