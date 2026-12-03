"""Redaction helpers: raw credentials never reach evidence storage (plan section 3.1.2)."""
import re

# Path fragments that must never be read or probed. Shared by the host-side
# tool runtime and the Docker archive reader; the bias is over-blocking (a
# package named "tokenizers" loses its metadata read rather than any secret
# risking a read).
DENIED_PATH_FRAGMENTS: tuple[str, ...] = (
    ".env", "secret", "credential", "passwd", "shadow", "token",
    "id_rsa", "id_ed25519", "id_ecdsa", ".pem", ".p12", ".pfx", ".key",
    "password", ".git/", ".ssh/",
)


def path_denied(path: str) -> bool:
    normalized = str(path).replace("\\", "/").lower()
    return any(fragment in normalized for fragment in DENIED_PATH_FRAGMENTS)


# Host-side check: only the file name and the credential directory segments
# are inspected. The container reader keeps the stricter substring rule, but a
# host path can legitimately contain words like "token" in an unrelated parent
# directory (a test named test_launch_tokens, a project folder "secrets-lib").
_HOST_DENY_DIRS = frozenset({".git", ".ssh"})
_HOST_DENY_NAMES = frozenset({
    ".env", "id_rsa", "id_ed25519", "id_ecdsa", "credentials", "secrets",
    "passwd", "shadow", "password",
})
_HOST_DENY_SUFFIXES = (".pem", ".p12", ".pfx", ".key")


def host_path_denied(path: str) -> bool:
    normalized = str(path).replace("\\", "/").lower()
    parts = [part for part in normalized.split("/") if part]
    if not parts:
        return False
    name = parts[-1]
    if name == ".env" or name.startswith(".env."):
        return True
    if name in _HOST_DENY_NAMES or name.endswith(_HOST_DENY_SUFFIXES):
        return True
    if any(fragment in name for fragment in ("token", "secret", "credential",
                                             "password")):
        return True
    return any(part in _HOST_DENY_DIRS for part in parts[:-1])


_TOKEN_RE = re.compile(r"sk-(?:ant-)?[A-Za-z0-9_\-]{8,}")
_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|secret|password|token)\b([=:\s]+)(\"?[^\s\"']+)")


def redact(text: str) -> str:
    text = _TOKEN_RE.sub("sk-***", text)
    text = _BEARER_RE.sub("Bearer ***", text)
    return _SECRET_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}***", text)


__all__ = ["DENIED_PATH_FRAGMENTS", "path_denied", "host_path_denied",
           "redact"]
