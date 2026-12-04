"""Redaction helpers: raw credentials never reach evidence storage (plan section 3.1.2)."""
import re
from typing import Any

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


_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL)
_TOKEN_RE = re.compile(r"sk-(?:ant-)?[A-Za-z0-9_\-]{8,}")
_GITHUB_RE = re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")
_SLACK_RE = re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization\s*:\s*)(bearer\s+)?[^\s\"']+")
_CLI_SECRET_RE = re.compile(
    r"(?i)(--?(?:token|password|passwd|api[_-]?key|apikey|secret)"
    r"(?:=|\s+))(\S+)")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|secret|password|token)\b([=:\s]+)(\"?[^\s\"']+)")
_URL_CRED_RE = re.compile(r"(?<=://)([^/\s:@]+):([^@\s/]+)@")
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|secret|password|passwd|token|authorization)")


def _url_credential(match: re.Match) -> str:
    return f"{match.group(1)}:***@"


def redact(text: Any) -> Any:
    """Mask credentials in a string while leaving ordinary text untouched."""
    if not isinstance(text, str):
        return text
    text = _PEM_RE.sub("[REDACTED PRIVATE KEY]", text)
    text = _TOKEN_RE.sub("sk-***", text)
    text = _GITHUB_RE.sub("gh-***", text)
    text = _SLACK_RE.sub("xox-***", text)
    text = _AWS_KEY_RE.sub("AKIA***", text)
    text = _BEARER_RE.sub("Bearer ***", text)
    text = _AUTH_HEADER_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2) or ''}***", text)
    text = _CLI_SECRET_RE.sub(lambda m: f"{m.group(1)}***", text)
    text = _SECRET_ASSIGN_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}***", text)
    return _URL_CRED_RE.sub(_url_credential, text)


def redact_json(value: Any) -> Any:
    """Recursively redact string values before a payload is persisted."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [redact_json(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_json(item) for item in value)
    if isinstance(value, dict):
        return {
            key: ("***" if (_SENSITIVE_KEY_RE.fullmatch(str(key))
                            and isinstance(item, (str, int, float)))
                  else redact_json(item))
            for key, item in value.items()
        }
    return value


__all__ = ["DENIED_PATH_FRAGMENTS", "path_denied", "host_path_denied",
           "redact", "redact_json"]