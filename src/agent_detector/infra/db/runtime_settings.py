"""Runtime-adjustable operator settings, one ``app_settings`` row each.

The env values in :mod:`agent_detector.infra.config` are factory defaults only;
a stored row wins, and saving the default removes the row again. Consumers
read at use time instead of copying a value into a constructor: the writer is
the console process while the detached collector keeps running, so a change
has to cross a process boundary. :class:`SettingCache` is what long-lived
services hold for that — its TTL is the only thing bounding how long the old
value survives over there.

Reads never raise: a missing table or an unusable row degrades to the
default, so a broken settings row cannot stop collection or decisions.
"""
from __future__ import annotations

import logging
import math
import time
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from agent_detector.infra import config
from agent_detector.infra.db.tables import AppSettingRow, utc_now_iso

logger = logging.getLogger(__name__)

CACHE_TTL_SECONDS = 15.0
SettingKind = Literal["int", "float", "choice"]


class SettingError(ValueError):
    """A value outside its setting's bounds; the API answers 422 with it."""


@dataclass(frozen=True)
class SettingSpec:
    key: str
    default: Any
    kind: SettingKind
    minimum: float | None = None
    maximum: float | None = None
    choices: tuple[str, ...] = ()


def observation_key(name: str) -> str:
    """Setting key of one observation retention class."""
    return f"observations.{name}_days"


SPECS: dict[str, SettingSpec] = {
    "alerts.risk_level": SettingSpec(
        "alerts.risk_level", config.ALERT_RISK_LEVEL, "choice",
        choices=("medium", "high", "critical")),
    "netmon.interval": SettingSpec(
        "netmon.interval", config.MONITOR_INTERVAL, "float", 0.5, 60.0),
    "netmon.suppress_seconds": SettingSpec(
        "netmon.suppress_seconds", config.MONITOR_SUPPRESS_SECONDS, "int", 0, 86400),
    "behavior.suppress_seconds": SettingSpec(
        "behavior.suppress_seconds", config.BEHAVIOR_SUPPRESS_SECONDS, "int", 0, 86400),
    **{observation_key(name): SettingSpec(
        observation_key(name), days, "int", 0, 3650)
       for name, days in config.OBSERVATION_RETENTION_DAYS.items()},
}


def _number(value: float | None) -> str:
    if value is None:
        return "—"
    return str(int(value)) if float(value).is_integer() else str(value)


def normalize(spec: SettingSpec, value: Any) -> Any:
    """Validate one value against its spec and return it typed.

    Numbers also arrive as text here: the same check parses a stored row and
    an API body, so an unusable row can never pass because it skipped one.
    """
    if spec.kind == "choice":
        if not isinstance(value, str) or value not in spec.choices:
            raise SettingError(f"{spec.key} 必须是 {' / '.join(spec.choices)}")
        return value
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise SettingError(f"{spec.key} 必须是数字")
    try:
        number = float(value)
    except ValueError:
        raise SettingError(f"{spec.key} 必须是数字") from None
    if not math.isfinite(number):
        raise SettingError(f"{spec.key} 必须是有限数字")
    if spec.kind == "int":
        if not number.is_integer():
            raise SettingError(f"{spec.key} 必须是整数")
        number = int(number)
    if ((spec.minimum is not None and number < spec.minimum)
            or (spec.maximum is not None and number > spec.maximum)):
        raise SettingError(
            f"{spec.key} 必须在 {_number(spec.minimum)}–{_number(spec.maximum)} 之间")
    return number


_DEFAULTS = {key: normalize(spec, spec.default) for key, spec in SPECS.items()}


def setting_in(session: Session, key: str) -> Any:
    """One setting, read on the caller's session.

    Joins the caller's transaction instead of opening a second connection
    beside a write in progress: on a database that still has to switch its
    auto_vacuum mode, a fresh connection takes a write lock of its own and
    deadlocks against the caller's. Call it before staging writes, so the
    read cannot trigger an early autoflush.
    """
    row = session.get(AppSettingRow, key)
    if row is None or not row.value:
        return _DEFAULTS[key]
    try:
        return normalize(SPECS[key], row.value)
    except SettingError:
        return _DEFAULTS[key]


def settings_in(session: Session) -> dict[str, Any]:
    """Every setting on the caller's session; same lock rule as
    :func:`setting_in`."""
    values = dict(_DEFAULTS)
    rows = session.scalars(
        select(AppSettingRow).where(AppSettingRow.key.in_(list(SPECS))))
    for row in rows:
        try:
            values[row.key] = normalize(SPECS[row.key], row.value)
        except SettingError:
            logger.warning("ignoring unusable setting %s=%r", row.key, row.value)
    return values


def load_settings(engine: Engine) -> dict[str, Any]:
    """Effective value of every setting: the stored row, else the default.

    Never raises: an unreadable table answers the defaults, so a settings
    problem cannot stop collection or decisions. Do not use it while the
    calling thread holds a write transaction — see :func:`setting_in`.
    """
    try:
        with Session(engine) as session:
            return settings_in(session)
    except Exception:
        logger.exception("runtime settings unreadable; using defaults")
        return dict(_DEFAULTS)


def get_setting(engine: Engine, key: str) -> Any:
    return load_settings(engine)[key]


def save_settings(engine: Engine, values: dict[str, Any]) -> dict[str, Any]:
    """Validate everything first, then store it in one commit.

    Returns the effective settings afterwards. A value equal to its factory
    default deletes the row: "no row" and "default" stay the same state.
    """
    if not values:
        raise SettingError("没有要保存的设置")
    unknown = sorted(key for key in values if key not in SPECS)
    if unknown:
        raise SettingError(f"未知设置：{', '.join(unknown)}")
    typed = {key: normalize(SPECS[key], value) for key, value in values.items()}
    with Session(engine) as session:
        rows = {row.key: row for row in session.scalars(
            select(AppSettingRow).where(AppSettingRow.key.in_(list(typed))))}
        for key, value in typed.items():
            row = rows.get(key)
            if value == _DEFAULTS[key]:
                if row is not None:
                    session.delete(row)
                continue
            if row is None:
                session.add(AppSettingRow(key=key, value=str(value)))
            else:
                row.value = str(value)
                row.updated_at = utc_now_iso()
        session.commit()
    return load_settings(engine)


def describe_settings(settings: dict[str, Any]) -> list[dict[str, Any]]:
    """Console shape of :func:`load_settings`: value, default and bounds."""
    return [{"key": key, "kind": spec.kind, "value": settings[key],
             "default": _DEFAULTS[key],
             "overridden": settings[key] != _DEFAULTS[key],
             "minimum": spec.minimum, "maximum": spec.maximum,
             "choices": list(spec.choices) or None}
            for key, spec in SPECS.items()]


class SettingCache:
    """Per-holder TTL view of the stored settings.

    Cheap enough for per-event paths (a dict lookup, one small SELECT per
    TTL), and what lets a value saved in the console reach a collector that
    was started before the change.
    """

    def __init__(self, ttl: float = CACHE_TTL_SECONDS):
        self._ttl = ttl
        self._values: dict[str, Any] | None = None
        self._expires = 0.0

    def get(self, engine: Engine, key: str) -> Any:
        now = time.monotonic()
        if self._values is None or now >= self._expires:
            self._values = load_settings(engine)
            self._expires = now + self._ttl
        return self._values[key]

    def refresh(self) -> None:
        """Make the next read hit the database."""
        self._expires = 0.0
