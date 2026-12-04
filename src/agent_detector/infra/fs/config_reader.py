"""Safe JSON/JSONC parsing shared by MCP config discovery and scripts."""
from __future__ import annotations

import json


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments, honoring string literals (URLs contain //)."""
    out: list[str] = []
    in_string = False
    escaped = False
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            index += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            index += 1
            continue
        if ch == "/" and index + 1 < length and text[index + 1] == "/":
            while index < length and text[index] != "\n":
                index += 1
            continue
        if ch == "/" and index + 1 < length and text[index + 1] == "*":
            index += 2
            while index + 1 < length and not (text[index] == "*"
                                              and text[index + 1] == "/"):
                index += 1
            index += 2
            continue
        out.append(ch)
        index += 1
    return "".join(out)


def remove_trailing_commas(text: str) -> str:
    """Drop commas directly before } / ] (JSONC tolerance), string-aware."""
    out: list[str] = []
    in_string = False
    escaped = False
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            index += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            index += 1
            continue
        if ch == ",":
            probe = index + 1
            while probe < length and text[probe] in " \t\r\n":
                probe += 1
            while probe + 1 < length and text[probe] == "/" and text[probe + 1] == "/":
                while probe < length and text[probe] != "\n":
                    probe += 1
                while probe < length and text[probe] in " \t\r\n":
                    probe += 1
            if probe < length and text[probe] in "}]":
                index += 1  # drop the comma
                continue
        out.append(ch)
        index += 1
    return "".join(out)


def parse_jsonc(text: str):
    """Parse a JSONC document (comments and trailing commas tolerated)."""
    return json.loads(remove_trailing_commas(strip_jsonc(text)))


__all__ = ["strip_jsonc", "remove_trailing_commas", "parse_jsonc"]
