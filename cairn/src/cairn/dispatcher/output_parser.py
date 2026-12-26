from __future__ import annotations

import json
import re
from typing import Any


FENCED_BLOCK_RE = re.compile(r"```(?:json)?\s*\n?(.*?)```", re.IGNORECASE | re.DOTALL)


def extract_json_object(text: str) -> dict[str, Any]:
    decoder = json.JSONDecoder()
    seen: set[str] = set()

    for candidate in _candidate_segments(text):
        segment = candidate.strip()
        if not segment or segment in seen:
            continue
        seen.add(segment)

        try:
            parsed = json.loads(segment)
        except json.JSONDecodeError:
            repaired = _repair_dirty_json(segment)
            if repaired is not None:
                return repaired
        else:
            if isinstance(parsed, dict):
                return parsed

        for start in _object_start_positions(segment):
            try:
                parsed, _end = decoder.raw_decode(segment[start:])
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed

    for candidate in _candidate_segments(text):
        repaired = _repair_dirty_json(candidate.strip())
        if repaired is not None:
            return repaired

    raise ValueError("no JSON object found in output")


def _candidate_segments(text: str) -> list[str]:
    segments = [text.strip()]
    segments.extend(match.group(1).strip() for match in FENCED_BLOCK_RE.finditer(text))
    return segments


def _object_start_positions(text: str) -> list[int]:
    return [index for index, char in enumerate(text) if char == "{"]


_DESC_KEY_RE = re.compile(r'"description"\s*:\s*"')
_NEXT_FIELD_RE = re.compile(r'"\s*(?:,\s*"(?:from|to|status|intents|complete|reason|description|tier|worker)"\s*:|\s*})')


def _repair_dirty_json(segment: str) -> dict[str, Any] | None:
    if "{" not in segment or "}" not in segment:
        return None
    start = segment.find("{")
    end = segment.rfind("}")
    raw = segment[start:end + 1]
    m = _DESC_KEY_RE.search(raw)
    if not m:
        return None
    val_start = m.end()
    tail = raw[val_start:]
    matches = list(_NEXT_FIELD_RE.finditer(tail))
    if not matches:
        return None
    # Prefer the last plausible closing boundary before } or next JSON key
    val_end_rel = matches[-1].start()
    desc_val = tail[:val_end_rel]
    escaped = re.sub(r'(?<!\\)(?:\\\\)*"', lambda m: m.group(0)[:-1] + '\\"', desc_val)
    escaped = escaped.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    repaired = raw[:val_start] + escaped + tail[val_end_rel:]
    try:
        parsed = json.loads(repaired)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None
