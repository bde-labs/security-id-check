from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from pathlib import Path


class InputError(ValueError):
    pass


@dataclass(frozen=True)
class Row:
    row_id: str
    isin: str | None = None
    cusip: str | None = None
    figi: str | None = None
    sedol: str | None = None
    embeds: str = "unknown"


FIELDS = {"row_id", "isin", "cusip", "figi", "sedol", "embeds"}


def _rows(items: list[dict[str, object]], csv_input: bool = False) -> list[Row]:
    result: list[Row] = []
    seen: set[str] = set()
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise InputError(f"row {index}: expected object")
        unknown = set(item) - FIELDS
        if unknown:
            raise InputError(f"row {index}: unknown field(s): {', '.join(sorted(unknown))}")
        for key, value in item.items():
            if value is not None and not isinstance(value, str):
                raise InputError(f"row {index}: {key} must be a string")
        row_id = item.get("row_id")
        if not isinstance(row_id, str) or not row_id or any(ch.isspace() for ch in row_id):
            raise InputError(f"row {index}: invalid row_id")
        if row_id in seen:
            raise InputError(f"row {index}: duplicate row_id {row_id}")
        seen.add(row_id)
        embeds = item.get("embeds")
        if embeds is None or (csv_input and embeds == ""):
            embeds = "unknown"
        if embeds not in {"cusip", "sedol", "none", "unknown"}:
            raise InputError(f"row {index}: invalid embeds")
        values = {key: item.get(key) for key in ("isin", "cusip", "figi", "sedol")}
        if csv_input:
            values = {key: value if value != "" else None for key, value in values.items()}
        result.append(Row(row_id=row_id, embeds=embeds, **values))
    return result


def parse_json_text(text: str) -> list[Row]:
    def pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise InputError(f"duplicate JSON key: {key}")
            result[key] = value
        return result
    try:
        data = json.loads(text, object_pairs_hook=pairs_hook)
    except InputError:
        raise
    except (ValueError, RecursionError) as exc:
        raise InputError(f"invalid JSON: {exc}") from exc
    if not isinstance(data, list):
        raise InputError("JSON root must be an array")
    return _rows(data)


def parse_csv_text(text: str) -> list[Row]:
    if not text.strip():
        raise InputError("empty CSV")
    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        header = next(reader)
        if len(header) != len(set(header)):
            raise InputError("duplicate CSV header")
        unknown = set(header) - FIELDS
        if unknown:
            raise InputError(f"unknown column(s): {', '.join(sorted(unknown))}")
        if "row_id" not in header:
            raise InputError("missing row_id column")
        items: list[dict[str, object]] = []
        for index, values in enumerate(reader, 1):
            if len(values) != len(header):
                raise InputError(f"row {index}: wrong column count")
            items.append(dict(zip(header, values)))
        return _rows(items, csv_input=True)
    except csv.Error as exc:
        raise InputError(f"invalid CSV: {exc}") from exc


def load_rows(path: str | Path) -> list[Row]:
    path = Path(path)
    if path.suffix not in {".json", ".csv"}:
        raise InputError("unsupported file extension")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise InputError(f"cannot read input: {exc}") from exc
    return parse_json_text(text) if path.suffix == ".json" else parse_csv_text(text)
