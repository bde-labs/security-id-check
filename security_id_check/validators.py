from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .schema import Row


@dataclass(frozen=True)
class Finding:
    row_id: str
    check_id: str
    severity: str
    message: str

    def __str__(self) -> str:
        return f"{self.row_id} {self.check_id} {self.severity}: {self.message}"


@lru_cache(maxsize=1)
def load_isin_prefixes() -> frozenset[str]:
    data = json.loads((Path(__file__).resolve().parent / "data" / "isin_prefixes.json").read_text(encoding="utf-8"))
    return frozenset(data["iso_3166_1_alpha_2"] + data["anna_extra"])


def _value(char: str) -> int:
    return ord(char) - ord("0") if "0" <= char <= "9" else ord(char) - ord("A") + 10


def compute_isin_check_digit(value: str) -> str:
    digits = "".join(str(_value(c)) for c in value)
    total = sum((int(c) * (2 if i % 2 == 0 else 1)) // 10 + (int(c) * (2 if i % 2 == 0 else 1)) % 10 for i, c in enumerate(reversed(digits)))
    return str((10 - total % 10) % 10)


def compute_cusip_check_digit(value: str) -> str:
    specials = {"*": 36, "@": 37, "#": 38}
    values = [(specials[c] if c in specials else _value(c)) * (2 if i % 2 else 1) for i, c in enumerate(value)]
    return str((10 - sum(v // 10 + v % 10 for v in values) % 10) % 10)


def compute_figi_check_digit(value: str) -> str:
    values = [_value(c) * (2 if i % 2 else 1) for i, c in enumerate(value)]
    return str((10 - sum(v // 10 + v % 10 for v in values) % 10) % 10)


def compute_sedol_check_digit(value: str) -> str:
    return str((10 - sum(_value(c) * w for c, w in zip(value, (1, 3, 1, 7, 3, 9))) % 10) % 10)


def _finding(row: Row, check: str, severity: str, message: str) -> Finding:
    return Finding(row.row_id, check, severity, message)


def check_isin(row: Row) -> list[Finding]:
    v = row.isin
    if v is None:
        return []
    if not re.fullmatch(r"[A-Z]{2}[A-Z0-9]{9}[0-9]", v):
        message = f"expected 12-char ISIN ([A-Z]{{2}}[A-Z0-9]{{9}}[0-9]) vs found {v!r}"
    elif v[:2] not in load_isin_prefixes():
        message = f"expected known ISO 3166-1/ANNA prefix vs found {v[:2]}"
    elif (expected := compute_isin_check_digit(v[:11])) != v[11]:
        message = f"expected check digit {expected} vs found {v[11]}"
    else:
        return []
    return [_finding(row, "isin", "error", message)]


def _cusip_format(v: str, specials: bool) -> bool:
    return re.fullmatch(r"[0-9A-HJ-NP-Z*@#]{8}[0-9]" if specials else r"[0-9A-HJ-NP-Z]{8}[0-9]", v) is not None


def check_cusip(row: Row, cusip_specials: bool = False) -> list[Finding]:
    v = row.cusip
    if v is None:
        return []
    if not _cusip_format(v, cusip_specials):
        grammar = "[0-9A-HJ-NP-Z*@#]{8}[0-9]" if cusip_specials else "[0-9A-HJ-NP-Z]{8}[0-9], no I/O"
        return [_finding(row, "cusip", "error", f"expected 9-char CUSIP ({grammar}) vs found {v!r}")]
    findings = []
    if cusip_specials and any(c in "*@#" for c in v[:8]):
        findings.append(_finding(row, "cusip", "info", f"values 36/37/38 not verified against X9.6 vs found {v}"))
    expected = compute_cusip_check_digit(v[:8])
    if expected != v[8]:
        findings.append(_finding(row, "cusip", "error", f"expected check digit {expected} vs found {v[8]}"))
    return findings


def check_figi(row: Row, figi_prefixes: str = "report") -> list[Finding]:
    v = row.figi
    if v is None:
        return []
    if not re.fullmatch(r"[BCDFGHJKLMNPQRSTVWXYZ]{2}G[0-9BCDFGHJKLMNPQRSTVWXYZ]{8}[0-9]", v):
        return [_finding(row, "figi", "error", f"expected 12-char FIGI (consonants+G+alnum+digit) vs found {v!r}")]
    findings = []
    prefix = v[:2]
    if prefix in {"BS", "BM", "GG", "GB", "VG"}:
        findings.append(_finding(row, "figi", "error", f"expected allowed FIGI prefix (not BS/BM/GG/GB/VG) vs found {prefix}"))
    elif prefix in {"GH", "KY"}:
        if figi_prefixes == "seven":
            findings.append(_finding(row, "figi", "error", f"expected allowed FIGI prefix under seven-prefix list vs found {prefix}"))
        elif figi_prefixes == "report":
            findings.append(_finding(row, "figi", "warn", f"FIGI v1.3 §2.1 vs §6.1.2 conflict vs found prefix {prefix}"))
    expected = compute_figi_check_digit(v[:11])
    if expected != v[11]:
        findings.append(_finding(row, "figi", "error", f"expected check digit {expected} vs found {v[11]}"))
    return findings


def _sedol_format(v: str) -> bool:
    return bool(re.fullmatch(r"[BCDFGHJKLMNPQRSTVWXYZ][0-9BCDFGHJKLMNPQRSTVWXYZ]{5}[0-9]", v) or re.fullmatch(r"[0-9]{7}", v))


def check_sedol(row: Row) -> list[Finding]:
    v = row.sedol
    if v is None:
        return []
    if not _sedol_format(v):
        return [_finding(row, "sedol", "error", f"expected 7-char SEDOL (consonant-led or 7-digit legacy) vs found {v!r}")]
    expected = compute_sedol_check_digit(v[:6])
    if expected != v[6]:
        return [_finding(row, "sedol", "error", f"expected check digit {expected} vs found {v[6]}")]
    findings = []
    if re.fullmatch(r"[0-9]{7}", v):
        findings.append(_finding(row, "sedol", "info", f"expected modern consonant-led SEDOL vs found legacy numeric {v}"))
    positions = [str(i + 1) for i, c in enumerate(v[:6]) if c in "1BLV"]
    if positions:
        findings.append(_finding(row, "sedol", "info", f"1/B/L/V indistinguishable vs found at position(s) {','.join(positions)}"))
    return findings


def check_embedded(row: Row, cusip_specials: bool = False) -> list[Finding]:
    if row.isin is None or check_isin(row) or row.embeds == "none":
        return []
    kind = row.embeds
    severity = "error"
    if kind == "unknown":
        severity = "warn"
        kind = "cusip" if row.isin[:2] in {"US", "CA"} else "sedol" if row.isin[:2] in {"GB", "IE"} else "none"
    nsin = row.isin[2:11]
    messages: list[str] = []
    if kind == "cusip":
        if not _cusip_format(nsin, cusip_specials):
            messages.append(f"expected valid embedded 9-char CUSIP vs found {nsin}")
        elif (expected := compute_cusip_check_digit(nsin[:8])) != nsin[8]:
            messages.append(f"expected embedded CUSIP check digit {expected} vs found {nsin[8]} in {nsin}")
        if row.cusip is not None and nsin != row.cusip:
            messages.append(f"expected embedded CUSIP {row.cusip} vs found {nsin}")
    elif kind == "sedol":
        emb = nsin[2:9]
        if not nsin.startswith("00"):
            messages.append(f"expected embedded SEDOL prefix 00 vs found {nsin[:2]} in {nsin}")
        elif not _sedol_format(emb):
            messages.append(f"expected valid embedded 7-char SEDOL vs found {emb}")
        elif (expected := compute_sedol_check_digit(emb[:6])) != emb[6]:
            messages.append(f"expected embedded SEDOL check digit {expected} vs found {emb[6]} in {emb}")
        if row.sedol is not None and nsin != f"00{row.sedol}":
            messages.append(f"expected embedded SEDOL 00{row.sedol} vs found {nsin}")
    return [_finding(row, f"embed-{kind}", severity, message) for message in messages]


def check_isin_blind_spot(row: Row) -> list[Finding]:
    if row.isin is None or check_isin(row):
        return []
    nsin = row.isin[2:11]
    pairs = [f"{i + 3}-{i + 4}" for i, (a, b) in enumerate(zip(nsin, nsin[1:])) if "A" <= a <= "Z" and "A" <= b <= "Z" and a != b]
    return [_finding(row, "isin-blind-spot", "info", f"adjacent letter swap uncaught by ISIN check digit vs found pair(s) {','.join(pairs)}")] if pairs else []


def check_rows(rows: list[Row], figi_prefixes: str = "report", cusip_specials: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for row in rows:
        findings.extend(check_isin(row))
        findings.extend(check_cusip(row, cusip_specials))
        findings.extend(check_figi(row, figi_prefixes))
        findings.extend(check_sedol(row))
        findings.extend(check_embedded(row, cusip_specials))
        findings.extend(check_isin_blind_spot(row))
    return findings
