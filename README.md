# security-id-check

Offline validator for synthetic ISIN, CUSIP, FIGI, and SEDOL security identifier records in CSV or JSON.

[![Checks](https://github.com/bde-labs/security-id-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/security-id-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/security-id-check security-id-check path/to/securities.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/security-id-check
security-id-check --figi-prefixes seven path/to/securities.csv

# Or clone the repository and run on bundled samples
git clone https://github.com/bde-labs/security-id-check.git && cd security-id-check
python3 -B -m security_id_check samples/clean.json
```

The bundled clean sample exits 0 with informational blind-spot notes:

```
r6 sedol info: 1/B/L/V indistinguishable vs found at position(s) 1,2
r7 sedol info: 1/B/L/V indistinguishable vs found at position(s) 1,2
r8 sedol info: 1/B/L/V indistinguishable vs found at position(s) 1,2
r9 sedol info: expected modern consonant-led SEDOL vs found legacy numeric 0987653
r10 isin-blind-spot info: adjacent letter swap uncaught by ISIN check digit vs found pair(s) 5-6
```

## Overview

This offline Python 3.10+ tool checks CSV or JSON security master rows with the standard library. Run it from this directory:

```text
python3 -B -m security_id_check [--figi-prefixes five|seven|report] [--cusip-specials] FILE
```

JSON input is an array of objects. CSV input has a header. Allowed fields are `row_id`, `isin`, `cusip`, `figi`, `sedol`, and `embeds`. Each row needs a unique, non-empty `row_id` without whitespace. Identifiers are optional strings. JSON null and omitted identifiers are absent; an empty JSON identifier is invalid. Empty CSV identifier cells are absent. `embeds` is `cusip`, `sedol`, `none`, or `unknown`; omitted, null, or empty CSV values default to `unknown`. JSON empty strings for `embeds` are invalid. Identifiers must use uppercase ASCII without extra whitespace.

Each finding is a line of the form `row_id check-id severity: expected vs found`. Exit 0 means no errors, including when there are warnings or informational findings. Exit 1 means at least one error. Exit 2 means invalid input or command usage. The default FIGI prefix mode is `report`. CUSIP special characters require `--cusip-specials`.

Besides published worked examples from ANNA, CGS, OMG, and LSEG, all identifiers are synthetic. Any match to a real security is accidental. This is engineering tooling only. It is not investment advice and makes no statements about any security.

ANNA ISIN Guidelines v26 §7 says new ISINs need not embed a national code. Inferred embedding mismatches therefore emit warnings. Declared `embeds` mismatches emit errors, and `embeds: "none"` opts out.

OMG FIGI v1.3 §2.1 and §6.1.2 conflict on banned prefixes. Both lists ban BS, BM, GG, GB, and VG; the seven-prefix list also bans GH and KY. The default reports the conflict, while `five` and `seven` select a list. There are 31^8 = 852,891,037,441 possibilities per prefix. Under the seven-prefix ban, 434 × 31^8 = 370,154,710,249,394, about 370.2 trillion. The five-prefix ban permits about 371.9 trillion, and all 441 consonant pairs permit about 376.1 trillion. These figures differ from Annex C's claim of "in excess of 600 Trillion".

The LSEG SEDOL Masterfile Service & Technical Guide v8.8 §8.3 worked examples contain errors. `B1F3M59` totals 170; the printed 161 omits the check-digit row 9 × 1. `B1H54P6` totals 309 including the check digit 6, and its expected check digit is 7.

The ISIN check digit misses 100% of adjacent swaps of distinct letters. An embedded CUSIP cross-check catches the swap in `US99BA123413`. SEDOL has a `1/B/L/V` equivalence class that its check digit cannot distinguish. Informational findings identify these blind spots.

Run `bash check` to execute the tests and verify the sample outputs.

## Contributing

Bug reports, edge cases, and pull requests are welcome via [GitHub Issues](https://github.com/bde-labs/security-id-check/issues) and [Discussions](https://github.com/bde-labs/security-id-check/discussions). Run `bash check` before submitting changes.
