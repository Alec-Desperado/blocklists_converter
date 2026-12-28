#!/usr/bin/env python3
# /// script
# requires-python = ">=3.15"
# dependencies = []
# ///

"""Convert the Spamhaus DROP JSON (one object per line) to a plain list UniFi can import.

Streams the response, validates against expected schema and record count from the
metadata line (normally last), and writes atomically so a truncated download never
replaces a previously good file.
"""
from __future__ import annotations

import ipaddress
import json
import os
import urllib.request
from collections.abc import Iterable
from typing import TypedDict

# Immutable configuration (PEP 814 built-in frozendict)
SPAMHAUS_BASE_URL: str = "https://www.spamhaus.org/drop/"
LISTS: frozendict[str, str] = frozendict({
    "drop_v4.json": "dropv4.ipset",
    "drop_v6.json": "dropv6.ipset",
})

class DropRecord(TypedDict, extra_items=str):
    """A single DROP entry (cidr is required; sblid/rir and any future fields are extra)."""
    cidr: str

class Metadata(TypedDict, extra_items=object):
    """Trailing (or anywhere) metadata record."""
    type: str
    records: int
    timestamp: int
    size: int
    copyright: str
    terms: str

def convert(lines: Iterable[str], source: str) -> str:
    """Stream-parse NDJSON, validate schema/count/CIDRs, return UniFi plain-text body."""
    meta: Metadata | None = None
    nets: list[DropRecord] = []

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{source}: invalid JSON line") from exc

        if not isinstance(row, dict):
            raise ValueError(f"{source}: expected object, got {type(row).__name__}")

        if row.get("type") == "metadata":
            if meta is not None:
                raise ValueError(f"{source}: multiple metadata records")
            # Minimal structural check; extra_items allows unknown fields
            if not isinstance(row.get("records"), int) or row["records"] < 0:
                raise ValueError(f"{source}: metadata missing valid 'records'")
            meta = row  # type: ignore[assignment]  # runtime shape matches TypedDict
        elif "cidr" in row:
            if not isinstance(row["cidr"], str):
                raise ValueError(f"{source}: cidr must be str")
            nets.append(row)  # type: ignore[arg-type]
        else:
            # Unexpected non-metadata, non-cidr object — treat as schema drift
            raise ValueError(f"{source}: unexpected record shape {list(row)}")

    if meta is None:
        raise ValueError(f"{source}: missing metadata record")
    expected = meta["records"]
    if not nets or len(nets) != expected:
        raise ValueError(f"{source}: got {len(nets)} of {expected} records")

    # Validate every network (raises ValueError on bad CIDR)
    for rec in nets:
        ipaddress.ip_network(rec["cidr"])

    # UniFi format: one CIDR per line, no comments/headers/extra columns
    return "".join(f"{rec['cidr']}\n" for rec in nets)

def main() -> None:
    results: dict[str, str] = {}
    for source, target in LISTS.items():
        url = SPAMHAUS_BASE_URL + source
        req = urllib.request.Request(url, headers={"User-Agent": "drop-txt-converter"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            # Stream binary lines, decode on the fly — never materialize the full body
            lines = (line.decode("utf-8") for line in resp)
            results[target] = convert(lines, source)

    # All conversions succeeded; now atomically replace targets
    for target, text in results.items():
        tmp = target + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, target)

if __name__ == "__main__":
    main()
