#!/usr/bin/env python3
# /// script
# requires-python = ">=3.15"
# dependencies = []
# ///

"""Build UniFi-compatible dropv4.ipset / dropv6.ipset from multiple sources.

Sources:
  - Spamhaus DROP NDJSON (with metadata validation)
  - Vetter 7-day lists (bare IPs)
  - IPv64 UniFi Spamhaus DROP lists (CIDR / bare)

All entries are normalized to ipaddress networks, deduplicated, sorted,
and written atomically. Host routes are emitted without /32 or /128
for better UniFi compatibility.
"""
from __future__ import annotations

import ipaddress
import json
import os
import urllib.request
from collections.abc import Iterable, Iterator
from typing import TypedDict

# ---------------------------------------------------------------------------
# Immutable configuration (PEP 814)
# ---------------------------------------------------------------------------
SPAMHAUS_BASE: str = "https://www.spamhaus.org/drop/"
VETTER_BASE: str = "https://vetter.sh/lists/"
IPV64_BASE: str = "https://ipv64.net/blocklists/unifi/"
FIREHOL_BASE: str = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/refs/heads/master/"

USER_AGENT: str = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)

# family → list of (kind, url_or_path_suffix, target_file)
# kind: "spamhaus" | "plain"
SOURCES: frozendict[str, tuple[tuple[str, str, str], ...]] = frozendict({
    "v4": (
        ("spamhaus", "drop_v4.json", "dropv4.ipset"),
        ("plain", f"{VETTER_BASE}vetter-all-7d.v4.txt", "dropv4.ipset"),
        ("plain", f"{IPV64_BASE}ipv64_blocklist_v4_spamhaus_drop.txt", "dropv4.ipset"),
        ("plain", f"{FIREHOL_BASE}bruteforceblocker.ipset", "dropv4.ipset"),
        ("plain", f"{FIREHOL_BASE}firehol_level1.netset", "dropv4.ipset"),
        ("plain", f"{FIREHOL_BASE}firehol_level2.netset", "dropv4.ipset"),
        ("plain", f"{FIREHOL_BASE}firehol_level3.netset", "dropv4.ipset"),
    ),
    "v6": (
        ("spamhaus", "drop_v6.json", "dropv6.ipset"),
        ("plain", f"{VETTER_BASE}vetter-all-7d.v6.txt", "dropv6.ipset"),
        ("plain", f"{IPV64_BASE}ipv64_blocklist_v6_spamhaus_drop.txt", "dropv6.ipset"),
    ),
})

# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------
class DropRecord(TypedDict, extra_items=str):
    cidr: str


class Metadata(TypedDict, extra_items=object):
    type: str
    records: int
    timestamp: int
    size: int
    copyright: str
    terms: str


Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _fetch_lines(url: str) -> Iterator[str]:
    """Stream decoded lines from a URL. Never materializes the body."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        yield from (line.decode("utf-8") for line in resp)


def _parse_network(raw: str, source: str) -> Network:
    """Parse a bare IP or CIDR into an ipaddress network. Raises on failure."""
    line = raw.strip()
    if not line:
        raise ValueError(f"{source}: empty line")
    try:
        return ipaddress.ip_network(line, strict=False)
    except ValueError:
        try:
            addr = ipaddress.ip_address(line)
            prefix = "/32" if isinstance(addr, ipaddress.IPv4Address) else "/128"
            return ipaddress.ip_network(f"{addr}{prefix}", strict=False)
        except ValueError as exc:
            raise ValueError(f"{source}: invalid address or CIDR {line!r}") from exc


def _format_for_unifi(net: Network) -> str:
    """Bare address for host routes, full CIDR otherwise (UniFi-friendly)."""
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def _parse_spamhaus(lines: Iterable[str], source: str) -> Iterator[Network]:
    """Stream-parse Spamhaus NDJSON, validate metadata count, yield networks."""
    meta: Metadata | None = None
    count = 0

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#/"):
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
            if not isinstance(row.get("records"), int) or row["records"] < 0:
                raise ValueError(f"{source}: metadata missing valid 'records'")
            meta = row  # type: ignore[assignment]
        elif "cidr" in row:
            if not isinstance(row["cidr"], str):
                raise ValueError(f"{source}: cidr must be str")
            yield _parse_network(row["cidr"], source)
            count += 1
        else:
            raise ValueError(f"{source}: unexpected record shape {list(row)}")

    if meta is None:
        raise ValueError(f"{source}: missing metadata record")
    if count != meta["records"]:
        raise ValueError(f"{source}: got {count} of {meta['records']} records")


def _parse_plain(lines: Iterable[str], source: str) -> Iterator[Network]:
    """Stream-parse plain-text list (one IP or CIDR per line)."""
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        yield _parse_network(line, source)


def _collect_family(family: str) -> set[Network]:
    """Fetch all sources for a family and return unique networks."""
    nets: set[Network] = set()
    for kind, locator, _target in SOURCES[family]:
        if kind == "spamhaus":
            url = SPAMHAUS_BASE + locator
            parser = _parse_spamhaus
        else:
            url = locator
            parser = _parse_plain

        nets.update(parser(_fetch_lines(url), url))
    return nets


def _write_atomic(target: str, lines: Iterable[str]) -> None:
    """Atomically replace target with the given lines (UTF-8, trailing newline)."""
    tmp = target + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line)
                fh.write("\n")
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    for family in ("v4", "v6"):
        nets = _collect_family(family)
        if not nets:
            raise RuntimeError(f"{family}: no addresses collected")

        # Deterministic order
        sorted_nets = sorted(nets)
        formatted = (_format_for_unifi(n) for n in sorted_nets)

        # All sources for a family share the same target
        target = SOURCES[family][0][2]
        _write_atomic(target, formatted)
        print(f"{target}: {len(nets)} unique networks written")


if __name__ == "__main__":
    main()
