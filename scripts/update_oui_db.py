#!/usr/bin/env python3
"""Download the official IEEE OUI registry (`oui.csv`) and compile it into a compact,
strictly sorted gzip-compressed TSV (`crates/hearth-radar/data/oui.tsv.gz`) embedded
inside `hearth-radar` for offline O(log n) lookup across all 40,000+ hardware vendors."""

from __future__ import annotations

import csv
import gzip
import io
import urllib.request
from pathlib import Path

IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUT_PATH = Path("crates/hearth-radar/data/oui.tsv.gz")


def main() -> int:
    req = urllib.request.Request(IEEE_OUI_URL, headers={"User-Agent": "tirion-hearth-oui-builder/1.0"})
    raw = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", errors="replace")
    rows: dict[str, str] = {}
    for r in csv.DictReader(io.StringIO(raw)):
        prefix = (r.get("Assignment") or "").strip().upper()
        org = " ".join((r.get("Organization Name") or "").split()).strip()
        if len(prefix) == 6 and all(c in "0123456789ABCDEF" for c in prefix) and org:
            rows[prefix] = org

    payload = "".join(f"{k}\t{rows[k]}\n" for k in sorted(rows)).encode("utf-8")
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    # Deterministic gzip header (`mtime=0`) for reproducible builds
    with OUT_PATH.open("wb") as f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=f, compresslevel=9, mtime=0) as gz:
            gz.write(payload)

    print(f"Wrote {len(rows)} IEEE OUI entries to {OUT_PATH} ({OUT_PATH.stat().st_size / 1024:.1f} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
