#!/usr/bin/env python3
"""
Open deduplicated GitHub triage issues on `tirion-tools/hearth` for newly observed
consumer-watchlist CISA KEV vulnerabilities (so router, camera, browser, and mobile
zero-days are reviewed promptly for `advisories/curated.json`).

Pure Python 3 stdlib; invokes `gh` with explicit argument lists (no shell interpolation).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_ISSUES_PER_RUN = 5


def existing_issue_mentions_cve(repo: str, cve: str) -> bool:
    proc = subprocess.run(
        [
            "gh",
            "issue",
            "list",
            "--repo",
            repo,
            "--state",
            "all",
            "--search",
            f'"{cve}" in:title',
            "--json",
            "number,title",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(f"[warn] gh issue list failed for {cve}: {proc.stderr.strip()}", file=sys.stderr)
        return True  # Fail safe: avoid duplicate spam if GitHub API errors.
    try:
        rows = json.loads(proc.stdout or "[]")
    except ValueError:
        return True
    return any(cve in str(r.get("title", "")) for r in rows if isinstance(r, dict))


def main() -> int:
    parser = argparse.ArgumentParser(description="Open deduplicated CISA KEV consumer triage issues")
    parser.add_argument("--triage", type=Path, required=True, help="Path to kev-triage.json")
    parser.add_argument("--repo", default="tirion-tools/hearth", help="GitHub owner/repo")
    parser.add_argument("--label", default="advisory-triage", help="Issue label")
    parser.add_argument("--dry-run", action="store_true", help="Print actions without creating issues")
    args = parser.parse_args()

    if not args.triage.exists():
        print(f"No triage file at {args.triage}; nothing to do.")
        return 0

    items = json.loads(args.triage.read_text(encoding="utf-8"))
    if not isinstance(items, list) or not items:
        print("No new consumer CISA KEV triage items.")
        return 0

    opened = 0
    for item in items:
        if opened >= MAX_ISSUES_PER_RUN:
            print(f"Reached per-run cap ({MAX_ISSUES_PER_RUN}); remaining items will queue next run.")
            break
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cve", "")).strip()
        if not CVE_RE.match(cve):
            continue
        vendor = str(item.get("vendor", "Unknown")).strip()
        product = str(item.get("product", "Unknown")).strip()
        date_added = str(item.get("date_added", "")).strip()
        desc = str(item.get("short_description", "")).strip()
        action = str(item.get("required_action", "")).strip()

        if existing_issue_mentions_cve(args.repo, cve):
            print(f"[skip] {cve} already tracked in an existing issue.")
            continue

        title = f"[KEV Triage] {cve}: {vendor} {product}"
        slug = re.sub(r"[^A-Z0-9]+", "-", f"{vendor}-{product}".upper()).strip("-")[:24] or "ITEM"
        skeleton = {
            "id": f"HRT-ADV-{slug}-001",
            "cve": cve,
            "urgency": "urgent",
            "actively_exploited": True,
            "matcher": {
                "kind": "service_banner",
                "product": product.lower(),
                "affected_below": "REPLACE_WITH_FIXED_VERSION",
            },
            "title": f"Urgent security update for {vendor} {product}",
            "plain_summary": desc or "Actively exploited vulnerability reported in CISA KEV.",
            "steps": [
                action or f"Install the latest security update from {vendor}.",
            ],
            "unpatchable_workaround": None,
            "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        }
        body = (
            f"Automated consumer CISA KEV triage hit from `advisory-feed.yml`.\n\n"
            f"- **CVE:** `{cve}`\n"
            f"- **Vendor / Product:** {vendor} / {product}\n"
            f"- **Date Added to KEV:** {date_added}\n"
            f"- **Summary:** {desc}\n"
            f"- **CISA Required Action:** {action}\n\n"
            f"If this affects consumer routers, phones, browsers, or home devices Hearth can fingerprint, "
            f"add a plain-English entry to `advisories/curated.json` (which automatically republishes `advisories-latest`):\n\n"
            f"```json\n{json.dumps(skeleton, indent=2)}\n```\n\n"
            f"Close this issue if it does not apply to consumer home devices."
        )

        if args.dry_run:
            print(f"[dry-run] would open issue: {title}")
            opened += 1
            continue

        proc = subprocess.run(
            [
                "gh",
                "issue",
                "create",
                "--repo",
                args.repo,
                "--title",
                title,
                "--label",
                args.label,
                "--body",
                body,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            print(f"[opened] {cve}: {proc.stdout.strip()}")
            opened += 1
        else:
            print(f"[warn] failed opening issue for {cve}: {proc.stderr.strip()}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
