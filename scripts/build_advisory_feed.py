#!/usr/bin/env python3
"""
Build `hearth-advisories-v1.json` by combining:
  1. Curated plain-English router/Dropbear/IoT advisories (`advisories/curated.json`)
  2. Fast-lane authoritative first-party shipping version floors & active zero-day feeds:
     - Apple Software Lookup (`https://gdmf.apple.com/v2/pmv`) for iOS / iPadOS / macOS
     - Google Chrome VersionHistory API for stable Chrome
     - Mozilla Product Details JSON for stable Firefox
     - CISA Known Exploited Vulnerabilities (KEV) filtered to consumer routers/IoT/browsers/OS

Pure Python 3 stdlib (zero pip dependencies). Fails gracefully on any individual upstream
timeout so one flaky vendor API never breaks the rest of the feed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

USER_AGENT = "hearth-advisory-builder/0.2 (+https://github.com/tirion-tools/hearth)"
HTTP_TIMEOUT_SECS = 20

# Consumer-only vendor/product watchlist for CISA KEV triage (no enterprise SAP/Oracle noise).
CONSUMER_KEV_VENDORS = {
    "apple",
    "google",
    "mozilla",
    "microsoft",
    "brave",
    "asus",
    "asustek",
    "tp-link",
    "netgear",
    "d-link",
    "linksys",
    "synology",
    "qnap",
    "hikvision",
    "reolink",
    "dahua",
    "ubiquiti",
    "mikrotik",
    "zyxel",
    "zbtlink",
    "zhibotong",
    "wiflyer",
    "belkin",
    "eero",
    "arris",
    "hitron",
    "sagemcom",
    "technicolor",
    "samsung",
    "lg electronics",
    "sony",
    "roku",
    "sonos",
    "philips",
    "hp ",
    "hewlett-packard",
    "epson",
    "canon",
    "brother",
    "ring",
    "arlo",
    "eufy",
    "wyze",
    "vtech",
    "bosch",
    "whirlpool",
    "ecobee",
    "tuya",
    "netatmo",
    "lutron",
    "shelly",
    "dropbear",
    "openssh",
    "openwrt",
    "7-zip",
    "videolan",
    "zoom",
}


def fetch_json(url: str) -> Any | None:
    headers = {"User-Agent": USER_AGENT}
    if url.startswith("https://api.github.com/"):
        headers["Accept"] = "application/vnd.github+json"
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECS) as resp:
            raw = resp.read(16 * 1024 * 1024)
        return json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        print(f"[warn] upstream fetch failed for {url}: {exc}", file=sys.stderr)
        return None


def version_tuple(v: str) -> tuple[int, ...]:
    nums: list[int] = []
    for part in v.strip().split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    return tuple(nums)


def collect_apple_advisories() -> list[dict[str, Any]]:
    """Query Apple's public `gdmf.apple.com/v2/pmv` catalog, falling back to `endoflife.date`
    when running on Linux hosts without Apple's private Root CA."""
    data = fetch_json("https://gdmf.apple.com/v2/pmv")
    public_sets = (data.get("PublicAssetSets") or data.get("AssetSets") or {}) if isinstance(data, dict) else {}
    out: list[dict[str, Any]] = []

    for key, eol_slug, os_family, label, steps in [
        (
            "iOS",
            "ios",
            "ios",
            "iPhone / iPad (iOS)",
            [
                "On your iPhone or iPad, open Settings -> General -> Software Update.",
                "Tap Update Now to install the latest Apple security release.",
            ],
        ),
        (
            "macOS",
            "macos",
            "macos",
            "Mac (macOS)",
            [
                "On your Mac, open System Settings -> General -> Software Update.",
                "Install the latest Apple security update and restart.",
            ],
        ),
    ]:
        latest: str | None = None
        entries = public_sets.get(key)
        if isinstance(entries, list) and entries:
            versions = [
                str(e.get("ProductVersion", "")).strip()
                for e in entries
                if isinstance(e, dict) and e.get("ProductVersion")
            ]
            versions = [v for v in versions if v and v[0].isdigit()]
            if versions:
                latest = max(versions, key=version_tuple)
        if not latest:
            cycles = fetch_json(f"https://endoflife.date/api/{eol_slug}.json")
            if isinstance(cycles, list) and cycles:
                cand = str(cycles[0].get("latest", "")).strip()
                if cand and cand[0].isdigit():
                    latest = cand
        if not latest:
            continue
        out.append(
            {
                "id": f"HRT-FAST-APPLE-{os_family.upper()}",
                "cve": None,
                "urgency": "recommended",
                "actively_exploited": False,
                "matcher": {
                    "kind": "os_version",
                    "os_family": os_family,
                    "affected_below": latest,
                },
                "title": f"Update your {label} to version {latest}",
                "plain_summary": f"Apple has released {label} {latest} with security fixes. Keeping phones and Macs up to date stops the majority of browser and messaging zero-days.",
                "steps": steps,
                "unpatchable_workaround": "If your device is too old for the latest major version, install all available security updates and avoid untrusted links.",
                "source_url": "https://support.apple.com/en-us/100100",
            }
        )
    return out


def collect_chrome_advisory() -> list[dict[str, Any]]:
    data = fetch_json(
        "https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions?pageSize=1"
    )
    if not isinstance(data, dict):
        return []
    versions = data.get("versions")
    if not isinstance(versions, list) or not versions:
        return []
    latest = str(versions[0].get("version", "")).strip()
    if not latest:
        return []
    return [
        {
            "id": "HRT-FAST-CHROME",
            "cve": None,
            "urgency": "recommended",
            "actively_exploited": False,
            "matcher": {
                "kind": "app_version",
                "app": "chrome",
                "affected_below": latest,
            },
            "title": f"Update Google Chrome to version {latest}",
            "plain_summary": "A newer Chrome security release is available. Web browsers are the #1 target for zero-day attacks.",
            "steps": [
                "Open Chrome, click the three-dot menu -> Help -> About Google Chrome.",
                "Let the update finish and click Relaunch.",
            ],
            "unpatchable_workaround": None,
            "source_url": "https://chromereleases.googleblog.com/",
        }
    ]


def collect_firefox_advisory() -> list[dict[str, Any]]:
    data = fetch_json("https://product-details.mozilla.org/1.0/firefox_versions.json")
    if not isinstance(data, dict):
        return []
    latest = str(data.get("LATEST_FIREFOX_VERSION", "")).strip()
    if not latest:
        return []
    return [
        {
            "id": "HRT-FAST-FIREFOX",
            "cve": None,
            "urgency": "recommended",
            "actively_exploited": False,
            "matcher": {
                "kind": "app_version",
                "app": "firefox",
                "affected_below": latest,
            },
            "title": f"Update Mozilla Firefox to version {latest}",
            "plain_summary": "A newer Firefox security release is available.",
            "steps": [
                "Open Firefox -> Menu -> Help -> About Firefox (or update via your system package manager).",
                "Restart Firefox to finish installing security fixes.",
            ],
            "unpatchable_workaround": None,
            "source_url": "https://www.mozilla.org/en-US/security/advisories/",
        }
    ]


def parse_version_tuple(raw: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", raw)]
    return tuple(nums)


def collect_edge_advisory() -> list[dict[str, Any]]:
    """Fetch Microsoft Edge Stable shipping floor across desktop platforms."""
    data = fetch_json("https://edgeupdates.microsoft.com/api/products?view=enterprise")
    if not isinstance(data, list):
        return []
    latest_by_platform: dict[str, str] = {}
    for product in data:
        if not isinstance(product, dict) or product.get("Product") != "Stable":
            continue
        for rel in product.get("Releases", []):
            if not isinstance(rel, dict):
                continue
            plat = str(rel.get("Platform", "")).lower()
            ver = str(rel.get("ProductVersion", "")).strip()
            if plat in {"windows", "linux", "macos"} and ver:
                cur = latest_by_platform.get(plat)
                if cur is None or parse_version_tuple(ver) > parse_version_tuple(cur):
                    latest_by_platform[plat] = ver
    if not latest_by_platform:
        return []
    # Take the newest release per platform, then the minimum across platforms so a 24h Linux/macOS lag never false-positives.
    floor_ver = min(latest_by_platform.values(), key=parse_version_tuple)
    return [
        {
            "id": "HRT-FAST-EDGE",
            "cve": None,
            "urgency": "recommended",
            "actively_exploited": False,
            "matcher": {
                "kind": "app_version",
                "app": "edge",
                "affected_below": floor_ver,
            },
            "title": f"Update Microsoft Edge to version {floor_ver}",
            "plain_summary": "A newer Microsoft Edge security release is available.",
            "steps": [
                "Open Microsoft Edge -> Menu (...) -> Help and feedback -> About Microsoft Edge.",
                "Let it download the update and click Restart.",
            ],
            "unpatchable_workaround": None,
            "source_url": "https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-security",
        }
    ]


def collect_brave_advisory() -> list[dict[str, Any]]:
    """Fetch Brave Browser Stable release version formatted to match `brave-browser --version`."""
    data = fetch_json("https://api.github.com/repos/brave/brave-browser/releases/latest")
    if not isinstance(data, dict):
        return []
    tag = str(data.get("tag_name", "")).strip().lstrip("v")
    name = str(data.get("name", ""))
    # `brave-browser --version` reports `<chromium_major>.<brave_semver>` (e.g. `159.1.101.68`).
    m = re.search(r"Chromium\s+(\d+)\.", name, re.IGNORECASE)
    if not tag or not m:
        return []
    full_ver = f"{m.group(1)}.{tag}"
    return [
        {
            "id": "HRT-FAST-BRAVE",
            "cve": None,
            "urgency": "recommended",
            "actively_exploited": False,
            "matcher": {
                "kind": "app_version",
                "app": "brave",
                "affected_below": full_ver,
            },
            "title": f"Update Brave Browser to version {tag}",
            "plain_summary": "A newer Brave Browser security release is available.",
            "steps": [
                "Open Brave -> Menu -> Help -> About Brave (or update via your system package manager).",
                "Restart Brave to finish installing security fixes.",
            ],
            "unpatchable_workaround": None,
            "source_url": "https://brave.com/latest/",
        }
    ]


def collect_cisa_kev_consumer_triage(existing_cves: set[str]) -> list[dict[str, Any]]:
    """Return newly seen consumer-watchlist CISA KEV entries for curated plain-English review."""
    data = fetch_json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    if not isinstance(data, dict):
        return []
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        return []

    recent_consumer: list[dict[str, Any]] = []
    # Check the most recent 60 KEV additions for consumer hardware/software.
    for v in vulns[-60:]:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID", "")).strip()
        vendor = str(v.get("vendorProject", "")).strip()
        product = str(v.get("product", "")).strip()
        hay = f"{vendor} {product}".lower()
        if cve in existing_cves:
            continue
        if any(tok in hay for tok in CONSUMER_KEV_VENDORS):
            recent_consumer.append(
                {
                    "cve": cve,
                    "vendor": vendor,
                    "product": product,
                    "date_added": v.get("dateAdded", ""),
                    "short_description": v.get("shortDescription", ""),
                    "required_action": v.get("requiredAction", ""),
                }
            )
    return recent_consumer


def main() -> int:
    parser = argparse.ArgumentParser(description="Build signed Hearth consumer advisory feed")
    parser.add_argument(
        "--curated",
        type=Path,
        default=Path("advisories/curated.json"),
        help="Path to curated plain-English advisories JSON",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("dist/hearth-advisories-v1.json"),
        help="Output path for hearth-advisories-v1.json",
    )
    parser.add_argument(
        "--triage-report",
        type=Path,
        default=None,
        help="Optional output path for new consumer CISA KEV triage summary JSON",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip upstream network fetches (build from curated.json only)",
    )
    args = parser.parse_args()

    curated_doc = json.loads(args.curated.read_text(encoding="utf-8"))
    advisories: list[dict[str, Any]] = list(curated_doc.get("curated_advisories", []))
    existing_cves = {str(a["cve"]) for a in advisories if a.get("cve")}
    triage_items: list[dict[str, Any]] = []

    if not args.offline:
        advisories.extend(collect_apple_advisories())
        advisories.extend(collect_chrome_advisory())
        advisories.extend(collect_firefox_advisory())
        advisories.extend(collect_edge_advisory())
        advisories.extend(collect_brave_advisory())
        triage_items = collect_cisa_kev_consumer_triage(existing_cves)

    feed = {
        "schema_version": 1,
        "created_unix": int(time.time()),
        "advisories": advisories,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(feed, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(advisories)} advisories to {args.output}")

    if args.triage_report is not None:
        args.triage_report.parent.mkdir(parents=True, exist_ok=True)
        args.triage_report.write_text(
            json.dumps(triage_items, indent=2) + "\n", encoding="utf-8"
        )
        print(f"Wrote {len(triage_items)} CISA KEV triage items to {args.triage_report}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
