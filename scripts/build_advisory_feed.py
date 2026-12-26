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
from datetime import datetime, timedelta, timezone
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

# Router/gateway vendor keywords where replacing stock firmware with OpenWrt resolves stock CVEs.
ROUTER_VENDOR_KEYS = {
    "d-link", "tp-link", "netgear", "asus", "linksys", "tenda", "zyxel",
    "draytek", "mikrotik", "ubiquiti", "netis", "belkin", "arris", "hitron",
    "sagemcom", "technicolor", "buffalo", "totolink", "edimax", "zbtlink",
}

# Normalize vendor names where CISA KEV uses slightly different spellings.
VENDOR_NORMALIZATION: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"\bd-?link\b", re.I), "d-link", "D-Link"),
    (re.compile(r"\btp-?link\b", re.I), "tp-link", "TP-Link"),
    (re.compile(r"\bnetgear\b", re.I), "netgear", "NETGEAR"),
    (re.compile(r"\basus(tek)?\b", re.I), "asus", "ASUS"),
    (re.compile(r"\blinksys\b", re.I), "linksys", "Linksys"),
    (re.compile(r"\btenda\b", re.I), "tenda", "Tenda"),
    (re.compile(r"\bzyxel\b", re.I), "zyxel", "Zyxel"),
    (re.compile(r"\bdraytek\b", re.I), "draytek", "DrayTek"),
    (re.compile(r"\bmikrotik\b", re.I), "mikrotik", "MikroTik"),
    (re.compile(r"\bubiquiti\b", re.I), "ubiquiti", "Ubiquiti"),
    (re.compile(r"\bnetis\b", re.I), "netis", "Netis"),
    (re.compile(r"\bqnap\b", re.I), "qnap", "QNAP"),
    (re.compile(r"\bsynology\b", re.I), "synology", "Synology"),
    (re.compile(r"\bhikvision\b", re.I), "hikvision", "Hikvision"),
    (re.compile(r"\bdahua\b", re.I), "dahua", "Dahua"),
    (re.compile(r"\breolink\b", re.I), "reolink", "Reolink"),
    (re.compile(r"\bamcrest\b", re.I), "amcrest", "Amcrest"),
    (re.compile(r"\bedimax\b", re.I), "edimax", "Edimax"),
    (re.compile(r"\bhewlett packard|\bhp\b", re.I), "hp", "HP / HPE"),
    (re.compile(r"\bpalo alto\b", re.I), "palo alto", "Palo Alto Networks"),
    (re.compile(r"\bfortinet\b", re.I), "fortinet", "Fortinet"),
    (re.compile(r"\bcisco\b", re.I), "cisco", "Cisco"),
    (re.compile(r"\bjuniper\b", re.I), "juniper", "Juniper"),
    (re.compile(r"\bvmware\b", re.I), "vmware", "VMware"),
    (re.compile(r"\bsonicwall\b", re.I), "sonicwall", "SonicWall"),
    (re.compile(r"\bivanti\b", re.I), "ivanti", "Ivanti"),
    (re.compile(r"\bcitrix\b", re.I), "citrix", "Citrix"),
    (re.compile(r"\bf5\b", re.I), "f5", "F5"),
]

# Extract concrete hardware model tokens when listed inside a KEV product string.
SPECIFIC_MODEL_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(DIR-\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(DSL-\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(DCS-\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(DNR-\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(DNS-\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(DWL-\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(TL-[A-Z]{2}\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(Archer\s+[A-Z]{1,2}\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(RT-[A-Z0-9-]+)\b", re.I),
    re.compile(r"\b(DGN\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(WNR\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(JGS\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(AC\d{1,4})\b", re.I),
    re.compile(r"\b(WF\d{4}[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(RLC-\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(IC-\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(EMG\d+[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(P\d{3}[A-Z0-9-]+)\b", re.I),
    re.compile(r"\b(GS\d{4}[A-Z0-9]*)\b", re.I),
    re.compile(r"\b(N1A1)\b", re.I),
    re.compile(r"\b(NXC\d{4})\b", re.I),
    re.compile(r"\b(VioStor|Photo Station|QTS|DiskStation|RouterOS|UniFi OS|AirOS|Vigor)\b", re.I),
]

# Vendor/product fallbacks for single-purpose cameras/NAS/media servers.
PRODUCT_FALLBACK_MODELS: list[tuple[str, str, str]] = [
    ("plex", "media server", "plex"),
    ("hikvision", "camera", "hikvision"),
    ("dahua", "camera", "dahua"),
    ("amcrest", "camera", "amcrest"),
    ("zyxel", "network-attached storage", "nas"),
    ("qnap", "network-attached storage", "qts"),
    ("qnap", "network attached storage", "qts"),
]

# Vague product placeholders in CISA KEV that would cause blanket false positives if matched literally.
VAGUE_PRODUCTS = {
    "multiple products",
    "multiple devices",
    "multiple routers",
    "multiple firewalls",
    "multiple servers",
    "multiple switches",
    "multiple ip cameras",
    "routers",
    "devices",
    "firmware",
    "sdk",
}

# OS / browser vendors already tracked with exact live shipping-floor collectors
# (skipped from raw KEV DeviceModel compilation so Windows/macOS/iOS/Chrome/Firefox
# stay version-accurate instead of firing blanket model alerts).
AUTO_FLOOR_OS_BROWSER_VENDORS = {"apple", "google", "mozilla", "microsoft"}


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


def fetch_cisa_kev_catalog() -> list[dict[str, Any]]:
    """Fetch the full CISA KEV catalog sorted newest-first by `dateAdded`."""
    data = fetch_json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    if not isinstance(data, dict):
        return []
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        return []
    valid = [v for v in vulns if isinstance(v, dict)]
    valid.sort(key=lambda v: str(v.get("dateAdded", "")), reverse=True)
    return valid


def _normalize_vendor(vendor: str) -> tuple[str, str]:
    for pat, v_key, v_disp in VENDOR_NORMALIZATION:
        if pat.search(vendor):
            return v_key, v_disp
    clean = re.sub(r"\s+", " ", vendor).strip()
    return clean.lower(), clean


def _extract_models(vendor_key: str, product: str) -> list[str]:
    models: list[str] = []
    for pat in SPECIFIC_MODEL_PATTERNS:
        for m in pat.findall(product):
            tok = re.sub(r"\s+", " ", m.strip())
            if tok and tok.lower() not in {x.lower() for x in models}:
                models.append(tok)
    if models:
        return models

    prod_low = product.strip().lower()
    for vk, needle, model_tok in PRODUCT_FALLBACK_MODELS:
        if vendor_key == vk and needle in prod_low:
            return [model_tok]

    # For all other KEV products (enterprise, homelab, SOHO appliances, self-hosted servers),
    # use the concrete product name itself unless it is a vague placeholder like "Multiple Products".
    clean_prod = re.sub(r"\s+", " ", product).strip()
    if len(clean_prod) >= 3 and clean_prod.lower() not in VAGUE_PRODUCTS:
        return [clean_prod]
    return []


def compile_full_kev_db(
    vulns: list[dict[str, Any]],
    existing_cves: set[str],
) -> tuple[list[dict[str, Any]], set[str]]:
    """Auto-compile the ENTIRE CISA KEV catalog (consumer, SOHO, homelab, and enterprise
    devices/services — no enterprise exclusions!) into deduplicated `(vendor, product/model)`
    advisories inside `hearth-advisories-v1.json`. Only skips generic OS/browser rows already
    covered with exact live shipping-floor version matchers and vague 'Multiple Products' stubs."""
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    covered_cves: set[str] = set()

    for v in vulns:
        cve = str(v.get("cveID", "")).strip()
        vendor = str(v.get("vendorProject", "")).strip()
        product = str(v.get("product", "")).strip()
        desc = str(v.get("shortDescription", "")).strip()
        action = str(v.get("requiredAction", "")).strip()
        if not cve or not vendor or cve in existing_cves:
            continue

        v_key, v_disp = _normalize_vendor(vendor)
        if v_key in AUTO_FLOOR_OS_BROWSER_VENDORS:
            # Handled accurately via live shipping-floor version matchers (`OsVersion`/`AppVersion`).
            continue

        models = _extract_models(v_key, product)
        if not models:
            continue

        covered_cves.add(cve)
        is_router = v_key in ROUTER_VENDOR_KEYS
        for model in models:
            key = (v_key, model.lower())
            rec = grouped.get(key)
            if rec is None:
                rec = {
                    "vendor_key": v_key,
                    "vendor_disp": v_disp,
                    "model_disp": model,
                    "is_router": is_router,
                    "cves": [],
                    "summary": desc,
                    "action": action,
                }
                grouped[key] = rec
            if cve not in rec["cves"]:
                rec["cves"].append(cve)

    advisories: list[dict[str, Any]] = []
    for (v_key, model_low), rec in sorted(grouped.items()):
        cves: list[str] = rec["cves"]
        primary_cve = cves[0]
        extra = (
            f" (plus {len(cves) - 1} other actively exploited flaw(s): {', '.join(cves[1:4])})"
            if len(cves) > 1
            else ""
        )
        slug = re.sub(r"[^A-Z0-9]+", "-", f"{v_key}-{model_low}".upper()).strip("-")[:64]
        model_label = rec["model_disp"]
        v_disp = rec["vendor_disp"]
        display_name = (
            f"{v_disp} {model_label}"
            if model_label.lower() != v_key.lower()
            and not model_label.lower().startswith(v_disp.lower())
            else model_label if model_label.lower() != v_key.lower() else f"{v_disp} device"
        )
        steps = [
            f"Sign into your {display_name} settings page and install the latest security update.",
            "Turn off remote internet management, UPnP, and Telnet/SSH if not needed.",
        ]
        if rec["is_router"]:
            unpatchable = (
                "If the manufacturer no longer releases security updates for this model, replace it "
                "or switch to official OpenWrt/DD-WRT firmware if supported."
            )
        else:
            unpatchable = (
                "If this device or service no longer receives updates, block it from direct internet "
                "access or isolate it on a separate network segment."
            )
        advisories.append(
            {
                "id": f"HRT-KEV-{slug}",
                "cve": primary_cve,
                "urgency": "urgent",
                "actively_exploited": True,
                "matcher": {
                    "kind": "device_model",
                    "vendor_contains": v_key,
                    "model_contains": None if model_low == v_key else model_low,
                    "affected_firmware_below": None,
                    "exclude_os_families": ["openwrt"] if rec["is_router"] else [],
                },
                "title": f"Actively exploited security flaw in {display_name} ({primary_cve})",
                "plain_summary": (
                    f"{rec['summary']}{extra}"
                    if rec["summary"]
                    else f"CISA lists {primary_cve} as actively exploited in the wild on {display_name}.{extra}"
                ),
                "steps": steps,
                "unpatchable_workaround": unpatchable,
                "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            }
        )

    return advisories, covered_cves


def collect_cisa_kev_consumer_triage(
    vulns: list[dict[str, Any]],
    existing_cves: set[str],
    lookback_days: int = 14,
) -> list[dict[str, Any]]:
    """Return ONLY brand-new CISA KEV additions from the last `lookback_days` that could not
    be auto-compiled into `hearth-advisories-v1.json` (e.g. vague 'Multiple Products' entries)."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=lookback_days)).strftime("%Y-%m-%d")
    recent: list[dict[str, Any]] = []
    for v in vulns:
        date_added = str(v.get("dateAdded", "")).strip()
        if not date_added or date_added < cutoff:
            break
        cve = str(v.get("cveID", "")).strip()
        vendor = str(v.get("vendorProject", "")).strip()
        product = str(v.get("product", "")).strip()
        desc = str(v.get("shortDescription", "")).strip()
        if not cve or cve in existing_cves:
            continue
        v_key, _ = _normalize_vendor(vendor)
        if v_key in AUTO_FLOOR_OS_BROWSER_VENDORS:
            continue
        recent.append(
            {
                "cve": cve,
                "vendor": vendor,
                "product": product,
                "date_added": date_added,
                "short_description": desc,
                "required_action": v.get("requiredAction", ""),
            }
        )
    return recent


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
        kev_catalog = fetch_cisa_kev_catalog()
        kev_advisories, covered_kev_cves = compile_full_kev_db(
            kev_catalog, existing_cves
        )
        advisories.extend(kev_advisories)
        triage_items = collect_cisa_kev_consumer_triage(
            kev_catalog, existing_cves | covered_kev_cves
        )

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
