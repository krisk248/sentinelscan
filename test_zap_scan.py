#!/usr/bin/env python3
"""
SentinelScan CLI - Standalone ZAP scan test script.

Connects directly to ZAP, imports the OpenAPI spec, configures auth,
runs active scan on ALL endpoints, and produces a detailed text report.

Usage:
    python3 test_zap_scan.py \
        --target https://qa1.ttsme.com:20443 \
        --spec /app/data/postman_import_62b8059169cababf.json \
        --bearer "YOUR_TOKEN_HERE" \
        --strength High \
        --output scan_report.txt

    # Or with all defaults for quick test:
    python3 test_zap_scan.py --target https://qa1.ttsme.com:20443

Note: The --spec path must be accessible from inside the ZAP Docker container
      (e.g., /app/data/... which is mounted via docker-compose volumes).
"""

import argparse
import json
import sys
import time
from datetime import datetime, timedelta

import requests
from zapv2 import ZAPv2

# ── Configuration ──────────────────────────────────────────────────
ZAP_API_URL = "http://localhost:8081"  # Exposed ZAP port from docker-compose
ZAP_API_KEY = "supersecretapikey123"

# These are called via the REST API directly (not through ZAP proxy)
# because the python-owasp-zap library routes through ZAP as a proxy
ZAP_DIRECT_API = "http://localhost:8081"

REQUIRED_ADDONS = [
    "ascanrules", "ascanrulesAlpha", "ascanrulesBeta",
    "pscanrules", "pscanrulesAlpha", "pscanrulesBeta",
    "sqliplugin",
]


def zap_api_get(path, params=None):
    """Direct ZAP API call bypassing proxy behavior."""
    if params is None:
        params = {}
    params["apikey"] = ZAP_API_KEY
    # Use the web container to call ZAP since direct access goes through proxy
    # We'll use requests with proper URL construction
    url = f"{ZAP_DIRECT_API}{path}"
    return requests.get(url, params=params, timeout=120)


def log(msg, level="INFO"):
    ts = datetime.now().strftime("%H:%M:%S")
    prefix = {"INFO": "+", "WARN": "!", "ERROR": "X", "OK": "✓", "SCAN": "►"}
    symbol = prefix.get(level, " ")
    line = f"[{ts}] [{symbol}] {msg}"
    print(line)
    return line


class ScanReport:
    """Accumulates scan data and produces a text report."""

    def __init__(self, target_url):
        self.target_url = target_url
        self.start_time = datetime.now()
        self.end_time = None
        self.log_lines = []
        self.site_tree_urls = []
        self.spider_urls = []
        self.alerts = []
        self.scan_config = {}
        self.addon_status = {}
        self.scanner_rules = []
        self.active_scan_results = {}

    def log(self, msg, level="INFO"):
        line = log(msg, level)
        self.log_lines.append(line)

    def generate_report(self, output_path):
        self.end_time = datetime.now()
        duration = self.end_time - self.start_time

        # Count by severity
        high = [a for a in self.alerts if a.get("risk") == "High"]
        medium = [a for a in self.alerts if a.get("risk") == "Medium"]
        low = [a for a in self.alerts if a.get("risk") == "Low"]
        info = [a for a in self.alerts if a.get("risk") == "Informational"]

        # Group alerts by name
        grouped = {}
        for a in self.alerts:
            name = a.get("alert", a.get("name", "Unknown"))
            if name not in grouped:
                grouped[name] = {
                    "risk": a.get("risk", ""),
                    "confidence": a.get("confidence", ""),
                    "description": a.get("description", ""),
                    "solution": a.get("solution", ""),
                    "cweid": a.get("cweid", ""),
                    "urls": [],
                }
            grouped[name]["urls"].append({
                "url": a.get("url", ""),
                "param": a.get("param", ""),
                "evidence": a.get("evidence", "")[:200],
                "attack": a.get("attack", "")[:200],
            })

        lines = []
        w = lines.append

        w("=" * 80)
        w("  SENTINELSCAN CLI - DAST SCAN REPORT")
        w("=" * 80)
        w("")
        w(f"  Target:     {self.target_url}")
        w(f"  Started:    {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        w(f"  Completed:  {self.end_time.strftime('%Y-%m-%d %H:%M:%S')}")
        w(f"  Duration:   {str(duration).split('.')[0]}")
        w(f"  Profile:    {self.scan_config.get('profile', 'N/A')}")
        w(f"  Strength:   {self.scan_config.get('strength', 'N/A')}")
        w("")

        w("-" * 80)
        w("  SCAN CONFIGURATION")
        w("-" * 80)
        w(f"  OpenAPI Spec:     {self.scan_config.get('spec', 'None')}")
        w(f"  Auth Type:        {self.scan_config.get('auth_type', 'None')}")
        w(f"  Spider URLs:      {len(self.spider_urls)}")
        w(f"  Site Tree URLs:   {len(self.site_tree_urls)}")
        w(f"  Scanner Rules:    {len(self.scanner_rules)} active")
        w("")

        w("-" * 80)
        w("  ADD-ON STATUS")
        w("-" * 80)
        for addon_id, status in sorted(self.addon_status.items()):
            w(f"  {addon_id:30s}  {'INSTALLED' if status else 'MISSING'}")
        w("")

        w("=" * 80)
        w("  VULNERABILITY SUMMARY")
        w("=" * 80)
        w("")
        w(f"  {'HIGH':15s}  {len(high):>5d}  {'■' * min(len(high), 50)}")
        w(f"  {'MEDIUM':15s}  {len(medium):>5d}  {'■' * min(len(medium), 50)}")
        w(f"  {'LOW':15s}  {len(low):>5d}  {'■' * min(len(low), 50)}")
        w(f"  {'INFORMATIONAL':15s}  {len(info):>5d}  {'■' * min(len(info), 50)}")
        w(f"  {'TOTAL':15s}  {len(self.alerts):>5d}")
        w("")

        w("=" * 80)
        w("  SITE TREE (URLs discovered by ZAP)")
        w("=" * 80)
        for i, url in enumerate(sorted(self.site_tree_urls), 1):
            w(f"  {i:3d}. {url}")
        w("")

        w("=" * 80)
        w("  DETAILED FINDINGS")
        w("=" * 80)

        # Sort: High first, then Medium, Low, Info
        severity_order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
        for alert_name, data in sorted(
            grouped.items(),
            key=lambda x: (severity_order.get(x[1]["risk"], 9), x[0])
        ):
            w("")
            w(f"  [{data['risk'].upper()}] {alert_name}")
            w(f"  {'─' * 70}")
            if data["cweid"]:
                w(f"  CWE:        CWE-{data['cweid']}")
            w(f"  Confidence: {data['confidence']}")
            w(f"  Instances:  {len(data['urls'])}")
            w("")

            if data["description"]:
                desc = data["description"][:500].replace("\n", "\n  ")
                w(f"  Description:")
                w(f"  {desc}")
                w("")

            if data["solution"]:
                sol = data["solution"][:300].replace("\n", "\n  ")
                w(f"  Solution:")
                w(f"  {sol}")
                w("")

            w(f"  Affected URLs:")
            for j, u in enumerate(data["urls"][:20], 1):
                w(f"    {j:3d}. {u['url']}")
                if u["param"]:
                    w(f"         Param: {u['param']}")
                if u["attack"]:
                    w(f"         Attack: {u['attack'][:100]}")
                if u["evidence"]:
                    w(f"         Evidence: {u['evidence'][:100]}")
            if len(data["urls"]) > 20:
                w(f"    ... and {len(data['urls']) - 20} more instances")
            w("")

        w("=" * 80)
        w("  SCANNER RULES USED")
        w("=" * 80)
        for rule in sorted(self.scanner_rules, key=lambda r: r.get("name", "")):
            status = "ON " if rule.get("enabled") else "OFF"
            quality = rule.get("quality", "")
            w(f"  [{status}] [{quality:8s}] {rule.get('id', ''):>6s}  {rule.get('name', '')}")
        w("")

        w("=" * 80)
        w("  SCAN LOG")
        w("=" * 80)
        for line in self.log_lines:
            w(f"  {line}")
        w("")

        w("=" * 80)
        w("  END OF REPORT")
        w("=" * 80)

        report_text = "\n".join(lines)

        with open(output_path, "w") as f:
            f.write(report_text)

        return report_text


def get_zap(from_container=False):
    """Get ZAP client. from_container=True when running inside Docker."""
    if from_container:
        api_url = "http://zap:8080"
    else:
        api_url = ZAP_API_URL
    return ZAPv2(apikey=ZAP_API_KEY, proxies={"http": api_url, "https": api_url})


def run_scan(args):
    report = ScanReport(args.target)
    report.scan_config = {
        "profile": args.profile,
        "strength": args.strength,
        "spec": args.spec or "None",
        "auth_type": "bearer" if args.bearer else ("cookie" if args.cookie else "none"),
    }

    report.log(f"SentinelScan CLI Test - Target: {args.target}")
    report.log(f"Profile: {args.profile}, Strength: {args.strength}")

    # ── Connect to ZAP ──
    report.log("Connecting to ZAP...")
    try:
        zap = get_zap()
        version = zap.core.version
        report.log(f"Connected to ZAP v{version}", "OK")
    except Exception as e:
        report.log(f"Cannot connect to ZAP at {ZAP_API_URL}: {e}", "ERROR")
        report.log("Make sure ZAP Docker container is running (docker compose up -d)", "ERROR")
        sys.exit(1)

    # ── Check & Install Add-ons ──
    report.log("Checking required add-ons...")
    try:
        resp = zap_api_get("/JSON/autoupdate/view/installedAddons/")
        installed_addons = resp.json().get("installedAddons", [])
    except Exception:
        installed_addons = []
        report.log("Could not fetch addon list via direct API, using SDK", "WARN")
        installed_addons = [{"id": a} for a in _get_installed_via_sdk(zap)]

    installed_ids = {a.get("id", "") for a in installed_addons}
    report.log(f"Total installed add-ons: {len(installed_ids)}")

    for addon_id in REQUIRED_ADDONS:
        is_installed = addon_id in installed_ids
        report.addon_status[addon_id] = is_installed
        if not is_installed:
            report.log(f"Installing missing add-on: {addon_id}...")
            try:
                resp = zap_api_get(
                    "/JSON/autoupdate/action/installAddon/",
                    {"id": addon_id}
                )
                if resp.status_code == 200 and resp.json().get("Result") == "OK":
                    report.log(f"Installed: {addon_id}", "OK")
                    report.addon_status[addon_id] = True
                else:
                    report.log(f"Failed to install {addon_id}: {resp.text[:100]}", "WARN")
            except Exception as e:
                report.log(f"Failed to install {addon_id}: {e}", "WARN")
        else:
            report.log(f"Add-on present: {addon_id}", "OK")

    # ── New session ──
    report.log("Creating new ZAP session...")
    zap.core.new_session(overwrite=True)
    time.sleep(1)
    report.log("New session created", "OK")

    # ── Create context ──
    ctx_name = "cli-test-scan"
    ctx_id = zap.context.new_context(ctx_name)
    target_regex = args.target.rstrip("/") + ".*"
    zap.context.include_in_context(ctx_id, target_regex)
    report.log(f"Context created: {ctx_name} (id={ctx_id}), regex={target_regex}")

    # ── Configure auth ──
    if args.bearer:
        report.log("Configuring Bearer Token authentication...")
        zap.replacer.add_rule(
            description="Bearer Token",
            enabled="true",
            matchtype="REQ_HEADER",
            matchregex="false",
            matchstring="Authorization",
            replacement=f"Bearer {args.bearer}",
        )
        report.log("Bearer Token configured", "OK")

    if args.cookie:
        report.log("Configuring Cookie authentication...")
        zap.replacer.add_rule(
            description="Session Cookie",
            enabled="true",
            matchtype="REQ_HEADER",
            matchregex="false",
            matchstring="Cookie",
            replacement=args.cookie,
        )
        report.log("Cookie configured", "OK")

    # ── Enable scanners based on profile ──
    report.log(f"Configuring scanner profile: {args.profile}...")
    strength_map = {"Low": "LOW", "Medium": "MEDIUM", "High": "HIGH", "Insane": "INSANE"}
    zap_strength = strength_map.get(args.strength, "MEDIUM")

    if args.profile in ("deep", "aggressive"):
        zap.ascan.enable_all_scanners()
        report.log("All scanner rules enabled (deep/aggressive)")
    else:
        report.log("Using default scanner rules (standard)")

    # Set strength for all scanners
    for scanner in zap.ascan.scanners():
        sid = scanner["id"]
        try:
            zap.ascan.set_scanner_attack_strength(id=sid, attackstrength=zap_strength)
            zap.ascan.set_scanner_alert_threshold(id=sid, alertthreshold="LOW")
        except Exception:
            pass
    report.log(f"Scanner strength set to {zap_strength}, threshold=LOW")

    # Record scanner rules
    for s in zap.ascan.scanners():
        report.scanner_rules.append({
            "id": s.get("id"),
            "name": s.get("name"),
            "enabled": s.get("enabled", "false").lower() == "true",
            "quality": s.get("quality", ""),
        })
    enabled_count = sum(1 for r in report.scanner_rules if r["enabled"])
    report.log(f"Scanner rules: {enabled_count} enabled out of {len(report.scanner_rules)}")

    # ── Import OpenAPI spec ──
    if args.spec:
        report.log(f"Importing OpenAPI spec: {args.spec}")
        try:
            if args.spec.startswith("file://"):
                file_path = args.spec[7:]
                resp = zap_api_get("/JSON/openapi/action/importFile/", {
                    "file": file_path,
                    "target": args.target,
                    "contextId": ctx_id,
                })
            elif args.spec.startswith("http"):
                resp = zap_api_get("/JSON/openapi/action/importUrl/", {
                    "url": args.spec,
                    "hostOverride": args.target,
                    "contextId": ctx_id,
                })
            else:
                # Assume it's a file path inside the container
                resp = zap_api_get("/JSON/openapi/action/importFile/", {
                    "file": args.spec,
                    "target": args.target,
                    "contextId": ctx_id,
                })

            if resp.status_code == 200:
                report.log("OpenAPI spec imported successfully", "OK")
            else:
                report.log(f"OpenAPI import returned: {resp.text[:200]}", "WARN")
        except Exception as e:
            report.log(f"OpenAPI import failed: {e}", "ERROR")

    # ── Spider ──
    report.log("Starting spider crawl...")
    spider_id = zap.spider.scan(args.target, contextname=None, recurse=True, maxchildren=50)
    while True:
        progress = int(zap.spider.status(spider_id))
        if progress >= 100:
            break
        time.sleep(2)
    report.spider_urls = zap.spider.results(spider_id)
    report.log(f"Spider completed: {len(report.spider_urls)} URLs found", "OK")

    # ── Passive scan ──
    report.log("Waiting for passive scan to complete...")
    while int(zap.pscan.records_to_scan) > 0:
        remaining = int(zap.pscan.records_to_scan)
        if remaining > 0:
            report.log(f"Passive scan: {remaining} records remaining...")
        time.sleep(2)
    report.log("Passive scan complete", "OK")

    # ── Get site tree ──
    site_urls = zap.core.urls(baseurl=args.target)
    if not isinstance(site_urls, list):
        site_urls = []
    report.site_tree_urls = site_urls
    report.log(f"Site tree: {len(site_urls)} URLs total")

    # ── Active scan - scan each URL individually ──
    if args.profile == "quick":
        report.log("Quick profile: skipping active scan (passive only)")
    elif not site_urls:
        report.log("No URLs in site tree - cannot run active scan!", "ERROR")
    else:
        report.log(f"Starting active scan on {len(site_urls)} URLs...")
        report.log(f"This will take a while with {zap_strength} strength...")
        report.log("")

        total = len(site_urls)
        scans_done = 0
        scans_skipped = 0

        for idx, url in enumerate(site_urls):
            short_url = url.replace(args.target, "")
            report.log(f"[{idx+1}/{total}] Scanning: {short_url}", "SCAN")

            scan_id = zap.ascan.scan(
                url=url,
                contextid=ctx_id,
                recurse=False,  # Don't recurse - we scan each URL individually
                scanpolicyname=None,
            )

            # Validate scan started
            try:
                int(scan_id)
            except (ValueError, TypeError):
                report.log(f"  Skipped (not scannable): {scan_id}", "WARN")
                scans_skipped += 1
                continue

            # Wait for this URL's scan to complete
            scan_start = time.time()
            while True:
                progress = -1
                try:
                    progress = int(zap.ascan.status(scan_id))
                except Exception:
                    break
                if progress < 0 or progress >= 100:
                    break
                elapsed = int(time.time() - scan_start)
                if elapsed > 0 and elapsed % 30 == 0:
                    report.log(f"  Progress: {progress}% ({elapsed}s elapsed)")
                time.sleep(3)

            scan_time = int(time.time() - scan_start)
            scans_done += 1

            # Check alerts found for this URL
            url_alerts = zap.core.alerts(baseurl=url)
            high_count = sum(1 for a in url_alerts if a.get("risk") == "High")
            med_count = sum(1 for a in url_alerts if a.get("risk") == "Medium")

            status = "OK"
            if high_count > 0:
                status = "ERROR"
            elif med_count > 0:
                status = "WARN"

            report.log(
                f"  Done ({scan_time}s) - "
                f"H:{high_count} M:{med_count} "
                f"[{scans_done}/{total}]",
                status
            )

        report.log("")
        report.log(
            f"Active scan complete: {scans_done} scanned, {scans_skipped} skipped",
            "OK"
        )

    # ── Collect ALL alerts ──
    report.log("Collecting all alerts...")
    # First try with baseurl filter
    report.alerts = zap.core.alerts(baseurl=args.target)
    if not report.alerts:
        # baseurl filter may be too strict - try without filter
        report.log("No alerts with baseurl filter, fetching ALL alerts...", "WARN")
        report.alerts = zap.core.alerts()
        report.log(f"Total alerts (unfiltered): {len(report.alerts)}")
    high = sum(1 for a in report.alerts if a.get("risk") == "High")
    medium = sum(1 for a in report.alerts if a.get("risk") == "Medium")
    low = sum(1 for a in report.alerts if a.get("risk") == "Low")
    info_count = sum(1 for a in report.alerts if a.get("risk") == "Informational")
    report.log(f"Total alerts: {len(report.alerts)} "
               f"(H:{high} M:{medium} L:{low} I:{info_count})", "OK")

    # ── Cleanup ──
    report.log("Cleaning up ZAP context...")
    try:
        zap.context.remove_context(str(ctx_id))
    except Exception:
        pass

    # ── Generate report ──
    report.log(f"Generating report: {args.output}")
    report_text = report.generate_report(args.output)

    # Print summary
    print()
    print("=" * 60)
    print("  SCAN COMPLETE")
    print("=" * 60)
    print(f"  Target:    {args.target}")
    print(f"  Duration:  {str(report.end_time - report.start_time).split('.')[0]}")
    print(f"  URLs:      {len(report.site_tree_urls)}")
    print(f"  Alerts:    {len(report.alerts)}")
    print(f"    High:    {high}")
    print(f"    Medium:  {medium}")
    print(f"    Low:     {low}")
    print(f"    Info:    {info_count}")
    print(f"  Report:    {args.output}")
    print("=" * 60)

    return 0 if high == 0 else 1


def _get_installed_via_sdk(zap):
    """Fallback: get installed addon IDs via SDK."""
    try:
        addons = zap.autoupdate.installed_addons()
        return [a.get("id", "") for a in addons if isinstance(a, dict)]
    except Exception:
        return []


def main():
    global ZAP_API_URL, ZAP_API_KEY, ZAP_DIRECT_API
    parser = argparse.ArgumentParser(
        description="SentinelScan CLI - Standalone ZAP DAST Test",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Quick passive scan
  python3 test_zap_scan.py --target https://qa1.ttsme.com:20443 --profile quick

  # Standard scan with bearer token
  python3 test_zap_scan.py \\
    --target https://qa1.ttsme.com:20443 \\
    --spec /app/data/postman_import_62b8059169cababf.json \\
    --bearer "YOUR_TOKEN" \\
    --profile standard

  # Deep scan with all rules
  python3 test_zap_scan.py \\
    --target https://qa1.ttsme.com:20443 \\
    --spec /app/data/postman_import_62b8059169cababf.json \\
    --bearer "YOUR_TOKEN" \\
    --profile deep --strength High
        """,
    )
    parser.add_argument("--target", required=True, help="Target base URL")
    parser.add_argument("--spec", help="OpenAPI spec path (file path inside ZAP container or URL)")
    parser.add_argument("--bearer", help="Bearer token for authentication")
    parser.add_argument("--cookie", help="Cookie string for authentication")
    parser.add_argument(
        "--profile", default="standard",
        choices=["quick", "standard", "deep", "aggressive"],
        help="Scan profile (default: standard)",
    )
    parser.add_argument(
        "--strength", default="High",
        choices=["Low", "Medium", "High", "Insane"],
        help="Scan strength (default: High)",
    )
    parser.add_argument(
        "--output", default=None,
        help="Output report file (default: scan_report_TIMESTAMP.txt)",
    )
    parser.add_argument(
        "--zap-url", default=ZAP_API_URL,
        help=f"ZAP API URL (default: {ZAP_API_URL})",
    )
    parser.add_argument(
        "--zap-key", default=ZAP_API_KEY,
        help="ZAP API key",
    )

    args = parser.parse_args()

    ZAP_API_URL = args.zap_url
    ZAP_API_KEY = args.zap_key
    ZAP_DIRECT_API = args.zap_url

    if not args.output:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        args.output = f"scan_report_{ts}.txt"

    sys.exit(run_scan(args))


if __name__ == "__main__":
    main()
