import json
import logging
import threading
import time

import database as db
import zap_client

logger = logging.getLogger(__name__)

_active_scans = {}
_scan_lock = threading.Lock()

REQUIRED_ADDONS = [
    "ascanrules", "ascanrulesAlpha", "ascanrulesBeta",
    "pscanrules", "pscanrulesAlpha", "pscanrulesBeta",
    "sqliplugin", "accessControl",
]

# Scan profile definitions
SCAN_PROFILES = {
    "quick": {
        "strength": "LOW",
        "threshold": "MEDIUM",
        "active_scan": False,
        "enable_alpha_beta": False,
        "enable_sqli": False,
        "enable_access_control": False,
        "spider_max_duration": 2,
    },
    "standard": {
        "strength": "MEDIUM",
        "threshold": "MEDIUM",
        "active_scan": True,
        "enable_alpha_beta": False,
        "enable_sqli": False,
        "enable_access_control": False,
        "spider_max_duration": 5,
    },
    "deep": {
        "strength": "HIGH",
        "threshold": "LOW",
        "active_scan": True,
        "enable_alpha_beta": True,
        "enable_sqli": True,
        "enable_access_control": False,
        "spider_max_duration": 10,
    },
    "aggressive": {
        "strength": "INSANE",
        "threshold": "LOW",
        "active_scan": True,
        "enable_alpha_beta": True,
        "enable_sqli": True,
        "enable_access_control": True,
        "spider_max_duration": 20,
    },
}


def estimate_scan_time(endpoint_count, scan_profile, scan_strength=None):
    """Estimate scan duration based on parameters. Returns minutes."""
    base_rates = {
        "quick": 1.5,
        "standard": 4.0,
        "deep": 11.5,
        "aggressive": 22.5,
    }
    strength_factors = {
        "LOW": 0.5,
        "MEDIUM": 1.0,
        "HIGH": 2.0,
        "INSANE": 4.0,
        "Low": 0.5,
        "Medium": 1.0,
        "High": 2.0,
        "Insane": 4.0,
    }

    base_rate = base_rates.get(scan_profile, 4.0)
    groups_of_10 = max(1, endpoint_count / 10.0)
    minutes = base_rate * groups_of_10

    if scan_strength:
        factor = strength_factors.get(scan_strength, 1.0)
    else:
        profile_config = SCAN_PROFILES.get(scan_profile, {})
        factor = strength_factors.get(profile_config.get("strength", "MEDIUM"), 1.0)

    return round(minutes * factor)


def get_scan_progress(scan_id):
    with _scan_lock:
        return _active_scans.get(scan_id, {})


def start_scan(scan_id, disabled_passive_rules=None):
    thread = threading.Thread(target=_run_scan, args=(scan_id, disabled_passive_rules), daemon=True)
    thread.start()
    return thread


def stop_scan(scan_id):
    info = get_scan_progress(scan_id)
    zap_scan_id = info.get("zap_scan_id")
    if zap_scan_id:
        try:
            zap_client.stop_active_scan(zap_scan_id)
        except Exception as e:
            logger.error("Failed to stop scan %s: %s", scan_id, e)
    db.update_scan_status(scan_id, "failed", "Stopped by user")
    db.insert_scan_log(scan_id, "warning", "Scan stopped by user")
    with _scan_lock:
        _active_scans.pop(scan_id, None)


def _update_progress(scan_id, phase, progress, detail=""):
    with _scan_lock:
        _active_scans[scan_id] = {
            "phase": phase,
            "progress": progress,
            "detail": detail,
            "zap_scan_id": _active_scans.get(scan_id, {}).get("zap_scan_id"),
        }


def _log(scan_id, level, message):
    """Log to both Python logger and the scan_logs database table."""
    if level == "error":
        logger.error("Scan %s: %s", scan_id, message)
    elif level == "warning":
        logger.warning("Scan %s: %s", scan_id, message)
    else:
        logger.info("Scan %s: %s", scan_id, message)
    try:
        db.insert_scan_log(scan_id, level, message)
    except Exception as e:
        logger.error("Failed to insert scan log: %s", e)


def _configure_scan_profile(scan_id, scan_profile, profile_config, user_strength=None):
    """Configure ZAP scanner rules based on the scan profile."""
    strength = profile_config.get("strength", "MEDIUM")
    threshold = profile_config.get("threshold", "MEDIUM")

    # User-specified strength overrides profile default
    if user_strength and user_strength != "Medium":
        strength_map = {"Low": "LOW", "Medium": "MEDIUM", "High": "HIGH", "Insane": "INSANE"}
        strength = strength_map.get(user_strength, strength)

    if scan_profile == "quick":
        # Passive only, no active scan configuration needed
        _log(scan_id, "info", "Quick profile: passive scan only")
        return

    if scan_profile == "standard":
        # Use only default release-quality scanners
        _log(scan_id, "info", "Standard profile: release-quality rules only")
        zap_client.set_scan_policy(strength=strength, threshold=threshold)
        return

    if scan_profile in ("deep", "aggressive"):
        # Enable all scanners first
        zap_client.enable_all_scanners()
        _log(scan_id, "info", f"{scan_profile.title()} profile: all scanner rules enabled")

        # Set strength and threshold for all
        zap_client.set_scan_policy(strength=strength, threshold=threshold)
        _log(scan_id, "info", f"Scanner strength={strength}, threshold={threshold}")
        return

    # Fallback: standard behavior
    zap_client.set_scan_policy(strength=strength, threshold=threshold)


def _run_scan(scan_id, disabled_passive_rules=None):
    try:
        scan = db.get_scan(scan_id)
        if not scan:
            logger.error("Scan %s not found", scan_id)
            return

        target_url = scan["target_url"]
        swagger_url = scan["swagger_url"]
        scan_type = scan["scan_type"]
        scan_strength = scan["scan_strength"]
        try:
            scan_profile = scan["scan_profile"] or "standard"
        except (KeyError, IndexError):
            scan_profile = "standard"
        profile_config = SCAN_PROFILES.get(scan_profile, SCAN_PROFILES["standard"])

        target = db.get_target(scan["target_id"])
        auth_type = target["auth_type"] if target else "none"
        auth_creds = json.loads(target["auth_credentials"]) if target and target["auth_credentials"] else {}

        db.update_scan_status(scan_id, "running")
        _update_progress(scan_id, "Initializing", 0, "Creating ZAP context...")
        _log(scan_id, "info", f"Scan started for target: {target_url}")
        _log(scan_id, "info", f"Scan type: {scan_type}, Strength: {scan_strength}")

        zap_client.new_session()
        _log(scan_id, "info", "New ZAP session created")

        # Ensure critical add-ons are installed
        _update_progress(scan_id, "Initializing", 2, "Checking ZAP add-ons...")
        _log(scan_id, "info", "Checking required ZAP add-ons...")
        try:
            addon_results = zap_client.ensure_addons_installed(REQUIRED_ADDONS)
            if addon_results["newly_installed"]:
                _log(scan_id, "info",
                     f"Installed add-ons: {', '.join(addon_results['newly_installed'])}")
            if addon_results["failed"]:
                _log(scan_id, "warning",
                     f"Failed to install add-ons: {', '.join(addon_results['failed'])}")
            _log(scan_id, "info",
                 f"Add-on check complete: {len(addon_results['already_installed'])} present, "
                 f"{len(addon_results['newly_installed'])} installed, "
                 f"{len(addon_results['failed'])} failed")
        except Exception as e:
            _log(scan_id, "warning", f"Add-on check failed (non-fatal): {e}")

        # Configure scan profile
        _update_progress(scan_id, "Initializing", 4, f"Configuring scan profile: {scan_profile}...")
        _log(scan_id, "info", f"Scan profile: {scan_profile}")
        try:
            _configure_scan_profile(scan_id, scan_profile, profile_config, scan_strength)
        except Exception as e:
            _log(scan_id, "warning", f"Profile configuration failed (non-fatal): {e}")

        # Apply disabled passive scanner rules
        if disabled_passive_rules:
            try:
                zap_client.enable_all_passive_scanners()
                zap_client.disable_passive_scanners(disabled_passive_rules)
                _log(scan_id, "info", f"Disabled {len(disabled_passive_rules)} passive scanner rules")
            except Exception as e:
                _log(scan_id, "warning", f"Failed to configure passive rules (non-fatal): {e}")

        context_name = f"scan-{scan_id}"
        context_id = zap_client.create_context(context_name)
        _log(scan_id, "info", f"ZAP context created: {context_name} (id={context_id})")

        target_regex = target_url.rstrip("/") + ".*"
        zap_client.include_in_context(context_id, target_regex)
        _log(scan_id, "info", f"Context regex set: {target_regex}")

        # Authentication handling
        if auth_type == "bearer" and auth_creds:
            _update_progress(scan_id, "Authentication", 5, "Configuring Bearer Token...")
            _log(scan_id, "info", "Configuring Bearer Token...")
            zap_client.set_auth_bearer(context_id, auth_creds.get("token", ""))
            _log(scan_id, "info", "Bearer Token configured")

        elif auth_type == "cookie" and auth_creds:
            _update_progress(scan_id, "Authentication", 5, "Configuring Cookie Auth...")
            _log(scan_id, "info", "Configuring Cookie Auth...")
            zap_client.set_auth_cookie(auth_creds.get("cookie", ""))
            _log(scan_id, "info", "Cookie Auth configured")

        elif auth_type == "custom_header" and auth_creds:
            _update_progress(scan_id, "Authentication", 5, "Configuring Custom Header...")
            header_name = auth_creds.get("header_name", "")
            header_value = auth_creds.get("header_value", "")
            _log(scan_id, "info", f"Configuring Custom Header: {header_name}")
            zap_client.set_auth_custom_header(header_name, header_value)
            _log(scan_id, "info", "Custom Header configured")

        elif auth_type == "basic" and auth_creds:
            _update_progress(scan_id, "Authentication", 5, "Configuring Basic Auth...")
            _log(scan_id, "info", "Configuring Basic Auth...")
            zap_client.set_auth_basic(
                context_id, target_url,
                auth_creds.get("username", ""),
                auth_creds.get("password", ""),
            )
            _log(scan_id, "info", "Basic Auth configured")

        else:
            _log(scan_id, "info", "No authentication configured (auth_type={})".format(auth_type))

        spider_results = []
        openapi_imported = False

        # Import OpenAPI spec when available for both "api" and "full" scan types
        if swagger_url and scan_type in ("api", "full"):
            _update_progress(scan_id, "Importing API", 10, f"Importing OpenAPI spec from {swagger_url}...")
            _log(scan_id, "info", f"Importing OpenAPI spec from: {swagger_url}")
            ok = zap_client.import_openapi(swagger_url, target_url, context_id)
            if not ok:
                _log(scan_id, "warning", "OpenAPI import failed")
                if scan_type == "api":
                    _log(scan_id, "warning", "Falling back to spider for API scan")
                    _update_progress(scan_id, "Spidering", 15, "Crawling target...")
                    spider_results = zap_client.run_spider(target_url, context_id)
                    _log(scan_id, "info", f"Spider completed, found {len(spider_results)} URLs")
            else:
                openapi_imported = True
                _update_progress(scan_id, "API Imported", 20, "OpenAPI spec imported successfully")
                _log(scan_id, "info", "OpenAPI spec imported successfully")

        # For "full" scan type, also run spider to discover additional URLs
        if scan_type == "full":
            _update_progress(scan_id, "Spidering", 15 if openapi_imported else 10, "Crawling target...")
            _log(scan_id, "info", "Starting spider crawl...")
            spider_results = zap_client.run_spider(target_url, context_id)
            _update_progress(scan_id, "Spidering", 25, f"Found {len(spider_results)} URLs")
            _log(scan_id, "info", f"Spider completed, found {len(spider_results)} URLs")
        elif scan_type == "baseline":
            _update_progress(scan_id, "Spidering", 10, "Crawling target...")
            _log(scan_id, "info", "Starting spider crawl...")
            spider_results = zap_client.run_spider(target_url, context_id)
            _update_progress(scan_id, "Spidering", 25, f"Found {len(spider_results)} URLs")
            _log(scan_id, "info", f"Spider completed, found {len(spider_results)} URLs")

        if spider_results:
            db.update_scan_spider_results(scan_id, spider_results)

        _update_progress(scan_id, "Passive Scan", 30, "Running passive scan...")
        _log(scan_id, "info", "Running passive scan...")
        zap_client.run_passive_scan_wait()
        _update_progress(scan_id, "Passive Scan", 40, "Passive scan complete")
        _log(scan_id, "info", "Passive scan complete")

        skip_active = not profile_config.get("active_scan", True)
        if skip_active:
            _log(scan_id, "info",
                 f"Skipping active scan (profile={scan_profile} is passive-only)")

        if scan_type in ("full", "api") and not skip_active:
            _update_progress(scan_id, "Active Scan", 45, "Starting active scan...")

            # Get ALL URLs from ZAP's site tree
            site_tree_urls = zap_client.get_site_tree_urls(target_url)
            _log(scan_id, "info", f"Site tree contains {len(site_tree_urls)} URLs for {target_url}")

            if not site_tree_urls:
                _log(scan_id, "error", "No URLs in site tree - cannot run active scan")
            else:
                # Log all discovered URLs
                for u in site_tree_urls[:10]:
                    _log(scan_id, "info", f"  Site tree URL: {u}")
                if len(site_tree_urls) > 10:
                    _log(scan_id, "info", f"  ... and {len(site_tree_urls) - 10} more URLs")

                # Strategy: scan each site tree URL individually for full coverage
                # This ensures ALL endpoints get active-tested, not just one subtree
                total_urls = len(site_tree_urls)
                scans_started = 0
                scans_completed = 0

                _log(scan_id, "info", f"Starting active scan on {total_urls} URLs individually...")

                for url_idx, scan_url in enumerate(site_tree_urls):
                    url_label = scan_url.replace(target_url, "")
                    _update_progress(
                        scan_id, "Active Scan",
                        45 + int((url_idx / total_urls) * 45),
                        f"Scanning URL {url_idx + 1}/{total_urls}: {url_label}"
                    )

                    zap_scan_id = zap_client.run_active_scan(
                        scan_url, context_id,
                        strength=scan_strength,
                    )

                    if zap_scan_id is None:
                        _log(scan_id, "warning", f"Active scan skipped (not scannable): {url_label}")
                        continue

                    scans_started += 1
                    with _scan_lock:
                        if scan_id in _active_scans:
                            _active_scans[scan_id]["zap_scan_id"] = zap_scan_id
                        else:
                            _active_scans[scan_id] = {"zap_scan_id": zap_scan_id}
                    db.update_scan_zap_id(scan_id, str(zap_scan_id))

                    # Wait for this scan to complete
                    while True:
                        progress = zap_client.get_active_scan_progress(zap_scan_id)
                        if progress < 0:
                            break
                        overall = 45 + int(((url_idx + progress / 100.0) / total_urls) * 45)
                        _update_progress(
                            scan_id, "Active Scan", overall,
                            f"URL {url_idx + 1}/{total_urls}: {url_label} ({progress}%)"
                        )
                        if progress >= 100:
                            break
                        time.sleep(3)

                    scans_completed += 1

                    # Log progress every 5 URLs or at milestones
                    if scans_completed % 5 == 0 or scans_completed == total_urls:
                        _log(scan_id, "info",
                             f"Active scan progress: {scans_completed}/{total_urls} URLs scanned")

                _log(scan_id, "info",
                     f"Active scan complete: {scans_started} scans started, "
                     f"{scans_completed} completed out of {total_urls} URLs")

        _update_progress(scan_id, "Collecting Results", 92, "Fetching alerts from ZAP...")
        _log(scan_id, "info", "Fetching alerts from ZAP...")
        alerts = zap_client.get_alerts(base_url=target_url)
        if not alerts:
            _log(scan_id, "warning", "No alerts with base_url filter, fetching all alerts...")
            alerts = zap_client.get_alerts()

        high = sum(1 for a in alerts if a.get("risk") == "High")
        medium = sum(1 for a in alerts if a.get("risk") == "Medium")
        low = sum(1 for a in alerts if a.get("risk") == "Low")
        info = sum(1 for a in alerts if a.get("risk") == "Informational")
        total = len(alerts)

        _log(scan_id, "info", f"Found {total} alerts ({high} High, {medium} Medium, {low} Low, {info} Info)")

        _update_progress(scan_id, "Saving Results", 95, f"Saving {total} alerts...")
        _log(scan_id, "info", f"Saving {total} alerts to database...")
        db.insert_scan_results(scan_id, alerts)
        db.update_scan_results(scan_id, total, high, medium, low, info)

        _update_progress(scan_id, "Cleanup", 98, "Cleaning up ZAP context...")
        _log(scan_id, "info", "Cleaning up ZAP context...")
        zap_client.remove_context(context_id)

        db.update_scan_status(scan_id, "completed")
        _update_progress(scan_id, "Complete", 100, "Scan completed successfully")
        _log(scan_id, "info", "Scan completed successfully")

        logger.info("Scan %s completed: %d alerts found", scan_id, total)

    except Exception as e:
        logger.exception("Scan %s failed: %s", scan_id, e)
        db.update_scan_status(scan_id, "failed", str(e))
        _update_progress(scan_id, "Failed", -1, str(e))
        _log(scan_id, "error", f"Scan failed: {e}")
    finally:
        with _scan_lock:
            pass
