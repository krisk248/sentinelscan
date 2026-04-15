import logging
import time

import requests
from zapv2 import ZAPv2

from config import Config
from database import get_setting

logger = logging.getLogger(__name__)


def _get_zap():
    api_key = get_setting("zap_api_key", Config.ZAP_API_KEY)
    base_url = get_setting("zap_api_url", Config.ZAP_BASE_URL)
    return ZAPv2(apikey=api_key, proxies={"http": base_url, "https": base_url})


def _api_url():
    return get_setting("zap_api_url", Config.ZAP_BASE_URL)


def _api_key():
    return get_setting("zap_api_key", Config.ZAP_API_KEY)


def check_connection():
    try:
        url = f"{_api_url()}/JSON/core/view/version/"
        resp = requests.get(url, params={"apikey": _api_key()}, timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            return True, data.get("version", "Unknown")
        return False, None
    except Exception as e:
        logger.warning("ZAP connection failed: %s", e)
        return False, None


def get_zap_version():
    ok, version = check_connection()
    return version if ok else None


def get_addons():
    try:
        url = f"{_api_url()}/JSON/autoupdate/view/installedAddons/"
        resp = requests.get(url, params={"apikey": _api_key()}, timeout=10)
        if resp.status_code == 200:
            return resp.json().get("installedAddons", [])
        return []
    except Exception:
        return []


def create_context(context_name):
    zap = _get_zap()
    ctx_id = zap.context.new_context(context_name)
    return ctx_id


def include_in_context(context_id, regex):
    zap = _get_zap()
    zap.context.include_in_context(context_id, regex)


def set_auth_basic(context_id, target_url, username, password):
    zap = _get_zap()
    zap.authentication.set_authentication_method(
        context_id, "httpAuthentication",
        f"hostname={target_url}&port=&realm="
    )
    user_id = zap.users.new_user(context_id, username)
    zap.users.set_authentication_credentials(
        context_id, user_id,
        f"username={username}&password={password}"
    )
    zap.users.set_user_enabled(context_id, user_id, True)
    zap.forcedUser.set_forced_user(context_id, user_id)
    zap.forcedUser.set_forced_user_mode_enabled(True)
    return user_id


def set_auth_bearer(context_id, token):
    zap = _get_zap()
    zap.replacer.add_rule(
        description="Bearer Token",
        enabled="true",
        matchtype="REQ_HEADER",
        matchregex="false",
        matchstring="Authorization",
        replacement=f"Bearer {token}",
    )


def set_auth_cookie(cookie_string):
    zap = _get_zap()
    zap.replacer.add_rule(
        description="Session Cookie",
        enabled="true",
        matchtype="REQ_HEADER",
        matchregex="false",
        matchstring="Cookie",
        replacement=cookie_string,
    )


def set_auth_custom_header(header_name, header_value):
    zap = _get_zap()
    zap.replacer.add_rule(
        description=f"Custom Header: {header_name}",
        enabled="true",
        matchtype="REQ_HEADER",
        matchregex="false",
        matchstring=header_name,
        replacement=header_value,
    )


def set_auth_form(context_id, login_url, username_field, password_field, username, password):
    zap = _get_zap()
    login_request = (
        f"POST:{login_url}"
        f"({username_field}={username}&{password_field}={password})"
    )
    zap.authentication.set_authentication_method(
        context_id, "formBasedAuthentication",
        f"loginUrl={login_url}&loginRequestData={username_field}%3D%7B%25username%25%7D%26{password_field}%3D%7B%25password%25%7D"
    )
    user_id = zap.users.new_user(context_id, username)
    zap.users.set_authentication_credentials(
        context_id, user_id,
        f"username={username}&password={password}"
    )
    zap.users.set_user_enabled(context_id, user_id, True)
    zap.forcedUser.set_forced_user(context_id, user_id)
    zap.forcedUser.set_forced_user_mode_enabled(True)
    return user_id


def import_openapi(swagger_url, target_url, context_id=None):
    try:
        if swagger_url.startswith("file://"):
            file_path = swagger_url[7:]
            url = f"{_api_url()}/JSON/openapi/action/importFile/"
            params = {
                "apikey": _api_key(),
                "file": file_path,
                "target": target_url,
            }
        else:
            url = f"{_api_url()}/JSON/openapi/action/importUrl/"
            params = {
                "apikey": _api_key(),
                "url": swagger_url,
                "hostOverride": target_url,
            }
        if context_id:
            params["contextId"] = context_id
        resp = requests.get(url, params=params, timeout=60)
        return resp.status_code == 200
    except Exception as e:
        logger.error("Failed to import OpenAPI spec: %s", e)
        return False


def run_spider(target_url, context_id=None, max_duration=5):
    zap = _get_zap()
    scan_id = zap.spider.scan(target_url, contextname=None, recurse=True, maxchildren=50)
    while True:
        progress = int(zap.spider.status(scan_id))
        if progress >= 100:
            break
        time.sleep(2)
    results = zap.spider.results(scan_id)
    return results


def run_ajax_spider(target_url, max_duration=5):
    zap = _get_zap()
    zap.ajaxSpider.scan(target_url)
    timeout = max_duration * 60
    start = time.time()
    while zap.ajaxSpider.status == "running":
        if time.time() - start > timeout:
            zap.ajaxSpider.stop()
            break
        time.sleep(5)
    return []


def run_passive_scan_wait():
    zap = _get_zap()
    while int(zap.pscan.records_to_scan) > 0:
        time.sleep(2)


def get_site_tree_urls(base_url=None):
    zap = _get_zap()
    try:
        urls = zap.core.urls(baseurl=base_url or "")
        return urls if isinstance(urls, list) else []
    except Exception as e:
        logger.warning("Failed to get site tree URLs: %s", e)
        return []


def run_active_scan(target_url, context_id=None, policy=None, strength=None):
    zap = _get_zap()
    if strength:
        strength_map = {"Low": "LOW", "Medium": "MEDIUM", "High": "HIGH", "Insane": "INSANE"}
        zap_strength = strength_map.get(strength, "MEDIUM")
        try:
            for scanner in zap.ascan.scanners():
                zap.ascan.set_scanner_attack_strength(
                    id=scanner["id"], attackstrength=zap_strength
                )
        except Exception as e:
            logger.warning("Could not set scan strength: %s", e)

    scan_id = zap.ascan.scan(
        url=target_url,
        contextid=context_id,
        recurse=True,
        scanpolicyname=policy,
    )
    # Validate scan_id is numeric
    try:
        int(scan_id)
    except (ValueError, TypeError):
        logger.error("Active scan failed to start: %s", scan_id)
        return None
    return scan_id


def get_active_scan_progress(scan_id):
    zap = _get_zap()
    try:
        progress = int(zap.ascan.status(scan_id))
        return min(progress, 100)
    except Exception:
        return -1


def stop_active_scan(scan_id):
    zap = _get_zap()
    zap.ascan.stop(scan_id)


def get_alerts(base_url=None):
    zap = _get_zap()
    if base_url:
        return zap.core.alerts(baseurl=base_url)
    return zap.core.alerts()


def remove_context(context_id):
    try:
        zap = _get_zap()
        zap.context.remove_context(str(context_id))
    except Exception as e:
        logger.warning("Failed to remove context: %s", e)


def new_session():
    try:
        zap = _get_zap()
        zap.core.new_session(overwrite=True)
    except Exception as e:
        logger.warning("Failed to create new ZAP session: %s", e)


def install_addon(addon_id):
    """Install a ZAP add-on by ID via the API."""
    try:
        url = f"{_api_url()}/JSON/autoupdate/action/installAddon/"
        resp = requests.get(
            url, params={"apikey": _api_key(), "id": addon_id}, timeout=120
        )
        if resp.status_code == 200:
            result = resp.json()
            if result.get("Result") == "OK":
                logger.info("Installed ZAP add-on: %s", addon_id)
                return True
            logger.warning("Add-on install response for %s: %s", addon_id, result)
            return False
        logger.warning("Add-on install failed for %s: HTTP %s", addon_id, resp.status_code)
        return False
    except Exception as e:
        logger.error("Failed to install add-on %s: %s", addon_id, e)
        return False


def get_installed_addons():
    """Get list of installed add-on IDs."""
    addons = get_addons()
    return [a.get("id", "") for a in addons if isinstance(a, dict)]


def ensure_addons_installed(addon_ids):
    """Check and install any missing add-ons from the list. Returns dict with results."""
    installed = set(get_installed_addons())
    results = {"already_installed": [], "newly_installed": [], "failed": []}

    for addon_id in addon_ids:
        if addon_id in installed:
            results["already_installed"].append(addon_id)
        else:
            if install_addon(addon_id):
                results["newly_installed"].append(addon_id)
            else:
                results["failed"].append(addon_id)

    return results


def get_scan_policy_scanners():
    """Get all available active scan rules/scanners with their IDs, names, and enabled status."""
    try:
        zap = _get_zap()
        scanners = zap.ascan.scanners()
        return [
            {
                "id": s.get("id"),
                "name": s.get("name"),
                "enabled": s.get("enabled", "false").lower() == "true",
                "attackStrength": s.get("attackStrength", "MEDIUM"),
                "alertThreshold": s.get("alertThreshold", "MEDIUM"),
                "quality": s.get("quality", ""),
            }
            for s in scanners
        ]
    except Exception as e:
        logger.error("Failed to get scan policy scanners: %s", e)
        return []


def set_scanner_enabled(scanner_id, enabled=True):
    """Enable or disable a specific scanner rule."""
    try:
        zap = _get_zap()
        if enabled:
            zap.ascan.enable_scanners(scanner_id)
        else:
            zap.ascan.disable_scanners(scanner_id)
        return True
    except Exception as e:
        logger.error("Failed to set scanner %s enabled=%s: %s", scanner_id, enabled, e)
        return False


def set_scan_policy(scanner_ids_to_enable=None, scanner_ids_to_disable=None,
                    strength="MEDIUM", threshold="MEDIUM"):
    """Configure which scanners are enabled and their strength/threshold."""
    try:
        zap = _get_zap()

        if scanner_ids_to_enable:
            ids_str = ",".join(str(s) for s in scanner_ids_to_enable)
            zap.ascan.enable_scanners(ids_str)

        if scanner_ids_to_disable:
            ids_str = ",".join(str(s) for s in scanner_ids_to_disable)
            zap.ascan.disable_scanners(ids_str)

        for scanner in zap.ascan.scanners():
            sid = scanner["id"]
            try:
                zap.ascan.set_scanner_attack_strength(id=sid, attackstrength=strength)
                zap.ascan.set_scanner_alert_threshold(id=sid, alertthreshold=threshold)
            except Exception:
                pass

        return True
    except Exception as e:
        logger.error("Failed to set scan policy: %s", e)
        return False


def enable_all_scanners():
    """Enable all available scanners."""
    try:
        zap = _get_zap()
        zap.ascan.enable_all_scanners()
        return True
    except Exception as e:
        logger.error("Failed to enable all scanners: %s", e)
        return False


def disable_all_scanners():
    """Disable all available scanners."""
    try:
        zap = _get_zap()
        zap.ascan.disable_all_scanners()
        return True
    except Exception as e:
        logger.error("Failed to disable all scanners: %s", e)
        return False


def get_passive_scanners():
    """Get all passive scan rules with their IDs, names, and enabled status."""
    try:
        zap = _get_zap()
        scanners = zap.pscan.scanners
        result = []
        for s in scanners:
            result.append({
                "id": s.get("id"),
                "name": s.get("name"),
                "enabled": s.get("enabled", "false").lower() == "true",
                "quality": s.get("quality", ""),
            })
        return result
    except Exception as e:
        logger.error("Failed to get passive scanners: %s", e)
        return []


def disable_passive_scanners(scanner_ids):
    """Disable specific passive scan rules by comma-separated IDs."""
    try:
        zap = _get_zap()
        ids_str = ",".join(str(s) for s in scanner_ids)
        zap.pscan.disable_scanners(ids_str)
        return True
    except Exception as e:
        logger.error("Failed to disable passive scanners: %s", e)
        return False


def enable_all_passive_scanners():
    """Enable all passive scan rules."""
    try:
        zap = _get_zap()
        zap.pscan.enable_all_scanners()
        return True
    except Exception as e:
        logger.error("Failed to enable all passive scanners: %s", e)
        return False
