import json
import logging
import os
import time
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

import database as db
import postman_converter
import report_generator
import scanner
import zap_client
from config import Config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = Config.SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

START_TIME = time.time()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def _inject_settings():
    return {
        "app_name": db.get_setting("app_name", Config.APP_NAME),
        "company_name": db.get_setting("company_name", Config.COMPANY_NAME),
    }


@app.context_processor
def inject_globals():
    return _inject_settings()


# ── Auth ──────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username == Config.APP_LOGIN_USERNAME and password == Config.APP_LOGIN_PASSWORD:
            session["logged_in"] = True
            session["username"] = username
            session.permanent = True
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html", app_name=db.get_setting("app_name", Config.APP_NAME))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ── Dashboard ─────────────────────────────────────

@app.route("/")
@login_required
def dashboard():
    stats = db.get_dashboard_stats()
    recent_scans = db.get_scans(limit=10)
    return render_template("dashboard.html", stats=stats, recent_scans=recent_scans)


# ── Projects ──────────────────────────────────────

@app.route("/projects")
@login_required
def projects():
    all_projects = db.get_projects()
    return render_template("projects.html", projects=all_projects)


@app.route("/projects/create", methods=["POST"])
@login_required
def create_project():
    name = request.form.get("project_name", "").strip()
    desc = request.form.get("description", "").strip()
    if not name:
        flash("Project name is required.", "danger")
        return redirect(url_for("projects"))
    db.create_project(name, desc)
    flash("Project created successfully.", "success")
    return redirect(url_for("projects"))


@app.route("/projects/<int:project_id>")
@login_required
def project_detail(project_id):
    project = db.get_project(project_id)
    if not project:
        flash("Project not found.", "danger")
        return redirect(url_for("projects"))
    targets = db.get_targets_for_project(project_id)
    scans = db.get_scans(project_id=project_id)
    return render_template("project_detail.html", project=project, targets=targets, scans=scans)


@app.route("/projects/<int:project_id>/edit", methods=["POST"])
@login_required
def edit_project(project_id):
    name = request.form.get("project_name", "").strip()
    desc = request.form.get("description", "").strip()
    if not name:
        flash("Project name is required.", "danger")
        return redirect(url_for("project_detail", project_id=project_id))
    db.update_project(project_id, name, desc)
    flash("Project updated.", "success")
    return redirect(url_for("project_detail", project_id=project_id))


@app.route("/projects/<int:project_id>/delete", methods=["POST"])
@login_required
def delete_project(project_id):
    db.delete_project(project_id)
    flash("Project deleted.", "success")
    return redirect(url_for("projects"))


# ── Targets ───────────────────────────────────────

@app.route("/projects/<int:project_id>/targets/add", methods=["POST"])
@login_required
def add_target(project_id):
    target_url = request.form.get("target_url", "").strip()
    swagger_url = request.form.get("swagger_url", "").strip()
    auth_type = request.form.get("auth_type", "none")

    if not target_url:
        flash("Target URL is required.", "danger")
        return redirect(url_for("project_detail", project_id=project_id))

    auth_credentials = {}
    if auth_type == "bearer":
        auth_credentials = {"token": request.form.get("auth_token", "")}
    elif auth_type == "cookie":
        auth_credentials = {"cookie": request.form.get("auth_cookie", "")}
    elif auth_type == "custom_header":
        auth_credentials = {
            "header_name": request.form.get("auth_header_name", ""),
            "header_value": request.form.get("auth_header_value", ""),
        }
    elif auth_type == "basic":
        auth_credentials = {
            "username": request.form.get("auth_username", ""),
            "password": request.form.get("auth_password", ""),
        }

    db.create_target(project_id, target_url, swagger_url, auth_type, auth_credentials)
    flash("Target added.", "success")
    return redirect(url_for("project_detail", project_id=project_id))


@app.route("/targets/<int:target_id>/edit", methods=["POST"])
@login_required
def edit_target(target_id):
    target = db.get_target(target_id)
    if not target:
        flash("Target not found.", "danger")
        return redirect(url_for("projects"))

    target_url = request.form.get("target_url", "").strip()
    swagger_url = request.form.get("swagger_url", "").strip()
    auth_type = request.form.get("auth_type", "none")

    auth_credentials = {}
    if auth_type == "bearer":
        auth_credentials = {"token": request.form.get("auth_token", "")}
    elif auth_type == "cookie":
        auth_credentials = {"cookie": request.form.get("auth_cookie", "")}
    elif auth_type == "custom_header":
        auth_credentials = {
            "header_name": request.form.get("auth_header_name", ""),
            "header_value": request.form.get("auth_header_value", ""),
        }
    elif auth_type == "basic":
        auth_credentials = {
            "username": request.form.get("auth_username", ""),
            "password": request.form.get("auth_password", ""),
        }

    db.update_target(target_id, target_url, swagger_url, auth_type, auth_credentials)
    flash("Target updated.", "success")
    return redirect(url_for("project_detail", project_id=target["project_id"]))


@app.route("/targets/<int:target_id>/delete", methods=["POST"])
@login_required
def delete_target(target_id):
    target = db.get_target(target_id)
    if not target:
        flash("Target not found.", "danger")
        return redirect(url_for("projects"))
    project_id = target["project_id"]
    db.delete_target(target_id)
    flash("Target deleted.", "success")
    return redirect(url_for("project_detail", project_id=project_id))


# ── Scan ──────────────────────────────────────────

@app.route("/scan")
@login_required
def scan_page():
    all_projects = db.get_projects()
    running = db.get_running_scans()
    return render_template("scan.html", projects=all_projects, running_scans=running)


@app.route("/scan/targets/<int:project_id>")
@login_required
def scan_targets_api(project_id):
    targets = db.get_targets_for_project(project_id)
    return jsonify([{
        "id": t["id"],
        "target_url": t["target_url"],
        "swagger_url": t["swagger_url"],
        "auth_type": t["auth_type"],
    } for t in targets])


@app.route("/scan/targets/<int:project_id>/details")
@login_required
def scan_targets_detail_api(project_id):
    """Return targets with swagger endpoints info."""
    targets = db.get_targets_for_project(project_id)
    result = []
    for t in targets:
        target_info = {
            "id": t["id"],
            "target_url": t["target_url"],
            "swagger_url": t["swagger_url"],
            "auth_type": t["auth_type"],
            "has_swagger": bool(t["swagger_url"]),
        }
        result.append(target_info)
    return jsonify(result)


@app.route("/scan/rules")
@login_required
def scan_rules_api():
    """Return available ZAP scanner rules categorized for the UI."""
    connected, _ = zap_client.check_connection()
    if not connected:
        return jsonify({"error": "ZAP not connected"}), 503
    scanners = zap_client.get_scan_policy_scanners()

    # Categorize scanner rules by name patterns
    category_map = {
        "injection": {
            "name": "Injection",
            "keywords": ["sql", "injection", "ldap", "xpath", "nosql", "command", "code", "expression", "ssti", "template", "el ", "ognl", "shell"],
        },
        "xss": {
            "name": "Cross-Site Scripting",
            "keywords": ["xss", "cross-site scripting", "cross site scripting", "dom"],
        },
        "auth": {
            "name": "Authentication & Session",
            "keywords": ["auth", "session", "csrf", "token", "cookie", "credential", "password", "login", "access control"],
        },
        "info_disclosure": {
            "name": "Information Disclosure",
            "keywords": ["disclosure", "information", "source code", "backup", "hidden", "debug", "error", "stack trace", "version"],
        },
        "config": {
            "name": "Configuration",
            "keywords": ["header", "csp", "ssl", "tls", "cors", "hsts", "clickjack", "x-frame", "policy", "caching", "heartbleed"],
        },
        "api": {
            "name": "API & Protocol",
            "keywords": ["xml", "xxe", "soap", "json", "graphql", "rest", "api", "wsdl", "parameter"],
        },
    }

    categories = {k: {"name": v["name"], "rules": []} for k, v in category_map.items()}
    categories["other"] = {"name": "Other", "rules": []}

    for s in scanners:
        name_lower = s["name"].lower()
        placed = False
        for cat_id, cat_info in category_map.items():
            if any(kw in name_lower for kw in cat_info["keywords"]):
                categories[cat_id]["rules"].append({
                    "id": s["id"],
                    "name": s["name"],
                    "enabled": s["enabled"],
                    "status": s.get("quality", "release"),
                })
                placed = True
                break
        if not placed:
            categories["other"]["rules"].append({
                "id": s["id"],
                "name": s["name"],
                "enabled": s["enabled"],
                "status": s.get("quality", "release"),
            })

    result = [{"id": k, **v} for k, v in categories.items() if v["rules"]]
    return jsonify({"categories": result, "total": len(scanners)})


@app.route("/scan/passive-rules")
@login_required
def scan_passive_rules_api():
    """Return available ZAP passive scanner rules categorized for the UI."""
    connected, _ = zap_client.check_connection()
    if not connected:
        return jsonify({"error": "ZAP not connected"}), 503
    scanners = zap_client.get_passive_scanners()

    category_map = {
        "security_headers": {
            "name": "Security Headers & Policy",
            "keywords": ["csp", "content-security", "x-frame", "clickjack", "x-content-type",
                         "strict-transport", "hsts", "permissions-policy", "referrer-policy",
                         "x-xss-protection", "anti-csrf", "cross-domain"],
        },
        "info_disclosure": {
            "name": "Information Disclosure",
            "keywords": ["disclosure", "information", "server", "version", "debug",
                         "error", "stack trace", "source code", "hash"],
        },
        "cookies": {
            "name": "Cookie Security",
            "keywords": ["cookie", "samesite", "secure", "httponly"],
        },
        "ssl_tls": {
            "name": "SSL/TLS & Transport",
            "keywords": ["ssl", "tls", "certificate", "mixed content", "insecure"],
        },
        "js_libraries": {
            "name": "JavaScript & Libraries",
            "keywords": ["javascript", "js library", "vulnerable js", "jquery", "angular",
                         "sub resource integrity", "sri"],
        },
        "cache_storage": {
            "name": "Caching & Storage",
            "keywords": ["cache", "caching", "storage", "storable"],
        },
    }

    categories = {k: {"name": v["name"], "rules": []} for k, v in category_map.items()}
    categories["other_passive"] = {"name": "Other Passive Rules", "rules": []}

    for s in scanners:
        name_lower = s["name"].lower()
        placed = False
        for cat_id, cat_info in category_map.items():
            if any(kw in name_lower for kw in cat_info["keywords"]):
                categories[cat_id]["rules"].append({
                    "id": s["id"],
                    "name": s["name"],
                    "enabled": s["enabled"],
                    "status": s.get("quality", "release"),
                })
                placed = True
                break
        if not placed:
            categories["other_passive"]["rules"].append({
                "id": s["id"],
                "name": s["name"],
                "enabled": s["enabled"],
                "status": s.get("quality", "release"),
            })

    result = [{"id": k, **v} for k, v in categories.items() if v["rules"]]
    return jsonify({"categories": result, "total": len(scanners)})


@app.route("/scan/addons/status")
@login_required
def scan_addons_status():
    """Return status of required ZAP add-ons."""
    connected, _ = zap_client.check_connection()
    if not connected:
        return jsonify({"error": "ZAP not connected"}), 503

    installed = set(zap_client.get_installed_addons())
    required = scanner.REQUIRED_ADDONS
    status_list = []
    for addon_id in required:
        status_list.append({
            "id": addon_id,
            "installed": addon_id in installed,
        })

    missing = [a["id"] for a in status_list if not a["installed"]]
    return jsonify({
        "addons": status_list,
        "total_required": len(required),
        "total_installed": len(required) - len(missing),
        "missing": missing,
    })


@app.route("/scan/estimate")
@login_required
def scan_estimate_api():
    """Return estimated scan time based on parameters."""
    endpoint_count = request.args.get("endpoints", 10, type=int)
    scan_profile = request.args.get("profile", "standard")
    scan_strength = request.args.get("strength", None)
    minutes = scanner.estimate_scan_time(endpoint_count, scan_profile, scan_strength)
    return jsonify({"estimated_minutes": minutes})


@app.route("/scan/start", methods=["POST"])
@login_required
def start_scan():
    project_id = request.form.get("project_id", type=int)
    target_id = request.form.get("target_id", type=int)
    scan_type = request.form.get("scan_type", "baseline")
    scan_strength = request.form.get("scan_strength", "Medium")

    if not project_id or not target_id:
        flash("Please select a project and target.", "danger")
        return redirect(url_for("scan_page"))

    target = db.get_target(target_id)
    if not target:
        flash("Target not found.", "danger")
        return redirect(url_for("scan_page"))

    connected, _ = zap_client.check_connection()
    if not connected:
        flash("ZAP is not connected. Check the Status page.", "danger")
        return redirect(url_for("scan_page"))

    scan_profile = request.form.get("scan_profile", "standard")
    if scan_profile not in ("quick", "standard", "deep", "aggressive"):
        scan_profile = "standard"

    # Collect disabled passive rules
    disabled_passive = request.form.get("disabled_passive_rules", "")
    disabled_passive_list = [r.strip() for r in disabled_passive.split(",") if r.strip()]

    scan_id = db.create_scan(project_id, target_id, scan_type, scan_strength, scan_profile)
    scanner.start_scan(scan_id, disabled_passive_rules=disabled_passive_list)
    flash(f"Scan #{scan_id} started.", "success")
    return redirect(url_for("scan_progress", scan_id=scan_id))


@app.route("/scan/<int:scan_id>/progress")
@login_required
def scan_progress(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        flash("Scan not found.", "danger")
        return redirect(url_for("scan_page"))
    results = db.get_scan_results(scan_id) if scan["status"] == "completed" else []
    scan_logs = db.get_scan_logs(scan_id)
    return render_template("scan_progress.html", scan=scan, results=results, scan_logs=scan_logs)


@app.route("/scan/<int:scan_id>/status")
@login_required
def scan_status_api(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Not found"}), 404

    progress_info = scanner.get_scan_progress(scan_id)
    recent_logs = db.get_recent_scan_logs(scan_id, limit=20)
    log_entries = [
        {
            "id": log["id"],
            "timestamp": log["timestamp"],
            "level": log["level"],
            "message": log["message"],
        }
        for log in reversed(list(recent_logs))
    ]
    return jsonify({
        "status": scan["status"],
        "phase": progress_info.get("phase", ""),
        "progress": progress_info.get("progress", 0),
        "detail": progress_info.get("detail", ""),
        "total_alerts": scan["total_alerts"],
        "high_count": scan["high_count"],
        "medium_count": scan["medium_count"],
        "low_count": scan["low_count"],
        "info_count": scan["info_count"],
        "logs": log_entries,
    })


@app.route("/scan/<int:scan_id>/stop", methods=["POST"])
@login_required
def stop_scan(scan_id):
    scanner.stop_scan(scan_id)
    flash("Scan stopped.", "warning")
    return redirect(url_for("scan_page"))


@app.route("/scan/<int:scan_id>/results")
@login_required
def scan_results(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        flash("Scan not found.", "danger")
        return redirect(url_for("scan_page"))
    results = db.get_scan_results(scan_id)
    scan_logs = db.get_scan_logs(scan_id)
    return render_template("scan_progress.html", scan=scan, results=results, completed=True, scan_logs=scan_logs)


# ── Auth Guide ────────────────────────────────────

@app.route("/auth-guide")
@login_required
def auth_guide():
    return render_template("auth_guide.html")


# ── Import Postman ────────────────────────────────

_postman_sessions = {}

@app.route("/import")
@login_required
def import_postman_page():
    return render_template("import_postman.html", step="upload")


@app.route("/import/upload", methods=["POST"])
@login_required
def import_postman_upload():
    if "postman_file" not in request.files:
        flash("No file uploaded.", "danger")
        return redirect(url_for("import_postman_page"))

    f = request.files["postman_file"]
    if not f.filename or not f.filename.endswith(".json"):
        flash("Please upload a .json file.", "danger")
        return redirect(url_for("import_postman_page"))

    try:
        content = f.read().decode("utf-8")
        parsed = postman_converter.parse_postman_collection(content)
    except ValueError as e:
        flash(f"Failed to parse collection: {e}", "danger")
        return redirect(url_for("import_postman_page"))

    unique_hosts = postman_converter.get_unique_hosts(parsed["endpoints"])

    import hashlib
    session_key = hashlib.sha256(content.encode()).hexdigest()[:16]
    _postman_sessions[session_key] = {
        "parsed": parsed,
        "raw_content": content,
    }

    return render_template(
        "import_postman.html",
        step="remap",
        parsed=parsed,
        unique_hosts=unique_hosts,
        session_key=session_key,
    )


@app.route("/import/remap", methods=["POST"])
@login_required
def import_postman_remap():
    session_key = request.form.get("session_key", "")
    sess = _postman_sessions.get(session_key)
    if not sess:
        flash("Session expired. Please re-upload.", "danger")
        return redirect(url_for("import_postman_page"))

    host_count = int(request.form.get("host_count", 0))
    remap_rules = []
    for i in range(host_count):
        host = request.form.get(f"host_{i}", "")
        target = request.form.get(f"remap_{i}", "").strip()
        if host and target:
            remap_rules.append({"from": host, "to": target})

    endpoints = sess["parsed"]["endpoints"]
    if remap_rules:
        endpoints = postman_converter.remap_urls(endpoints, remap_rules)

    endpoints = postman_converter.check_endpoint_reachability(endpoints, timeout=5)

    reachable_count = sum(1 for ep in endpoints if ep.get("reachable"))
    sess["remapped_endpoints"] = endpoints
    sess["remap_rules"] = remap_rules

    all_projects = db.get_projects()

    return render_template(
        "import_postman.html",
        step="results",
        remapped=endpoints,
        reachable_count=reachable_count,
        session_key=session_key,
        projects=all_projects,
    )


@app.route("/import/convert", methods=["POST"])
@login_required
def import_postman_convert():
    session_key = request.form.get("session_key", "")
    sess = _postman_sessions.get(session_key)
    if not sess:
        flash("Session expired. Please re-upload.", "danger")
        return redirect(url_for("import_postman_page"))

    project_id = request.form.get("project_id", type=int)
    only_reachable = request.form.get("only_reachable", "yes") == "yes"

    if not project_id:
        flash("Please select a project.", "danger")
        return redirect(url_for("import_postman_page"))

    endpoints = sess.get("remapped_endpoints", sess["parsed"]["endpoints"])
    if only_reachable:
        endpoints = [ep for ep in endpoints if ep.get("reachable", True)]

    if not endpoints:
        flash("No endpoints to convert.", "danger")
        return redirect(url_for("import_postman_page"))

    from urllib.parse import urlparse
    first_url = urlparse(endpoints[0]["url"])
    target_base = f"{first_url.scheme}://{first_url.netloc}"

    openapi_spec = postman_converter.convert_to_openapi(
        sess["parsed"]["name"], endpoints, target_base
    )

    spec_filename = f"postman_import_{session_key}.json"
    spec_path = os.path.join("/app/data", spec_filename)
    postman_converter.save_openapi_spec(openapi_spec, spec_path)

    swagger_url = f"file://{spec_path}"
    auth_creds = {}
    auth_type = "none"

    import_auth_type = request.form.get("import_auth_type", "none")
    if import_auth_type == "bearer":
        auth_type = "bearer"
        auth_creds = {"token": request.form.get("import_bearer_token", "")}
    elif import_auth_type == "cookie":
        auth_type = "cookie"
        auth_creds = {"cookie": request.form.get("import_cookie", "")}
    elif import_auth_type == "custom_header":
        auth_type = "custom_header"
        auth_creds = {
            "header_name": request.form.get("import_header_name", ""),
            "header_value": request.form.get("import_header_value", ""),
        }

    db.create_target(project_id, target_base, swagger_url, auth_type, auth_creds)

    _postman_sessions.pop(session_key, None)

    flash(
        f"OpenAPI spec generated with {len(endpoints)} endpoints. "
        f"Target added to project. Go to Scan to start an API scan.",
        "success",
    )
    return redirect(url_for("project_detail", project_id=project_id))


# ── Analytics ─────────────────────────────────────

@app.route("/analytics")
@login_required
def analytics():
    project_id = request.args.get("project_id", type=int)
    date_from = request.args.get("date_from", "")
    date_to = request.args.get("date_to", "")
    all_projects = db.get_projects()
    data = db.get_analytics_data(project_id, date_from or None, date_to or None)
    return render_template(
        "analytics.html",
        projects=all_projects,
        analytics_data=data,
        selected_project=project_id,
        date_from=date_from,
        date_to=date_to,
    )


# ── Reports ───────────────────────────────────────

@app.route("/reports")
@login_required
def reports():
    scans = db.get_scans()
    completed = [s for s in scans if s["status"] == "completed"]
    grouped = {}
    for s in completed:
        pname = s["project_name"]
        if pname not in grouped:
            grouped[pname] = []
        grouped[pname].append(s)
    return render_template("reports.html", grouped_scans=grouped)


@app.route("/reports/<int:scan_id>/executive")
@login_required
def download_executive(scan_id):
    filepath = os.path.join(Config.REPORTS_DIR, f"executive_summary_scan_{scan_id}.pdf")
    if not os.path.exists(filepath):
        filepath = report_generator.generate_executive_summary(scan_id)
    if not filepath or not os.path.exists(filepath):
        flash("Failed to generate report.", "danger")
        return redirect(url_for("reports"))
    return send_file(filepath, as_attachment=True)


@app.route("/reports/<int:scan_id>/detailed")
@login_required
def download_detailed(scan_id):
    filepath = os.path.join(Config.REPORTS_DIR, f"detailed_findings_scan_{scan_id}.pdf")
    if not os.path.exists(filepath):
        filepath = report_generator.generate_detailed_report(scan_id)
    if not filepath or not os.path.exists(filepath):
        flash("Failed to generate report.", "danger")
        return redirect(url_for("reports"))
    return send_file(filepath, as_attachment=True)


@app.route("/reports/<int:scan_id>/tts-executive")
@login_required
def download_tts_executive(scan_id):
    filepath = os.path.join(Config.REPORTS_DIR, f"tts_executive_summary_scan_{scan_id}.pdf")
    if not os.path.exists(filepath):
        filepath = report_generator.generate_tts_executive_summary(scan_id)
    if not filepath or not os.path.exists(filepath):
        flash("Failed to generate TTS report.", "danger")
        return redirect(url_for("reports"))
    return send_file(filepath, as_attachment=True)


@app.route("/reports/<int:scan_id>/tts-detailed")
@login_required
def download_tts_detailed(scan_id):
    filepath = os.path.join(Config.REPORTS_DIR, f"tts_detailed_findings_scan_{scan_id}.pdf")
    if not os.path.exists(filepath):
        filepath = report_generator.generate_tts_detailed_report(scan_id)
    if not filepath or not os.path.exists(filepath):
        flash("Failed to generate TTS report.", "danger")
        return redirect(url_for("reports"))
    return send_file(filepath, as_attachment=True)


@app.route("/scan/<int:scan_id>/findings/<int:finding_id>/status", methods=["POST"])
@login_required
def update_finding_status(scan_id, finding_id):
    """Update the resolution status of a specific finding."""
    status = request.form.get("status", "").strip()
    if not status:
        data = request.get_json(silent=True)
        if data:
            status = data.get("status", "")
    valid = ("Unsolved", "Solved", "Accepted Risk", "Under Review", "Help Wanted")
    if status not in valid:
        return jsonify({"error": f"Invalid status. Must be one of: {', '.join(valid)}"}), 400
    try:
        db.update_finding_status(finding_id, status)
        return jsonify({"success": True, "status": status})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/scan/<int:scan_id>/findings/bulk-status", methods=["POST"])
@login_required
def bulk_update_finding_status(scan_id):
    """Update status for all findings with the same alert name."""
    data = request.get_json(silent=True) or {}
    alert_name = data.get("alert_name", "")
    status = data.get("status", "")
    valid = ("Unsolved", "Solved", "Accepted Risk", "Under Review", "Help Wanted")
    if status not in valid:
        return jsonify({"error": f"Invalid status. Must be one of: {', '.join(valid)}"}), 400
    if not alert_name:
        return jsonify({"error": "alert_name is required"}), 400
    try:
        db.bulk_update_finding_status(scan_id, alert_name, status)
        return jsonify({"success": True, "alert_name": alert_name, "status": status})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/scan/<int:scan_id>/resolution-stats")
@login_required
def resolution_stats_api(scan_id):
    """Get resolution statistics for a scan."""
    stats = db.get_resolution_stats(scan_id)
    return jsonify(stats)


@app.route("/reports/<int:scan_id>/regenerate", methods=["POST"])
@login_required
def regenerate_reports(scan_id):
    # Collect excluded alert names from the filter form
    excluded_alerts = request.form.getlist("excluded_alerts")
    report_generator.generate_executive_summary(scan_id, excluded_alerts=excluded_alerts)
    report_generator.generate_detailed_report(scan_id, excluded_alerts=excluded_alerts)
    report_generator.generate_tts_executive_summary(scan_id, excluded_alerts=excluded_alerts)
    report_generator.generate_tts_detailed_report(scan_id, excluded_alerts=excluded_alerts)
    flash("Reports generated successfully. Click the download buttons below.", "success")
    # Redirect back to referring page (scan results or reports list)
    referrer = request.referrer
    if referrer and f"/scan/{scan_id}/results" in referrer:
        return redirect(url_for("scan_results", scan_id=scan_id))
    return redirect(url_for("reports"))


# ── Status ────────────────────────────────────────

@app.route("/status")
@login_required
def status():
    connected, zap_version = zap_client.check_connection()
    addons = zap_client.get_addons() if connected else []
    db_size = db.get_db_size()
    uptime_seconds = int(time.time() - START_TIME)
    uptime_str = _format_uptime(uptime_seconds)
    last_scan = db.get_dashboard_stats().get("last_scan_date")

    return render_template(
        "status.html",
        zap_connected=connected,
        zap_version=zap_version,
        addons=addons,
        db_size=db_size,
        uptime=uptime_str,
        last_scan=last_scan,
    )


# ── Settings ──────────────────────────────────────

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        fields = [
            "app_name", "company_name", "team_name", "approved_by",
            "zap_api_url", "zap_api_key", "default_scan_policy",
            "default_scan_strength", "items_per_page", "session_timeout",
            "disclaimer_text", "report_footer",
        ]
        for field in fields:
            value = request.form.get(field, "").strip()
            if value:
                db.update_setting(field, value)

        if "logo" in request.files:
            logo = request.files["logo"]
            if logo.filename:
                ext = logo.filename.rsplit(".", 1)[-1].lower()
                if ext in ("png", "jpg", "jpeg"):
                    logo.save(os.path.join(Config.LOGOS_DIR, f"logo.{ext}"))
                    flash("Logo uploaded.", "success")
                else:
                    flash("Logo must be PNG or JPG.", "warning")

        flash("Settings saved.", "success")
        return redirect(url_for("settings"))

    all_settings = db.get_all_settings()
    logo_exists = any(
        os.path.exists(os.path.join(Config.LOGOS_DIR, f"logo.{ext}"))
        for ext in ("png", "jpg", "jpeg")
    )
    return render_template("settings.html", settings=all_settings, logo_exists=logo_exists)


@app.route("/logos/<path:filename>")
@login_required
def serve_logo(filename):
    return send_file(os.path.join(Config.LOGOS_DIR, filename))


# ── Helpers ───────────────────────────────────────

def _format_uptime(seconds):
    days = seconds // 86400
    hours = (seconds % 86400) // 3600
    minutes = (seconds % 3600) // 60
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


@app.errorhandler(404)
def not_found(e):
    return render_template("base.html", error="Page not found"), 404


@app.errorhandler(500)
def server_error(e):
    logger.exception("Internal server error")
    return render_template("base.html", error="Internal server error"), 500


if __name__ == "__main__":
    os.makedirs("/app/data", exist_ok=True)
    os.makedirs("/app/logos", exist_ok=True)
    os.makedirs("/app/reports", exist_ok=True)
    db.init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)
