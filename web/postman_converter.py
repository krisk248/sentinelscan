import json
import logging
import re
from urllib.parse import urlparse, urlunparse

import requests

logger = logging.getLogger(__name__)


def parse_postman_collection(file_content):
    """Parse a Postman v2.1 collection JSON and extract all endpoints."""
    try:
        collection = json.loads(file_content) if isinstance(file_content, str) else file_content
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {e}")

    info = collection.get("info", {})
    collection_name = info.get("name", "Unnamed Collection")
    schema = info.get("schema", "")

    if "v2.1" not in schema and "v2.0" not in schema:
        logger.warning("Collection schema is not v2.x: %s", schema)

    endpoints = []
    _extract_items(collection.get("item", []), endpoints, folder_path="")

    return {
        "name": collection_name,
        "total_endpoints": len(endpoints),
        "endpoints": endpoints,
    }


def _extract_items(items, endpoints, folder_path):
    """Recursively extract endpoints from Postman items (handles nested folders)."""
    for item in items:
        if "item" in item:
            subfolder = f"{folder_path}/{item['name']}" if folder_path else item["name"]
            _extract_items(item["item"], endpoints, subfolder)
        elif "request" in item:
            req = item["request"]
            endpoint = _parse_request(item["name"], req, folder_path)
            if endpoint:
                endpoints.append(endpoint)


def _parse_request(name, req, folder):
    """Parse a single Postman request into a structured endpoint dict."""
    url_obj = req.get("url", {})
    if isinstance(url_obj, str):
        raw_url = url_obj
    else:
        raw_url = url_obj.get("raw", "")

    method = req.get("method", "GET").upper()

    auth_info = {}
    auth = req.get("auth", {})
    if auth:
        auth_type = auth.get("type", "")
        if auth_type == "bearer":
            bearer_list = auth.get("bearer", [])
            for b in bearer_list:
                if b.get("key") == "token":
                    auth_info = {"type": "bearer", "token": b.get("value", "")}
                    break
        elif auth_type == "basic":
            basic_list = auth.get("basic", [])
            creds = {}
            for b in basic_list:
                creds[b.get("key", "")] = b.get("value", "")
            auth_info = {"type": "basic", "username": creds.get("username", ""), "password": creds.get("password", "")}

    headers = {}
    for h in req.get("header", []):
        if not h.get("disabled", False):
            headers[h.get("key", "")] = h.get("value", "")

    body = None
    body_obj = req.get("body", {})
    if body_obj:
        mode = body_obj.get("mode", "")
        if mode == "raw":
            body = body_obj.get("raw", "")
            options = body_obj.get("options", {}).get("raw", {})
            content_type = options.get("language", "")
            if content_type == "json" and "Content-Type" not in headers:
                headers["Content-Type"] = "application/json"

    return {
        "name": name,
        "folder": folder,
        "method": method,
        "url": raw_url,
        "headers": headers,
        "auth": auth_info,
        "body": body,
    }


def remap_urls(endpoints, remap_rules):
    """Apply URL remapping rules to all endpoints.

    remap_rules: list of {"from": "old_host:port", "to": "new_base_url"}
    Example: [{"from": "95.177.219.30:10021", "to": "https://qa1.ttsme.com:20443"}]
    """
    remapped = []
    for ep in endpoints:
        new_ep = ep.copy()
        url = ep["url"]
        for rule in remap_rules:
            old = rule["from"]
            new = rule["to"].rstrip("/")
            parsed = urlparse(url)
            host_port = parsed.hostname or ""
            if parsed.port:
                host_port = f"{parsed.hostname}:{parsed.port}"

            if old in url or old == host_port:
                new_parsed = urlparse(new)
                rebuilt = urlunparse((
                    new_parsed.scheme or "https",
                    new_parsed.netloc,
                    parsed.path,
                    parsed.params,
                    parsed.query,
                    parsed.fragment,
                ))
                url = rebuilt

            elif old in (parsed.hostname or ""):
                new_parsed = urlparse(new)
                rebuilt = urlunparse((
                    new_parsed.scheme or parsed.scheme,
                    new_parsed.netloc,
                    parsed.path,
                    parsed.params,
                    parsed.query,
                    parsed.fragment,
                ))
                url = rebuilt

        new_ep["url"] = url
        new_ep["original_url"] = ep["url"]
        remapped.append(new_ep)
    return remapped


def check_endpoint_reachability(endpoints, timeout=5):
    """Check if each endpoint URL is reachable. Returns endpoints with status."""
    results = []
    seen_bases = {}

    for ep in endpoints:
        parsed = urlparse(ep["url"])
        base = f"{parsed.scheme}://{parsed.netloc}"

        if base in seen_bases:
            ep_result = ep.copy()
            ep_result["reachable"] = seen_bases[base]["reachable"]
            ep_result["status_code"] = seen_bases[base]["status_code"]
            ep_result["error"] = seen_bases[base]["error"]
            results.append(ep_result)
            continue

        ep_result = ep.copy()
        try:
            resp = requests.request(
                ep["method"],
                ep["url"],
                headers={k: v for k, v in ep.get("headers", {}).items() if k != "Content-Type"},
                timeout=timeout,
                verify=False,
                allow_redirects=True,
            )
            ep_result["reachable"] = True
            ep_result["status_code"] = resp.status_code
            ep_result["error"] = None
            seen_bases[base] = {"reachable": True, "status_code": resp.status_code, "error": None}
        except requests.exceptions.ConnectTimeout:
            ep_result["reachable"] = False
            ep_result["status_code"] = None
            ep_result["error"] = "Connection timed out"
            seen_bases[base] = {"reachable": False, "status_code": None, "error": "Connection timed out"}
        except requests.exceptions.ConnectionError as e:
            ep_result["reachable"] = False
            ep_result["status_code"] = None
            ep_result["error"] = f"Connection refused: {str(e)[:100]}"
            seen_bases[base] = {"reachable": False, "status_code": None, "error": ep_result["error"]}
        except Exception as e:
            ep_result["reachable"] = False
            ep_result["status_code"] = None
            ep_result["error"] = str(e)[:200]
            seen_bases[base] = {"reachable": False, "status_code": None, "error": ep_result["error"]}

        results.append(ep_result)

    return results


def convert_to_openapi(collection_name, endpoints, target_base_url=None):
    """Convert parsed Postman endpoints to OpenAPI 3.0 spec."""
    if target_base_url:
        server_url = target_base_url.rstrip("/")
    elif endpoints:
        parsed = urlparse(endpoints[0]["url"])
        server_url = f"{parsed.scheme}://{parsed.netloc}"
    else:
        server_url = "https://localhost"

    openapi = {
        "openapi": "3.0.3",
        "info": {
            "title": collection_name,
            "description": f"Auto-generated from Postman collection: {collection_name}",
            "version": "1.0.0",
        },
        "servers": [{"url": server_url}],
        "paths": {},
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                }
            }
        },
    }

    has_bearer = any(ep.get("auth", {}).get("type") == "bearer" for ep in endpoints)
    if has_bearer:
        openapi["security"] = [{"bearerAuth": []}]

    for ep in endpoints:
        parsed = urlparse(ep["url"])
        path = parsed.path or "/"
        method = ep["method"].lower()

        if path not in openapi["paths"]:
            openapi["paths"][path] = {}

        operation = {
            "summary": ep["name"],
            "operationId": _make_operation_id(ep["name"], method),
            "tags": [ep["folder"]] if ep.get("folder") else [],
            "responses": {
                "200": {"description": "Successful response"},
                "400": {"description": "Bad request"},
                "401": {"description": "Unauthorized"},
                "500": {"description": "Internal server error"},
            },
        }

        if ep.get("body") and method in ("post", "put", "patch"):
            content_type = ep.get("headers", {}).get("Content-Type", "application/json")
            schema = _infer_schema_from_body(ep["body"], content_type)
            operation["requestBody"] = {
                "required": True,
                "content": {
                    content_type: {"schema": schema}
                },
            }

        query_params = parsed.query
        if query_params:
            params = []
            for pair in query_params.split("&"):
                parts = pair.split("=", 1)
                params.append({
                    "name": parts[0],
                    "in": "query",
                    "required": False,
                    "schema": {"type": "string"},
                    "example": parts[1] if len(parts) > 1 else "",
                })
            operation["parameters"] = params

        openapi["paths"][path][method] = operation

    return openapi


def _make_operation_id(name, method):
    """Create a valid operationId from endpoint name."""
    clean = re.sub(r"[^a-zA-Z0-9_]", "_", name)
    clean = re.sub(r"_+", "_", clean).strip("_")
    return f"{method}_{clean}"


def _infer_schema_from_body(body, content_type):
    """Try to infer JSON schema from a request body example."""
    if "json" not in content_type:
        return {"type": "string"}

    try:
        data = json.loads(body)
        return _json_to_schema(data)
    except (json.JSONDecodeError, TypeError):
        return {"type": "object"}


def _json_to_schema(value):
    """Recursively convert a JSON value to OpenAPI schema."""
    if isinstance(value, dict):
        properties = {}
        for k, v in value.items():
            properties[k] = _json_to_schema(v)
        return {"type": "object", "properties": properties}
    elif isinstance(value, list):
        if value:
            return {"type": "array", "items": _json_to_schema(value[0])}
        return {"type": "array", "items": {"type": "string"}}
    elif isinstance(value, bool):
        return {"type": "boolean"}
    elif isinstance(value, int):
        return {"type": "integer"}
    elif isinstance(value, float):
        return {"type": "number"}
    else:
        return {"type": "string"}


def get_unique_hosts(endpoints):
    """Extract unique host:port combinations from endpoints for remapping UI."""
    hosts = set()
    for ep in endpoints:
        parsed = urlparse(ep["url"])
        if parsed.hostname:
            host = parsed.hostname
            if parsed.port:
                host = f"{parsed.hostname}:{parsed.port}"
            hosts.add(host)
    return sorted(hosts)


def save_openapi_spec(openapi_spec, filepath):
    """Save OpenAPI spec to a JSON file."""
    with open(filepath, "w") as f:
        json.dump(openapi_spec, f, indent=2)
    return filepath
