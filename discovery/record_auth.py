"""
Playwright network recorder - captures all HTTP requests/responses
while you interact with the browser manually.

Usage: cd discovery && source .venv/bin/activate && python record_auth.py
Then login manually in the browser. Close the browser when done.
Output: captured_traffic.json, captured_cookies.json
"""

import json
import sys
from datetime import datetime
from playwright.sync_api import sync_playwright

TARGET_URL = "https://qa1.ttsme.com:20443/TTS-RE/index.html#/"
OUTPUT_FILE = "captured_traffic.json"
COOKIES_FILE = "captured_cookies.json"

captured = []
request_map = {}


def on_request(request):
    req_data = {
        "timestamp": datetime.now().isoformat(),
        "method": request.method,
        "url": request.url,
        "headers": dict(request.headers),
        "post_data": None,
    }
    try:
        if request.post_data:
            req_data["post_data"] = request.post_data
    except Exception:
        pass
    request_map[request.url + request.method] = req_data
    print(f"  >> {request.method} {request.url[:120]}", flush=True)


def on_response(response):
    key = response.url + response.request.method
    req_data = request_map.pop(key, None)

    entry = {
        "request": req_data or {
            "method": response.request.method,
            "url": response.url,
            "headers": {},
            "post_data": None,
        },
        "response": {
            "status": response.status,
            "status_text": response.status_text,
            "headers": dict(response.headers),
            "body": None,
        },
    }

    content_type = response.headers.get("content-type", "")
    skip = any(t in content_type for t in ["image/", "font/", "text/css"])
    if not skip:
        try:
            entry["response"]["body"] = response.text()
        except Exception:
            pass

    captured.append(entry)

    status_icon = "OK" if response.status < 400 else "!!"
    print(f"  << [{status_icon} {response.status}] {response.request.method} {response.url[:120]}", flush=True)


def save_results():
    print(f"\n{'='*60}")
    print(f"Saving {len(captured)} captured requests to {OUTPUT_FILE}")
    with open(OUTPUT_FILE, "w") as f:
        json.dump(captured, f, indent=2, default=str)

    api_calls = [c for c in captured if "/rest/" in c["request"]["url"]]
    print(f"\nTotal requests captured: {len(captured)}")
    print(f"API calls (/rest/): {len(api_calls)}")
    print(f"\n{'='*60}")
    print("API CALLS DETAIL:")
    print(f"{'='*60}")
    for call in api_calls:
        req = call["request"]
        resp = call["response"]
        print(f"\n  {req['method']:6s} [{resp['status']}] {req['url']}")
        if req.get("post_data"):
            print(f"  BODY: {req['post_data'][:300]}")
        cookie = req["headers"].get("cookie", "")
        auth = req["headers"].get("authorization", "")
        if auth:
            print(f"  AUTH: {auth[:150]}")
        if cookie:
            print(f"  COOKIE: {cookie[:150]}")
        if resp.get("body"):
            print(f"  RESPONSE: {resp['body'][:300]}")
    print(f"\nSaved to: {OUTPUT_FILE}")


print("=" * 60)
print("  TTS-RE Auth Flow Recorder")
print("=" * 60)
print(f"Target: {TARGET_URL}")
print()
print("  1. Browser will open -> login page")
print("  2. Enter: Yamaker / Abcd@1234")
print("  3. Click around the app")
print("  4. CLOSE THE BROWSER when done")
print("     (just close the window, script saves automatically)")
print("=" * 60)
print(flush=True)

with sync_playwright() as p:
    browser = p.chromium.launch(
        headless=False,
        args=["--ignore-certificate-errors"],
    )
    context = browser.new_context(ignore_https_errors=True)
    page = context.new_page()

    page.on("request", on_request)
    page.on("response", on_response)

    page.goto(TARGET_URL, wait_until="networkidle")
    print("\n--- Browser open. Login and browse. CLOSE browser when done. ---\n", flush=True)

    # Wait until the browser is closed by the user
    try:
        page.wait_for_event("close", timeout=0)
    except Exception:
        pass

    # Save cookies before context dies
    try:
        cookies = context.cookies()
        with open(COOKIES_FILE, "w") as f:
            json.dump(cookies, f, indent=2)
        print(f"Cookies saved to: {COOKIES_FILE}")
    except Exception:
        pass

    try:
        browser.close()
    except Exception:
        pass

save_results()
