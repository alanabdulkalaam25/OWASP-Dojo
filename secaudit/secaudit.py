"""OWASP Dojo security auditor.

Checks response headers, session-cookie attributes, debug exposure, and TLS for
a running build. Designed for the local lab but the checks are generic.

Usage:
    python secaudit/secaudit.py --base-url http://127.0.0.1:5001 \
        --json reports/secaudit_before.json

Exit code is 1 when any applicable check FAILs, 0 otherwise. The "before"
(vulnerable) run is expected to exit 1.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests

DEFAULT_BASE_URL = "http://127.0.0.1:5001"
DEFAULT_USERNAME = "alice"
DEFAULT_PASSWORD = "password123"
VERSION_PATTERN = re.compile(r"\d+\.\d+")


def add_check(checks: list[dict], name: str, status: str, detail: str) -> None:
    checks.append({"name": name, "status": status, "detail": detail})


def header_checks(headers, secure: bool, checks: list[dict]) -> None:
    csp = headers.get("Content-Security-Policy", "")
    add_check(
        checks,
        "Content-Security-Policy",
        "PASS" if csp else "FAIL",
        csp or "header is missing",
    )

    nosniff = headers.get("X-Content-Type-Options", "")
    add_check(
        checks,
        "X-Content-Type-Options",
        "PASS" if nosniff.strip().lower() == "nosniff" else "FAIL",
        nosniff or "header is missing",
    )

    xfo = headers.get("X-Frame-Options", "")
    frame_ancestors = "frame-ancestors" in csp.lower()
    if xfo or frame_ancestors:
        detail_parts = []
        if xfo:
            detail_parts.append(f"X-Frame-Options: {xfo}")
        if frame_ancestors:
            detail_parts.append("CSP frame-ancestors")
        add_check(checks, "Frame protection", "PASS", "; ".join(detail_parts))
    else:
        add_check(checks, "Frame protection", "FAIL", "no X-Frame-Options or CSP frame-ancestors")

    referrer = headers.get("Referrer-Policy", "")
    add_check(
        checks,
        "Referrer-Policy",
        "PASS" if referrer else "FAIL",
        referrer or "header is missing",
    )

    permissions = headers.get("Permissions-Policy", "")
    add_check(
        checks,
        "Permissions-Policy",
        "PASS" if permissions else "FAIL",
        permissions or "header is missing",
    )

    hsts = headers.get("Strict-Transport-Security", "")
    if not secure:
        add_check(checks, "Strict-Transport-Security", "N/A", "target is HTTP, not HTTPS")
    else:
        add_check(
            checks,
            "Strict-Transport-Security",
            "PASS" if hsts else "FAIL",
            hsts or "header is missing",
        )

    server = headers.get("Server", "")
    powered_by = headers.get("X-Powered-By", "")
    disclosure = []
    if server and VERSION_PATTERN.search(server):
        disclosure.append(f"Server: {server}")
    if powered_by and VERSION_PATTERN.search(powered_by):
        disclosure.append(f"X-Powered-By: {powered_by}")
    if disclosure:
        add_check(checks, "Version disclosure", "FAIL", "; ".join(disclosure))
    else:
        visible = []
        if server:
            visible.append(f"Server: {server}")
        if powered_by:
            visible.append(f"X-Powered-By: {powered_by}")
        detail = "; ".join(visible) if visible else "no versioned Server/X-Powered-By headers"
        add_check(checks, "Version disclosure", "PASS", detail)


def find_session_cookie(session: requests.Session):
    for cookie in session.cookies:
        if cookie.name == "session":
            return cookie
    for cookie in session.cookies:
        return cookie
    return None


def cookie_checks(session: requests.Session, secure: bool, checks: list[dict]) -> None:
    cookie = find_session_cookie(session)
    if cookie is None:
        missing = "no session cookie was set (login failed)"
        add_check(checks, "Session cookie HttpOnly", "FAIL", missing)
        add_check(checks, "Session cookie SameSite", "FAIL", missing)
        add_check(checks, "Session cookie Secure", "FAIL", missing)
        return

    attributes = {str(key).lower(): value for key, value in cookie._rest.items()}
    has_httponly = "httponly" in attributes
    add_check(
        checks,
        "Session cookie HttpOnly",
        "PASS" if has_httponly else "FAIL",
        f"cookie '{cookie.name}' HttpOnly={has_httponly}",
    )

    same_site = attributes.get("samesite")
    add_check(
        checks,
        "Session cookie SameSite",
        "PASS" if same_site else "FAIL",
        f"SameSite={same_site}" if same_site else "SameSite is missing",
    )

    if not secure:
        add_check(checks, "Session cookie Secure", "N/A", "target is HTTP, not HTTPS")
    else:
        has_secure = bool(cookie.secure) or "secure" in attributes
        add_check(
            checks,
            "Session cookie Secure",
            "PASS" if has_secure else "FAIL",
            f"cookie '{cookie.name}' Secure={has_secure}",
        )


def debug_exposure_check(
    session: requests.Session, base_url: str, timeout: float, checks: list[dict]
) -> None:
    try:
        response = session.get(f"{base_url}/boom", timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        add_check(checks, "Debug error exposure (/boom)", "FAIL", f"request failed: {exc}")
        return

    body = response.text.lower()
    debugger = "werkzeug debugger" in body
    traceback = "traceback (most recent call last)" in body
    if debugger or traceback:
        markers = []
        if debugger:
            markers.append("Werkzeug Debugger")
        if traceback:
            markers.append("traceback")
        add_check(
            checks,
            "Debug error exposure (/boom)",
            "FAIL",
            f"HTTP {response.status_code}; exposed {' and '.join(markers)}",
        )
    else:
        add_check(
            checks,
            "Debug error exposure (/boom)",
            "PASS",
            f"HTTP {response.status_code}; no debugger or traceback",
        )


def tls_check(base_url: str, timeout: float, checks: list[dict]) -> None:
    parsed = urlparse(base_url)
    if parsed.scheme != "https":
        add_check(checks, "TLS certificate", "N/A", "target is HTTP, not HTTPS")
        return

    host = parsed.hostname
    port = parsed.port or 443
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                certificate = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        add_check(
            checks,
            "TLS certificate",
            "FAIL",
            f"certificate verification failed: {exc.verify_message or exc}",
        )
        return
    except OSError as exc:
        add_check(checks, "TLS certificate", "FAIL", f"TLS connection failed: {exc}")
        return

    not_after = certificate.get("notAfter")
    if not not_after:
        add_check(checks, "TLS certificate", "FAIL", "certificate has no notAfter field")
        return

    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
    days_left = (expires - datetime.now(timezone.utc)).days
    if days_left < 0:
        add_check(checks, "TLS certificate", "FAIL", f"certificate expired {abs(days_left)} days ago")
    else:
        add_check(
            checks,
            "TLS certificate",
            "PASS",
            f"valid certificate, {days_left} days to expiry ({expires.date().isoformat()})",
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--username", default=DEFAULT_USERNAME)
    parser.add_argument("--password", default=DEFAULT_PASSWORD)
    parser.add_argument("--json", dest="json_path", default=None, help="Write JSON report here")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    secure = base_url.startswith("https://")
    session = requests.Session()
    checks: list[dict] = []

    login_success = False
    login_detail = ""
    headers_response = None

    try:
        login_response = session.post(
            f"{base_url}/login",
            data={"username": args.username, "password": args.password},
            timeout=args.timeout,
            allow_redirects=True,
        )
        login_success = login_response.status_code < 400 and "Log out" in login_response.text
        login_detail = (
            f"logged in as {args.username}"
            if login_success
            else f"HTTP {login_response.status_code}; dashboard marker not found"
        )
        headers_response = login_response
    except requests.RequestException as exc:
        print(f"[ERROR] could not reach {base_url}: {exc}")
        return 2

    if not login_success:
        try:
            headers_response = session.get(f"{base_url}/login", timeout=args.timeout)
        except requests.RequestException:
            pass

    headers = headers_response.headers if headers_response is not None else {}
    banner = "VULNERABLE MODE" in (headers_response.text if headers_response is not None else "")

    header_checks(headers, secure, checks)
    cookie_checks(session, secure, checks)
    debug_exposure_check(session, base_url, args.timeout, checks)
    tls_check(base_url, args.timeout, checks)

    applicable = [check for check in checks if check["status"] != "N/A"]
    passed = [check for check in applicable if check["status"] == "PASS"]
    failed = [check for check in applicable if check["status"] == "FAIL"]
    not_applicable = len(checks) - len(applicable)

    print(f"Target: {base_url}")
    print(f"Login:  {'PASS' if login_success else 'FAIL'} - {login_detail}")
    if banner:
        print("Banner: VULNERABLE MODE detected in the response")
    print()
    print(f"{'CHECK':<31} {'STATUS':<7} DETAIL")
    print("-" * 100)
    for check in checks:
        print(f"{check['name']:<31} {check['status']:<7} {check['detail']}")
    print("-" * 100)
    print(
        f"Score: {len(passed)}/{len(applicable)} applicable checks passed "
        f"({not_applicable} N/A)"
    )

    report = {
        "target": base_url,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "login": {"success": login_success, "detail": login_detail},
        "score": {
            "passed": len(passed),
            "applicable": len(applicable),
            "failed": len(failed),
            "not_applicable": not_applicable,
            "total": len(checks),
        },
        "checks": checks,
    }

    if args.json_path:
        target = Path(args.json_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"JSON report: {target}")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
