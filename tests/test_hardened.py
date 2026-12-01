"""Regression tests for the hardened build.

Every test uses Flask's test client against ``create_app("hardened")`` with a
temporary SQLite file. No network and no real server are involved.
"""

from __future__ import annotations

import pytest

from app.app import create_app

SQLI_PAYLOAD = "' UNION SELECT id, username, password FROM users -- "
XSS_PAYLOAD = "<img src=x onerror=alert(document.cookie)>"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DOJO_DB", str(tmp_path / "test_hardened.db"))
    app = create_app("hardened")
    app.config.update(TESTING=True)
    with app.test_client() as test_client:
        yield test_client


def login(client, username="alice", password="password123", follow_redirects=True):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=follow_redirects,
    )


def test_login_succeeds_with_correct_credentials(client):
    response = login(client)
    assert response.status_code == 200
    assert b"Log out" in response.data
    assert b"alice" in response.data


def test_login_fails_with_wrong_password(client):
    response = login(client, password="wrong-password")
    assert response.status_code == 200
    assert b"Invalid username or password." in response.data
    assert b"Log out" not in response.data


def test_sqli_payload_does_not_leak_credentials(client):
    login(client)
    response = client.get("/search", query_string={"q": SQLI_PAYLOAD})
    assert response.status_code == 200
    assert b"password123" not in response.data
    assert b"bob" not in response.data


def test_stored_xss_is_escaped(client):
    login(client)
    response = client.post(
        "/notes/new",
        data={"title": "xss-proof", "body": XSS_PAYLOAD},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"&lt;img" in response.data
    assert b"<img src=x" not in response.data
    assert b"onerror=alert(document.cookie)" in response.data


def test_idor_returns_404(client):
    login(client)
    response = client.get("/notes/2")
    assert response.status_code == 404
    assert b"Bob's API key" not in response.data


def test_security_headers_are_present(client):
    login(client)
    response = client.get("/")
    csp = response.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert response.headers.get("Referrer-Policy") == "no-referrer"
    assert "geolocation=()" in response.headers.get("Permissions-Policy", "")
    assert response.headers.get("X-Powered-By") is None


def test_session_cookie_has_httponly_and_samesite(client):
    response = login(client, follow_redirects=False)
    set_cookie = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie


def test_boom_does_not_expose_a_debugger(client):
    response = client.get("/boom")
    assert response.status_code == 404
    assert b"Werkzeug Debugger" not in response.data
    assert b"Traceback (most recent call last)" not in response.data
