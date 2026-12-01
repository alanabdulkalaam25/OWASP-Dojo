"""Application factory and mode configuration for OWASP Dojo.

Two builds share this codebase:

* ``vulnerable`` — intentionally insecure, localhost only.
* ``hardened`` — the fixed build, and the default.

Routes are added in the next milestone.
"""

from __future__ import annotations

import os
import secrets

from flask import Flask

from . import db

VALID_MODES = ("vulnerable", "hardened")
DEFAULT_MODE = "hardened"


def create_app(mode: str | None = None) -> Flask:
    """Build an application for the requested mode."""

    selected = (mode or os.environ.get("MODE", DEFAULT_MODE)).strip().lower()
    if selected not in VALID_MODES:
        raise ValueError(
            f"Unknown MODE {selected!r}. Expected one of: {', '.join(VALID_MODES)}."
        )

    app = Flask(__name__)
    app.config.update(
        MODE=selected,
        # A per-process development key. Set DOJO_SECRET_KEY to keep sessions
        # across restarts; never reuse a production secret here.
        SECRET_KEY=os.environ.get("DOJO_SECRET_KEY") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=64 * 1024,
    )

    if selected == "vulnerable":
        app.config.update(
            DEBUG=True,
            SESSION_COOKIE_HTTPONLY=False,
            SESSION_COOKIE_SAMESITE=None,
            SESSION_COOKIE_SECURE=False,
        )
    else:
        # Secure cookies require HTTPS. The local lab runs on plain HTTP at
        # 127.0.0.1, so set DOJO_HTTPS=1 when serving over TLS.
        use_https = os.environ.get("DOJO_HTTPS", "0") == "1"
        app.config.update(
            DEBUG=False,
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE="Lax",
            SESSION_COOKIE_SECURE=use_https,
        )

    db.init_app(app)

    @app.context_processor
    def inject_mode():
        return {
            "mode": app.config["MODE"],
            "is_vulnerable": app.config["MODE"] == "vulnerable",
        }

    return app


# Module-level app for ``waitress-serve app.app:app`` (Docker CMD).
app = create_app()
