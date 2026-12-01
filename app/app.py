"""Application factory and routes for OWASP Dojo.

Two builds share this codebase:

* ``vulnerable`` — intentionally insecure, localhost only.
* ``hardened`` — the fixed build, and the default.

This milestone wires up the notes application. The vulnerable behaviour is
intentional and is replaced behind mode checks in the hardening milestone.
"""

from __future__ import annotations

import os
import secrets
from datetime import datetime, timezone
from functools import wraps
from importlib.metadata import version as package_version

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from . import db

VALID_MODES = ("vulnerable", "hardened")
DEFAULT_MODE = "hardened"
FLASK_VERSION = package_version("flask")


def login_required(view):
    """Redirect anonymous visitors to the login page."""

    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped_view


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

    @app.after_request
    def disclose_versions(response):
        if app.config["MODE"] == "vulnerable":
            response.headers["X-Powered-By"] = f"Flask/{FLASK_VERSION}"
        return response

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if "user_id" in session:
            return redirect(url_for("index"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            row = db.get_db().execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()

            authenticated = False
            if row is not None:
                if app.config["MODE"] == "vulnerable":
                    # Deliberately bad: plaintext comparison (OWASP A02).
                    authenticated = row["password"] == password
                else:
                    authenticated = check_password_hash(row["password_hash"], password)

            if authenticated:
                session.clear()
                session["user_id"] = row["id"]
                session["username"] = row["username"]
                flash(f"Welcome back, {row['username']}.", "success")

                next_url = request.args.get("next", "")
                if not next_url.startswith("/") or next_url.startswith("//"):
                    next_url = url_for("index")
                return redirect(next_url)

            flash("Invalid username or password.", "error")

        return render_template("login.html")

    @app.get("/logout")
    @login_required
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # Notes
    # ------------------------------------------------------------------

    @app.get("/")
    @login_required
    def index():
        notes = db.get_db().execute(
            "SELECT * FROM notes WHERE user_id = ? ORDER BY id DESC",
            (session["user_id"],),
        ).fetchall()
        return render_template("index.html", notes=notes)

    @app.get("/notes/<int:note_id>")
    @login_required
    def note(note_id: int):
        # V3 (IDOR): no ownership check in this build. Any authenticated user
        # can read any note id.
        row = db.get_db().execute(
            "SELECT notes.*, users.username AS owner "
            "FROM notes JOIN users ON users.id = notes.user_id "
            "WHERE notes.id = ?",
            (note_id,),
        ).fetchone()
        if row is None:
            abort(404)
        return render_template("note.html", note=row)

    @app.route("/notes/new", methods=["GET", "POST"])
    @login_required
    def new_note():
        if request.method == "POST":
            title = request.form.get("title", "").strip()
            body = request.form.get("body", "").strip()

            if not title:
                flash("A title is required.", "error")
            else:
                created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
                connection = db.get_db()
                cursor = connection.execute(
                    "INSERT INTO notes (user_id, title, body, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (session["user_id"], title, body, created_at),
                )
                connection.commit()
                flash("Note created.", "success")
                return redirect(url_for("note", note_id=cursor.lastrowid))

        return render_template("new.html")

    @app.get("/search")
    @login_required
    def search():
        # V1 (SQL injection): the query string is interpolated into SQL.
        # The concatenated title/body expression keeps the exact UNION
        # payload valid while preserving the "search title or body" behaviour.
        q = request.args.get("q", "")
        uid = session["user_id"]
        sql = (
            "SELECT id, title, body FROM notes "
            f"WHERE user_id={uid} AND title || ' ' || body LIKE '%{q}%'"
        )
        results = db.get_db().execute(sql).fetchall()
        return render_template("search.html", q=q, results=results)

    # ------------------------------------------------------------------
    # Misconfiguration proof
    # ------------------------------------------------------------------

    @app.get("/boom")
    def boom():
        raise RuntimeError("Intentional exception for debug-configuration testing")

    return app


# Module-level app for ``waitress-serve app.app:app`` (Docker CMD).
app = create_app()
