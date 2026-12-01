"""Local runner for OWASP Dojo.

Usage:
    python run.py --mode vulnerable   # Flask debug server on 127.0.0.1:5001
    python run.py --mode hardened     # waitress on 127.0.0.1:5002

The MODE environment variable is used when --mode is omitted.
"""

from __future__ import annotations

import argparse
import os

from waitress import serve

from app.app import VALID_MODES, create_app

DEFAULT_PORTS = {"vulnerable": 5001, "hardened": 5002}


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the OWASP Dojo lab locally.")
    parser.add_argument("--mode", choices=VALID_MODES, default=os.environ.get("MODE", "hardened"))
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args()

    app = create_app(args.mode)
    port = args.port or DEFAULT_PORTS[args.mode]

    if args.mode == "vulnerable":
        print(f"[OWASP Dojo] VULNERABLE build on http://127.0.0.1:{port} — localhost only")
        app.run(host="127.0.0.1", port=port, debug=True, use_reloader=False)
    else:
        print(f"[OWASP Dojo] hardened build on http://127.0.0.1:{port}")
        serve(app, host="127.0.0.1", port=port)


if __name__ == "__main__":
    main()
