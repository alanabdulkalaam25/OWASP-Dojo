# OWASP Dojo

A deliberately vulnerable Flask notes app with reproducible exploits and verified fixes for SQL injection, stored XSS, IDOR, and security misconfiguration — plus a header/cookie auditor that scores the difference.

This is a local teaching lab, not production software. The vulnerable build binds to
`127.0.0.1` only, requires an explicit `MODE=vulnerable`, and shows a red warning
banner. The default mode is `hardened`.

## What it demonstrates

| Finding | Vulnerable build (`:5001`) | Hardened build (`:5002`) |
|---|---|---|
| V1 — SQL injection | UNION payload in `/search` dumps the `users` table | Parameterized query; payload is treated as data |
| V2 — stored XSS | Note body rendered with `\|safe`; `alert(document.cookie)` executes | Jinja autoescaping plus a CSP backstop |
| V3 — IDOR | Alice can open Bob's `/notes/2` | Ownership check; 404 without confirming existence |
| V4 — misconfiguration | Debugger at `/boom`, no headers, weak cookie, version headers | `DEBUG=False`, hardened headers, cookie flags, no version headers |

Each finding has a runnable exploit, a live before/after capture, a code fix, and a
regression test in the hardened build.

## Architecture

```mermaid
flowchart LR
    B[Browser<br/>127.0.0.1] -->|HTTP :5001| V[Vulnerable build<br/>Flask debug server]
    B -->|HTTP :5002| H[Hardened build<br/>waitress]
    V --> DV[(dojo_vulnerable.db<br/>plaintext passwords)]
    H --> DH[(dojo_hardened.db<br/>Werkzeug password hashes)]
    E[exploits/*.py] --> V
    E --> H
    A[secaudit/secaudit.py] --> V
    A --> H
```

Both builds use the same Flask application factory. `MODE` selects the branches;
the databases and servers are separate.

## Run it locally

Requires Python 3.11+ (built and tested with Python 3.14.10 on Windows 11).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Start each build in its own terminal:

```powershell
# Terminal 1 - vulnerable: Flask debug server on 127.0.0.1:5001
python run.py --mode vulnerable

# Terminal 2 - hardened: waitress on 127.0.0.1:5002
python run.py --mode hardened
```

`run.py` also honours the `MODE` environment variable; without `--mode` or `MODE`
it defaults to `hardened`. The app factory rejects unknown modes.

```powershell
# equivalent environment-driven start
$env:MODE = "vulnerable"
python run.py

# default hardened start on :5002
python run.py
```

If ports 5001/5002 are busy, use 5011/5012 and pass the matching base URL to every
command:

```powershell
python run.py --mode vulnerable --port 5011
python run.py --mode hardened --port 5012

python exploits/sqli_search.py --base-url http://127.0.0.1:5011
python secaudit/secaudit.py --base-url http://127.0.0.1:5012 --json reports/secaudit_after.json
```

Demo accounts are fake: `alice` / `password123` and `bob` / `password123`.

## Verify the exploits and fixes

Run the three scripts against both builds:

```powershell
python exploits/sqli_search.py --base-url http://127.0.0.1:5001
python exploits/stored_xss.py  --base-url http://127.0.0.1:5001
python exploits/idor_note.py   --base-url http://127.0.0.1:5001

python exploits/sqli_search.py --base-url http://127.0.0.1:5002
python exploits/stored_xss.py  --base-url http://127.0.0.1:5002
python exploits/idor_note.py   --base-url http://127.0.0.1:5002
```

Each script exits **0** when the exploit succeeds and **1** when it is blocked. The
exact output is in [`docs/exploit-log.md`](docs/exploit-log.md).

Run the auditor and the tests:

```powershell
python secaudit/secaudit.py --base-url http://127.0.0.1:5001 --json reports/secaudit_before.json
python secaudit/secaudit.py --base-url http://127.0.0.1:5002 --json reports/secaudit_after.json
python -m pytest -q
```

### Docker (provided, not verified)

Docker is not installed on the build machine, so the Docker files were **not built
or run**:

```powershell
docker compose up --build
```

Compose binds both services to the host loopback only: vulnerable on
`127.0.0.1:5001` and hardened on `127.0.0.1:5002`. Never publish the vulnerable
port. The container runs waitress, so the Flask interactive debugger is not
available there; use the local `python run.py --mode vulnerable` flow for the V4
debugger proof.

## Results

| Check | Before (`:5001`) | After (`:5002`) |
|---|---|---|
| SQL injection | `[VULNERABLE]` leaked `bob` / `password123` (exit 0) | `[SAFE]` no credential leak (exit 1) |
| Stored XSS | Raw `<img onerror>` executed; dialog showed the session cookie | Escaped text; no dialog; cookie is `HttpOnly` |
| IDOR | HTTP 200 and `Bob's API key` (exit 0) | HTTP 404 (exit 1) |
| Security audit | **0/9** applicable checks passed (exit 1) | **9/9** applicable checks passed (exit 0) |
| Debug route | `/boom` exposed the Werkzeug debugger and traceback | `/boom` returns 404 |
| Regression tests | — | **8 passed** |

The audit's `Strict-Transport-Security`, cookie `Secure`, and TLS checks are N/A on
HTTP. `Secure` and HSTS are enabled with `DOJO_HTTPS=1` behind TLS.

## Screenshots (real captures)

**Before — vulnerable build**

![SQL injection leaks bob's password](docs/before/sqli-leak.jpeg)

![IDOR exposes bob's note and fake API key](docs/before/idor-leak.jpeg)

![Stored XSS note page](docs/before/xss-note.jpeg)

![Werkzeug debugger at /boom](docs/before/debugger.jpeg)

The XSS alert dialog is captured as text in
[`docs/before/xss-alert.txt`](docs/before/xss-alert.txt) because the browser tool
cannot screenshot a page while a JavaScript dialog is open. The dialog itself showed
the real session cookie; the entire value is redacted in the evidence file.

**After — hardened build**

![SQL injection payload returns no results](docs/after/sqli-safe.jpeg)

![IDOR returns a generic 404](docs/after/idor-404.jpeg)

![Stored XSS payload rendered as escaped text](docs/after/xss-escaped.jpeg)

## OWASP 2021 mapping

| OWASP 2021 | Finding | Fix |
|---|---|---|
| A01 Broken Access Control | IDOR on `/notes/<id>` | Ownership filter plus 404 |
| A02 Cryptographic Failures | Plaintext passwords in the vulnerable DB | Werkzeug password hashing |
| A03 Injection | SQL injection in `/search` | Parameterized queries |
| A03 Injection | Stored XSS in note bodies | Autoescaping plus CSP backstop |
| A05 Security Misconfiguration | Debug mode, missing headers, weak cookies, version disclosure | Hardened config and `after_request` |
| A06 Vulnerable and Outdated Components | Dependency risk | `pip-audit` / `bandit` as next steps |
| A07 Identification and Authentication Failures | Session cookie flags | `HttpOnly`, `SameSite=Lax`, `Secure` under HTTPS |
| A09 Security Logging and Monitoring Failures | No audit trail | Structured security logging as a next step |

## Limitations and safety

- **Localhost only.** Every service binds to `127.0.0.1`. The vulnerable build must
  never be exposed to another machine or the internet.
- **Never deploy the vulnerable build.** The hardened build is the default. If
  anything is deployed, it is the hardened build over HTTPS, never this lab's
  vulnerable mode.
- **Fake data only.** Passwords, sessions, and the API key are invented and
  worthless. Do not reuse them.
- **Not production software.** This is a teaching lab. It has no CSRF tokens, login
  rate limiting, MFA, security logging, or dependency scanning. See
  [`SECURITY.md`](SECURITY.md) for the full gap list.
- **Honest scope.** This demonstrates application-security basics: exploit, fix,
  verify. It is not evidence of penetration-testing, cloud-security, or
  production-hardening experience.
- **Docker files are unverified.** Docker is not installed on the build machine.
  `Dockerfile` and `docker-compose.yml` are provided for convenience but were not
  built or run locally. Do not treat them as verified.

## Repository layout

```text
OWASP-Dojo/
├── app/
│   ├── __init__.py
│   ├── app.py              # create_app(mode), routes, mode branches
│   ├── db.py               # schema, seed data, connection helpers
│   ├── templates/          # base, login, index, note, new, search, 404
│   └── static/style.css
├── exploits/
│   ├── common.py
│   ├── sqli_search.py
│   ├── stored_xss.py
│   └── idor_note.py
├── secaudit/
│   └── secaudit.py
├── tests/
│   └── test_hardened.py
├── docs/
│   ├── before/             # real screenshots and XSS dialog capture
│   ├── after/              # real fixed-build screenshots
│   └── exploit-log.md      # real commands and output
├── reports/                # secaudit before/after JSON
├── run.py                  # local runner for both modes
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── README.md
├── SECURITY.md
└── LICENSE
```
