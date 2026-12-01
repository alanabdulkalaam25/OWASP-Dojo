# Security review — OWASP Dojo

## Scope and threat model

OWASP Dojo is a deliberately vulnerable Flask notes application used to demonstrate
four OWASP-class weaknesses, their exploits, and their fixes. It is a **local
teaching lab**, not production software.

**Assets (all fake):** two seeded notes, including an invented API key
(`sk-test-4f9a2c7e`), invented passwords (`password123`), and a session cookie.
The attacker model is an authenticated low-privilege user (`alice`) on the same
machine. Every service binds to `127.0.0.1`; there is no remote attack surface by
design.

**In scope:** application-level injection, access control, output encoding, session
cookie attributes, security headers, debug exposure, and password storage.

**Out of scope:** operating-system hardening, network security, cloud configuration,
dependency compromise, physical access, and denial of service. This project does
**not** claim penetration-testing experience, a CVE, cloud security expertise, or
production hardening.

## Findings

| ID | OWASP 2021 | Location | Impact | Fix | Verification |
|---|---|---|---|---|---|
| V1 | A03 Injection | `GET /search` | UNION injection dumps the `users` table, including plaintext passwords | Parameterized query with `?` placeholders | `exploits/sqli_search.py`: exit 0 before, exit 1 after; test `test_sqli_payload_does_not_leak_credentials` |
| V2 | A03 Injection | note body render in `note.html` | Stored XSS; the payload executes and can read non-HttpOnly cookies | Remove `\|safe`, rely on Jinja autoescaping, add a CSP backstop | `exploits/stored_xss.py`: raw `<img` before, `&lt;img` after; live alert captured; test `test_stored_xss_is_escaped` |
| V3 | A01 Broken Access Control | `GET /notes/<id>` | IDOR: alice reads bob's note and fake API key | Add `AND notes.user_id = ?`; return 404, not 403 | `exploits/idor_note.py`: HTTP 200 before, HTTP 404 after; test `test_idor_returns_404` |
| V4 | A05 Security Misconfiguration | app config, responses, `/boom` | Werkzeug debugger and traceback, missing headers, weak cookie attributes, version disclosure | `DEBUG=False`, hardened `after_request` headers, cookie flags, version header removed, `/boom` 404 | `secaudit`: 0/9 before, 9/9 after; debugger screenshot; header and cookie tests |
| A02 | A02 Cryptographic Failures | `users.password` in vulnerable DB | Plaintext passwords revealed by V1 | Werkzeug `generate_password_hash` / `check_password_hash` in the hardened DB | Hardened seed stores hashes; login test; SQLi no longer works |
| A07 | A07 Identification and Authentication Failures | session cookie | No `HttpOnly`, `SameSite`, or `Secure` in the vulnerable build | `SESSION_COOKIE_HTTPONLY=True`, `SAMESITE="Lax"`, `SECURE` under HTTPS | `secaudit` cookie checks; `test_session_cookie_has_httponly_and_samesite` |

### V1 — SQL injection

Vulnerable code interpolates the search term directly:

```python
sql = (
    "SELECT id, title, body FROM notes "
    f"WHERE user_id={uid} AND title || ' ' || body LIKE '%{q}%'"
)
```

The payload `' UNION SELECT id, username, password FROM users -- ` returns the
`users` rows in the search table. The hardened build uses:

```python
connection.execute(
    "SELECT id, title, body FROM notes "
    "WHERE user_id = ? AND (title LIKE ? OR body LIKE ?)",
    (uid, f"%{q}%", f"%{q}%"),
)
```

**Implementation note:** the build brief's literal vulnerable snippet wrapped the
two `LIKE` clauses in parentheses. With the exact `-- ` payload, SQLite comments out
the closing parenthesis and raises `near "UNION": syntax error`. The lab preserves
the specified payload and the title-or-body search by using the unparenthesized
`title || ' ' || body LIKE` form, still scoped by `user_id={uid}`. The hardened
query uses the parenthesized parameterized form. This was verified against SQLite,
not assumed.

**Defense in depth:** SQLite has no separate database users, but a production
database should use a least-privilege application role: no DDL, no access to other
schemas, and read-only where possible. Parameterization is the primary control.

### V2 — stored XSS

The vulnerable template renders the note body with `|safe`; the hardened template
uses normal `{{ note.body }}`, so Jinja escapes `<`, `>`, `&`, and quotes. The CSP
is a backstop, not the primary control:

```text
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'
```

Input blocklists are bypassable and are not used. The live exploit executed
`alert(document.cookie)`; with `HttpOnly` the hardened cookie is not readable from
JavaScript even if an encoding mistake occurred.

### V3 — IDOR

The vulnerable query fetches by id only. The fix adds object-level authorization:

```python
row = connection.execute(
    "SELECT notes.*, users.username AS owner "
    "FROM notes JOIN users ON users.id = notes.user_id "
    "WHERE notes.id = ? AND notes.user_id = ?",
    (note_id, session["user_id"]),
).fetchone()
if row is None:
    abort(404)  # 404, not 403: do not confirm the object exists
```

A 403 would confirm that the note exists; a 404 does not.

### V4 — security misconfiguration

Vulnerable build: `DEBUG=True`, `/boom` raises and renders the Werkzeug debugger,
no security headers, session cookie without flags, `Server`/`X-Powered-By` version
disclosure, plaintext passwords.

Hardened build: `DEBUG=False`, `/boom` returns 404, the following headers are set
on every response, and the version header is removed:

```text
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: geolocation=(), camera=(), microphone=()
```

Cookie flags: `HttpOnly`, `SameSite=Lax`, and `Secure` when HTTPS is enabled.

**Localhost exception:** the brief's sample set `SESSION_COOKIE_SECURE=True`
unconditionally. A `Secure` cookie is not sent over plain HTTP, which would break
the lab at `http://127.0.0.1:5002`. The build enables `Secure` (and HSTS) only when
`DOJO_HTTPS=1`; the auditor marks `Secure`, HSTS, and TLS as N/A on HTTP. In any
real deployment, the app must sit behind HTTPS and `DOJO_HTTPS=1` must be set.

## Evidence

All evidence is from real runs; no screenshot or result was fabricated.

| Evidence | Location |
|---|---|
| Full before/after terminal output | `docs/exploit-log.md` |
| SQLi leak screenshot | `docs/before/sqli-leak.jpeg` |
| IDOR leak screenshot | `docs/before/idor-leak.jpeg` |
| XSS note screenshot and live dialog / DOM capture | `docs/before/xss-note.jpeg`, `docs/before/xss-alert.txt` |
| Debugger exposure screenshot | `docs/before/debugger.jpeg` |
| Fixed SQLi screenshot | `docs/after/sqli-safe.jpeg` |
| Fixed IDOR 404 screenshot | `docs/after/idor-404.jpeg` |
| Escaped XSS screenshot and DOM capture | `docs/after/xss-escaped.jpeg`, `docs/after/xss-escaped.txt` |
| Audit before | `reports/secaudit_before.json` (0/9, exit 1) |
| Audit after | `reports/secaudit_after.json` (9/9, exit 0) |
| Regression tests | `tests/test_hardened.py` (8 passed) |

The browser refused a page screenshot while the XSS alert dialog was open. The
dialog was inspected through the browser's dialog API instead; the message and the
post-dismiss DOM are recorded in `docs/before/xss-alert.txt`. This is a real capture,
not a reconstruction.

## Secure-coding notes

1. **Parameterized queries everywhere.** User input never becomes SQL syntax. The
   same rule applies to `LIKE` patterns: the pattern is a bound parameter.
2. **Context-aware output encoding.** HTML body encoding is the XSS control; CSP is
   the backstop. `|safe` is only present in the intentionally vulnerable branch.
3. **Object-level authorization.** Knowing an object id is not permission to read it.
   Return 404 to avoid confirming existence.
4. **Secure defaults.** Default mode is `hardened`. Vulnerable mode requires an
   explicit `MODE=vulnerable` and shows a red banner.
5. **Cookie and header hardening.** `HttpOnly` blocks cookie theft via XSS;
   `SameSite=Lax` limits cross-site requests; `Secure` and HSTS require HTTPS.
6. **Password hashing.** The hardened build stores Werkzeug password hashes (scrypt
   by default) and uses constant-time verification. Seed passwords are fake.
7. **Fail closed.** Debug is off, `/boom` is not routed in hardened mode, and 404s
   are generic.
8. **Session hygiene.** The session is cleared before login and on logout; the
   secret key is generated per process. Set `DOJO_SECRET_KEY` to persist sessions
   across restarts.

## Known gaps and next steps

- **CSRF:** no CSRF tokens. `SameSite=Lax` reduces risk but is not a complete
  control. Add per-form tokens and reject cross-origin state changes.
- **Authentication abuse:** no login rate limiting, lockout, MFA, or password policy.
- **Logging and monitoring (A09):** no audit trail for failed logins or access
  control failures. Add structured security logs and alerting.
- **Dependency risk (A06):** not scanned in this build. Next steps: `pip-audit`,
  `bandit` for SAST, and an OWASP ZAP baseline scan.
- **Transport:** no local TLS. `Secure` and HSTS are disabled by default for the
  HTTP lab and must be enabled behind HTTPS (`DOJO_HTTPS=1`).
- **Database privileges:** SQLite has no roles. A production database needs a
  least-privilege application user and migrations run by a separate account.
- **SSRF:** there is no outbound-fetch feature today. If one is added, use an
  allowlist and block link-local/metadata addresses.
- **CSP:** the policy is intentionally small; a production app should add
  `frame-ancestors 'none'`, `form-action 'self'`, and reporting.
- **Docker:** the Docker files are provided but were **not built or run** because
  Docker is not installed on the build machine.
- **Tests:** regression tests cover the hardened build. The vulnerable build is
  intentionally not "fixed" and is verified by the exploit scripts instead.

## Responsible use

- Every service binds to `127.0.0.1`. The vulnerable build must never be exposed to
  another machine or the public internet.
- The hardened build is the default. The vulnerable build requires an explicit
  `MODE=vulnerable` and displays a red warning banner.
- All credentials, sessions, and API keys in this repository are invented and
  worthless. Do not reuse any of them.
- This is a teaching artifact. The honest claim is: *I built a lab, exploited four
  OWASP-class issues, fixed them, and verified the fixes.* It is not evidence of
  penetration-testing, cloud-security, or production-hardening experience.
