# SecureTasks

A Flask task manager that combines application security controls with a documented security assessment and remediation cycle.

## What this project demonstrates

- Account registration, scrypt password hashing, login throttling, and failed-login lockout.
- Task ownership checks and separate administrative roles.
- CSRF protection, secure session settings, and security response headers.
- Structured audit events that avoid recording credentials or arbitrary input text.
- A configurable TLS context with optional client certificate verification, plus scripts for a local CA hierarchy and mTLS checks.
- SQLite backup and restore-integrity checks.

The [security study](docs/security-study-el.pdf) is in Greek. It records asset and threat analysis, dependency applicability checks, mitigation decisions, and a scoped local Nuclei scan. Student identification details have been omitted from the report copy.

## Repository layout

```text
app.py                  Application factory, routes, and access controls
models.py               Users and tasks
forms.py                Validated forms
security.py             Redirect validation, audit events, TLS context
templates/              Application pages
static/                 Styles
scripts/                Setup, PKI, mTLS checks, and backups
tests/                  Application and security tests
docs/                   Security study
```

## Local setup on Windows

Use Python 3.13 and an OpenSSL command-line installation. The PKI scripts require OpenSSL to be available on PATH.

```powershell
py -3.13 -m venv .venv-secure
.\.venv-secure\Scripts\python.exe -m pip install -r requirements-b1.txt
.\.venv-secure\Scripts\python.exe scripts\setup_project.py
.\.venv-secure\Scripts\python.exe -m flask --app app create-admin
.\setup-mtls.ps1
.\start-secure.ps1
```

`setup_project.py` creates a fresh local `.env` and database. `setup-mtls.ps1` generates a local CA hierarchy and certificates, imports the development trust chain into the current Windows user's certificate store, and checks the mTLS handshake. Review these scripts before running them on your computer. The browser then opens the application at `https://127.0.0.1:5000` and requests a client certificate.

For application testing, a browser or certificate import is not required:

```powershell
.\.venv-secure\Scripts\python.exe -B -m unittest discover -s tests -v
.\.venv-secure\Scripts\python.exe -m pip check
```

## Recorded verification and scope

The accompanying study records 17 passing application tests. A local scan with 16 selected Nuclei HTTP templates found three informational header issues. After the header changes, a scan with the same scope returned zero findings.

That result is limited to the recorded local, unauthenticated scan. It is not a guarantee of application security or a complete penetration test. The report also documents incomplete NVD retrieval and remaining risk decisions.

## Local artifacts

Live configuration, databases, logs, certificate material, backups, and virtual environments are excluded from Git. `.env.example` contains placeholders. Test passwords and test secret keys in `tests/` are disposable fixtures, not account credentials.
