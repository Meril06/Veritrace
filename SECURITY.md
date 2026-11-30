# VERITRACE security notes

Status: **self-reviewed, not externally audited.** All data is synthetic. Do not put real customer data in it.

## What was checked (and how to repeat it)
| Check | Command | Last result |
|---|---|---|
| Backend tests (incl. 22 security + MFA tests) | `cd backend && pytest -q` | all pass |
| Static analysis | `bandit -r backend/app -ll` | 0 medium or high findings |
| Python dependencies | `pip-audit -r backend/requirements.txt` | none known |
| Frontend dependencies | `cd frontend && npm audit --omit=dev` | 2 moderate (react-router SSR/dev-server advisories; the app uses neither) |
| Non-root, read-only code folder, secure cookies | simulated by running as uid 10001 with a read-only app folder | starts, serves, writes only to the data folder |

## Controls
Sign-in with scrypt hashes, optional TOTP, lockout and rate limits; HttpOnly SameSite=Strict session cookies with idle and absolute expiry;
CSRF header; four roles; proposer cannot approve; one data folder per organisation; upload names sanitised; 25 MB body limit;
security headers and HSTS behind HTTPS; generic error responses; nothing is ever fetched from the network.

## Known gaps (honest list)
- No external penetration test or code review.
- SQLite and a single process: fine for a prototype, not for multi-tenant production.
- No email-based password reset or invitation flow; an admin resets passwords with `manage.py`.
- Docker files were not built here (no Docker daemon); the build steps and a non-root, read-only run were simulated instead.
- Session cookies are not bound to a device; a stolen cookie works until it expires or the user signs out.
- Backups are manual (`python backup.py`); there is no encryption at rest beyond what the host disk provides.

## Before a real deployment
Run behind HTTPS (`docker compose`), set `VERITRACE_COOKIE_SECURE=1`, keep signup off, change the first admin password and delete
`initial-admin-password.txt`, enable MFA for admins, back up the data folder, and get an independent review.
