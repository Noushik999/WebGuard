# Changelog

All notable changes to WebGuard are documented here.

## [1.0.2] — 2026-11-22

Maintenance release — dependency security fix; no behaviour change to scans
or scoring.

### Fixed

- `pip-audit` on `backend/requirements.txt` flagged 12 known vulnerabilities
  in Starlette 0.48.0, the version the old `fastapi<0.118` pin resolved to
  (PYSEC-2026-1942, -161, -2280, -2281, -248, -249). Widened the FastAPI pin
  to `<0.143` and added an explicit `starlette>=1.3.1` floor; a fresh install
  now resolves to FastAPI 0.142.4 / Starlette 1.10.0 and `pip-audit` reports
  no known vulnerabilities. (Note: `npm audit` could not run this cycle —
  the registry audit endpoint returned 403 `policy_denied`.)
- `/api/health` still reported version `"1.0.0"` after the 1.0.1 release;
  it now reports the current version.
- Bumped the version to 1.0.2 in the backend (`FastAPI(version=...)` and
  `/api/health`) and the frontend (`package.json`).

### Verified

- Backend: 30/30 tests pass (`pytest tests/ -q`), both in the project venv
  and in a fresh venv installed from the updated requirements.
- Frontend: 4/4 tests pass (`npm test`) and the production build succeeds
  (`npm run build`).

## [1.0.1] — 2026-11-17

Maintenance release — no behaviour change to scans or scoring.

### Fixed

- Removed stale Render references left over from an earlier deployment plan:
  `backend/requirements.txt` and the `postgres://` compatibility comment in
  `backend/app/db.py` now refer to managed PostgreSQL generally. Production
  is Vercel (frontend) + Railway (backend); see README “Live deployment”.
- Bumped the version to 1.0.1 in the backend (`FastAPI(version=...)`) and
  the frontend (`package.json`) so the deployed version is unambiguous.

### Verified

- Backend: 30/30 tests pass (`pytest tests/ -q`).
- Frontend: 4/4 tests pass (`npm test`) and the production build succeeds
  (`npm run build`).

## [1.0.0] — 2026-10-04

Initial public release: FastAPI backend + 7-module passive scanner, React /
TypeScript dashboard, async assessment jobs, scan comparison, HTML reports,
demo mode with an intentionally vulnerable local lab target, and CI.
