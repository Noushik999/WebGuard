# Changelog

All notable changes to WebGuard are documented here.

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
