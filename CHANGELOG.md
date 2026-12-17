# Changelog

All notable changes to WebGuard are documented here.

## [1.0.7] — 2026-12-17

Maintenance release — repository hygiene only; no behaviour change to
scans or scoring. Final run of the one-month maintenance cadence.

### Fixed

- `frontend/tsconfig.tsbuildinfo` was tracked in git even though
  `.gitignore` already lists `*.tsbuildinfo`, so every production build
  (`tsc -b`) left the working tree dirty. Untracked it
  (`git rm --cached`); the file is regenerated locally and now ignored.
- Bumped the version to 1.0.7 in the backend (`FastAPI(version=...)` and
  `/api/health`), the frontend (`package.json`, `package-lock.json`), and
  the README maintenance status.

### Verified

- Backend: 30/30 tests pass (`pytest tests/ -q`), warning-free.
- Frontend: 4/4 tests pass (`npm test`) and the production build succeeds
  (`npm run build`); after the fix the build no longer dirties the tree.
- `pip-audit` reports no known vulnerabilities. (`npm audit` could not run
  again this cycle — the registry audit endpoint returned 403
  `policy_denied`, same as every cycle since 22 Nov.)

## [1.0.6] — 2026-12-12

Maintenance release — stale README references only; no behaviour change to
scans or scoring.

### Fixed

- README gave the backend health check as `/health`; the actual route is
  `/api/health` (as API.md already said), so the documented URL 404s.
- README repository layout listed `demo/sample-report/` and a `docs/`
  directory of detailed documentation; neither exists in the tracked repo
  (`demo/` contains only `vuln-target/`). Layout now matches the tree.
- Bumped the version to 1.0.6 in the backend (`FastAPI(version=...)` and
  `/api/health`), the frontend (`package.json`, `package-lock.json`), and
  the README maintenance status.

### Verified

- Backend: 30/30 tests pass (`pytest tests/ -q`), warning-free.
- Frontend: 4/4 tests pass (`npm test`) and the production build succeeds
  (`npm run build`).
- `pip-audit` on `backend/requirements.txt` reports no known
  vulnerabilities. (`npm audit` could not run again this cycle — the
  registry audit endpoint returned 403 `policy_denied`, same as every
  cycle since 22 Nov.)

## [1.0.5] — 2026-12-07

Maintenance release — dependency audit fixes only; no behaviour change to
scans or scoring.

### Fixed

- `pip-audit` flagged 4 known vulnerabilities in 2 transitive dependencies:
  `certifi` 2026.7.22 (PYSEC-2026-4320) and `opentelemetry-api` 1.45.0
  (CVE-2026-114603, CVE-2026-126360). Added floors to
  `backend/requirements.txt`: `certifi>=2026.10.18` and
  `opentelemetry-api>=1.45.2,<1.46`. The `<1.46` cap is deliberate: 1.46.0
  deprecates `opentelemetry._logs`, which FastAPI's telemetry import still
  uses, so 1.46.x makes the test suite emit a `DeprecationWarning`.
- Bumped the version to 1.0.5 in the backend (`FastAPI(version=...)` and
  `/api/health`), the frontend (`package.json`, `package-lock.json`), and
  the README maintenance status.

### Verified

- Backend: 30/30 tests pass (`pytest tests/ -q`), warning-free, run twice.
- Frontend: 4/4 tests pass (`npm test`) and the production build succeeds
  (`npm run build`).
- `pip-audit` reports no known vulnerabilities. (`npm audit` could not run
  again this cycle — the registry audit endpoint returned 403
  `policy_denied`, same as 22 and 27 Nov and 2 Dec.)

## [1.0.4] — 2026-12-02

Maintenance release — test-suite hygiene only; no behaviour change to scans
or scoring.

### Fixed

- Backend tests emitted a `StarletteDeprecationWarning` on every run:
  Starlette 1.x `TestClient` deprecates `httpx` as its transport ("install
  `httpx2` instead"). Added `httpx2>=2.0` to the test dependencies in
  `backend/requirements.txt`; the suite is now warning-free. Runtime code
  still uses `httpx` (scanner HTTP client, AI analyst) — unchanged.
- Bumped the version to 1.0.4 in the backend (`FastAPI(version=...)` and
  `/api/health`) and the frontend (`package.json`, `package-lock.json`).

### Verified

- Backend: 30/30 tests pass (`pytest tests/ -q`), with no warnings.
- Frontend: 4/4 tests pass (`npm test`) and the production build succeeds
  (`npm run build`).
- `pip-audit` on `backend/requirements.txt` reports no known
  vulnerabilities. (`npm audit` could not run again this cycle — the
  registry audit endpoint returned 403 `policy_denied`, same as 22 and
  27 Nov.)

## [1.0.3] — 2026-11-27

Maintenance release — stale references only; no behaviour change to scans
or scoring.

### Fixed

- README "Maintenance status" still said v1.0.1 (2026-11-17) after the
  v1.0.2 release; it now reports v1.0.3 with today's verification.
- `frontend/src/api.ts` still described the split deployment as "Vercel
  frontend talking to a Render backend"; production is Railway, and the
  comment now says so (Render references elsewhere were removed in v1.0.1).
- `frontend/package-lock.json` still carried the root package version
  `"1.0.0"` although `package.json` moved to 1.0.1 and then 1.0.2; it now
  matches `package.json` at 1.0.3.
- Bumped the version to 1.0.3 in the backend (`FastAPI(version=...)` and
  `/api/health`) and the frontend (`package.json`, `package-lock.json`).

### Verified

- Backend: 30/30 tests pass (`pytest tests/ -q`).
- Frontend: 4/4 tests pass (`npm test`) and the production build succeeds
  (`npm run build`).
- `pip-audit` on `backend/requirements.txt` reports no known
  vulnerabilities. (`npm audit` could not run again this cycle — the
  registry audit endpoint returned 403 `policy_denied`, same as 22 Nov.)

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
