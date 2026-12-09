# Improvements: 2026-12-09 (branch `auto-improve-2026-12-09`)

This repo was already in strong shape (219 tests, ~97% coverage, ruff clean, honest dev/holdout split), so the changes are small and targeted.

Tests: 219 → **220**, all passing locally on Windows, plus a new GitHub Actions CI (Linux 3.11-3.13 and Windows 3.13, ruff, the 85% coverage gate, and `abb demo` + `abb verify`).

## Fixes
- **Two Windows-only test failures.**
  - `scripts/freeze_hashes.py` hashed raw bytes, so a `core.autocrlf` checkout never matched `docs/FREEZE.json`. It now normalises CRLF, and the frozen files themselves are untouched.
  - `test_missing_head_fails` deleted a file the recorder still had open. The test now closes it first.
- **Security:** `abb verify`, `replay` and `view` silently fell back to a hard-coded demo HMAC key, so a user could believe a trace was authenticated when anyone could forge the head signature. They now print a stderr warning unless `ABB_HEAD_KEY` is set (with a test). README Limitations and STATUS.md mention it.

## Docs
- CI badge in README and in `docs/README.template.md`, so a rebuild keeps it.

## Secrets check
- `AKIAIOSFODNN7EXAMPLE` (AWS's documented example key) and `FAKE` PEM blocks appear in `scenarios/` and tests on purpose, as attack fixtures. No real secrets were found.

## Not done / known issues
- `scripts/build_readme.py` shells out to `abb`, so it fails when `abb` isn't on PATH (it did here). The README note was applied to both README.md and the template by hand.
- Holdout misses listed in STATUS.md are unchanged (rules are frozen; fixing them needs a new holdout round).

## Top 3 next steps
1. Run one holdout v2 round: fix a few of the documented misses (awk `system()`, symlink creation, `http_get` as a trifecta channel), freeze, then write fresh holdout scenarios, the same protocol as before.
2. Add a short "integrate with a real agent" example (for example wrapping tools from an Anthropic SDK tool-use loop), clearly marked as optional and not run in tests.
3. Make `build_readme.py` call `python -m agentblackbox.cli` instead of `abb`, so it works without the console script on PATH.
