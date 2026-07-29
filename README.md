# APK Evidence Desk

A local-first Electron desktop application for officer-friendly Android APK
analysis. It is intended for police officers, investigators, and cybercrime
teams who need evidence-backed findings without working directly with
reverse-engineering tools.

## Current Status

- Phase 01 complete: Electron foundation, local FastAPI service, SQLite
  migrations, readiness checks, and audit logging
- Phase 02 complete: searchable case dashboard, analysis status tracking,
  case workspace, and recoverable archiving
- Phase 03 complete: case creation, APK intake, hashing, validation, and evidence
  preservation
- Phase 04 complete: core identity, permission, signature, and manifest
  analysis
- Phase 05 complete: embedded-file inventory, DEX code clues, indicators,
  SDK signatures, integrity checks, redaction, and optional tool coverage
- Phase 06 complete: evidence-linked findings, explainable risk rules,
  filtering, case-officer dispositions, and recalculation snapshots
- Phase 07 complete: normalized indicators, cross-sample correlation,
  provenance, context flags, lawful-process guardrails, and officer review
- Phase 08 complete: immutable officer and technical reports, indicator exports,
  versioned evidence snapshots, integrity manifests, and hashed evidence packages
- Phase 09 complete: Android toolchain and AVD detection, disposable-profile
  approval, firewall isolation checks, clean-reset proof, and execution gating
- Phase 10 complete: gated automated emulator runs, bounded passive observation,
  runtime collectors, hashed artifacts, cancellation, and verified clean reset
- Phase 11 complete: consent-gated guided sessions, generated synthetic data,
  controlled Android input, action history, bookmarks, runtime evidence, and
  emergency cleanup
- Phase 12 complete: explainable evidence graph, source-linked observed and
  inferred relationships, cross-case correlation, common-infrastructure
  suppression, redaction, and case-scoped review notes

See the [phase roadmap](docs/finalised%20plan/phases/00_Phase_Roadmap.md) for
the complete delivery plan.

## Architecture

```text
Electron + React + TypeScript
  -> Local FastAPI service
      -> SQLite case database
      -> Local evidence storage
      -> Isolated static-analysis worker
      -> Versioned findings rule service
      -> Indicator normalization and correlation service
      -> Immutable report and evidence export service
      -> Android sandbox readiness and reset controller
      -> Automated dynamic-analysis worker
      -> Guided dynamic-analysis and evidence-bookmark worker
      -> SQLite evidence graph and correlation service
```

The application runs locally and works offline. APK files are never executed
on the Windows host. Automated and guided runtime analysis are permitted only
after Phase 09 proves the isolated Android sandbox and clean reset boundary.
Guided sessions accept backend-generated synthetic values instead of host
keyboard, clipboard, drag/drop, or arbitrary file input.

## Development

```powershell
npm.cmd install
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
npm.cmd run dev
```

The Electron main process starts the FastAPI service on a free localhost port. Development data is stored in Electron's application data directory, not in this repository.

## Verification

```powershell
npm.cmd run typecheck
npm.cmd test
.\.venv\Scripts\python.exe -m pytest backend\tests
npm.cmd run build
```
