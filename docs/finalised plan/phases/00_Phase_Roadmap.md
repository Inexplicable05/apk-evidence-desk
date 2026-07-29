# APK Analysis Desktop App - Phase Roadmap

## Delivery Method

Use a horizontal-slice approach for every feature:

1. Build about 50-70% of the final interface, including real empty, loading, error, blocked, and success states.
2. Define the data contract and local service boundary.
3. Connect only real data and working logic.
4. Add persistence, evidence links, validation, and tests.

Do not use dummy case, APK, finding, indicator, or report data. An unavailable destination must show:

`To be built in Phase N: Phase Name.`

Do not execute an APK on the Windows host. Runtime execution belongs only in the isolated Android sandbox.

## Phase Order

| Phase | Feature | Depends On | Status |
|---|---|---|---|
| 01 | Application foundation | None | Complete |
| 02 | Case dashboard | 01 | Complete |
| 03 | Case creation and APK intake | 01-02 | Complete |
| 04 | Core static analysis | 03 | Complete |
| 05 | Advanced static analysis | 04 | Complete |
| 06 | Findings and risk review | 04-05 | Complete |
| 07 | Indicators and attribution leads | 04-06 | Complete |
| 08 | Reports and evidence export | 03-07 | Complete |
| 09 | Dynamic sandbox readiness | 03-04 | Complete |
| 10 | Automated dynamic run | 09 | Complete |
| 11 | Guided dynamic run | 10 | Complete |
| 12 | Evidence graph and correlation | 07, 10-11 | Complete |
| 13 | Optional cloud sync and collaboration | 02-12 | Planned |
| 14 | Security, packaging, and release readiness | All required release phases | Planned |

## Shared Rules

- Electron, React, and TypeScript provide the desktop experience.
- FastAPI controls local analysis jobs and tools.
- SQLite stores structured case and analysis records.
- The local evidence folder stores original APKs and generated artifacts.
- Every finding records source, confidence, severity, tool, tool version, and evidence path.
- Static claims describe possible capability; dynamic claims describe observed behavior.
- Attribution remains an investigative lead unless supported by external records.
- Every long-running operation supports progress, cancellation, failure recovery, and audit logging.
- Optional Supabase and Vercel features must never execute or analyze APKs.

## MVP Boundary

Phases 01-08 form the useful offline static-analysis MVP. Phases 09-11 add runtime confirmation. Phase 12 adds investigation support. Phases 13-14 prepare optional collaboration and production deployment.
