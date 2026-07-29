# Phase 02 - Case Dashboard

## Status

Complete on 2026-07-29.

## Goal

Let an officer find, open, and track real local cases.

## Approach

Build the case-list experience and its real states first, then connect it to SQLite through the local API. Keep search and status language suitable for non-technical users.

## Tools

- React and TypeScript
- FastAPI
- SQLite
- Vitest/React Testing Library and Pytest

## Feature Checklist

- [x] Show locally stored cases only
- [x] Search by case number, title, officer, APK name, or SHA-256
- [x] Filter by case and analysis status
- [x] Open a case workspace
- [x] Show real static, dynamic, and report availability
- [x] Support archived cases without deleting evidence
- [x] Provide a genuine first-use empty state
- [x] Record case-open and archive actions

## Connections

- Opens Phase 03 for new case and APK intake.
- Reads analysis state from Phases 04-11.
- Opens indicators, reports, and evidence graph when those phases are available.
- Uses Phase 13 sync state only when cloud sync is enabled.

## Validation And Edge Cases

- Test zero, one, and many locally stored cases without seeded data.
- Handle missing evidence folders and partially migrated records.
- Keep searches responsive on a large local case list.
- Prevent archived or failed cases from showing a false completed status.

## Implementation Plan

1. Define case summary and status contracts.
2. Build empty, loading, error, filtered, and populated states.
3. Add indexed case-list and search endpoints.
4. Connect open/archive actions and audit events.
5. Test status derivation and case recovery paths.

## Completion Gate

An officer can locate and open every real local case, and displayed statuses match persisted analysis state.
