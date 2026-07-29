# Phase 06 - Findings And Risk Review

**Status:** Complete

## Goal

Translate technical output into clear, reviewable findings and an explainable risk result.

## Approach

Derive grouped findings from normalized evidence using versioned JSON rules.
Store immutable risk snapshots with the exact rule version, evidence IDs,
artifact hashes, and evidence fingerprint used.

## Tools

- React and TypeScript
- FastAPI rule service
- SQLite
- Versioned JSON risk rules

## Feature Checklist

- [x] Group findings into officer-friendly categories
- [x] Show severity, confidence, evidence source, and analysis type
- [x] Distinguish static capability from observed dynamic behavior
- [x] Explain why each finding matters and the recommended next step
- [x] Filter and search real findings
- [x] Record active-case officer notes and dispositions with audit events
- [x] Calculate explainable Low, Medium, High, Critical, or Needs Expert Review status
- [x] Recalculate safely when rules or evidence change

## Connections

- Consumes normalized evidence from Phases 04, 05, 10, and 11.
- Sends selected findings and risk explanations to Phase 08.
- Links related indicators to Phase 07 and graph relationships to Phase 12.
- Displays current analysis state from the case record.

## Validation And Edge Cases

- Handle no findings, conflicting tools, duplicate evidence, and incomplete jobs.
- Never upgrade `possible` static behavior to `confirmed` without runtime evidence.
- Ensure one severe low-confidence match cannot silently dominate the result.
- Preserve the rule version and evidence set used for every score.

## Implementation Plan

1. Match normalized evidence against rule version `1.0.0`.
2. Group duplicate matches so repeated evidence cannot dominate risk.
3. Apply visible severity, confidence, and analysis-type weights.
4. Preserve immutable snapshots and fingerprint-specific reviews.
5. Expose filtering, provenance, next steps, dispositions, and audit events.

## Completion Gate

Every risk label can be explained by visible findings and traced back to preserved evidence.

**Gate result:** Passed. Static matches remain `possible`; only future dynamic
evidence may be `observed`. Active-case reviews are actor-attributed and
audited. User-role authentication remains part of Phase 14.
