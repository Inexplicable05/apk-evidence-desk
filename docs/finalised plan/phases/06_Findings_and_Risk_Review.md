# Phase 06 - Findings And Risk Review

## Goal

Translate technical output into clear, reviewable findings and an explainable risk result.

## Approach

Build finding states and officer-language categories first. Then derive findings from normalized static and dynamic evidence using versioned, transparent rules rather than an unexplained score.

## Tools

- React and TypeScript
- FastAPI rule service
- SQLite
- Versioned JSON/YAML risk rules

## Feature Checklist

- [ ] Group findings into officer-friendly categories
- [ ] Show severity, confidence, evidence source, and analysis type
- [ ] Distinguish static capability from observed dynamic behavior
- [ ] Explain why each finding matters and the recommended next step
- [ ] Filter and search real findings
- [ ] Allow authorized review notes and disposition
- [ ] Calculate explainable Low, Medium, High, Critical, or Needs Expert Review status
- [ ] Recalculate safely when rule versions change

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

1. Define finding, review, severity, confidence, and scoring contracts.
2. Build real empty, partial, filtered, reviewed, and error states.
3. Implement evidence-to-finding normalization and rule evaluation.
4. Connect notes, disposition, evidence links, and audit events.
5. Add deterministic scoring and claim-language tests.

## Completion Gate

Every risk label can be explained by visible findings and traced back to preserved evidence.
