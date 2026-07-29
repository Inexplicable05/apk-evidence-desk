# Phase 12 - Evidence Graph And Correlation

## Goal

Show explainable relationships among cases, APKs, certificates, infrastructure, accounts, and runtime observations.

## Approach

Create graph relationships from existing normalized evidence. Start with SQLite-backed relationship queries; adopt a graph database only after measured scale or query complexity requires it.

## Tools

- SQLite relationship tables and recursive queries
- FastAPI graph service
- React Flow (`@xyflow/react`)
- Optional Neo4j or another graph database later

## Feature Checklist

- [x] Create nodes for cases, samples, certificates, indicators, findings, and evidence
- [x] Create typed, directional, source-linked relationships
- [x] Correlate same hash, certificate, package, domain, IP, account, and payment lead
- [x] Filter by evidence source, confidence, case, and time
- [x] Open the underlying finding or artifact from a relationship
- [x] Distinguish observed links from inferred correlations
- [x] Support manual review notes without altering source evidence
- [x] Exclude redacted values from unauthorized graph output

## Connections

- Consumes cases and samples from Phases 02-03.
- Consumes findings, indicators, and runtime observations from Phases 04-07 and 10-11.
- Supplies correlation summaries to Phase 08.
- Can exchange approved graph records through Phase 13.

## Validation And Edge Cases

- Prevent duplicate nodes caused by inconsistent normalization.
- Do not equate a shared SDK endpoint with a shared criminal operator.
- Handle cycles, high-degree common infrastructure, deleted/archived cases, and redacted evidence.
- Ensure every relationship exposes its evidence and confidence basis.

## Implementation Plan

1. Define node, edge, confidence, and provenance contracts.
2. Build real empty, filtered, selected, and unavailable states.
3. Generate relationships from normalized local evidence.
4. Add correlation rules, common-infrastructure suppression, and evidence navigation.
5. Test false correlations, cycles, scale, authorization, and reproducibility.

## Completion Gate

Every visual relationship is reproducible from stored evidence and never presents correlation alone as identity proof.

## Implementation Status

Complete. Deterministic graph nodes and directional relationships are
materialized in SQLite with separate provenance and review tables. The graph
combines case intake, current static evidence, findings, normalized indicators,
automated runtime records, and guided runtime records. Cross-sample matches are
labelled `inferred`; direct evidence links are labelled `observed`.

Third-party SDK, malformed, private, placeholder, and high-degree common
infrastructure correlations are suppressed by default but remain auditable.
Sensitive indicator values are represented only by a redacted label and stable
fingerprint identity. Officer notes are case-scoped records and never modify
the source evidence. Correlation summaries are included in report snapshot
schema `1.1.0`.
