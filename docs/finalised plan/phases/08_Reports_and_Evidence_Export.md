# Phase 08 - Reports And Evidence Export

## Goal

Generate reproducible officer and technical reports from real case evidence.

## Approach

Create report availability, selection, generation, and failure states first. Generate reports from a versioned case snapshot so later edits do not silently change an issued report.

## Tools

- HTML report templates
- Playwright or a supported PDF renderer
- FastAPI report worker
- JSON and CSV serializers
- Cryptographic hashing and ZIP packaging

## Feature Checklist

- [ ] Generate officer-friendly PDF and technical HTML reports
- [ ] Export indicators as JSON and CSV
- [ ] Include case metadata, APK identity, findings, risk, indicators, limitations, and next steps
- [ ] Include static versus dynamic evidence labels
- [ ] Include screenshots only when real dynamic evidence exists
- [ ] Include chain-of-custody events and tool versions
- [ ] Hash each generated report and evidence package
- [ ] Regenerate as a new immutable report version

## Connections

- Reads case/sample data from Phases 02-03.
- Reads findings and indicators from Phases 04-07 and 10-11.
- Can include graph summaries from Phase 12 when available.
- Can sync approved report files through Phase 13.

## Validation And Edge Cases

- Generate useful reports for static-only, dynamic-only partial, and failed-analysis cases.
- Omit unavailable sections instead of inventing values.
- Escape malicious text and keep extracted URLs non-clickable.
- Verify page rendering, long values, Unicode evidence, hashes, and package contents.

## Implementation Plan

1. Define versioned report snapshot and export contracts.
2. Build real report states without sample previews.
3. Implement HTML, PDF, JSON, CSV, hashing, and immutable version storage.
4. Add evidence-package manifest and audit events.
5. Render and inspect representative reports, then test deterministic exports.

## Completion Gate

An issued report is readable, evidence-linked, hash-verifiable, reproducible from its snapshot, and contains no fabricated section data.
