# Phase 04 - Core Static Analysis

## Status

Complete.

## Goal

Extract reliable APK identity, signature, permission, and manifest evidence from one action.

## Approach

Run Androguard in a cancellable subprocess with a time limit. Preserve decoded and normalized outputs, hash every artifact, and commit evidence only after extraction completes. Use `apksigner` automatically when available and report a partial result when independent signature verification is unavailable.

## Tools

- Androguard 4.1.4
- Android `apksigner` when installed
- Python subprocess workers
- FastAPI background jobs and SQLite

## Feature Checklist

- [x] Queue, start, cancel, retry, and resume a core static job
- [x] Extract app/package/version/SDK/architecture information
- [x] Detect signing schemes, extract certificates, and verify with `apksigner` when available
- [x] Extract permissions and high-risk permission groups
- [x] Extract components, exported status, intent filters, and deep links
- [x] Detect accessibility, device-admin, VPN, overlay, and boot behavior declarations
- [x] Preserve raw tool output and normalized findings
- [x] Label every result as `Found in APK` or `Requested by APK`

## Connections

- Uses the preserved APK from Phase 03.
- Feeds Phase 06 findings, Phase 07 indicators, and Phase 08 reports.
- Provides package information required by the dynamic sandbox.
- Shares job progress and failures with the case dashboard.

## Validation And Edge Cases

- Continue with partial results when one tool fails.
- Handle split/multi-DEX APKs, malformed manifests, signature failure, and unsupported schemes.
- Distinguish missing data from failed extraction.
- Verify normalized records link to the raw source and tool version.

## Implementation Plan

1. Define job, artifact, and normalized static-result contracts.
2. Build real queued, running, partial, cancelled, failed, and complete states.
3. Add safe subprocess adapters for each tool.
4. Normalize and persist identity, signature, permission, and manifest results.
5. Add fixture-based parser tests and one end-to-end benign APK test.

## Completion Gate

One accepted APK produces reproducible core static evidence with traceable, hashed source artifacts and honest partial-failure reporting. Tests cover a benign signed APK, malformed manifests, cancellation, retry, persistence, API polling, and officer-facing result states.
