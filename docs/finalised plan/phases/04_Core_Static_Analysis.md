# Phase 04 - Core Static Analysis

## Goal

Extract reliable APK identity, signature, permission, and manifest evidence from one action.

## Approach

Define the static job and result states first. Run tools as isolated subprocesses with timeouts, preserve raw outputs, and normalize their results into a common evidence model.

## Tools

- Androguard
- Apktool
- Android `apksigner`
- jadx for manifest/resource fallback
- FastAPI background jobs and SQLite

## Feature Checklist

- [ ] Queue, start, cancel, retry, and resume a core static job
- [ ] Extract app/package/version/SDK/architecture information
- [ ] Verify signing schemes and certificate details
- [ ] Extract permissions and high-risk permission groups
- [ ] Extract components, exported status, intent filters, and deep links
- [ ] Detect accessibility, device-admin, VPN, overlay, and boot behavior declarations
- [ ] Preserve raw tool output and normalized findings
- [ ] Label every result as `Found in APK` or `Requested by APK`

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

One accepted APK can produce reproducible core static evidence with traceable source artifacts and honest partial-failure reporting.
