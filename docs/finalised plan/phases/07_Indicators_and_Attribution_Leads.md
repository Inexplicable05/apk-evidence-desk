# Phase 07 - Indicators And Attribution Leads

## Goal

Collect, review, and export technical and investigative leads without claiming culprit identity.

## Approach

Normalize extracted values into typed indicators, merge duplicates, preserve observation context, and clearly separate direct APK evidence from enrichment or legal-process requirements.

## Tools

- Custom IOC extraction and normalization service
- YARA and regular expressions
- SQLite
- Optional RDAP/DNS enrichment adapters added only when configured

## Feature Checklist

- [ ] Support hashes, domains, IPs, URLs, certificates, emails, phones, accounts, UPI IDs, and wallets
- [ ] Record source, confidence, first observation, and related finding
- [ ] Separate infrastructure, developer, communication, financial, and campaign leads
- [ ] Mark malformed, private, placeholder, and third-party SDK indicators
- [ ] Merge duplicates while preserving every evidence source
- [ ] Support officer review and false-positive disposition
- [ ] Mark external identity data as `Requires Legal Process`
- [ ] Prepare JSON and CSV indicator data for Phase 08

## Connections

- Consumes raw and normalized results from Phases 04-06 and 10-11.
- Supplies report exports in Phase 08.
- Becomes nodes and relationships in Phase 12.
- May receive optional enrichment and sync metadata in Phase 13.

## Validation And Edge Cases

- Normalize domains, URLs, IP versions, phone formats, and certificate fingerprints safely.
- Do not treat analytics/CDN endpoints as malicious solely because they are contacted.
- Keep secrets redacted in ordinary views and exports according to policy.
- Prevent links from automatically opening or contacting extracted infrastructure.

## Implementation Plan

1. Define indicator types, normalization rules, and provenance contracts.
2. Build real empty, grouped, filtered, reviewed, and redacted states.
3. Add extraction ingestion, validation, deduplication, and persistence.
4. Connect findings, samples, and evidence references.
5. Test malformed, duplicate, private-network, SDK, and sensitive indicators.

## Completion Gate

Every displayed lead is typed, source-linked, reviewable, and worded as evidence rather than automatic attribution.
