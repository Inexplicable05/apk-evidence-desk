# Phase 05 - Advanced Static Analysis

## Goal

Extract code, embedded content, suspicious behavior, SDK, and anti-analysis indicators.

## Approach

Extend the static job with optional tool adapters. Treat rule matches as suspected capability, deduplicate overlapping tool results, and retain enough source context for expert review.

## Tools

- MobSF Static Analyzer
- jadx and Apktool
- APKiD
- Quark Engine and APKHunt
- YARA and custom IOC rules
- Exodus-style tracker signatures

## Feature Checklist

- [ ] Extract decompiled strings, code references, resources, and embedded files
- [ ] Inventory DEX files, native libraries, scripts, configs, and nested APKs
- [ ] Record integrity, repackaging, unusual timestamp, and corruption indicators
- [ ] Detect packers, obfuscators, protectors, and dynamic code-loading clues
- [ ] Detect risky code patterns and suspected malware behaviors
- [ ] Identify third-party SDKs, trackers, analytics, and advertising libraries
- [ ] Extract URLs, domains, IPs, ports, accounts, payment IDs, wallets, keys, and tokens
- [ ] Redact secret values from ordinary officer views where required
- [ ] Mark uncertain results as `Needs Expert Review`

## Connections

- Extends Phase 04 rather than replacing its evidence.
- Sends normalized findings to Phase 06 and indicators to Phase 07.
- Supplies candidate endpoints and behaviors for Phases 10-11.
- Supplies technical evidence and limitations to Phase 08.

## Validation And Edge Cases

- Handle packed, obfuscated, native-heavy, oversized, and partially decompiled APKs.
- Separate app-owned code from third-party SDK code where possible.
- Deduplicate the same indicator found by multiple tools while retaining all sources.
- Prevent malicious extracted strings from becoming clickable or executable.

## Implementation Plan

1. Define adapter capability, timeout, and normalized-result contracts.
2. Add interface states for optional, unavailable, partial, and completed checks.
3. Integrate tools one at a time behind versioned adapters.
4. Add deduplication, confidence rules, redaction, and source references.
5. Test known benign, obfuscated, and intentionally vulnerable APK fixtures.

## Completion Gate

Advanced analysis adds evidence-linked leads without presenting static rule matches as confirmed runtime behavior.
