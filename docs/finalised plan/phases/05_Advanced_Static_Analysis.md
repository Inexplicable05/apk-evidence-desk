# Phase 05 - Advanced Static Analysis

**Status:** Complete

## Goal

Extract code, embedded content, suspicious behavior, SDK, and anti-analysis indicators.

## Approach

Extend the isolated static job with a built-in Androguard adapter and explicit
coverage states for optional tools. Treat rule matches as suspected capability,
deduplicate overlapping results, and retain a hashed expert source index.

## Tools

- Androguard 4.1.4 built-in advanced index
- Optional adapter readiness for MobSF, jadx, Apktool, APKiD, Quark, APKHunt,
  and YARA
- Versioned built-in code, IOC, SDK, and tracker signature rules

## Feature Checklist

- [x] Extract DEX strings, method references, resources, and embedded files
- [x] Inventory DEX files, native libraries, scripts, configs, and nested APKs
- [x] Record integrity, repackaging, timestamp, and corruption checks
- [x] Detect obfuscation, native-heavy, and dynamic code-loading clues
- [x] Detect risky code patterns as suspected capabilities
- [x] Identify configured third-party SDK and tracker signatures
- [x] Extract URLs, domains, IPs, ports, accounts, payment IDs, wallets, keys, and tokens
- [x] Redact suspected secret values from ordinary officer views
- [x] Mark uncertain results as `Needs Expert Review`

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

1. Run bounded archive and DEX indexing inside the cancellable worker.
2. Normalize files, code clues, indicators, SDKs, integrity checks, and coverage.
3. Preserve raw expert context as a hashed artifact and redact officer views.
4. Persist each lead with its source artifact, tool version, and claim label.
5. Validate benign fixtures plus synthetic rule, secret, and migration cases.

## Completion Gate

Advanced analysis adds evidence-linked leads without presenting static rule matches as confirmed runtime behavior.

**Gate result:** Passed. Optional unavailable tools are reported as coverage
limits and do not block the completed built-in analysis.
