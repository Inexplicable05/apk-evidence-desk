# Phase 09 - Dynamic Sandbox Readiness

## Goal

Prepare and verify an isolated Android environment before any APK is executed.

## Approach

Build readiness and blocked states first. Detect local prerequisites, create a disposable emulator profile, enforce network boundaries, and require all checks to pass before installation is enabled.

## Tools

- Android Emulator and SDK Manager
- ADB
- MobSF Dynamic Analyzer where adopted
- OS firewall or isolated virtual network
- FastAPI sandbox controller

## Feature Checklist

- [ ] Detect virtualization, SDK, emulator, ADB, disk, RAM, and tool readiness
- [ ] Create or select an approved disposable emulator profile
- [ ] Verify the emulator has no production or police accounts
- [ ] Restrict access to host and internal networks
- [ ] Create and restore a clean snapshot
- [ ] Record emulator image, Android version, and tool versions
- [ ] Block dynamic execution when a safety check fails
- [ ] Provide repair guidance based on real detected failures

## Connections

- Uses the preserved APK and package information from Phases 03-04.
- Enables Phase 10 automated runs and Phase 11 guided runs.
- Sends readiness and failure status to the case dashboard and audit log.
- Supplies environment metadata to Phase 08 reports.

## Validation And Edge Cases

- Test missing virtualization, offline ADB, stale emulator locks, low disk, and incompatible system images.
- Confirm sandbox traffic cannot reach configured private/internal ranges.
- Confirm snapshot restore removes installed APKs and generated app data.
- Keep execution disabled when isolation cannot be proven.

## Implementation Plan

1. Define sandbox capability, readiness, and safety-check contracts.
2. Build ready, checking, blocked, repairing, and unavailable states.
3. Implement prerequisite detection and controlled emulator lifecycle.
4. Add network-isolation and snapshot verification checks.
5. Run reset and leakage tests before allowing APK installation.

## Completion Gate

The system can prove that a clean, isolated Android target is ready and can return it to the same clean state.
