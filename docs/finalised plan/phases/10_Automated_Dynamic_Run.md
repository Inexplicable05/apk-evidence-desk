# Phase 10 - Automated Dynamic Run

## Goal

Run an APK automatically in the sandbox and collect baseline runtime evidence.

## Approach

Model the run lifecycle and progress first. Start all collectors before launch, perform bounded safe interactions, preserve artifacts, then reset the emulator even after failure or cancellation.

## Tools

- Android Emulator and ADB
- MobSF Dynamic Analyzer
- logcat
- mitmproxy or MobSF proxy
- Screen capture and filesystem snapshot tools
- Optional Frida API monitor

## Feature Checklist

- [ ] Install and launch the selected APK in a clean sandbox
- [ ] Capture startup, crashes, processes, services, and permission prompts
- [ ] Capture DNS, destination, protocol, TLS, and proxy-visible traffic
- [ ] Capture screenshots and bounded screen recording
- [ ] Compare filesystem state before and after execution
- [ ] Record observable SMS, contacts, location, camera, microphone, clipboard, and device-ID access
- [ ] Record loaded DEX/native libraries and observable API activity
- [ ] Stop collectors, hash artifacts, and persist run status
- [ ] Reset the sandbox after success, failure, timeout, or cancellation

## Connections

- Requires a passing Phase 09 readiness result.
- Uses static permissions, activities, and endpoints from Phases 04-05 as safe run hints.
- Sends observed behavior to Phase 06 and runtime indicators to Phase 07.
- Supplies artifacts to Phase 08 and relationships to Phase 12.

## Validation And Edge Cases

- Handle install failure, crash loops, no launcher activity, hangs, and multiple processes.
- Treat pinned/custom-encrypted traffic as partially observed, not absent.
- Limit run time, storage growth, redirects, and downloaded artifact size.
- Confirm cancellation always stops capture and restores the clean snapshot.

## Implementation Plan

1. Define dynamic run, event, artifact, and collector contracts.
2. Build queued, preparing, running, collecting, partial, failed, and complete states.
3. Implement sandbox install/launch and collectors behind adapters.
4. Normalize runtime evidence and link it to static findings.
5. Test lifecycle cleanup with benign, crashing, offline, and timeout fixtures.

## Completion Gate

One action produces a bounded, auditable baseline run whose artifacts survive while the sandbox itself returns to clean state.
