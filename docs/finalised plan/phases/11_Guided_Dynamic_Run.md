# Phase 11 - Guided Dynamic Run

## Goal

Let an officer safely interact with the sandboxed app while the system records evidence.

## Approach

Extend the Phase 10 collectors with a controlled live session. Use synthetic contacts, messages, files, location, and credentials; never request real police, victim, banking, or personal credentials.

## Tools

- Android Emulator display/control
- ADB
- Phase 10 collectors
- Synthetic data and location provisioning
- Optional Frida instrumentation

## Feature Checklist

- [ ] Start a guided session from a clean snapshot
- [ ] Display and control the sandbox without exposing host input
- [ ] Provision clearly labelled synthetic test data
- [ ] Record officer actions, timestamps, screenshots, video, logs, and network events
- [ ] Add evidence bookmarks and notes during the run
- [ ] Warn against real credentials before input is enabled
- [ ] Support pause, stop, timeout, and emergency termination
- [ ] Hash artifacts and reset the sandbox when the session ends

## Connections

- Reuses Phase 09 safety checks and Phase 10 collectors.
- Adds observed findings and indicators to Phases 06-07.
- Sends visual evidence, notes, and action history to Phase 08.
- Sends runtime relationships to Phase 12.

## Validation And Edge Cases

- Prevent clipboard, drag/drop, file sharing, and credentials from leaking from the host by default.
- Handle lock screens, full-screen overlays, repeated permission prompts, and app-triggered exits.
- Distinguish officer-entered synthetic values from values originating in the APK.
- Ensure emergency termination still preserves collected evidence and restores the snapshot.

## Implementation Plan

1. Define session, synthetic input, action, bookmark, and consent contracts.
2. Build waiting, active, paused, timed-out, stopped, and emergency states.
3. Add controlled display/input transport and synthetic data provisioning.
4. Correlate actions with captured runtime events and evidence.
5. Perform isolation, credential-leakage, cleanup, and evidence-timestamp tests.

## Completion Gate

An officer can explore a suspicious app using synthetic data while every action is auditable and no host or real-person data enters the sandbox.
