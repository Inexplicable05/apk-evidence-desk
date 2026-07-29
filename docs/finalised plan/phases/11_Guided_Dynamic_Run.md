# Phase 11 - Guided Dynamic Run

## Goal

Let an officer safely interact with the sandboxed app while the system records evidence.

## Approach

Extend the Phase 10 collectors with a controlled live session. Use synthetic contacts, messages, files, location, and credentials; never request real police, victim, banking, or personal credentials.

## Tools

- Android Emulator display/control
- ADB
- Phase 10 logcat, AppOps, process, filesystem, video, and PCAP collectors
- Synthetic data and location provisioning
- Optional future adapter: Frida instrumentation

## Feature Checklist

- [x] Start a guided session from a clean snapshot
- [x] Display and control the sandbox without exposing host input
- [x] Provision clearly labelled synthetic test data
- [x] Record officer actions, timestamps, screenshots, video, logs, and network events
- [x] Add evidence bookmarks and notes during the run
- [x] Warn against real credentials before input is enabled
- [x] Support pause, stop, timeout, and emergency termination
- [x] Hash artifacts and reset the sandbox when the session ends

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

## Implementation Status

Complete. A fresh Phase 09 check and approved clean snapshot are mandatory for
every session. Interaction is limited to normalized taps, swipes, Android
navigation, and backend-generated synthetic values; host keyboard, clipboard,
drag/drop, and arbitrary file transfer are not exposed. Notes remain outside
the emulator, while screenshots, bookmarks, video, logs, PCAP, runtime events,
and action history are preserved and hashed. A failed snapshot restore forces
the session to a failed state even when evidence collection succeeded.

The feature requires a local Android SDK, emulator, approved AVD, and the Phase
09 isolation checks. Frida is not required or bundled in this phase.
