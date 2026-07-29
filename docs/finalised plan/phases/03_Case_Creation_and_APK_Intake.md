# Phase 03 - Case Creation And APK Intake

## Status

Complete.

## Goal

Create a case, accept an APK safely, and preserve the original evidence before analysis.

## Approach

Use Electron to select local evidence without opening it. A background FastAPI job copies files into staged evidence storage, calculates hashes, validates the APK container, verifies preserved copies, and commits the case only after every check succeeds.

## Tools

- Electron native file dialogs
- FastAPI background intake jobs
- Python `hashlib` and `zipfile`
- SQLite and local evidence storage

## Feature Checklist

- [x] Capture required case and evidence-source metadata
- [x] Select one APK without executing it
- [x] Validate extension, ZIP/APK structure, size, and readability
- [x] Calculate MD5, SHA-1, and primary SHA-256
- [x] Preserve an unchanged original in the case evidence folder
- [x] Attach supporting case evidence with its own hash, source, and collection time
- [x] Detect an existing sample by SHA-256
- [x] Record intake time, source path, operator, and time zone
- [x] Recover or cleanly roll back interrupted intake

## Connections

- Creates records shown in Phase 02.
- Supplies the immutable sample to Phases 04, 05, and 09.
- Supplies chain-of-custody details to Phase 08.
- Sends file and case actions to the audit log.

## Validation And Edge Cases

- Reject renamed non-APK files, malformed ZIPs, unreadable files, and configured oversize files.
- Handle duplicate hashes without silently overwriting evidence.
- Handle low disk space, long paths, Unicode filenames, unsafe attachments, and interrupted copies.
- Re-hash the preserved file and confirm it matches the source.

## Implementation Plan

1. Define case, sample, and intake transaction contracts.
2. Build validation, progress, duplicate, failure, and success states.
3. Implement evidence-folder creation and streamed hashing/copying.
4. Add APK structure checks and atomic database commit.
5. Test corruption, cancellation, duplicate, and disk-failure paths.

## Completion Gate

A valid APK produces one traceable sample record and one independently hash-verified evidence copy. Automated tests cover valid intake, supporting evidence, malformed files, duplicate hashes, cancellation cleanup, migrations, API jobs, and renderer states.
