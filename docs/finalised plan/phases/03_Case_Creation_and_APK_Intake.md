# Phase 03 - Case Creation And APK Intake

## Goal

Create a case, accept an APK safely, and preserve the original evidence before analysis.

## Approach

Implement the intake interaction and validation states first. Then stream the selected file into a case evidence folder, calculate hashes, validate the APK container, and commit case/sample records atomically.

## Tools

- Electron file APIs
- FastAPI streaming upload
- Python hashing and ZIP inspection
- SQLite and local evidence storage
- Androguard or Apktool for basic APK validation

## Feature Checklist

- [ ] Capture required case and evidence-source metadata
- [ ] Select one APK without executing it
- [ ] Validate extension, MIME/container structure, size, and readability
- [ ] Calculate MD5, SHA-1, and primary SHA-256
- [ ] Preserve an unchanged original in the case evidence folder
- [ ] Attach supporting case evidence with its own hash, source, and collection time
- [ ] Detect an existing sample by SHA-256
- [ ] Record intake time, source path, operator, and time zone
- [ ] Recover or cleanly roll back interrupted intake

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

A valid APK produces one traceable sample record and one hash-verified, unchanged evidence copy.
