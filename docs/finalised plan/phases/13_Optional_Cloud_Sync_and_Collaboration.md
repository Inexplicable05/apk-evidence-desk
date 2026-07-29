# Phase 13 - Optional Cloud Sync And Collaboration

## Goal

Synchronize approved case metadata and reports without moving malware execution into the cloud.

## Approach

Keep local storage authoritative. Add explicit, policy-controlled sync with an outbox, conflict handling, encryption, role checks, and clear offline states. APK upload is disabled by default.

## Tools

- Supabase Auth, Postgres, Storage, and Row Level Security
- Vercel for an optional read-only/administrative web dashboard
- Local encrypted sync outbox
- FastAPI sync service

## Feature Checklist

- [ ] Enable sync only after administrator configuration
- [ ] Sync approved case metadata, findings, indicators, and report versions
- [ ] Exclude original APKs and raw sensitive artifacts by default
- [ ] Support user roles, agency boundaries, and case access
- [ ] Show local, pending, synced, failed, and conflict states
- [ ] Retry safely after offline operation
- [ ] Record who shared, viewed, changed, or revoked access
- [ ] Support retention and remote deletion policies without deleting local evidence silently

## Connections

- Reads approved local records from all completed feature phases.
- Sends sync state to Phase 02 and approved reports from Phase 08.
- Applies redaction rules from Phases 07, 12, and 14.
- Never controls Phase 09-11 sandbox execution from Vercel or Supabase.

## Validation And Edge Cases

- Test offline use, expired sessions, revoked access, retries, duplicate events, and conflicting edits.
- Verify Row Level Security across users, cases, and agencies.
- Prevent public storage access and accidental APK/raw-evidence upload.
- Confirm remote deletion cannot corrupt local chain of custody.

## Implementation Plan

1. Define sync policy, ownership, redaction, outbox, and conflict contracts.
2. Build disabled, offline, pending, failed, conflict, and synced states.
3. Implement authentication, RLS, encrypted outbox, and idempotent sync.
4. Add approved report sharing and audit events.
5. Run tenant-isolation, data-leakage, retry, and revocation tests.

## Completion Gate

Authorized users can collaborate on approved records while analysis stays local and one agency cannot access another agency's data.
