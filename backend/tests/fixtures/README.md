# Test Fixtures

`TestActivity_signed_both.apk` comes from the official Androguard test suite:

- Source: `androguard/androguard`
- Path: `tests/data/APK/TestActivity_signed_both.apk`
- License: Apache License 2.0
- Purpose: benign parser and signing-certificate regression fixture

The fixture is never executed. Tests only read its ZIP, manifest, and signing
metadata.
