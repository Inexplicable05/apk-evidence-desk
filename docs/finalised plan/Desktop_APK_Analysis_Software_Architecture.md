# Desktop APK Analysis Software Architecture

## Purpose

This document describes the recommended architecture and technology stack for building a low-cost PC software product for APK analysis.

The target users are police officers, investigators, and cyber security personnel who may not have deep technical knowledge. The software should let them select or upload a suspicious APK, run automated static analysis, optionally run dynamic analysis in a controlled Android sandbox, and generate an officer-friendly evidence report.

## Main Recommendation

Build a local-first desktop application.

The officer's or lab PC should perform the analysis locally. Supabase and Vercel can still be used later for optional case sync, dashboards, and collaboration, but they should not execute APKs or run malware-analysis tools.

Recommended model:

```text
Desktop app = analysis engine and officer interface
Android emulator/test device = dynamic sandbox
Local SQLite database = case and finding storage
Local evidence folder = APKs, logs, screenshots, reports
Supabase = optional case/report sync
Vercel = optional web dashboard
```

## Why Desktop Software Is Better for This Project

A desktop application is the best low-budget option because it avoids the need for an expensive cloud analysis server at the beginning.

Benefits:

- Uses the officer's/lab PC instead of a paid cloud VM
- Can run Java, Python, Android SDK tools, Docker, and reverse-engineering tools
- Can control an Android emulator or dedicated test device
- Can generate reports locally
- Can work offline in a police lab
- Keeps suspicious APKs away from Vercel and Supabase execution environments
- Can later sync results to the cloud when required

## High-Level Architecture

```text
Desktop App UI
  -> Local API / Controller
      -> Case Database
      -> Evidence Storage
      -> Static Analysis Worker
      -> Dynamic Sandbox Worker
      -> IOC Extractor
      -> Risk Scoring Engine
      -> Report Generator
      -> Optional Supabase Sync
```

The APK should never be executed directly on the PC operating system. Static tools can inspect the APK file. Dynamic execution must happen only inside an Android emulator, disposable test device, or controlled sandbox.

## Recommended Tech Stack

### Desktop Shell

Recommended:

- Electron + React + TypeScript

Why:

- Fast to build
- Easy to reuse website UI code
- Large ecosystem
- Good Windows support
- Easy local API integration

Alternative:

- Tauri + React + TypeScript

Why:

- Lighter than Electron
- Smaller installer
- Better memory usage

Tradeoff:

- Slightly more complex packaging and native integration

### Local Backend

Recommended:

- Python FastAPI

Why:

- Most APK-analysis automation tools are Python-friendly
- Easy to run background workers
- Easy to call command-line tools
- Easy JSON APIs between desktop UI and local engine

Alternative:

- Node.js backend inside Electron

Why:

- Fewer runtimes
- Easier if the team only knows JavaScript

Tradeoff:

- Python tooling is stronger for malware-analysis automation

### Local Database

Recommended:

- SQLite

Use it for:

- Cases
- Samples
- Findings
- Indicators
- Permissions
- Certificates
- Dynamic events
- Reports
- Audit logs

Why:

- No server setup
- Works offline
- Easy backup
- Good enough for one PC or small lab usage

### Evidence Storage

Use a local evidence folder for large files.

Example structure:

```text
cases/
  CASE-001/
    original/
      sample.apk
      hashes.json
    static/
      mobsf.json
      jadx/
      apktool/
      androguard.json
      extracted_iocs.json
    dynamic/
      logcat.txt
      network.flows
      screenshots/
      screen_recording.mp4
      filesystem_changes.json
      frida_api_monitor.json
    reports/
      officer_report.pdf
      technical_report.html
      indicators.csv
      indicators.json
    audit/
      actions.log
```

Optional:

- Encrypt the evidence folder
- Add case-level access control
- Add export package creation for evidence transfer

### Optional Cloud Sync

Use Supabase only for:

- Case metadata sync
- Report sync
- User accounts
- Role-based access
- Shared dashboard data
- Non-executable evidence storage, if policy allows

Use Vercel only for:

- Web dashboard
- Case status view
- Report viewer
- Admin portal

Do not use Vercel or Supabase for:

- Running MobSF
- Running jadx/Apktool/Androguard
- Running emulators
- Executing APKs
- Malware network traffic
- Dynamic sandboxing

## Static Analysis Engine

Static analysis inspects the APK without running it.

Recommended tools:

- MobSF Static Analyzer
- jadx
- Apktool
- Androguard
- apksigner
- APKiD
- Quark Engine
- APKHunt
- YARA
- Exodus-style tracker detection
- Custom IOC extractor

### Static Analysis Flow

```text
Officer selects APK
  -> Create case record
  -> Copy original APK to evidence folder
  -> Calculate MD5, SHA-1, SHA-256
  -> Validate file type and size
  -> Run MobSF static analysis
  -> Run jadx decompilation
  -> Run Apktool decode
  -> Run Androguard parsing
  -> Run apksigner certificate/signature verification
  -> Run APKiD packer/obfuscator detection
  -> Run Quark/APKHunt rule checks
  -> Run tracker/SDK detection
  -> Extract IOCs with regex/YARA/custom rules
  -> Normalize all outputs into one JSON model
  -> Generate officer-friendly report
```

### Static Data Collected

The static engine should collect:

- APK hashes: MD5, SHA-1, SHA-256
- App name, package name, icon, version
- Minimum and target Android versions
- File size and APK structure
- Signing certificate fingerprints
- Certificate subject, issuer, serial number, validity dates
- APK signing scheme and signature validity
- Requested permissions
- Activities, services, receivers, providers
- Exported components
- Intent filters and deep links
- Accessibility service declarations
- Device-admin receiver declarations
- VPN service declarations
- Decompiled Java/Kotlin-like code
- Smali code
- Native libraries
- Embedded DEX/APK/files/scripts/configs
- Hardcoded URLs, domains, IPs, ports, API routes
- Firebase, cloud, Telegram, Discord, payment, and tracker indicators
- API keys, tokens, secrets, emails, phone numbers, wallets
- Obfuscation, packing, and shielding indicators
- Third-party SDKs and libraries
- Suspected malware behavior
- Attribution leads

### Static Output Labels

Static results should use careful wording:

- `Found in APK`
- `Requested by APK`
- `Possible suspicious behavior`
- `Potential infrastructure lead`
- `Needs dynamic confirmation`
- `Needs expert review`

Static analysis should not claim:

- The app definitely exfiltrated data
- A hardcoded domain is definitely the active C2
- A person or account is definitely the culprit

## Dynamic Analysis Engine

Dynamic analysis runs the APK in an isolated Android environment and records what happens.

Recommended tools/components:

- Android Emulator or dedicated test device
- ADB
- MobSF Dynamic Analyzer
- mitmproxy or MobSF proxy
- Frida
- logcat
- Screen recording
- Screenshot capture
- Filesystem snapshotting
- Optional UI automation

### Dynamic Analysis Modes

Provide two modes.

### Auto Run

The software automatically launches the APK and performs common interactions.

Good for:

- Fast triage
- Basic behavior discovery
- Repeated analysis

Collected data:

- Startup behavior
- Initial permissions
- First network traffic
- Crashes
- Background services
- Basic screenshots

### Guided Run

The officer or analyst controls the app inside the sandbox.

Good for:

- Suspicious/high-priority cases
- Apps requiring taps, permissions, phone number entry, or multi-screen flows
- Capturing visual evidence

The officer should see the Android sandbox screen inside the desktop app, interact with it, and let the software record logs, network traffic, screenshots, and runtime events.

### Dynamic Analysis Flow

```text
Select case and APK
  -> Boot clean emulator snapshot
  -> Install APK
  -> Configure proxy and root CA
  -> Start logcat capture
  -> Start network capture
  -> Start screenshots/screen recording
  -> Start Frida/API monitor if available
  -> Launch APK
  -> Auto-run or guided-run interaction
  -> Record permissions requested/granted
  -> Capture runtime network traffic
  -> Capture filesystem changes
  -> Capture process/service behavior
  -> Stop app
  -> Collect dynamic artifacts
  -> Reset emulator snapshot
  -> Generate confirmed behavior report
```

### Dynamic Data Collected

The dynamic engine should collect:

- App launch behavior
- Screens shown
- Permission prompts
- Fake login screens
- Fake update screens
- Payment or UPI screens
- Overlay behavior
- Attempts to hide app icon
- Attempts to prevent uninstall
- Background services
- Logcat logs
- DNS requests
- Domains and IPs contacted
- Ports and protocols
- HTTP/HTTPS requests and responses where visible
- TLS certificate details
- SNI
- Redirect chains
- WebSocket traffic where visible
- Upload/download sizes
- Downloaded files
- Files created, modified, or deleted
- Shared preferences and databases
- Device data access attempts
- SMS/contact/location/camera/microphone access attempts, where observable
- Runtime API calls through Frida/API monitoring
- Dynamic DEX loading
- Native libraries loaded at runtime
- Root, emulator, debugger, or Frida detection behavior
- Screenshots and screen recordings

### Dynamic Output Labels

Dynamic results should use labels such as:

- `Observed during execution`
- `Confirmed in sandbox`
- `Captured in network traffic`
- `Captured in screenshot`
- `Captured in logcat`
- `Captured by runtime monitor`
- `Partially observed`
- `Could not be triggered`

## What Still Cannot Be Fully Automated

Even with desktop static and dynamic analysis, some things cannot be guaranteed.

Not reliably gathered automatically:

- Real identity of the app operator
- Subscriber details for domains, hosting accounts, Telegram accounts, Discord accounts, emails, UPI IDs, bank accounts, or phone numbers
- Server-side admin panel contents
- Encrypted C2 contents without keys
- Behavior activated only for specific victims
- Behavior requiring real banking credentials
- Behavior requiring real OTP/SIM conditions
- Region-specific behavior
- Time-delayed behavior
- Server-side activation by attacker
- Full native-code intent without expert reverse engineering
- Private passive-DNS or historical infrastructure records without external provider access

These should be labelled:

- `Requires legal process`
- `Requires provider records`
- `Requires expert review`
- `Not observed in sandbox`
- `Needs additional evidence`

## Local Data Model

Recommended SQLite tables:

```text
cases
samples
static_findings
dynamic_findings
indicators
permissions
certificates
network_events
files_created
screenshots
reports
audit_log
settings
sync_status
```

### Case Record

Store:

- Case number
- Officer name or user ID
- Agency/unit
- Upload/collection date and time
- Time zone
- Source of APK
- Case notes
- Legal authorization notes, where needed

### Sample Record

Store:

- APK filename
- SHA-256
- SHA-1
- MD5
- File size
- Storage path
- Package name
- App name
- Version
- Analysis status

### Finding Record

Store:

- Finding title
- Category
- Severity
- Confidence
- Source: static, dynamic, manual, enrichment
- Evidence path
- Plain-language explanation
- Technical details
- Recommended next step

### Indicator Record

Store:

- Indicator value
- Indicator type: domain, IP, URL, hash, certificate, email, phone, Telegram, Discord, UPI, wallet
- Observed how
- Confidence
- Source file/tool
- Related case/sample

## Officer-Facing UI

Main screens:

- Case Dashboard
- New Case / Select APK
- Static Analysis Report
- Dynamic Sandbox
- Evidence Map
- Indicators of Compromise
- Export Report
- Settings

### Officer-Friendly Finding Categories

Use:

- `App Identification`
- `Phone Access Requested`
- `Developer Signature`
- `Internet Connections Found in Code`
- `Live Internet Activity`
- `Personal Data Used or Sent`
- `Possible Criminal or Harmful Behavior`
- `Attempts to Avoid Detection`
- `Screens and Visual Evidence`
- `Servers and Infrastructure Leads`
- `Developer Clues`
- `Communication Accounts`
- `Financial Leads`
- `Requires Legal Process`

### Risk Labels

Use:

- `Low`
- `Medium`
- `High`
- `Critical`
- `Needs Expert Review`

### Evidence Labels

Use:

- `Found in APK`
- `Observed During Execution`
- `Likely Suspicious`
- `Confirmed Harmful`
- `Not Triggered`
- `Requires Legal Process`

Avoid showing by default:

- Raw smali code
- Long stack traces
- Decompiled source
- Frida scripts
- Proxy internals
- Full raw logs

Put technical details in a technical appendix for cyber experts.

## Report Generation

Generate:

- Officer PDF report
- Technical HTML report
- JSON export
- CSV indicators
- STIX 2.1 export later
- YARA rules where useful

### Recommended Report Sections

1. Case Information
2. Executive Summary
3. Overall Risk
4. APK Identity
5. Static Findings
6. Dynamic Findings
7. Data the App Can Access
8. Data the App Actually Used or Sent
9. Internet Connections
10. Attribution Leads
11. Screenshots and Visual Evidence
12. Indicators of Compromise
13. Recommended Next Steps
14. Technical Appendix
15. Chain-of-Custody Details

## Security Requirements

Because the software handles suspicious APKs, it must be designed carefully.

Required safeguards:

- Preserve the original APK unchanged
- Calculate hashes before analysis
- Store every action in an audit log
- Do not execute APKs directly on the PC
- Execute APKs only inside emulator/test-device sandbox
- Reset emulator after dynamic analysis
- Keep sandbox traffic away from internal networks
- Make malicious URLs non-clickable in reports
- Warn users not to enter real passwords, bank credentials, police credentials, or victim credentials
- Use dummy data for sandbox interaction
- Keep local evidence encrypted where possible
- Restrict cloud sync to authorized users
- Support retention/deletion policy
- Record tool versions used for each analysis

## Minimum Hardware

For static analysis only:

- 4 GB RAM minimum
- 8 GB RAM recommended
- 2 CPU cores minimum
- 10-20 GB free disk space

For dynamic analysis with Android emulator:

- 8 GB RAM minimum
- 16 GB RAM recommended
- 4 CPU cores recommended
- Hardware virtualization enabled
- 30-50 GB free disk space

For heavier malware analysis:

- 16-32 GB RAM
- SSD storage
- Dedicated lab PC preferred

## Build Phases

### Phase 1: Static Desktop MVP

Build:

- APK selection
- Case creation
- Local evidence folder
- Hash calculation
- Manifest parsing
- Permission extraction
- Certificate extraction
- jadx/Apktool output
- Basic IOC extraction
- SQLite storage
- Officer-friendly HTML/PDF report

Goal:

- A working offline desktop app that generates useful static reports.

### Phase 2: Stronger Static Engine

Add:

- MobSF static integration
- APKiD
- Quark Engine
- APKHunt
- YARA
- Tracker/SDK detection
- Risk scoring
- Attribution-lead categories
- JSON/CSV exports

Goal:

- Better automated static coverage and cleaner evidence categories.

### Phase 3: Dynamic Sandbox

Add:

- Android emulator control
- ADB integration
- Install APK into sandbox
- logcat capture
- Network capture with mitmproxy or MobSF proxy
- Screenshots and screen recording
- Guided sandbox interaction
- Filesystem change tracking
- Frida/API monitoring where available

Goal:

- Confirm what the app actually does during execution.

### Phase 4: Investigation and Collaboration

Add:

- Evidence graph
- IOC enrichment
- Same-certificate sample correlation
- Same-domain/IP correlation
- Supabase sync
- Vercel dashboard
- Role-based access
- Case collaboration
- STIX export
- Audit and retention controls

Goal:

- Turn the desktop analyzer into a complete investigation platform.

## Best MVP Scope

Start with the desktop static analyzer.

Do not start with full dynamic analysis first. Dynamic sandboxing is valuable, but it adds more complexity: emulator setup, proxying, Frida, snapshots, network isolation, and runtime recording.

The first useful version should answer:

- What is this APK?
- What permissions does it request?
- Who signed it?
- What domains, IPs, URLs, accounts, and payment clues are inside?
- What risky behavior is suggested by the code?
- What should the officer do next?

Then dynamic analysis can answer:

- What did the app actually do in the sandbox?
- What servers did it really contact?
- What screens did it show?
- What files did it create?
- What data did it try to access or send?

## Final Architecture Choice

Recommended final architecture:

```text
Electron + React + TypeScript desktop app
  -> Python FastAPI local backend
      -> SQLite case database
      -> Local encrypted evidence storage
      -> Static analysis workers
      -> Dynamic sandbox controller
      -> Report generator
      -> Optional Supabase sync
```

This gives the lowest running cost, the strongest local analysis capability, and the best path toward a police-friendly product.
