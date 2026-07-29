# APK Analysis Data Collection Plan

## Purpose

This document explains what data should be collected during Android APK analysis and how it should be grouped for non-technical users such as police officers, investigators, and case officers.

The goal is not to overwhelm users with raw technical details. The system should translate technical evidence into clear findings such as:

- What the app can access
- What the app actually does when opened
- Whether it contacts suspicious servers
- Whether it hides behavior
- Whether it collects personal or device information
- Whether the risk is low, medium, high, or critical

## Static Analysis

Static analysis means examining the APK without running it. It is like inspecting a package, labels, documents, and wiring before switching the device on.

### 1. App Identity Data

Collected data:

- App name
- Package name
- App icon
- Version name and version code
- Developer or signing certificate details
- APK file name
- File size
- Hash values: MD5, SHA-1, SHA-256
- Build information, if available
- Minimum and target Android versions
- Compilation timestamp indicators, if available
- Supported CPU architectures
- Whether the APK appears modified, repacked, or corrupted

Why it matters:

- Confirms exactly which APK was examined
- Helps compare the app with known malware samples
- Supports evidence tracking and chain of custody
- The SHA-256 hash should be treated as the primary identifier for the uploaded sample

Officer-friendly category:

`App Identification`

### 2. Signing Certificate Data

Collected data:

- Certificate SHA-256 fingerprint
- Certificate serial number
- Certificate subject and issuer
- Valid-from and expiry dates
- Signature algorithm
- Whether the APK uses a debug certificate
- APK signing scheme used, such as v1, v2, v3, or v4
- Signing certificate history or key rotation information, where available

Why it matters:

- Android apps must be signed
- The same certificate across different APKs may show a relationship between samples
- Certificate evidence is a strong correlation point, but it does not prove the same real person operated every related app

Officer-friendly category:

`Developer Signature`

### 3. Permissions Requested

Collected data:

- SMS permissions
- Call log permissions
- Contact permissions
- Location permissions
- Camera and microphone permissions
- Storage access
- Notification access
- Accessibility service use
- Device administrator access
- Overlay permission
- Package installation permission
- Internet access
- Foreground service permissions
- VPN service use
- Boot completed receiver permission
- Battery optimization exemption
- Background execution permissions

Why it matters:

- Shows what the app is asking the phone to allow
- High-risk permissions may indicate spying, fraud, stalking, or data theft capability
- A requested permission does not prove it was actually used

Officer-friendly category:

`Phone Access Requested`

Example plain-language output:

> This app requests access to SMS messages, contacts, and location. These permissions may allow the app to monitor personal communication and movement.

The report should distinguish:

- Permissions requested by the APK
- Permissions granted during testing
- Permissions actually used during testing

### 4. Manifest and App Configuration

Collected data:

- Activities
- Services
- Broadcast receivers
- Content providers
- Exported components
- Intent filters
- Deep links
- Accessibility services
- Device-admin receivers
- VPN services
- Firebase messaging services
- Background workers and scheduled jobs
- Minimum and target Android version
- Debuggable flag
- Backup allowed flag
- Network security configuration

Why it matters:

- Shows how the app is structured
- Identifies components that other apps or attackers may call
- Finds insecure settings such as debug mode or unprotected exported components

Officer-friendly category:

`App Behavior Setup`

Suspicious examples:

- Exported component accessible without protection
- Hidden launcher activity
- Services that restart after boot
- Accessibility service that observes screen content
- Overlay window used to imitate a bank or payment app
- Notification listener that may capture OTP messages

### 5. Code and Logic Indicators

Collected data:

- Decompiled Java/Kotlin code
- Smali code
- Native libraries such as `.so` files
- Suspicious API calls
- Reflection usage
- Dynamic code loading
- Root detection
- Emulator detection
- Anti-debugging checks
- Obfuscation level
- Encryption or decryption routines
- Packed or encrypted payload indicators
- Shell command execution
- JNI calls
- Downloaded code loading

Why it matters:

- Shows what the app may be programmed to do
- Helps identify hidden, suspicious, or evasive behavior

Officer-friendly category:

`Hidden or Suspicious Code`

### 6. Network Indicators

Collected data:

- Hardcoded URLs
- IP addresses
- Ports
- Domains
- API endpoints
- API routes
- Firebase or cloud service endpoints
- AWS buckets or cloud storage URLs
- WebSocket endpoints
- Command-and-control indicators
- Certificate pinning indicators
- Insecure HTTP usage

Why it matters:

- Shows where the app may send or receive data
- Helps identify suspicious servers or command infrastructure

Officer-friendly category:

`Internet Connections Found in Code`

Important note:

A URL or IP address found in code is only a candidate indicator. It may be unused, encrypted, a decoy, a test server, or part of a legitimate third-party library. Dynamic analysis is needed to confirm whether the app actually contacts it.

### 7. Secrets and Sensitive Strings

Collected data:

- API keys
- Tokens
- Password-like strings
- Private keys
- Cloud service credentials
- Database URLs
- Email addresses
- Phone numbers
- Telegram usernames, bot tokens, group IDs, or chat IDs
- Discord webhooks
- Cryptocurrency wallet addresses
- Payment IDs
- JWT secrets
- Encryption keys
- User-agent strings
- Campaign IDs
- Affiliate IDs
- Internal developer paths
- Log messages and comments
- Country codes and language strings
- Suspicious keywords

Why it matters:

- May reveal backend systems, fraud infrastructure, or exposed credentials
- Helps investigators identify services connected to the app

Officer-friendly category:

`Sensitive Information Found`

### 8. Malware and Abuse Indicators

Collected data:

- SMS sending logic
- Contact stealing logic
- Call recording indicators
- Clipboard monitoring
- Screen capture indicators
- Keylogging indicators
- Accessibility abuse
- Overlay attack behavior
- Phishing page assets
- Banking app targeting
- Remote command execution logic
- Persistence mechanisms
- Credential theft indicators
- OTP interception indicators
- Data exfiltration indicators
- Payload download behavior
- Remote access behavior
- Ransomware behavior
- Ad fraud behavior
- Banking trojan behavior

Why it matters:

- Helps classify whether the app may be spyware, banker malware, stalkerware, phishing, fraudware, or remote-access malware

Officer-friendly category:

`Possible Criminal or Harmful Behavior`

### 9. Files and Embedded Resources

Collected data:

- Images
- HTML pages
- JavaScript files
- Configuration files
- Databases
- Certificates
- Embedded APKs
- DEX files
- Executables or scripts
- Shell scripts
- Configuration JSON files
- Encrypted archives
- Downloaded-payload URLs
- Banking logos
- Fake login screens
- Language files

Why it matters:

- May reveal phishing screens, fake login pages, hidden payloads, or campaign branding

Officer-friendly category:

`Files Hidden Inside the App`

### 10. Third-Party SDKs and Libraries

Collected data:

- Advertising SDKs
- Analytics SDKs
- Payment libraries
- Remote-access libraries
- Crash-reporting services
- Firebase libraries
- Telegram libraries
- WebRTC libraries
- Screen-sharing packages
- Dynamic code-loading frameworks

Why it matters:

- Helps avoid wrongly labelling every third-party domain as attacker infrastructure
- Helps separate normal SDK traffic from suspicious custom app behavior

Officer-friendly category:

`Third-Party Services Used`

### 11. Risk Scoring

Collected data:

- Severity of each finding
- Confidence level
- Evidence location inside APK
- Explanation in plain language
- Recommended next step

Why it matters:

- Helps non-technical users prioritize cases
- Avoids forcing officers to interpret raw code

Officer-friendly category:

`Risk Summary`

Recommended labels:

- `Low`: Unusual but not clearly harmful
- `Medium`: Needs review
- `High`: Strong suspicious behavior
- `Critical`: Likely malicious or harmful

## Dynamic Analysis

Dynamic analysis means running the app in a controlled test phone or emulator and observing what it actually does. It is like switching the device on in a secure lab and watching its behavior.

Dynamic analysis should be performed only in an isolated environment, not on an officer's personal phone or an evidence phone.

### 1. Runtime App Behavior

Collected data:

- App launch behavior
- Screens displayed
- Login or registration flow
- Crashes
- Background services started
- Permissions requested during use
- Pop-ups or overlays
- Attempts to hide the app icon
- Attempts to prevent uninstall

Why it matters:

- Shows what the app does in real time
- Helps distinguish between requested capability and actual behavior

Officer-friendly category:

`What the App Does When Opened`

### 2. Network Traffic

Collected data:

- Domains contacted
- IP addresses contacted
- HTTP and HTTPS requests
- Request headers
- API paths
- Protocols
- Ports
- Data sent from the device
- Data received by the app
- DNS requests
- TLS certificate details
- Server Name Indication, or SNI
- Redirect chains
- WebSocket traffic
- Upload and download sizes
- Connection timing and frequency
- Downloaded files
- Domain Generation Algorithm-like behavior
- Use of encryption
- Failed connection attempts

Why it matters:

- Shows where the app communicates
- May reveal data theft, command servers, phishing infrastructure, or fraud networks

Officer-friendly category:

`Live Internet Activity`

Important note:

Some apps use certificate pinning or encryption to hide traffic. In those cases, tools such as Frida or objection may be required for deeper testing.

### 3. Personal Data Accessed or Exfiltrated

Collected data:

- Contacts accessed
- SMS accessed or sent
- Call logs accessed
- Location accessed
- Camera used
- Microphone used
- Files read from storage
- Clipboard access
- Device identifiers collected
- Account information accessed
- Installed app list
- Files and photographs
- Screen contents

Why it matters:

- Shows whether the app collects sensitive information from the device
- Helps explain victim impact in plain language

Officer-friendly category:

`Personal Data Used or Sent`

### 4. File System Changes

Collected data:

- Files created
- Files modified
- Files deleted
- App databases
- Shared preferences
- Cached files
- Downloaded payloads
- Logs generated by the app

Why it matters:

- Shows whether the app stores stolen data, downloads extra code, or leaves forensic artifacts

Officer-friendly category:

`Files Created on the Phone`

### 5. Process and System Behavior

Collected data:

- Running processes
- Background services
- Scheduled jobs
- Alarms
- Wake locks
- Auto-start behavior
- Battery optimization bypass attempts
- Root commands attempted
- Shell commands executed
- Dynamically loaded DEX files
- Native libraries loaded
- Reflection observed at runtime
- Runtime code downloaded after installation
- Attempts to execute binaries
- Privilege or root-related activity

Why it matters:

- Shows persistence and stealth behavior
- Helps identify apps that continue running after the user closes them

Officer-friendly category:

`Background Activity`

### 6. Runtime Security Events

Collected data:

- Anti-emulator behavior
- Anti-debugging behavior
- Root detection
- Frida detection
- Debugger detection
- Certificate pinning
- Dynamic code loading
- Runtime decryption

Why it matters:

- Malware often behaves differently when it detects a lab environment
- These findings help explain why manual or advanced testing may be required

Officer-friendly category:

`Attempts to Avoid Detection`

### 7. User Interaction Evidence

Collected data:

- Screenshots of app behavior
- Screen recordings
- Permission prompts
- Fake login screens
- Payment screens
- Chat screens
- Banking overlays
- Invisible or transparent buttons
- Full-screen permission traps
- Fake update screens
- Screen-locking or ransom messages
- Notification interception behavior
- Error messages
- Social engineering messages

Why it matters:

- Provides visual evidence that non-technical stakeholders can understand
- Useful for reports, case briefings, and court explanation

Officer-friendly category:

`Screens and Visual Evidence`

### 8. Dynamic Risk Scoring

Collected data:

- Confirmed behavior
- Severity level
- Confidence level
- Timestamp of behavior
- Evidence artifact, such as screenshot, network log, or file path
- Recommended next action

Why it matters:

- Separates suspected behavior from confirmed behavior
- Helps officers make decisions quickly

Officer-friendly category:

`Confirmed Risk Summary`

## Recommended Report Structure for Police Users

The final report should avoid technical overload. Recommended sections:

1. Case Information
2. APK Identity
3. Executive Summary
4. Risk Level
5. Key Findings in Plain Language
6. Data the App Can Access
7. Data the App Actually Accessed
8. Internet Connections
9. Suspicious or Harmful Behavior
10. Evidence Screenshots
11. Technical Appendix
12. Hashes and Chain-of-Custody Details

## Operator Attribution and Investigation Leads

An APK usually cannot directly reveal the real name of the person controlling it. It can provide technical leads. Identifying a suspect usually requires correlation with hosting records, domain registrations, app-store records, telecom records, payment records, email accounts, and lawful requests to service providers.

The system should never say:

> This person is the culprit.

It should say:

> This account, server, certificate, or payment identifier is technically associated with the analysed APK and should be investigated further.

### Tier 1: Direct Infrastructure Indicators

Collected data:

- C2 domains
- C2 IP addresses
- API endpoints
- Payload download servers
- Exfiltration servers
- TLS certificate fingerprints
- DNS history
- Hosting provider and ASN
- Domain registrar
- Domain creation and update dates
- Nameservers
- Related subdomains
- Passive DNS associations
- Other files hosted on the same infrastructure

Why it matters:

- Infrastructure can link multiple campaigns together
- It can identify hosting providers or services that may hold subscriber records

Important caution:

An IP address alone does not identify the operator. It may belong to a cloud provider, VPN, proxy, compromised server, Tor exit, or account opened with false information.

Officer-friendly category:

`Servers and Infrastructure Leads`

### Tier 2: Developer Identity Indicators

Collected data:

- Signing certificate fingerprint
- Certificate subject details
- Package-name patterns
- Developer email addresses
- Internal usernames
- Local file paths
- Git repository references
- Build-server names
- Debug information
- Source-code comments
- Crash-reporting project IDs
- Firebase project IDs
- Google Cloud project IDs
- Reused API keys
- Store developer account names
- Privacy-policy domains
- Support email addresses
- Other apps signed by the same certificate

Why it matters:

- These clues may connect the APK to a developer environment or related apps
- They are leads, not proof

Officer-friendly category:

`Developer Clues`

### Tier 3: Communication Accounts

Collected data:

- Telegram bot tokens and chat IDs
- Telegram usernames
- Discord webhooks
- Email addresses
- Jabber or XMPP accounts
- Matrix rooms
- Social-media handles
- Customer-support accounts
- Panel login endpoints

Why it matters:

- Malware often sends stolen data to messaging bots, webhooks, panels, or support accounts
- These accounts may require lawful requests to identify the user

Officer-friendly category:

`Communication Accounts`

### Tier 4: Financial Indicators

Collected data:

- UPI IDs
- Bank-account details
- Payment gateway merchant IDs
- Cryptocurrency wallet addresses
- Gift-card instructions
- Affiliate IDs
- Advertising account IDs
- Subscription merchant references

Why it matters:

- Financial records can be among the strongest routes to real identity
- Banks, exchanges, and payment providers usually require legal process before sharing subscriber details

Officer-friendly category:

`Financial Leads`

### Tier 5: Victim and Campaign Indicators

Collected data:

- Targeted banks or brands
- Target language
- Target countries
- Phone-number prefixes
- Campaign name
- Distribution URL
- SMS lure
- WhatsApp or Telegram message
- QR code
- Fake store page
- Date first seen
- Victim telemetry
- App installation source

Why it matters:

- The distribution path may reveal more attribution evidence than the APK itself

Officer-friendly category:

`Victim and Campaign Clues`

## Evidence Needed Beyond the APK

For a real cybercrime investigation, the surrounding evidence should be preserved along with the APK.

Collected data:

- Original APK, unchanged
- SHA-256 hash
- Source URL
- Exact date and time of collection
- Time zone
- Device from which it was collected
- Original SMS, email, or chat message
- Sender phone number or account
- Screenshots
- Browser history
- HTTP headers
- Redirect chain
- DNS results
- Packet capture
- Installation logs
- Victim statement
- Transaction details
- Bank or UPI references
- Chain-of-custody record
- Analyst actions and tool versions

Why it matters:

- Without provenance, the report may show what the app does but not how it reached the victim or how it connects to a suspect

Officer-friendly category:

`Case Evidence Outside the App`

## Evidence Graph Model

The platform should store relationships, not only a PDF report.

Example relationship model:

```text
APK sample
  -> SHA-256
  -> Package name
  -> Signing certificate
       -> Other APKs using same certificate
  -> C2 domain
       -> IP address
       -> ASN or hosting provider
       -> TLS certificate
       -> Related domains
  -> Firebase project
       -> Other apps using same project
  -> Telegram bot
       -> Campaign or operator account
  -> Payment identifier
       -> Financial investigation
  -> Distribution URL
       -> Sender account
       -> Victim campaign
```

Why it matters:

- Graph-based correlation helps investigators see links between samples, servers, accounts, and campaigns
- This is more useful than a long report containing unrelated warnings

Officer-friendly category:

`Connected Evidence Map`

## Indicators of Compromise Export

The platform should allow export for cyber teams and partner agencies.

Recommended export formats:

- JSON
- CSV
- PDF
- STIX 2.1 bundle
- YARA rules, where appropriate

Recommended indicator types:

- Network indicators
- File hashes
- Certificate fingerprints
- Package names
- Domains
- IP addresses
- URLs
- API paths
- Email addresses
- Telegram or Discord indicators
- Payment identifiers, when legally appropriate

Officer-friendly category:

`Exportable Evidence`

## Open-Source Frameworks and Tools

### 1. MobSF

MobSF is the best starting point for this project because it already provides automated static and dynamic mobile app analysis through a web interface. It supports Android APK analysis, dynamic testing, runtime data analysis, network traffic review, APIs, and report generation.

Best fit:

- Main analysis platform
- Officer-friendly dashboard
- Automated static reports
- Dynamic analysis lab
- PDF or HTML report export

Why it is useful for police users:

- Upload-based workflow
- Web interface
- Severity-based findings
- Less command-line work
- Can be wrapped with a simpler case-management interface

Source: https://mobsf.github.io/Mobile-Security-Framework-MobSF/

### 2. jadx

jadx is a Dex-to-Java decompiler for APK, DEX, AAR, AAB, and related Android files. It can decode Android resources and show decompiled Java code.

Best fit:

- Decompiled code review
- Manifest and resource inspection
- Manual expert analysis

Officer-facing role:

- Should run in the background
- Officers should not need to use it directly

Source: https://github.com/skylot/jadx

### 3. Apktool

Apktool is used to reverse engineer Android APK files, decode resources, decode the manifest, disassemble code, and rebuild APKs when needed.

Best fit:

- Resource extraction
- Manifest review
- Smali-level inspection

Officer-facing role:

- Background processing tool

Source: https://apktool.org/

### 4. Androguard

Androguard is a Python framework for analyzing Android applications. It can parse APK and DEX files and provide programmatic access to classes, methods, strings, and cross-references.

Best fit:

- Custom automation
- Building your own risk scoring engine
- Extracting indicators at scale

Officer-facing role:

- Hidden backend engine

Source: https://androguard.github.io/androguard/

### 5. Frida

Frida is a dynamic instrumentation toolkit for Android and other platforms. It lets analysts inspect and modify app behavior while the app is running.

Best fit:

- Bypassing certificate pinning
- Observing sensitive function calls
- Runtime behavior analysis
- Advanced malware analysis

Officer-facing role:

- Advanced lab tool used by technical analysts, not directly by officers

Source: https://frida.re/

### 6. objection

objection is a runtime mobile exploration toolkit built around Frida. It can help inspect apps at runtime and includes commands for Android and iOS testing.

Best fit:

- Runtime exploration
- Testing security controls
- Frida-assisted mobile app analysis

Officer-facing role:

- Advanced analyst tool

Source: https://github.com/sensepost/objection

### 7. mitmproxy

mitmproxy is an open-source HTTPS-capable proxy that can inspect, intercept, and replay network traffic.

Best fit:

- Capturing app network traffic
- Reviewing HTTP and HTTPS requests
- Exporting network evidence

Officer-facing role:

- Background network capture tool with summarized results

Source: https://mitmproxy.org/

### 8. YARA

YARA is a pattern-matching tool commonly used to identify malware families and suspicious files based on rules.

Best fit:

- Malware signature matching
- Detecting known malicious patterns
- Case-to-case comparison

Officer-facing role:

- Backend detection engine that produces simple labels such as "matches known spyware pattern"

Source: https://github.com/VirusTotal/yara

### 9. apksigner

apksigner is part of Android's official build tools and can verify whether APK signatures are valid across supported Android versions.

Best fit:

- APK signature verification
- Signing scheme checks
- Certificate validation

Officer-facing role:

- Background verification tool

Source: https://developer.android.com/tools/apksigner

### 10. Ghidra

Ghidra is an open-source reverse engineering framework useful for deeper native-code analysis, especially when suspicious behavior is hidden in `.so` libraries.

Best fit:

- Native library reverse engineering
- Malware expert review
- Advanced binary analysis

Officer-facing role:

- Specialist analyst tool, not direct officer workflow

Source: https://ghidra-sre.org/

### 11. PostgreSQL

PostgreSQL can store cases, APK metadata, findings, users, audit logs, and report data.

Best fit:

- Case database
- Findings database
- User and role management data

Officer-facing role:

- Backend storage

Source: https://www.postgresql.org/

### 12. Object Storage

Object storage should be used for APK files, extracted artifacts, screenshots, packet captures, generated reports, and logs.

Best fit:

- Evidence artifact storage
- Large file storage
- Report storage

Officer-facing role:

- Evidence file backend

Examples:

- MinIO
- S3-compatible storage

### 13. Graph Database

A graph database can be added later when correlation across many APK samples becomes important.

Best fit:

- Linking APKs, certificates, domains, IPs, accounts, and payment identifiers
- Finding repeated infrastructure
- Building investigation maps

Officer-facing role:

- Powers the connected evidence map

## Recommended Architecture

For police officers with limited technical knowledge, do not expose raw tools directly. Build a simple system on top of them.

Recommended setup:

1. Officer uploads APK and enters case number
2. Upload quarantine stores the APK safely
3. System validates file type and file size
4. System calculates SHA-256 and other hashes
5. Static-analysis worker runs manifest, certificate, JADX, Apktool, string, secret, native-library, and rule checks
6. Dynamic-analysis queue sends selected samples to an isolated Android sandbox
7. Sandbox collects network traffic, runtime behavior, file changes, screenshots, and UI evidence
8. IOC enrichment collects DNS, WHOIS or RDAP, ASN, hosting, TLS, and internal sample-correlation data
9. Evidence graph links APKs, infrastructure, certificates, accounts, and payment indicators
10. Risk engine converts technical findings into plain-language categories
11. Officer receives a simple report with severity, evidence, and recommended next steps
12. Technical appendix remains available for cyber experts

MVP architecture:

```text
User uploads APK
  -> Upload quarantine and SHA-256 calculation
  -> File-type and size validation
  -> Static-analysis worker
       -> Manifest parser
       -> Certificate analyser
       -> JADX / Apktool processing
       -> String and secret extraction
       -> Native-library analysis
       -> Rule-based behaviour detection
  -> Dynamic-analysis queue
  -> Isolated Android sandbox
       -> Network capture
       -> Runtime instrumentation
       -> Filesystem monitoring
       -> Screenshot and UI capture
  -> IOC enrichment
       -> DNS / WHOIS / RDAP
       -> ASN / hosting
       -> TLS data
       -> Internal sample correlation
  -> Evidence graph and risk engine
  -> Investigator report
```

## Recommended User Interface for Officers

Dashboard cards:

- `Case Details`
- `Overall Risk`
- `What the App Can Access`
- `What the App Actually Did`
- `Internet Connections`
- `Sensitive Data Exposure`
- `Screenshots`
- `Evidence Files`
- `Technical Appendix`

Use simple labels:

- Safe
- Suspicious
- Dangerous
- Confirmed harmful
- Needs expert review

Avoid showing officers:

- Raw smali code
- Long stack traces
- Decompiled source by default
- Frida scripts
- Proxy internals
- Complex permission names without explanation

## Important Legal and Evidence Safeguards

Because the target users are police officers, the system should include safeguards:

- Record who uploaded the APK
- Record upload time
- Record original file hash
- Preserve the original APK unchanged
- Store analysis environment details
- Keep screenshots and logs with timestamps
- Separate suspected findings from confirmed findings
- Avoid testing on personal devices
- Avoid collecting unrelated personal data unless legally authorized
- Keep an audit log of every analysis action
- Preserve the original source URL and collection context where available
- Record analyst actions and tool versions

## Platform Security Requirements

Because users will upload potentially malicious files, the website itself must be designed as a malware-handling system.

Required safeguards:

- Never process APKs directly inside the web-server container
- Use disposable analysis workers
- Separate static and dynamic workers
- Block sandbox access to internal networks
- Route malware traffic through a controlled gateway
- Apply strict outbound-network policies
- Never expose sandbox-management interfaces publicly
- Store samples encrypted
- Use role-based access control
- Record every download and analyst action
- Add retention and evidence-deletion policies
- Do not automatically contact extracted C2 servers from production systems
- Prevent uploaded APKs from being publicly downloadable
- Rate-limit submissions
- Require authorization and case justification for sensitive enrichment
- Keep malicious URLs non-clickable in reports

Officer-friendly category:

`Platform Safety`

## Product Decision Rule

The product should produce three separate conclusions:

1. What is inside the APK
2. What the APK actually did
3. What evidence may help identify its operator

Do not combine these into one AI-generated "culprit score". Attribution must be evidence-based, explainable, and reviewed by a human investigator.

## Best Practical Recommendation

Use MobSF as the core open-source framework, then build a simplified police-facing layer on top of it.

MobSF can handle much of the static and dynamic analysis. Tools such as jadx, Apktool, apksigner, Androguard, Frida, objection, mitmproxy, YARA, and Ghidra can support deeper analysis behind the scenes.

For non-technical police users, the most important product feature is not more raw data. It is clear translation:

> Technical evidence -> plain-language risk -> supporting proof -> recommended next step.

A sensible first milestone is an APK upload platform that produces hashes, manifest information, permissions, signing-certificate details, decompiled indicators, suspicious behavior findings, domains, IPs, and a structured evidence report. Dynamic sandboxing and operator-attribution graphs can then be added as the second phase.
