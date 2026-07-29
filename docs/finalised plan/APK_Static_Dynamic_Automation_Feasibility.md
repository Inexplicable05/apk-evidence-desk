# APK Static and Dynamic Analysis Automation Feasibility

## Short Answer

Yes. A website can automate most static analysis from a single APK upload.

Dynamic analysis can also be automated, but it is less complete than static analysis because the app must be installed, opened, interacted with, and observed inside an isolated Android environment. Some behavior only appears after login, after receiving an OTP, after a delay, after server-side activation, or when the app detects a real victim device.

Recommended approach:

- Use MobSF as the central analysis engine
- Add specialized tools around it for deeper static checks
- Use an isolated Android emulator or test device for dynamic analysis
- Translate all technical results into officer-friendly categories

## Open-Source Tools Reviewed

### MobSF

MobSF is the best core engine for this project. It supports automated static and dynamic analysis, has a web interface, REST APIs, JSON reports, PDF reports, dynamic instrumentation, runtime data analysis, and network traffic review.

Use it for:

- APK upload and scanning
- Static analysis report
- Dynamic analysis workflow
- JSON and PDF report generation
- Frida-based runtime monitoring
- Logcat collection
- TLS testing
- Proxy configuration

Sources:

- https://mobsf.github.io/Mobile-Security-Framework-MobSF/
- https://mobsf.live/api_docs

### Cyber-Buddy/APKHunt

APKHunt is a static code analysis tool based on OWASP MASVS. It can scan APKs, supports scanning multiple APK files, uses tools such as JADX and Dex2jar, and outputs findings in text format.

Use it for:

- OWASP MASVS-style static checks
- Vulnerability and risky-code detection
- Extra rule-based static analysis alongside MobSF

Source:

- https://github.com/Cyber-Buddy/APKHunt

### APKLab/APKLab

APKLab is a VS Code reverse-engineering workbench. It integrates Apktool, Jadx, signing tools, Frida hook generation, MITM patching, and malware-analysis features.

Use it for:

- Expert analyst workflow
- Manual reverse engineering
- Frida hook generation
- MITM patch preparation

It is not the best backend automation engine because it is designed around VS Code, but it is useful for cyber experts who need to inspect a case manually.

Source:

- https://github.com/APKLab/APKLab

### cyfinoid/apk-analysis-automation

This project is close to the upload-and-aggregate idea. It uses multiple tools such as APKiD, SSDeep, VirusTotal, MobSF, Quark, Androguard, and Exodus, and runs them through a REST-style system.

Use it for:

- Reference architecture
- Tool orchestration idea
- Parallel APK processing idea

It appears more like a prototype/reference project than a production-ready police platform.

Source:

- https://github.com/cyfinoid/apk-analysis-automation

### jadx

jadx decompiles Android DEX/APK files into Java-like source code, decodes AndroidManifest.xml, decodes resources, and can be used from command line or as a library.

Use it for:

- Decompiled Java/Kotlin-like source
- Manifest/resource decoding
- String extraction
- Manual review by experts

Limitation:

- Decompiled output is not always perfect. Some code may fail to decompile or may be misleading if the APK is obfuscated or packed.

Source:

- https://github.com/skylot/jadx

### Apktool

Apktool decodes APK resources, AndroidManifest.xml, file resources, and smali code.

Use it for:

- Manifest extraction
- Resources and assets
- Smali code
- Embedded files

Source:

- https://apktool.org/

### Androguard

Androguard is a Python framework for APK, DEX, manifest, resource, certificate, and bytecode analysis.

Use it for:

- Custom backend automation
- Manifest parsing
- Permission extraction
- Certificate extraction
- DEX analysis
- Cross-reference analysis
- Bulk analysis

Source:

- https://androguard.readthedocs.io/en/stable/index.html

### APKiD

APKiD identifies Android compilers, packers, protectors, obfuscators, and unusual APK traits.

Use it for:

- Packer detection
- Obfuscator detection
- App shielding/RASP detection
- Compiler fingerprinting

Source:

- https://github.com/rednaga/APKiD

### Quark Engine

Quark Engine is an Android malware analysis framework that uses rules and scoring to detect suspicious behavior.

Use it for:

- Malware behavior classification
- Static behavior scoring
- Rule-based detection

Source:

- https://quark-engine.readthedocs.io/en/latest/

### Exodus

Exodus detects privacy-related trackers, analytics SDKs, ads SDKs, and requested permissions in Android apps.

Use it for:

- Tracker detection
- Privacy analysis
- Analytics/ads SDK identification

Source:

- https://git.hubp.de/Exodus-Privacy/exodus

### apksigner

apksigner is part of Android SDK Build Tools. It verifies APK signatures and can print certificate information.

Use it for:

- Signature validation
- Signing scheme checks
- Certificate fingerprint extraction

Source:

- https://developer.android.com/tools/apksigner

### Frida

Frida is a dynamic instrumentation toolkit. It can trace function calls, hook Java/native methods, inspect runtime behavior, and bypass some runtime protections when legally authorized.

Use it for:

- Runtime API monitoring
- Certificate pinning bypass support
- Observing sensitive function calls
- Advanced dynamic analysis

Source:

- https://frida.re/docs/android/

### mitmproxy

mitmproxy is an SSL/TLS-capable intercepting proxy for HTTP, HTTPS, HTTP/2, and WebSockets.

Use it for:

- Capturing HTTP/HTTPS flows
- Saving network conversations
- Inspecting requests and responses
- Scripted network traffic processing

Source:

- https://docs.mitmproxy.org/stable/

## Static Analysis: Can We Automate It From APK Upload?

Yes. Most static analysis can be automated after a user uploads an APK.

Estimated coverage:

- Basic metadata: high, about 95-100%
- Manifest and permissions: high, about 90-100%
- Signing certificate data: high, about 90-100%
- Embedded resources and files: high, about 85-95%
- Decompiled code/string extraction: medium-high, about 70-90%
- Native library triage: medium, about 50-75%
- Malware behavior classification: medium, about 60-80%
- Attribution leads: medium, about 50-75%
- Real culprit identification: low, cannot be solved by static analysis alone

These percentages are practical estimates, not guarantees. Obfuscation, packing, encryption, native code, anti-analysis tricks, and server-side logic can reduce coverage.

## Recommended Static Automation Pipeline

```text
APK upload
  -> Store original file in quarantine
  -> Calculate MD5, SHA-1, SHA-256
  -> Validate APK type and size
  -> Run MobSF static scan
  -> Run jadx decompilation
  -> Run Apktool decoding
  -> Run Androguard parsing
  -> Run apksigner verification
  -> Run APKiD packer/obfuscator detection
  -> Run Quark/APKHunt behavior rules
  -> Run Exodus tracker detection
  -> Run YARA/regex IOC extraction
  -> Normalize output into one JSON record
  -> Generate officer-friendly report
```

## Static Data Coverage From the Collection Plan

| Plan Category | Can Automate From APK Upload? | Recommended Tools | Notes |
|---|---:|---|---|
| App identity data | Yes | MobSF, Androguard, jadx, Apktool | App name, package, version, hashes, SDK levels, file size, icon |
| Signing certificate data | Yes | apksigner, Androguard, MobSF | Certificate fingerprints, issuer/subject, validity, signature schemes |
| Permissions requested | Yes | MobSF, Androguard, Apktool | Requested permissions are easy; actual use needs dynamic analysis |
| Manifest/app configuration | Yes | MobSF, Androguard, Apktool, jadx | Activities, services, receivers, providers, exported components, deep links |
| Code and logic indicators | Mostly | jadx, Androguard, MobSF, APKHunt, Quark | Obfuscation and packing can reduce accuracy |
| Network indicators in code | Mostly | jadx, MobSF, regex/YARA, Androguard | Hardcoded URLs/IPs can be found, but may not be active |
| Secrets and sensitive strings | Mostly | jadx, MobSF, regex/YARA, TruffleHog-style rules | Must mark as suspected until validated |
| Malware and abuse indicators | Partly/mostly | MobSF, APKHunt, Quark, YARA, custom rules | Static rules infer capability, not confirmed runtime behavior |
| Files and embedded resources | Yes | Apktool, jadx, MobSF | Assets, HTML, JS, configs, embedded DEX/APK/files |
| Third-party SDKs/libraries | Mostly | Exodus, MobSF, jadx, custom signatures | Useful to separate legitimate SDK traffic from suspicious endpoints |
| Static risk scoring | Yes | Custom risk engine over all outputs | Must be explainable and evidence-linked |
| Operator attribution leads | Partly | Custom IOC extraction, WHOIS/RDAP, passive DNS, enrichment APIs | APK gives leads, not identity proof |
| Evidence beyond the APK | No, unless user provides it | Case intake form, evidence upload | SMS, source URL, sender account, transaction data must come from case evidence |
| Evidence graph | Yes, if stored | PostgreSQL + graph database later | Relationships can be built automatically from extracted indicators |
| IOC export | Yes | Custom exporter | JSON, CSV, PDF, STIX 2.1, YARA |

## Dynamic Analysis: Can We Do It?

Yes. Dynamic analysis can be done, but it requires an isolated Android environment.

Recommended dynamic environment:

- Disposable Android emulator or dedicated test device
- No access to internal police or production networks
- Controlled internet gateway
- MobSF Dynamic Analyzer
- ADB automation
- Logcat capture
- mitmproxy or MobSF proxy for HTTP/HTTPS traffic
- Frida for runtime instrumentation
- Screenshots and screen recording
- Filesystem snapshots before and after execution

MobSF Dynamic Analysis APIs support:

- Listing apps available for dynamic analysis
- Starting dynamic analysis
- Viewing logcat
- Preparing emulator/device with MobSFy
- Running ADB commands
- Installing/removing root CA
- Setting/unsetting global HTTP(S) proxy
- Activity/exported activity testing
- TLS/SSL testing
- Frida instrumentation
- Frida API monitoring
- Frida logs and scripts

Source:

- https://mobsf.live/api_docs

## Recommended Dynamic Automation Pipeline

```text
Static scan completed
  -> Select APK for dynamic analysis
  -> Boot clean emulator snapshot
  -> Install APK
  -> Configure proxy and root CA
  -> Start logcat capture
  -> Start network capture
  -> Start screen recording/screenshots
  -> Launch app
  -> Auto-grant or record requested permissions
  -> Run UI automation script
  -> Trigger exported activities where safe
  -> Run Frida API monitor
  -> Capture file changes
  -> Capture network flows
  -> Stop app and collect artifacts
  -> Reset emulator snapshot
  -> Generate confirmed behavior report
```

## Dynamic Data Coverage From the Collection Plan

| Dynamic Plan Category | Can Gather Automatically? | Coverage Estimate | How |
|---|---:|---:|---|
| Runtime app behavior | Yes | 60-85% | Launch app, observe screens, services, permission prompts, crashes |
| Network traffic | Yes, partly | 60-90% | MobSF proxy, mitmproxy, DNS logs, packet capture |
| Personal data accessed/sent | Partly | 40-75% | Frida API monitor, permissions, logcat, filesystem/network correlation |
| File system changes | Yes | 70-90% | Before/after snapshots, app data directory monitoring, downloaded file capture |
| Process and system behavior | Yes, partly | 60-85% | ADB, logcat, process list, service/job monitoring |
| Runtime security events | Partly | 40-75% | Frida detection attempts, root/emulator checks, TLS pinning, anti-debug signs |
| User interaction evidence | Yes | 70-90% | Screenshots, screen recording, UI automation |
| Dynamic risk scoring | Yes | 60-85% | Custom scoring based on confirmed runtime artifacts |

Coverage depends on whether the app exposes behavior during the automated run.

## Dynamic Data We Can Usually Gather

### Runtime App Behavior

Can usually gather:

- App launch success/failure
- Screens shown
- Permission prompts
- Login/registration screens
- Popups and overlays
- Attempts to hide icon
- Attempts to prevent uninstall
- Crashes
- Background services started

May require extra work:

- Behavior after valid login
- Behavior after payment
- Behavior after SMS/OTP
- Behavior after geolocation match
- Behavior after server-side activation

### Network Traffic

Can usually gather:

- DNS requests
- Domains contacted
- Destination IPs
- Ports
- HTTP requests/responses
- TLS certificate details
- SNI
- Redirect chains
- WebSocket traffic where proxy-visible
- Upload/download sizes
- Connection timing
- Downloaded files

May require extra work:

- HTTPS traffic when certificate pinning is used
- Custom encrypted protocols
- Traffic over non-HTTP channels
- Traffic only triggered by real credentials or real victim data

### Personal Data Accessed or Sent

Can partly gather:

- Requested/granted permissions
- SMS/contact/location/camera/microphone access attempts if monitored
- Device identifier access if hooked
- Clipboard access if hooked
- Data visibly sent in HTTP/HTTPS requests

Harder to gather:

- Encrypted payload contents
- Data accessed entirely inside native code
- Data sent only after a real victim interaction
- Data sent through custom encryption or covert channels

### File System Changes

Can usually gather:

- App files created
- Shared preferences
- SQLite databases
- Cached files
- Downloaded payloads
- Logs generated by the app
- Modified files inside app sandbox

Harder to gather:

- Files encrypted by the app
- Data deleted quickly after use
- Files written only after real-user actions
- Files stored in inaccessible locations without root

### Process and System Behavior

Can gather:

- Running processes
- Services started
- Shell commands visible in logs or hooks
- Dynamically loaded DEX files
- Native libraries loaded
- Reflection/runtime decryption indicators
- Root-related command attempts

Harder to gather:

- Heavily obfuscated native behavior
- In-memory-only payloads
- Behavior hidden behind anti-emulator checks

### Runtime Security Events

Can gather:

- Emulator detection indicators
- Root detection indicators
- Frida detection attempts
- Certificate pinning behavior
- Debugger detection behavior
- Dynamic code loading

Harder to gather:

- Anti-analysis code that exits silently
- Dormant code paths
- Server-controlled behavior that never activates in the lab

### User Interaction Evidence

Can gather:

- Screenshots
- Screen recordings
- Permission traps
- Fake login screens
- Fake update screens
- Payment screens
- Chat screens
- Ransom/lock screens
- Overlay behavior if visible

Harder to gather:

- Screens shown only to specific victims
- Screens after successful real login
- Region-specific screens
- Time-delayed screens

## What Still Cannot Be Reliably Gathered Automatically

Even with static and dynamic automation, some things remain difficult or impossible without human investigation:

- Real identity of the culprit
- Subscriber details behind domains, hosting, payment IDs, email accounts, Telegram accounts, or phone numbers
- Server-side admin panel contents
- Data only shown after real credentials are entered
- Behavior triggered only by real SIM, real location, real banking apps, or real victim device profile
- Behavior triggered days later
- Behavior activated only for specific campaign IDs
- Custom encrypted C2 contents without keys
- Full native-code intent without reverse engineering
- Private passive-DNS/history data unless using an external provider
- Bank, UPI, telecom, registrar, cloud, or exchange records without lawful process

## Practical Coverage Summary

From a single APK upload:

- Static analysis automation can gather most of the static plan: about 75-90% overall.
- Dynamic analysis automation can gather much of the observable runtime plan: about 55-80% overall.
- Attribution leads can be gathered, but real attribution cannot be automated safely.
- Officer-facing reports should clearly separate suspected findings from confirmed runtime behavior.

Recommended labels:

- `Found in APK`: static evidence
- `Observed during execution`: dynamic evidence
- `Likely suspicious`: rule-based inference
- `Needs expert review`: unclear or obfuscated
- `Requires legal process`: account, subscriber, payment, telecom, or hosting identity

## Best Product Architecture

```text
Officer uploads APK
  -> Case metadata form
  -> Static automation
       -> MobSF
       -> jadx
       -> Apktool
       -> Androguard
       -> apksigner
       -> APKiD
       -> Quark/APKHunt
       -> Exodus
       -> IOC extraction
  -> Static officer report
  -> Dynamic analysis queue
       -> Clean emulator snapshot
       -> Install APK
       -> Configure proxy/root CA
       -> Start logs/network/screen capture
       -> Launch and interact
       -> Frida API monitoring
       -> Collect artifacts
       -> Reset sandbox
  -> Dynamic officer report
  -> Evidence graph
  -> Export JSON/CSV/PDF/STIX/YARA
```

## Best MVP Recommendation

Phase 1 should automate static analysis only:

- Upload APK
- Hashes
- Manifest
- Permissions
- Signing certificate
- Decompiled indicators
- Network indicators found in code
- Trackers/SDKs
- Packer/obfuscation detection
- Suspicious behavior rules
- Officer-friendly report

Phase 2 should add dynamic analysis:

- Emulator sandbox
- MobSF dynamic analyzer
- Network capture
- Logcat
- Frida API monitor
- Screenshots/screen recording
- Filesystem changes
- Confirmed behavior section

Phase 3 should add investigation graph and enrichment:

- Domain/IP enrichment
- ASN/hosting
- TLS certificate correlation
- Passive DNS, if available
- Same certificate across samples
- Same Firebase/Telegram/payment indicators across samples
- Case-to-case linking

## Final Recommendation

Yes, your upload-based platform is realistic.

For static analysis, automation can collect most of the data from the APK alone.

For dynamic analysis, automation can collect a lot of runtime behavior, but it needs a controlled Android sandbox and cannot guarantee full coverage because malware often hides behavior until the right conditions appear.

The best officer-facing design is:

```text
Static evidence -> suspected capability
Dynamic evidence -> confirmed behavior
External records -> real-world attribution
```

Never present automated output as final proof of a culprit. Present it as evidence-backed leads for investigators.
