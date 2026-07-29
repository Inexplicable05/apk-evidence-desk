from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shutil
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipFile, ZipInfo

from androguard.core.dex import DEX
from loguru import logger

MAX_ARCHIVE_ENTRIES = 5000
MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_TEXT_BYTES = 12 * 1024 * 1024
MAX_SOURCE_STRINGS = 7500
MAX_METHOD_REFERENCES = 7500
MAX_VALUE_LENGTH = 512
MAX_INDICATORS_PER_TYPE = 200
ADVANCED_ADAPTER_VERSION = "1.0.0"

TEXT_EXTENSIONS = {
    ".conf",
    ".config",
    ".html",
    ".htm",
    ".ini",
    ".js",
    ".json",
    ".properties",
    ".sh",
    ".txt",
    ".yaml",
    ".yml",
}
SCRIPT_EXTENSIONS = {".js", ".lua", ".py", ".sh"}
CONFIG_EXTENSIONS = {
    ".conf",
    ".config",
    ".ini",
    ".json",
    ".properties",
    ".xml",
    ".yaml",
    ".yml",
}

SDK_SIGNATURES = (
    ("com.google.firebase", "Firebase", "Analytics and cloud services"),
    ("com.google.android.gms.ads", "Google Mobile Ads", "Advertising"),
    ("com.facebook", "Meta SDK", "Social and analytics"),
    ("com.appsflyer", "AppsFlyer", "Attribution and analytics"),
    ("com.adjust.sdk", "Adjust", "Attribution and analytics"),
    ("com.flurry", "Flurry", "Analytics"),
    ("com.mixpanel", "Mixpanel", "Analytics"),
    ("com.onesignal", "OneSignal", "Messaging and analytics"),
    ("io.sentry", "Sentry", "Crash reporting"),
    ("com.crashlytics", "Crashlytics", "Crash reporting"),
    ("com.google.firebase.crashlytics", "Firebase Crashlytics", "Crash reporting"),
    ("com.branch", "Branch", "Attribution and deep links"),
    ("com.airbnb", "Airbnb libraries", "Application library"),
    ("com.squareup", "Square libraries", "Application library"),
)

CODE_RULES = (
    {
        "id": "dynamic_code_loading",
        "title": "Dynamic code-loading clue",
        "severity": "high",
        "confidence": "high",
        "needles": (
            "dalvik.system.DexClassLoader",
            "Ldalvik/system/DexClassLoader;",
            "dalvik.system.InMemoryDexClassLoader",
            "Ldalvik/system/InMemoryDexClassLoader;",
            "loadDex",
        ),
        "summary": (
            "The code references Android mechanisms that can load executable "
            "code after installation."
        ),
    },
    {
        "id": "process_execution",
        "title": "Command execution clue",
        "severity": "high",
        "confidence": "medium",
        "needles": (
            "Ljava/lang/Runtime;->exec",
            "java.lang.ProcessBuilder",
            "Ljava/lang/ProcessBuilder;",
            "/system/bin/sh",
        ),
        "summary": (
            "The code contains references associated with starting operating "
            "system commands."
        ),
    },
    {
        "id": "webview_javascript_bridge",
        "title": "Web content bridge clue",
        "severity": "medium",
        "confidence": "medium",
        "needles": (
            "addJavascriptInterface",
            "setJavaScriptEnabled",
        ),
        "summary": (
            "The app may connect web content to Android code. Safe use depends "
            "on which pages are loaded and how the bridge is protected."
        ),
    },
    {
        "id": "reflection",
        "title": "Runtime reflection clue",
        "severity": "medium",
        "confidence": "medium",
        "needles": (
            "java.lang.reflect.Method",
            "Ljava/lang/reflect/Method;",
            "java.lang.Class.forName",
            "Ljava/lang/Class;->forName",
        ),
        "summary": (
            "The app can look up and call code indirectly, which can make "
            "static review less complete."
        ),
    },
    {
        "id": "native_code_loading",
        "title": "Native code-loading clue",
        "severity": "medium",
        "confidence": "high",
        "needles": (
            "loadLibrary",
            "Ljava/lang/System;->loadLibrary",
            "nativeLibraryDirectories",
        ),
        "summary": (
            "The code references native libraries, where behavior may not be "
            "visible in Android bytecode."
        ),
    },
    {
        "id": "sms_code_access",
        "title": "Messaging API clue",
        "severity": "high",
        "confidence": "medium",
        "needles": (
            "android.telephony.SmsManager",
            "Landroid/telephony/SmsManager;",
            "content://sms",
        ),
        "summary": (
            "The code references messaging APIs or message storage. This does "
            "not establish that messages were accessed."
        ),
    },
)

OPTIONAL_ADAPTERS = (
    ("mobsf", "MobSF Static Analyzer", ("mobsf",)),
    ("jadx", "jadx", ("jadx", "jadx-gui")),
    ("apktool", "Apktool", ("apktool",)),
    ("apkid", "APKiD", ("apkid",)),
    ("quark", "Quark Engine", ("quark",)),
    ("yara", "YARA", ("yara",)),
    ("apkhunt", "APKHunt", ("apkhunt",)),
)

URL_PATTERN = re.compile(r"https?://[^\s\"'<>\\]{4,512}", re.IGNORECASE)
DOMAIN_PATTERN = re.compile(
    r"(?<![@\w])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|co|in|info|biz|app|dev|me|xyz)(?::\d{1,5})?",
    re.IGNORECASE,
)
IPV4_PATTERN = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])"
)
EMAIL_PATTERN = re.compile(
    r"(?<![\w.+-])[a-z0-9._%+-]{1,64}@[a-z0-9.-]+\.[a-z]{2,24}",
    re.IGNORECASE,
)
UPI_PATTERN = re.compile(
    r"(?<![\w.-])[a-z0-9._-]{2,128}@"
    r"(?:upi|paytm|oksbi|okaxis|okhdfcbank|okicici|ybl|ibl|axl)(?![\w.-])",
    re.IGNORECASE,
)
ETHEREUM_PATTERN = re.compile(r"(?<![a-f0-9])0x[a-f0-9]{40}(?![a-f0-9])", re.I)
BITCOIN_PATTERN = re.compile(
    r"(?<![a-zA-Z0-9])(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|"
    r"[13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![a-zA-Z0-9])"
)
HASH_PATTERN = re.compile(
    r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])",
    re.IGNORECASE,
)
PHONE_PATTERN = re.compile(r"(?<!\d)\+[1-9](?:[\s().-]*\d){7,14}(?!\d)")
SECRET_PATTERNS = (
    ("AWS access key", re.compile(r"(?<![A-Z0-9])AKIA[A-Z0-9]{16}(?![A-Z0-9])")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    (
        "JSON web token",
        re.compile(
            r"eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}"
            r"\.[a-zA-Z0-9_-]{8,}"
        ),
    ),
    (
        "Private key marker",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
)
IGNORED_DOMAINS = {
    "schemas.android.com",
    "www.w3.org",
    "xml.org",
}
PACKAGE_NAMESPACE_PREFIXES = (
    "android.",
    "androidx.",
    "dalvik.",
    "java.",
    "javax.",
    "kotlin.",
    "org.json.",
    "org.w3c.",
    "org.xml.",
)


def _limited_text(value: str) -> str:
    value = "".join(
        character
        for character in value
        if character in "\t\r\n" or ord(character) >= 32
    ).strip()
    if len(value) <= MAX_VALUE_LENGTH:
        return value
    return f"{value[: MAX_VALUE_LENGTH - 3]}..."


def _redact(value: str) -> str:
    if len(value) <= 10:
        return "[redacted]"
    return f"{value[:4]}...{value[-4:]}"


def _entry_category(name: str) -> str:
    lower = name.lower()
    suffix = Path(lower).suffix
    if re.fullmatch(r"classes\d*\.dex", PurePosixPath(lower).name):
        return "DEX bytecode"
    if lower.startswith("lib/") and suffix == ".so":
        return "Native library"
    if suffix == ".apk":
        return "Nested APK"
    if suffix in SCRIPT_EXTENSIONS:
        return "Script"
    if suffix in CONFIG_EXTENSIONS:
        return "Configuration"
    if lower.startswith("res/") or lower.startswith("assets/"):
        return "Resource or asset"
    if lower.startswith("meta-inf/"):
        return "Signing metadata"
    return "Other"


def _unsafe_path(name: str) -> bool:
    path = PurePosixPath(name.replace("\\", "/"))
    return path.is_absolute() or ".." in path.parts


def _timestamp_status(info: ZipInfo) -> str | None:
    try:
        timestamp = datetime(*info.date_time, tzinfo=UTC)
    except (TypeError, ValueError):
        return "Invalid archive timestamp"
    if timestamp > datetime.now(UTC) + timedelta(days=1):
        return "Timestamp is in the future"
    return None


def _read_limited(archive: ZipFile, info: ZipInfo, limit: int) -> bytes | None:
    if info.file_size > limit:
        return None
    with archive.open(info) as source:
        content = source.read(limit + 1)
    return content if len(content) <= limit else None


def _method_reference(method: Any) -> str:
    return (
        f"{method.get_class_name()}->{method.get_name()}"
        f"{method.get_descriptor()}"
    )


def _source_record(value: str, source: str) -> dict[str, str]:
    return {"value": _limited_text(value), "source": source}


def _archive_and_code_index(
    apk_path: Path,
    partial_reasons: list[str],
) -> tuple[dict[str, Any], list[dict[str, str]], list[dict[str, str]], list[str]]:
    strings: list[dict[str, str]] = []
    methods: list[dict[str, str]] = []
    class_names: list[str] = []
    entries: list[dict[str, Any]] = []
    category_counts: Counter[str] = Counter()
    anomaly_counts: Counter[str] = Counter()
    seen_names: Counter[str] = Counter()
    timestamps: Counter[tuple[int, ...]] = Counter()
    total_text_bytes = 0
    total_entry_count = 0
    total_uncompressed_size = 0
    dex_summaries: list[dict[str, Any]] = []

    try:
        with ZipFile(apk_path) as archive:
            infos = archive.infolist()
            total_entry_count = len(infos)
            total_uncompressed_size = sum(info.file_size for info in infos)
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                partial_reasons.append(
                    "Archive inventory was limited because the APK contains "
                    f"more than {MAX_ARCHIVE_ENTRIES} entries."
                )
            for info in infos[:MAX_ARCHIVE_ENTRIES]:
                seen_names[info.filename] += 1
                timestamps[info.date_time] += 1
                category = _entry_category(info.filename)
                category_counts[category] += 1
                flags: list[str] = []
                if _unsafe_path(info.filename):
                    flags.append("Unsafe path")
                if info.flag_bits & 0x1:
                    flags.append("Encrypted entry")
                timestamp_flag = _timestamp_status(info)
                if timestamp_flag:
                    flags.append(timestamp_flag)
                ratio = (
                    info.file_size / max(1, info.compress_size)
                    if info.file_size
                    else 0
                )
                if info.file_size > 1024 * 1024 and ratio > 150:
                    flags.append("Extreme compression ratio")
                for flag in flags:
                    anomaly_counts[flag] += 1
                entries.append(
                    {
                        "path": info.filename,
                        "category": category,
                        "size": info.file_size,
                        "compressed_size": info.compress_size,
                        "flags": flags,
                    }
                )

                lower = info.filename.lower()
                if category == "DEX bytecode":
                    content = _read_limited(archive, info, MAX_DEX_BYTES)
                    if content is None:
                        partial_reasons.append(
                            f"{info.filename} exceeded the DEX inspection limit."
                        )
                        continue
                    try:
                        dex = DEX(content)
                        dex_strings = dex.get_strings()
                        dex_methods = dex.get_methods()
                        dex_classes = dex.get_classes_names()
                        dex_summaries.append(
                            {
                                "path": info.filename,
                                "strings": len(dex_strings),
                                "method_references": len(dex_methods),
                                "classes": len(dex_classes),
                            }
                        )
                        class_names.extend(dex_classes)
                        for value in dex_strings:
                            if len(strings) >= MAX_SOURCE_STRINGS:
                                break
                            limited = _limited_text(value)
                            if limited:
                                strings.append(
                                    _source_record(limited, info.filename)
                                )
                        for method in dex_methods:
                            if len(methods) >= MAX_METHOD_REFERENCES:
                                break
                            methods.append(
                                _source_record(
                                    _method_reference(method),
                                    info.filename,
                                )
                            )
                    except Exception as error:
                        partial_reasons.append(
                            f"{info.filename} code indexing failed: "
                            f"{type(error).__name__}."
                        )
                    continue

                if (
                    Path(lower).suffix in TEXT_EXTENSIONS
                    and total_text_bytes < MAX_TOTAL_TEXT_BYTES
                ):
                    content = _read_limited(
                        archive, info, MAX_TEXT_FILE_BYTES
                    )
                    if content is None:
                        continue
                    total_text_bytes += len(content)
                    decoded = content.decode("utf-8", errors="ignore")
                    for value in decoded.splitlines():
                        if len(strings) >= MAX_SOURCE_STRINGS:
                            break
                        limited = _limited_text(value)
                        if len(limited) >= 4:
                            strings.append(
                                _source_record(limited, info.filename)
                            )
    except (BadZipFile, OSError) as error:
        anomaly_counts["Archive read error"] += 1
        partial_reasons.append(
            f"Advanced archive inspection failed: {type(error).__name__}."
        )

    duplicate_count = sum(
        count - 1 for count in seen_names.values() if count > 1
    )
    if duplicate_count:
        anomaly_counts["Duplicate archive path"] = duplicate_count
    inventory = {
        "entry_count": total_entry_count,
        "inspected_entry_count": sum(category_counts.values()),
        "total_uncompressed_size": total_uncompressed_size,
        "categories": [
            {"name": name, "count": count}
            for name, count in sorted(category_counts.items())
        ],
        "notable_files": [
            item
            for item in entries
            if item["category"]
            in {
                "DEX bytecode",
                "Native library",
                "Nested APK",
                "Script",
                "Configuration",
            }
            or item["flags"]
        ][:500],
        "dex_summaries": dex_summaries,
        "limits": {
            "maximum_entries": MAX_ARCHIVE_ENTRIES,
            "maximum_dex_bytes": MAX_DEX_BYTES,
            "maximum_indexed_strings": MAX_SOURCE_STRINGS,
            "maximum_method_references": MAX_METHOD_REFERENCES,
        },
        "anomaly_counts": dict(sorted(anomaly_counts.items())),
        "uniform_timestamp": (
            len(entries) >= 10 and len(timestamps) == 1
        ),
    }
    return inventory, strings, methods, class_names


def _deduplicated_corpus(
    strings: list[dict[str, str]],
    methods: list[dict[str, str]],
) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    corpus = []
    for item in [*strings, *methods]:
        key = (item["value"], item["source"])
        if key not in seen:
            seen.add(key)
            corpus.append(item)
    return corpus


def match_code_rules(
    strings: list[dict[str, str]],
    methods: list[dict[str, str]],
) -> list[dict[str, Any]]:
    corpus = _deduplicated_corpus(strings, methods)
    findings = []
    for rule in CODE_RULES:
        matches: list[dict[str, str]] = []
        sources: set[str] = set()
        for item in corpus:
            if any(needle in item["value"] for needle in rule["needles"]):
                sources.add(item["source"])
                if len(matches) < 8:
                    matches.append(item)
        if not matches:
            continue
        findings.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "severity": rule["severity"],
                "confidence": rule["confidence"],
                "summary": rule["summary"],
                "evidence": matches,
                "sources": sorted(sources),
                "claim_label": "Suspected capability",
                "review_status": "Needs Expert Review",
            }
        )
    return findings


def _add_indicator(
    store: dict[tuple[str, str], dict[str, Any]],
    indicator_type: str,
    value: str,
    source: str,
    sensitive: bool = False,
) -> None:
    normalized = value.lower() if indicator_type != "Secret" else value
    key = (indicator_type, normalized)
    same_type_count = sum(
        existing_type == indicator_type
        for existing_type, _ in store
    )
    if key not in store and same_type_count >= MAX_INDICATORS_PER_TYPE:
        return
    if key not in store:
        display_value = _redact(value) if sensitive else value
        store[key] = {
            "type": indicator_type,
            "value": display_value,
            "sensitive": sensitive,
            "fingerprint": (
                hashlib.sha256(value.encode("utf-8")).hexdigest()
                if sensitive
                else None
            ),
            "sources": [],
            "occurrences": 0,
            "claim_label": "Found in APK",
            "review_status": "Needs Expert Review",
        }
    record = store[key]
    record["occurrences"] += 1
    if source not in record["sources"] and len(record["sources"]) < 20:
        record["sources"].append(source)


def extract_indicators(
    strings: list[dict[str, str]],
) -> list[dict[str, Any]]:
    indicators: dict[tuple[str, str], dict[str, Any]] = {}
    for item in strings:
        value = item["value"]
        source = item["source"]
        urls = URL_PATTERN.findall(value)
        for candidate in urls:
            candidate = candidate.rstrip(".,);]}")
            try:
                parsed = urlsplit(candidate)
                hostname = parsed.hostname.lower() if parsed.hostname else None
                if (
                    not hostname
                    or hostname in IGNORED_DOMAINS
                    or any(
                        hostname.startswith(prefix)
                        for prefix in PACKAGE_NAMESPACE_PREFIXES
                    )
                ):
                    continue
                _add_indicator(indicators, "URL", candidate, source)
                if hostname:
                    _add_indicator(
                        indicators, "Domain", hostname, source
                    )
                if parsed.port:
                    _add_indicator(
                        indicators, "Network port", str(parsed.port), source
                    )
            except ValueError:
                pass
        for candidate in DOMAIN_PATTERN.findall(value):
            host = candidate.rsplit(":", 1)[0]
            if (
                value.strip().lower().rstrip(".") != candidate.lower()
                or
                host in IGNORED_DOMAINS
                or any(
                    host.startswith(prefix)
                    for prefix in PACKAGE_NAMESPACE_PREFIXES
                )
            ):
                continue
            _add_indicator(indicators, "Domain", host.lower(), source)
        for candidate in IPV4_PATTERN.findall(value):
            host, _, port = candidate.partition(":")
            try:
                ipaddress.ip_address(host)
            except ValueError:
                continue
            _add_indicator(indicators, "IP address", host, source)
            if port and int(port) <= 65535:
                _add_indicator(indicators, "Network port", port, source)
        for candidate in EMAIL_PATTERN.findall(value):
            _add_indicator(indicators, "Account or email", candidate, source)
        for candidate in UPI_PATTERN.findall(value):
            _add_indicator(indicators, "Payment ID", candidate, source)
        for candidate in ETHEREUM_PATTERN.findall(value):
            _add_indicator(indicators, "Cryptocurrency wallet", candidate, source)
        for candidate in BITCOIN_PATTERN.findall(value):
            _add_indicator(indicators, "Cryptocurrency wallet", candidate, source)
        for candidate in HASH_PATTERN.findall(value):
            _add_indicator(indicators, "Hash", candidate.lower(), source)
        for candidate in PHONE_PATTERN.findall(value):
            _add_indicator(indicators, "Phone", candidate, source)
        for label, pattern in SECRET_PATTERNS:
            for candidate in pattern.findall(value):
                secret = candidate if isinstance(candidate, str) else candidate[0]
                _add_indicator(
                    indicators,
                    "Secret",
                    secret,
                    source,
                    sensitive=True,
                )
                indicators[("Secret", secret)]["secret_kind"] = label
    return sorted(
        indicators.values(),
        key=lambda item: (item["type"], item["value"]),
    )


def identify_sdks(
    class_names: list[str],
    package_name: str,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    normalized_classes = [
        value.removeprefix("L").removesuffix(";").replace("/", ".")
        for value in class_names
    ]
    app_prefix = f"{package_name}."
    ownership = {
        "app_owned_classes": sum(
            value == package_name or value.startswith(app_prefix)
            for value in normalized_classes
        ),
        "other_classes": sum(
            not (value == package_name or value.startswith(app_prefix))
            for value in normalized_classes
        ),
    }
    records = []
    for prefix, name, category in SDK_SIGNATURES:
        if package_name == prefix or package_name.startswith(f"{prefix}."):
            continue
        matched = [value for value in normalized_classes if value.startswith(prefix)]
        if not matched:
            continue
        records.append(
            {
                "id": prefix,
                "name": name,
                "category": category,
                "package_prefix": prefix,
                "class_count": len(matched),
                "ownership": "Third-party code",
                "confidence": "high",
                "claim_label": "Found in code",
                "review_status": "Needs Expert Review",
            }
        )
    return records, ownership


def _obfuscation_findings(
    class_names: list[str],
    package_name: str,
    inventory: dict[str, Any],
) -> list[dict[str, Any]]:
    normalized = [
        value.removeprefix("L").removesuffix(";").replace("/", ".")
        for value in class_names
    ]
    app_classes = [
        value
        for value in normalized
        if value == package_name or value.startswith(f"{package_name}.")
    ]
    findings: list[dict[str, Any]] = []
    short_names = [
        value for value in app_classes if len(value.rsplit(".", 1)[-1]) <= 2
    ]
    if len(app_classes) >= 20 and len(short_names) / len(app_classes) >= 0.5:
        findings.append(
            {
                "id": "short_class_names",
                "title": "Possible name obfuscation",
                "detail": (
                    f"{len(short_names)} of {len(app_classes)} app-owned "
                    "classes have names of two characters or fewer."
                ),
                "confidence": "medium",
                "claim_label": "Suspected protection",
                "review_status": "Needs Expert Review",
            }
        )
    native_count = next(
        (
            item["count"]
            for item in inventory["categories"]
            if item["name"] == "Native library"
        ),
        0,
    )
    if native_count and len(app_classes) < 5:
        findings.append(
            {
                "id": "native_heavy",
                "title": "Native-heavy application",
                "detail": (
                    "Native libraries are present while little app-owned "
                    "Android bytecode was identified."
                ),
                "confidence": "medium",
                "claim_label": "Found in APK",
                "review_status": "Needs Expert Review",
            }
        )
    return findings


def _integrity_checks(inventory: dict[str, Any]) -> list[dict[str, str]]:
    anomalies = inventory["anomaly_counts"]

    def check(
        check_id: str,
        title: str,
        count_key: str,
        clear_detail: str,
    ) -> dict[str, str]:
        count = anomalies.get(count_key, 0)
        return {
            "id": check_id,
            "title": title,
            "status": "found" if count else "not_found",
            "detail": (
                f"{count} affected archive entries require expert review."
                if count
                else clear_detail
            ),
            "claim_label": "Found in APK",
        }

    checks = [
        check(
            "archive_corruption",
            "Archive corruption",
            "Archive read error",
            "The ZIP structure and inspected entries were readable.",
        ),
        check(
            "unsafe_paths",
            "Unsafe archive paths",
            "Unsafe path",
            "No parent-directory or absolute archive paths were found.",
        ),
        check(
            "duplicate_paths",
            "Duplicate archive paths",
            "Duplicate archive path",
            "No duplicate archive paths were found.",
        ),
        check(
            "encrypted_entries",
            "Encrypted archive entries",
            "Encrypted entry",
            "No encrypted ZIP entries were declared.",
        ),
        check(
            "compression_anomalies",
            "Extreme compression",
            "Extreme compression ratio",
            "No extreme decompression ratios were found.",
        ),
        check(
            "future_timestamps",
            "Future timestamps",
            "Timestamp is in the future",
            "No future archive timestamps were found.",
        ),
    ]
    checks.append(
        {
            "id": "uniform_timestamps",
            "title": "Uniform archive timestamps",
            "status": (
                "not_determined"
                if inventory["uniform_timestamp"]
                else "not_found"
            ),
            "detail": (
                "All archive entries share one timestamp. This can result from "
                "a reproducible build or repackaging and is not conclusive."
                if inventory["uniform_timestamp"]
                else "Archive timestamps are not completely uniform."
            ),
            "claim_label": "Found in APK",
        }
    )
    checks.append(
        {
            "id": "repackaging",
            "title": "Repackaging assessment",
            "status": "not_determined",
            "detail": (
                "Repackaging cannot be established from one APK alone. A "
                "trusted original or prior certificate is required."
            ),
            "claim_label": "Analysis limitation",
        }
    )
    return checks


def adapter_statuses() -> list[dict[str, Any]]:
    statuses = [
        {
            "id": "androguard_advanced",
            "name": "Androguard advanced index",
            "status": "completed",
            "adapter_version": ADVANCED_ADAPTER_VERSION,
            "engine_version": None,
            "optional": False,
            "detail": (
                "Archive inventory, DEX strings, method references, SDK "
                "signatures, indicators, and code clues were indexed."
            ),
        }
    ]
    for adapter_id, name, candidates in OPTIONAL_ADAPTERS:
        executable = None
        for candidate in candidates:
            executable = shutil.which(candidate)
            if executable:
                break
        statuses.append(
            {
                "id": adapter_id,
                "name": name,
                "status": "optional" if executable else "unavailable",
                "adapter_version": None,
                "engine_version": None,
                "optional": True,
                "detail": (
                    "Detected locally but not invoked by this versioned "
                    "analysis run."
                    if executable
                    else "Optional tool is not installed; built-in checks continued."
                ),
            }
        )
    return statuses


def analyze_advanced(
    apk_path: Path,
    output_directory: Path,
    package_name: str,
    partial_reasons: list[str],
) -> dict[str, Any]:
    logger.remove()
    initial_partial_count = len(partial_reasons)
    inventory, strings, methods, class_names = _archive_and_code_index(
        apk_path, partial_reasons
    )
    findings = match_code_rules(strings, methods)
    indicators = extract_indicators(strings)
    sdks, ownership = identify_sdks(class_names, package_name)
    protections = _obfuscation_findings(
        class_names, package_name, inventory
    )
    adapters = adapter_statuses()
    advanced_partial_reasons = partial_reasons[initial_partial_count:]
    if advanced_partial_reasons:
        adapters[0]["status"] = "partial"
        adapters[0]["detail"] = (
            "The built-in advanced index completed with one or more bounded "
            "extraction limitations."
        )

    source_index = {
        "strings": strings,
        "method_references": methods,
        "class_names": class_names,
        "notice": (
            "This expert artifact can contain sensitive values extracted from "
            "the preserved APK. Ordinary officer views use redacted indicators."
        ),
    }
    source_index_path = output_directory / "advanced-source-index.json"
    source_index_path.write_text(
        json.dumps(source_index, ensure_ascii=True),
        encoding="utf-8",
    )

    result = {
        "inventory": inventory,
        "code_index": {
            "indexed_strings": len(strings),
            "method_references": len(methods),
            "class_names": len(class_names),
            **ownership,
            "source_artifact": "advanced-source-index.json",
        },
        "findings": findings,
        "indicators": indicators,
        "sdks": sdks,
        "protections": protections,
        "integrity_checks": _integrity_checks(inventory),
        "adapters": adapters,
        "rule_set": {
            "name": "APK Evidence Desk advanced static rules",
            "version": ADVANCED_ADAPTER_VERSION,
        },
        "partial_reasons": advanced_partial_reasons,
        "claim_label": "Static code evidence",
        "limitations": [
            (
                "Static clues describe possible capability and do not prove "
                "that behavior occurred."
            ),
            (
                "Packed, encrypted, dynamically downloaded, or native code may "
                "hide behavior from this review."
            ),
        ],
    }
    (output_directory / "advanced-result.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=True),
        encoding="utf-8",
    )
    return result
