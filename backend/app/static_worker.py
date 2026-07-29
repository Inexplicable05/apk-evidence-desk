from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from importlib.metadata import version
from pathlib import Path
from typing import Any

from androguard.core.apk import APK
from loguru import logger
from lxml import etree

from .advanced_static import analyze_advanced

ANDROID_NAMESPACE = "http://schemas.android.com/apk/res/android"
ANDROID = f"{{{ANDROID_NAMESPACE}}}"

HIGH_RISK_PERMISSIONS: dict[str, tuple[str, str, str]] = {
    "android.permission.READ_SMS": (
        "Messages",
        "high",
        "Can read SMS messages stored on the phone.",
    ),
    "android.permission.RECEIVE_SMS": (
        "Messages",
        "high",
        "Can receive incoming SMS messages.",
    ),
    "android.permission.SEND_SMS": (
        "Messages",
        "high",
        "Can send SMS messages.",
    ),
    "android.permission.READ_CALL_LOG": (
        "Calls",
        "high",
        "Can read the phone call history.",
    ),
    "android.permission.WRITE_CALL_LOG": (
        "Calls",
        "high",
        "Can change the phone call history.",
    ),
    "android.permission.READ_CONTACTS": (
        "Contacts",
        "high",
        "Can read saved contacts.",
    ),
    "android.permission.WRITE_CONTACTS": (
        "Contacts",
        "high",
        "Can change saved contacts.",
    ),
    "android.permission.ACCESS_FINE_LOCATION": (
        "Location",
        "high",
        "Can request precise device location.",
    ),
    "android.permission.ACCESS_COARSE_LOCATION": (
        "Location",
        "medium",
        "Can request approximate device location.",
    ),
    "android.permission.RECORD_AUDIO": (
        "Microphone",
        "high",
        "Can request access to the microphone.",
    ),
    "android.permission.CAMERA": (
        "Camera",
        "high",
        "Can request access to the camera.",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "Screen overlay",
        "high",
        "Can request permission to display over other apps.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "App installation",
        "high",
        "Can request installation of other application packages.",
    ),
    "android.permission.READ_PHONE_STATE": (
        "Device and calls",
        "medium",
        "Can request phone and mobile network identifiers.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "Installed apps",
        "medium",
        "Can query the list of installed applications.",
    ),
    "android.permission.RECEIVE_BOOT_COMPLETED": (
        "Background startup",
        "medium",
        "Can be notified after the phone starts.",
    ),
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": (
        "Background operation",
        "medium",
        "Can request exemption from battery restrictions.",
    ),
}

BEHAVIOR_RULES = (
    (
        "accessibility_service",
        "Accessibility service",
        {"android.permission.BIND_ACCESSIBILITY_SERVICE"},
        {"android.accessibilityservice.AccessibilityService"},
    ),
    (
        "device_admin",
        "Device administrator",
        {"android.permission.BIND_DEVICE_ADMIN"},
        {"android.app.action.DEVICE_ADMIN_ENABLED"},
    ),
    (
        "vpn_service",
        "VPN service",
        {"android.permission.BIND_VPN_SERVICE"},
        {"android.net.VpnService"},
    ),
    (
        "notification_listener",
        "Notification listener",
        {"android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"},
        {"android.service.notification.NotificationListenerService"},
    ),
    (
        "boot_start",
        "Starts after device boot",
        {"android.permission.RECEIVE_BOOT_COMPLETED"},
        {
            "android.intent.action.BOOT_COMPLETED",
            "android.intent.action.LOCKED_BOOT_COMPLETED",
        },
    ),
    (
        "firebase_messaging",
        "Firebase messaging service",
        set(),
        {"com.google.firebase.MESSAGING_EVENT"},
    ),
)


def android_attribute(element: etree._Element, name: str) -> str | None:
    return element.get(f"{ANDROID}{name}")


def parse_boolean(value: str | None) -> bool | None:
    if value is None:
        return None
    return value.lower() == "true"


def qualify_component_name(package_name: str, name: str) -> str:
    if name.startswith("."):
        return f"{package_name}{name}"
    if "." not in name:
        return f"{package_name}.{name}"
    return name


def parse_intent_filter(element: etree._Element) -> dict[str, Any]:
    actions = [
        android_attribute(child, "name")
        for child in element.findall("action")
        if android_attribute(child, "name")
    ]
    categories = [
        android_attribute(child, "name")
        for child in element.findall("category")
        if android_attribute(child, "name")
    ]
    data_entries = []
    for child in element.findall("data"):
        entry = {
            key: android_attribute(child, key)
            for key in (
                "scheme",
                "host",
                "port",
                "path",
                "pathPrefix",
                "pathPattern",
                "mimeType",
            )
        }
        data_entries.append(
            {key: value for key, value in entry.items() if value is not None}
        )
    return {
        "actions": actions,
        "categories": categories,
        "data": data_entries,
    }


def component_records(
    manifest: etree._Element, package_name: str
) -> list[dict[str, Any]]:
    application = manifest.find("application")
    if application is None:
        return []
    records = []
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for element in application.findall(tag):
            raw_name = android_attribute(element, "name")
            if not raw_name:
                continue
            filters = [
                parse_intent_filter(item)
                for item in element.findall("intent-filter")
            ]
            explicit_exported = parse_boolean(
                android_attribute(element, "exported")
            )
            if explicit_exported is not None:
                exported = explicit_exported
                exported_basis = "explicit"
            elif tag != "provider" and filters:
                exported = True
                exported_basis = "inferred_from_intent_filter"
            else:
                exported = None
                exported_basis = "not_declared"
            deep_links = [
                data
                for intent_filter in filters
                for data in intent_filter["data"]
                if data.get("scheme") or data.get("host")
            ]
            records.append(
                {
                    "kind": tag.replace("-", " "),
                    "name": qualify_component_name(package_name, raw_name),
                    "exported": exported,
                    "exported_basis": exported_basis,
                    "permission": android_attribute(element, "permission"),
                    "intent_filters": filters,
                    "deep_links": deep_links,
                    "claim_label": "Found in APK",
                }
            )
    return records


def permission_records(permissions: list[str]) -> list[dict[str, Any]]:
    records = []
    for permission in sorted(set(permissions)):
        group, risk, explanation = HIGH_RISK_PERMISSIONS.get(
            permission,
            (
                "Other requested access",
                "standard",
                "Declared in the application manifest.",
            ),
        )
        records.append(
            {
                "name": permission,
                "short_name": permission.rsplit(".", 1)[-1].replace("_", " "),
                "group": group,
                "risk": risk,
                "explanation": explanation,
                "claim_label": "Requested by APK",
            }
        )
    return records


def behavior_records(
    permissions: list[str], components: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    permission_set = set(permissions)
    component_permissions = {
        item["permission"] for item in components if item["permission"]
    }
    actions = {
        action
        for component in components
        for intent_filter in component["intent_filters"]
        for action in intent_filter["actions"]
    }
    records = []
    for behavior_id, label, permission_rules, action_rules in BEHAVIOR_RULES:
        matched_permissions = sorted(
            (permission_set | component_permissions) & permission_rules
        )
        matched_actions = sorted(actions & action_rules)
        if matched_permissions or matched_actions:
            records.append(
                {
                    "id": behavior_id,
                    "label": label,
                    "evidence": [*matched_permissions, *matched_actions],
                    "claim_label": "Found in APK",
                }
            )
    if "android.permission.SYSTEM_ALERT_WINDOW" in permission_set:
        records.append(
            {
                "id": "screen_overlay",
                "label": "Screen overlay permission",
                "evidence": ["android.permission.SYSTEM_ALERT_WINDOW"],
                "claim_label": "Requested by APK",
            }
        )
    return records


def certificate_records(apk: APK) -> list[dict[str, Any]]:
    records = []
    for certificate in apk.get_certificates():
        validity = certificate["tbs_certificate"]["validity"]
        subject = certificate.subject.human_friendly
        records.append(
            {
                "sha256": certificate.sha256.hex(),
                "sha1": certificate.sha1.hex(),
                "subject": subject,
                "issuer": certificate.issuer.human_friendly,
                "serial_number": str(certificate.serial_number),
                "signature_algorithm": certificate.signature_algo,
                "hash_algorithm": certificate.hash_algo,
                "valid_from": validity["not_before"].native.isoformat(),
                "valid_until": validity["not_after"].native.isoformat(),
                "debug_certificate": "android debug" in subject.lower(),
                "claim_label": "Found in APK",
            }
        )
    return records


def safe_extract(
    label: str,
    operation,
    default,
    partial_reasons: list[str],
):
    try:
        return operation()
    except Exception as error:
        partial_reasons.append(
            f"{label} extraction failed: {type(error).__name__}."
        )
        return default


def run_apksigner(apk_path: Path, output_directory: Path) -> dict[str, Any]:
    executable = shutil.which("apksigner")
    if not executable:
        return {
            "status": "not_available",
            "tool": "apksigner",
            "detail": (
                "Signature schemes were detected, but integrity was not "
                "independently verified because apksigner is unavailable."
            ),
            "schemes": {},
        }
    try:
        completed = subprocess.run(
            [
                executable,
                "verify",
                "--verbose",
                "--print-certs",
                str(apk_path),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        detail = f"apksigner could not complete: {type(error).__name__}"
        (output_directory / "apksigner.txt").write_text(
            detail, encoding="utf-8"
        )
        return {
            "status": "failed",
            "tool": "apksigner",
            "detail": detail,
            "schemes": {},
        }

    raw_output = "\n".join(
        part for part in (completed.stdout, completed.stderr) if part
    )
    (output_directory / "apksigner.txt").write_text(
        raw_output, encoding="utf-8"
    )
    schemes: dict[str, bool] = {}
    for line in raw_output.splitlines():
        normalized = line.strip().lower()
        if not normalized.startswith("verified using v"):
            continue
        scheme = normalized.split(" scheme", 1)[0].replace(
            "verified using ", ""
        )
        schemes[scheme] = normalized.endswith(": true")
    return {
        "status": "verified" if completed.returncode == 0 else "failed",
        "tool": "apksigner",
        "detail": (
            "APK signature integrity verified."
            if completed.returncode == 0
            else "APK signature integrity verification failed."
        ),
        "schemes": schemes,
    }


def analyze(apk_path: Path, output_directory: Path) -> dict[str, Any]:
    logger.remove()
    output_directory.mkdir(parents=True, exist_ok=True)
    tool_version = version("androguard")
    apk = APK(str(apk_path))
    manifest = apk.get_android_manifest_xml()
    manifest_path = output_directory / "manifest.xml"
    manifest_path.write_bytes(
        etree.tostring(
            manifest,
            encoding="utf-8",
            xml_declaration=True,
            pretty_print=True,
        )
    )

    package_name = apk.get_package()
    partial_reasons: list[str] = []
    permissions = safe_extract(
        "Permission",
        apk.get_permissions,
        [],
        partial_reasons,
    )
    components = component_records(manifest, package_name)
    files = safe_extract("File inventory", apk.get_files, [], partial_reasons)
    native_libraries = sorted(
        item for item in files if item.startswith("lib/") and item.endswith(".so")
    )
    architectures = sorted(
        {item.split("/", 2)[1] for item in native_libraries}
    )
    dex_files = sorted(
        item
        for item in files
        if item.startswith("classes") and item.endswith(".dex")
    )
    application = manifest.find("application")
    configuration = {
        "debuggable": parse_boolean(
            android_attribute(application, "debuggable")
            if application is not None
            else None
        ),
        "allow_backup": parse_boolean(
            android_attribute(application, "allowBackup")
            if application is not None
            else None
        ),
        "uses_cleartext_traffic": parse_boolean(
            android_attribute(application, "usesCleartextTraffic")
            if application is not None
            else None
        ),
        "network_security_config": (
            android_attribute(application, "networkSecurityConfig")
            if application is not None
            else None
        ),
    }
    detected_schemes = {
        "v1": safe_extract(
            "V1 signature", apk.is_signed_v1, None, partial_reasons
        ),
        "v2": safe_extract(
            "V2 signature", apk.is_signed_v2, None, partial_reasons
        ),
        "v3": safe_extract(
            "V3 signature", apk.is_signed_v3, None, partial_reasons
        ),
        "v4": None,
    }
    integrity = run_apksigner(apk_path, output_directory)
    if integrity["status"] != "verified":
        partial_reasons.append(integrity["detail"])
    advanced = analyze_advanced(
        apk_path,
        output_directory,
        package_name,
        partial_reasons,
    )
    advanced["adapters"][0]["engine_version"] = tool_version

    result = {
        "tool": {"name": "Androguard", "version": tool_version},
        "identity": {
            "app_name": safe_extract(
                "App name", apk.get_app_name, None, partial_reasons
            )
            or None,
            "package_name": package_name,
            "version_name": apk.get_androidversion_name() or None,
            "version_code": apk.get_androidversion_code() or None,
            "minimum_sdk": apk.get_min_sdk_version() or None,
            "target_sdk": apk.get_target_sdk_version() or None,
            "main_activity": apk.get_main_activity(),
            "architectures": architectures,
            "dex_files": dex_files,
            "native_libraries": native_libraries,
            "claim_label": "Found in APK",
        },
        "signature": {
            "signed": safe_extract(
                "Signing state", apk.is_signed, False, partial_reasons
            ),
            "detected_schemes": detected_schemes,
            "integrity_verification": integrity,
            "certificates": safe_extract(
                "Signing certificate",
                lambda: certificate_records(apk),
                [],
                partial_reasons,
            ),
            "claim_label": "Found in APK",
        },
        "permissions": permission_records(permissions),
        "components": components,
        "behaviors": behavior_records(permissions, components),
        "configuration": configuration,
        "advanced": advanced,
        "partial_reasons": partial_reasons,
    }
    (output_directory / "result.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=True),
        encoding="utf-8",
    )
    return result


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Extract core APK evidence.")
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


if __name__ == "__main__":
    arguments = parse_args()
    analyze(arguments.apk.resolve(strict=True), arguments.output_dir.resolve())
