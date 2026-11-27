"""Pure-Python static APK & XAPK security analysis engine."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from typing import Any

from axml_parser import AxmlNode, AxmlParseError, parse_axml, resolve_resource_strings

MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_ARSC_BYTES = 40 * 1024 * 1024
MAX_NETSEC_BYTES = 1 * 1024 * 1024
MAX_XAPK_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_BASE_APK_BYTES = 150 * 1024 * 1024
MAX_ZIP_ENTRIES = 60_000

ANDROID_SDK_NAMES: dict[int, str] = {
    16: "Android 4.1 (Jelly Bean)",
    17: "Android 4.2 (Jelly Bean)",
    18: "Android 4.3 (Jelly Bean)",
    19: "Android 4.4 (KitKat)",
    21: "Android 5.0 (Lollipop)",
    22: "Android 5.1 (Lollipop)",
    23: "Android 6.0 (Marshmallow)",
    24: "Android 7.0 (Nougat)",
    25: "Android 7.1 (Nougat)",
    26: "Android 8.0 (Oreo)",
    27: "Android 8.1 (Oreo)",
    28: "Android 9 (Pie)",
    29: "Android 10",
    30: "Android 11",
    31: "Android 12",
    32: "Android 12L",
    33: "Android 13",
    34: "Android 14",
    35: "Android 15",
    36: "Android 16",
}

PERMISSION_CATALOG: dict[str, dict[str, Any]] = {
    "READ_SMS": {
        "tier": "High",
        "category": "SMS & Messaging",
        "description": "Allows the application to read SMS messages stored on the device.",
        "contextualNote": "Legitimate for SMS clients or OTP auto-fill helpers; risky if requested by unrelated utilities because it exposes two-factor codes and private texts.",
        "scoreImpact": 6,
    },
    "RECEIVE_SMS": {
        "tier": "High",
        "category": "SMS & Messaging",
        "description": "Allows the application to monitor and process incoming SMS messages.",
        "contextualNote": "Requires justification against core app features. Apps using SMS OTP verification should prefer the SMS Retriever API.",
        "scoreImpact": 5,
    },
    "SEND_SMS": {
        "tier": "High",
        "category": "SMS & Messaging",
        "description": "Allows the application to send SMS messages without user intervention.",
        "contextualNote": "High abuse potential for toll fraud or phishing if misused. Verify that sending SMS is an explicit user-initiated workflow.",
        "scoreImpact": 6,
    },
    "READ_CALL_LOG": {
        "tier": "High",
        "category": "Call & Telephony",
        "description": "Allows reading incoming and outgoing call history.",
        "contextualNote": "Restricted by Play policy to default dialers and caller-ID apps. Any other app requesting call log access warrants careful review.",
        "scoreImpact": 5,
    },
    "WRITE_CALL_LOG": {
        "tier": "High",
        "category": "Call & Telephony",
        "description": "Allows modifying or deleting entries in the device call log.",
        "contextualNote": "Rarely needed outside system dialer replacements.",
        "scoreImpact": 5,
    },
    "REQUEST_INSTALL_PACKAGES": {
        "tier": "High",
        "category": "App Installation",
        "description": "Allows the application to prompt installation of external APK packages.",
        "contextualNote": "Expected for app stores or enterprise MDM clients, but a major risk indicator in regular consumer apps because it enables secondary payload delivery.",
        "scoreImpact": 6,
    },
    "SYSTEM_ALERT_WINDOW": {
        "tier": "High",
        "category": "UI Overlay",
        "description": "Allows drawing overlay windows on top of other running applications.",
        "contextualNote": "Used legitimately by screen recorders or chat heads, but can enable tapjacking or credential overlay phishing if abused.",
        "scoreImpact": 5,
    },
    "BIND_ACCESSIBILITY_SERVICE": {
        "tier": "High",
        "category": "Accessibility",
        "description": "Allows binding to Android accessibility services capable of reading screen content.",
        "contextualNote": "Intended strictly for assistive technologies; verify clear user disclosure.",
        "scoreImpact": 6,
    },
    "MANAGE_EXTERNAL_STORAGE": {
        "tier": "High",
        "category": "Device Storage",
        "description": "Grants broad read and write access across all shared storage directories.",
        "contextualNote": "Appropriate for file managers or backup utilities; most apps should use scoped storage or the system picker.",
        "scoreImpact": 5,
    },
    "ACCESS_BACKGROUND_LOCATION": {
        "tier": "High",
        "category": "Location",
        "description": "Allows continuous location access even when the app is closed or backgrounded.",
        "contextualNote": "Justified for navigation, fitness tracking, or geofencing; otherwise violates least-privilege privacy expectations.",
        "scoreImpact": 5,
    },
    "READ_CONTACTS": {
        "tier": "Medium",
        "category": "Contacts & Identity",
        "description": "Allows reading the user address book and contact metadata.",
        "contextualNote": "Normal for messaging or social apps; confirm whether contacts are uploaded off-device.",
        "scoreImpact": 3,
    },
    "WRITE_CONTACTS": {
        "tier": "Medium",
        "category": "Contacts & Identity",
        "description": "Allows creating, modifying, or deleting device contacts.",
        "contextualNote": "Verify contact modification is an explicit, user-triggered action.",
        "scoreImpact": 3,
    },
    "RECORD_AUDIO": {
        "tier": "Medium",
        "category": "Camera & Microphone",
        "description": "Allows capturing audio from the device microphone.",
        "contextualNote": "Expected in voice notes, calls, or media apps. Confirm runtime permission prompts.",
        "scoreImpact": 3,
    },
    "CAMERA": {
        "tier": "Medium",
        "category": "Camera & Microphone",
        "description": "Allows capturing photos and video via device cameras.",
        "contextualNote": "Common for QR scanners, profile photos, and video calls.",
        "scoreImpact": 3,
    },
    "ACCESS_FINE_LOCATION": {
        "tier": "Medium",
        "category": "Location",
        "description": "Allows access to precise GPS and Wi-Fi location coordinates.",
        "contextualNote": "Appropriate for maps, delivery, or local search; consider ACCESS_COARSE_LOCATION if approximate accuracy suffices.",
        "scoreImpact": 3,
    },
    "ACCESS_COARSE_LOCATION": {
        "tier": "Medium",
        "category": "Location",
        "description": "Allows approximate location derived from network sources.",
        "contextualNote": "Lower privacy impact than precise GPS, though still requires runtime consent.",
        "scoreImpact": 2,
    },
    "READ_PHONE_STATE": {
        "tier": "Medium",
        "category": "Call & Telephony",
        "description": "Allows reading phone state, carrier info, and device identifiers on older SDKs.",
        "contextualNote": "Often requested by legacy analytics SDKs; ensure non-resettable IDs are not used for tracking.",
        "scoreImpact": 2,
    },
    "CALL_PHONE": {
        "tier": "Medium",
        "category": "Call & Telephony",
        "description": "Allows initiating phone calls directly without opening the dialer confirmation.",
        "contextualNote": "Prefer ACTION_DIAL intent so the user confirms every call.",
        "scoreImpact": 3,
    },
    "QUERY_ALL_PACKAGES": {
        "tier": "Medium",
        "category": "App Inventory",
        "description": "Allows querying the full list of installed applications on the device.",
        "contextualNote": "Prefer targeted <queries> declarations in AndroidManifest.xml.",
        "scoreImpact": 3,
    },
    "READ_EXTERNAL_STORAGE": {
        "tier": "Medium",
        "category": "Device Storage",
        "description": "Allows reading shared external storage files (deprecated on Android 13+).",
        "contextualNote": "Prefer granular media permissions or the Storage Access Framework.",
        "scoreImpact": 2,
    },
    "WRITE_EXTERNAL_STORAGE": {
        "tier": "Medium",
        "category": "Device Storage",
        "description": "Allows writing to shared external storage on older APIs.",
        "contextualNote": "Set android:maxSdkVersion='28' or '29' if only needed for legacy Android versions.",
        "scoreImpact": 2,
    },
    "WRITE_SETTINGS": {
        "tier": "Medium",
        "category": "System Configuration",
        "description": "Allows modifying global system settings such as brightness or ringtone.",
        "contextualNote": "Requires special approval in Settings; confirm necessity.",
        "scoreImpact": 3,
    },
    "RECEIVE_BOOT_COMPLETED": {
        "tier": "Standard",
        "category": "Background Lifecycle",
        "description": "Allows the app to run background initialization after device reboot.",
        "contextualNote": "Common for alarms, messaging sync, and reminders.",
        "scoreImpact": 1,
    },
    "INTERNET": {
        "tier": "Standard",
        "category": "Network",
        "description": "Allows opening network sockets and communicating over the internet.",
        "contextualNote": "Standard for connected apps; security depends on enforcing HTTPS/TLS.",
        "scoreImpact": 0,
    },
    "ACCESS_NETWORK_STATE": {
        "tier": "Standard",
        "category": "Network",
        "description": "Allows checking whether Wi-Fi or cellular connectivity is available.",
        "contextualNote": "Benign diagnostic capability used for offline-aware networking.",
        "scoreImpact": 0,
    },
}

KNOWN_SPLIT_ABIS: dict[str, str] = {
    "arm64_v8a": "arm64-v8a",
    "armeabi_v7a": "armeabi-v7a",
    "armeabi": "armeabi",
    "x86_64": "x86_64",
    "x86": "x86",
}


class ApkValidationError(Exception):
    """Raised when an uploaded package is invalid, malformed, or unsafe."""


def _format_sdk_label(sdk: int | None) -> str:
    if sdk is None:
        return "Not specified"
    name = ANDROID_SDK_NAMES.get(sdk)
    return f"API {sdk} ({name})" if name else f"API {sdk}"


def _verify_zip_magic(file_path: str) -> None:
    with open(file_path, "rb") as fh:
        header = fh.read(4)
    if len(header) < 4:
        raise ApkValidationError("The uploaded file is empty or truncated.")
    if header not in (b"PK\x03\x04", b"PK\x05\x06"):
        raise ApkValidationError(
            "Invalid APK file signature. An APK or XAPK must be a valid ZIP-based Android package."
        )


def _compute_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _detect_apk_signing_block_v2_v3(file_path: str, file_size: int) -> bool:
    scan_size = min(file_size, 2 * 1024 * 1024)
    if scan_size < 32:
        return False
    with open(file_path, "rb") as fh:
        fh.seek(max(0, file_size - scan_size))
        tail = fh.read(scan_size)
    return b"APK Sig Block 42" in tail


def _read_zip_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes:
    if info.file_size > max_bytes:
        raise ApkValidationError(f"Entry {info.filename} exceeds safe analysis size limit.")
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as stream:
        while chunk := stream.read(65536):
            total += len(chunk)
            if total > max_bytes:
                raise ApkValidationError(f"Entry {info.filename} exceeded decompressed size cap.")
            chunks.append(chunk)
    return b"".join(chunks)


def _classify_permission(full_perm: str) -> dict[str, Any]:
    trimmed = full_perm.strip()
    short_name = trimmed.rsplit(".", 1)[-1] if "." in trimmed else trimmed
    entry = PERMISSION_CATALOG.get(short_name)
    if entry:
        return {
            "name": trimmed,
            "shortName": short_name,
            "tier": entry["tier"],
            "category": entry["category"],
            "description": entry["description"],
            "contextualNote": entry["contextualNote"],
            "scoreImpact": entry["scoreImpact"],
        }
    return {
        "name": trimmed,
        "shortName": short_name,
        "tier": "Standard",
        "category": "Platform Permission" if trimmed.startswith("android.permission.") else "Custom / Third-Party",
        "description": (
            "Standard Android platform permission."
            if trimmed.startswith("android.permission.")
            else "Application-defined or third-party SDK permission."
        ),
        "contextualNote": "Review against the principle of least privilege to ensure only required capabilities are declared.",
        "scoreImpact": 0,
    }


def _attr_str(node: AxmlNode, name: str) -> str | None:
    val = node.attributes.get(name)
    return None if val is None else str(val)


def _attr_bool(node: AxmlNode, name: str) -> bool | None:
    val = node.attributes.get(name)
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    s = str(val).strip().lower()
    if s == "true":
        return True
    if s == "false":
        return False
    return None


def _attr_int(node: AxmlNode, name: str) -> int | None:
    val = node.attributes.get(name)
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    try:
        return int(str(val), 10)
    except ValueError:
        return None


def _extract_intent_actions(comp_node: AxmlNode) -> tuple[bool, list[str], bool]:
    has_intent_filter = False
    actions: list[str] = []
    categories: list[str] = []

    for child in comp_node.children:
        if child.tag == "intent-filter":
            has_intent_filter = True
            for sub in child.children:
                if sub.tag == "action":
                    act = _attr_str(sub, "name")
                    if act:
                        actions.append(act)
                elif sub.tag == "category":
                    cat = _attr_str(sub, "name")
                    if cat:
                        categories.append(cat)

    is_launcher = (
        "android.intent.action.MAIN" in actions
        and "android.intent.category.LAUNCHER" in categories
    )
    return has_intent_filter, actions, is_launcher


def _resolve_component_name(raw_name: str | None, package_name: str) -> str:
    if not raw_name:
        return "(unnamed component)"
    if raw_name.startswith("."):
        return f"{package_name}{raw_name}"
    if "." not in raw_name and package_name and package_name != "unknown.package":
        return f"{package_name}.{raw_name}"
    return raw_name


def _inspect_network_security_config(netsec_buf: bytes) -> dict[str, Any]:
    findings: list[str] = []
    cleartext_permitted = False
    trusts_user_certs = False

    try:
        root = parse_axml(netsec_buf)

        def walk(node: AxmlNode) -> None:
            nonlocal cleartext_permitted, trusts_user_certs
            if _attr_bool(node, "cleartextTrafficPermitted") is True:
                cleartext_permitted = True
                findings.append(
                    f"<{node.tag}> sets cleartextTrafficPermitted=\"true\", allowing unencrypted HTTP traffic."
                )
            if node.tag == "certificates" and _attr_str(node, "src") == "user":
                trusts_user_certs = True
                findings.append(
                    'Trust-anchors include user-installed CA certificates (src="user"), enabling easier TLS interception on devices with custom CAs.'
                )
            for c in node.children:
                walk(c)

        walk(root)
    except Exception:
        findings.append("Network security config XML is present but could not be parsed as binary XML.")

    return {
        "cleartext_permitted": cleartext_permitted,
        "trusts_user_certs": trusts_user_certs,
        "findings": findings,
    }


def analyze_apk_file(file_path: str, original_filename: str, file_size: int) -> dict[str, Any]:
    _verify_zip_magic(file_path)
    sha256 = _compute_sha256(file_path)
    has_v2_v3 = _detect_apk_signing_block_v2_v3(file_path, file_size)

    manifest_buf: bytes | None = None
    arsc_buf: bytes | None = None
    netsec_buf: bytes | None = None
    netsec_path: str | None = None
    dex_count = 0
    abi_set: set[str] = set()
    has_v1_sig = False
    suspicious_entries: list[str] = []

    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()
            total_entries = len(infos)
            if total_entries > MAX_ZIP_ENTRIES:
                raise ApkValidationError("APK entry count exceeds safety limit.")

            for info in infos:
                name = info.filename
                if ".." in name or name.startswith("/"):
                    suspicious_entries.append(name)

                if re.match(r"^classes\d*\.dex$", name, re.IGNORECASE):
                    dex_count += 1
                elif name.startswith("lib/") and name.endswith(".so"):
                    parts = name.split("/")
                    if len(parts) >= 3 and parts[1]:
                        abi_set.add(parts[1])
                elif re.match(r"^META-INF/[^/]+\.(RSA|DSA|EC)$", name, re.IGNORECASE):
                    has_v1_sig = True

                if name == "AndroidManifest.xml" and manifest_buf is None:
                    manifest_buf = _read_zip_member_bounded(zf, info, MAX_MANIFEST_BYTES)
                elif name == "resources.arsc" and arsc_buf is None:
                    try:
                        arsc_buf = _read_zip_member_bounded(zf, info, MAX_ARSC_BYTES)
                    except ApkValidationError:
                        arsc_buf = None
                elif name in ("res/xml/network_security_config.xml", "res/xml/network_config.xml") and netsec_buf is None:
                    netsec_buf = _read_zip_member_bounded(zf, info, MAX_NETSEC_BYTES)
                    netsec_path = name
    except zipfile.BadZipFile as exc:
        raise ApkValidationError("Unable to parse APK archive. The file may be corrupted or not a valid APK.") from exc

    if not manifest_buf:
        raise ApkValidationError(
            "Missing AndroidManifest.xml. The uploaded archive does not appear to be a valid Android APK."
        )

    try:
        manifest_root = parse_axml(manifest_buf)
    except AxmlParseError as exc:
        raise ApkValidationError(f"Failed to parse AndroidManifest.xml: {exc}") from exc

    if manifest_root.tag != "manifest":
        raise ApkValidationError(
            f"Expected <manifest> root tag in AndroidManifest.xml, found <{manifest_root.tag}>."
        )

    package_name = _attr_str(manifest_root, "package") or "unknown.package"
    version_code = _attr_int(manifest_root, "versionCode")
    version_name = _attr_str(manifest_root, "versionName")

    min_sdk: int | None = None
    target_sdk: int | None = None
    raw_permissions: set[str] = set()
    application_node: AxmlNode | None = None

    for child in manifest_root.children:
        if child.tag == "uses-sdk":
            min_sdk = _attr_int(child, "minSdkVersion")
            target_sdk = _attr_int(child, "targetSdkVersion")
        elif child.tag in ("uses-permission", "uses-permission-sdk-23"):
            perm_name = _attr_str(child, "name")
            if perm_name:
                raw_permissions.add(perm_name)
        elif child.tag == "application":
            application_node = child

    app_name = package_name
    raw_label = _attr_str(application_node, "label") if application_node else None
    if raw_label:
        if raw_label.startswith("@0x"):
            try:
                target_id = int(raw_label[1:], 16) & 0xFFFFFFFF
                if arsc_buf:
                    resolved = resolve_resource_strings(arsc_buf, {target_id})
                    if resolved.get(target_id, "").strip():
                        app_name = resolved[target_id].strip()
            except ValueError:
                pass
        elif raw_label.strip():
            app_name = raw_label.strip()

    debuggable = _attr_bool(application_node, "debuggable") is True if application_node else False
    allow_backup = _attr_bool(application_node, "allowBackup") if application_node else None
    uses_cleartext = _attr_bool(application_node, "usesCleartextTraffic") if application_node else None
    netsec_attr = _attr_str(application_node, "networkSecurityConfig") if application_node else None

    signing_schemes: list[str] = []
    if has_v1_sig:
        signing_schemes.append("v1 (JAR Signing)")
    if has_v2_v3:
        signing_schemes.append("v2/v3 (APK Signature Block)")

    tier_order = {"High": 0, "Medium": 1, "Standard": 2}
    permissions = sorted(
        (_classify_permission(p) for p in raw_permissions),
        key=lambda p: (tier_order[p["tier"]], p["shortName"]),
    )

    component_totals = {"activities": 0, "services": 0, "receivers": 0, "providers": 0}
    exported_components: list[dict[str, Any]] = []

    if application_node:
        for comp in application_node.children:
            comp_type: str | None = None
            if comp.tag in ("activity", "activity-alias"):
                comp_type = "activity"
                component_totals["activities"] += 1
            elif comp.tag == "service":
                comp_type = "service"
                component_totals["services"] += 1
            elif comp.tag == "receiver":
                comp_type = "receiver"
                component_totals["receivers"] += 1
            elif comp.tag == "provider":
                comp_type = "provider"
                component_totals["providers"] += 1

            if not comp_type:
                continue
            if _attr_bool(comp, "enabled") is False:
                continue

            explicit_exported = _attr_bool(comp, "exported")
            has_intent_filter, actions, is_launcher = _extract_intent_actions(comp)
            comp_name = _resolve_component_name(_attr_str(comp, "name"), package_name)
            perm_guard = (
                _attr_str(comp, "permission")
                or _attr_str(comp, "readPermission")
                or _attr_str(comp, "writePermission")
            )

            is_exported = False
            exported_reason = "explicit"
            if explicit_exported is True:
                is_exported = True
                exported_reason = "explicit"
            elif explicit_exported is None:
                if comp_type == "provider":
                    eff_target = target_sdk if target_sdk is not None else (min_sdk if min_sdk is not None else 16)
                    if eff_target < 17:
                        is_exported = True
                        exported_reason = "legacy-provider"
                elif has_intent_filter:
                    is_exported = True
                    exported_reason = "intent-filter"

            if not is_exported:
                continue

            if comp_type == "activity" and is_launcher:
                risk_level = "Expected"
                note = "Main launcher activity required for Android home screen entry."
            elif perm_guard:
                risk_level = "Low"
                note = f"Protected by permission guard ({perm_guard}). Verify permission protectionLevel is signature or dangerous."
            elif comp_type == "provider":
                risk_level = "High"
                note = "Exported ContentProvider without read/write permission guard. May expose app data or SQLite/file endpoints to other installed apps."
            elif comp_type in ("service", "receiver"):
                risk_level = "High"
                note = f"Exported {comp_type} without an android:permission attribute. Any installed app can invoke or send intents to this component."
            else:
                risk_level = "Medium"
                note = "Additional exported Activity without permission guard. Review intent extras and deep-link URI handling."

            exported_components.append(
                {
                    "type": comp_type,
                    "name": comp_name,
                    "exportedReason": exported_reason,
                    "permission": perm_guard,
                    "hasIntentFilter": has_intent_filter,
                    "intentActions": actions,
                    "isLauncher": is_launcher,
                    "riskLevel": risk_level,
                    "note": note,
                }
            )

    netsec_res = (
        _inspect_network_security_config(netsec_buf)
        if netsec_buf
        else {"cleartext_permitted": False, "trusts_user_certs": False, "findings": []}
    )

    findings: list[dict[str, Any]] = []
    config_score = 0
    component_score = 0

    if suspicious_entries:
        config_score += 15
        findings.append(
            {
                "id": "zip-path-traversal",
                "title": "Suspicious Archive Entry Paths Detected",
                "severity": "High",
                "category": "Archive Integrity",
                "evidence": f'{len(suspicious_entries)} entry path(s) containing ".." or leading "/"',
                "explanation": "The APK ZIP directory contains relative parent traversal or absolute path characters.",
                "whyItMatters": "Malformed ZIP paths can indicate tampering or Zip Slip payloads.",
                "recommendation": "Inspect the build pipeline and reject APKs whose archive entries escape the package root.",
                "scoreImpact": 15,
            }
        )

    if debuggable:
        config_score += 25
        findings.append(
            {
                "id": "manifest-debuggable",
                "title": 'Application Is Debuggable (android:debuggable="true")',
                "severity": "High",
                "category": "Manifest Configuration",
                "evidence": '<application android:debuggable="true">',
                "explanation": "The AndroidManifest.xml enables debugging on the compiled application package.",
                "whyItMatters": "An attacker with ADB access can attach a debugger, inspect memory, bypass checks, and extract app secrets.",
                "recommendation": 'Ensure release builds explicitly set android:debuggable="false" or omit it in release variants.',
                "scoreImpact": 25,
            }
        )

    implicit_cleartext = (
        uses_cleartext is None
        and target_sdk is not None
        and target_sdk <= 27
        and not netsec_attr
    )
    if uses_cleartext is True or netsec_res["cleartext_permitted"] or implicit_cleartext:
        pts = 18 if (uses_cleartext is True or netsec_res["cleartext_permitted"]) else 12
        config_score += pts
        evidence = (
            'android:usesCleartextTraffic="true"'
            if uses_cleartext is True
            else f'{netsec_path or "network_security_config"} allows cleartextTrafficPermitted="true"'
            if netsec_res["cleartext_permitted"]
            else f"targetSdkVersion={target_sdk} (Android <= 8.1 defaults cleartext traffic to true)"
        )
        findings.append(
            {
                "id": "cleartext-traffic",
                "title": "Cleartext HTTP Network Traffic Permitted",
                "severity": "High",
                "category": "Network Security",
                "evidence": evidence,
                "explanation": "The application configuration permits unencrypted HTTP network connections instead of strictly enforcing HTTPS/TLS.",
                "whyItMatters": "Unencrypted traffic on shared networks can be eavesdropped or altered via Man-in-the-Middle attacks.",
                "recommendation": 'Set android:usesCleartextTraffic="false" and configure a strict network_security_config.xml enforcing HTTPS.',
                "scoreImpact": pts,
            }
        )

    if netsec_res["trusts_user_certs"]:
        config_score += 14
        findings.append(
            {
                "id": "user-ca-trust",
                "title": "Network Security Config Trusts User-Installed CAs",
                "severity": "Medium",
                "category": "Network Security",
                "evidence": f'{netsec_path or "network_security_config.xml"} (<certificates src="user" />)',
                "explanation": "The network security configuration explicitly trusts user-installed Certificate Authorities.",
                "whyItMatters": "Trusting user CAs makes TLS interception easier on compromised devices.",
                "recommendation": "Restrict user CA trust strictly to <debug-overrides> blocks in production builds.",
                "scoreImpact": 14,
            }
        )

    effective_backup = allow_backup is True or (
        allow_backup is None and (target_sdk is None or target_sdk < 31)
    )
    if effective_backup:
        pts = 10 if allow_backup is True else 6
        config_score += pts
        findings.append(
            {
                "id": "allow-backup",
                "title": "Application Data Backup Enabled (android:allowBackup)",
                "severity": "Medium",
                "category": "Data Storage & Backup",
                "evidence": (
                    '<application android:allowBackup="true">'
                    if allow_backup is True
                    else "android:allowBackup not set (defaults to true for legacy compatibility)"
                ),
                "explanation": "Android Auto Backup or ADB backup may back up SharedPreferences, local SQLite databases, and private files.",
                "whyItMatters": "If sensitive tokens or session data are stored unencrypted, backups could expose them.",
                "recommendation": 'Set android:allowBackup="false" for security-sensitive apps or exclude sensitive files via backup rules.',
                "scoreImpact": pts,
            }
        )

    if not signing_schemes:
        config_score += 20
        findings.append(
            {
                "id": "unsigned-apk",
                "title": "No Standard APK Signature Detected",
                "severity": "High",
                "category": "Code Signing",
                "evidence": "No META-INF/*.RSA|DSA|EC certificate or APK Sig Block 42 found",
                "explanation": "The package lacks recognizable v1 JAR or v2/v3 APK signing blocks.",
                "whyItMatters": "Unsigned APKs cannot be installed on standard Android devices and cannot prove publisher integrity.",
                "recommendation": "Sign all release APKs using apksigner with APK Signature Scheme v2 and v3 enabled.",
                "scoreImpact": 20,
            }
        )
    elif not has_v2_v3:
        config_score += 8
        findings.append(
            {
                "id": "v1-only-signature",
                "title": "Legacy v1-Only APK Signature",
                "severity": "Medium",
                "category": "Code Signing",
                "evidence": "META-INF v1 signature present without APK Signature Scheme v2/v3 block",
                "explanation": "The APK appears signed only with legacy JAR v1 signing without whole-file v2/v3 protection.",
                "whyItMatters": "v1-only signatures do not protect all ZIP metadata headers against archive tampering.",
                "recommendation": "Enable APK Signature Scheme v2 and v3 in release signing configuration.",
                "scoreImpact": 8,
            }
        )

    if target_sdk is not None and target_sdk < 30:
        pts = 10 if target_sdk < 26 else 6
        config_score += pts
        findings.append(
            {
                "id": "outdated-target-sdk",
                "title": f"Outdated Target SDK Version (API {target_sdk})",
                "severity": "Medium" if target_sdk < 26 else "Low",
                "category": "Platform Hardening",
                "evidence": f'<uses-sdk android:targetSdkVersion="{target_sdk}">',
                "explanation": f"The app targets {_format_sdk_label(target_sdk)}, missing modern Android runtime security defaults.",
                "whyItMatters": "Modern targetSdk levels enforce scoped storage, mandatory android:exported declarations, and tighter intent rules.",
                "recommendation": "Update targetSdkVersion to API 34+ (Android 14/15) and verify runtime behavior.",
                "scoreImpact": pts,
            }
        )

    unguarded_high = [c for c in exported_components if c["riskLevel"] == "High"]
    unguarded_med = [c for c in exported_components if c["riskLevel"] == "Medium"]

    if unguarded_high:
        pts = min(25, len(unguarded_high) * 8)
        component_score += pts
        findings.append(
            {
                "id": "unguarded-exported-components",
                "title": f"{len(unguarded_high)} Unguarded Exported Service/Receiver/Provider Component(s)",
                "severity": "High",
                "category": "Attack Surface",
                "evidence": ", ".join(f"{c['type']}: {c['name']}" for c in unguarded_high[:4]),
                "explanation": "One or more background components are exported without an android:permission guard.",
                "whyItMatters": "Any third-party app can invoke, broadcast intents to, or query unguarded exported components.",
                "recommendation": 'Set android:exported="false" for internal-only components or enforce a signature-level android:permission.',
                "scoreImpact": pts,
            }
        )

    if unguarded_med:
        pts = min(10, len(unguarded_med) * 3)
        component_score += pts
        findings.append(
            {
                "id": "exported-activities",
                "title": f"{len(unguarded_med)} Additional Exported Activity Component(s)",
                "severity": "Medium",
                "category": "Attack Surface",
                "evidence": ", ".join(c["name"] for c in unguarded_med[:4]),
                "explanation": "Non-launcher activities are exported to external apps via explicit exports or intent filters.",
                "whyItMatters": "Exported activities can expose internal screens or process untrusted intent extras if unvalidated.",
                "recommendation": "Verify each exported activity genuinely needs external invocation and validate all Intent inputs.",
                "scoreImpact": pts,
            }
        )

    high_perms = [p for p in permissions if p["tier"] == "High"]
    med_perms = [p for p in permissions if p["tier"] == "Medium"]
    permission_score = min(28, sum(int(p["scoreImpact"]) for p in permissions))

    if high_perms or med_perms:
        sev = "High" if len(high_perms) >= 2 else ("Medium" if len(high_perms) == 1 or len(med_perms) >= 3 else "Low")
        findings.append(
            {
                "id": "sensitive-permissions-review",
                "title": f"Sensitive Permissions Require Contextual Review ({len(high_perms)} High-Impact, {len(med_perms)} Medium-Impact)",
                "severity": sev,
                "category": "Permissions & Privacy",
                "evidence": ", ".join(p["shortName"] for p in (high_perms + med_perms)[:6]),
                "explanation": "The manifest requests dangerous or special Android permissions granting access to sensitive user data or system capabilities.",
                "whyItMatters": "Sensitive permissions are not automatically vulnerabilities when justified, but unnecessary permissions expand privacy exposure.",
                "recommendation": "Audit each sensitive permission against core product features and migrate to least-privilege APIs where possible.",
                "scoreImpact": permission_score,
            }
        )

    if not findings:
        findings.append(
            {
                "id": "baseline-clean",
                "title": "No High-Risk Manifest Misconfigurations Detected",
                "severity": "Info",
                "category": "Baseline Check",
                "evidence": f"Package {package_name} ({_format_sdk_label(target_sdk)})",
                "explanation": "Static manifest inspection found debuggable disabled, no explicit cleartext flag, and no unguarded exported background components.",
                "whyItMatters": "A clean manifest reduces local attack surface, though static manifest checks do not inspect DEX bytecode logic.",
                "recommendation": "Complement manifest review with source/DEX review and dynamic testing on a test device.",
                "scoreImpact": 0,
            }
        )

    sev_rank = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    findings.sort(key=lambda f: sev_rank[f["severity"]])

    capped_config = min(50, config_score)
    capped_comp = min(25, component_score)
    risk_score = min(100, max(0, capped_config + capped_comp + permission_score))
    risk_level = "High Risk" if risk_score >= 60 else ("Medium Risk" if risk_score >= 30 else "Low Risk")

    recommendations = list(dict.fromkeys(f["recommendation"] for f in findings if f["severity"] != "Info"))
    if not recommendations:
        recommendations.append(
            "Maintain current manifest hardening (debuggable=false, HTTPS-only transport, minimal exported surface)."
        )

    return {
        "id": str(uuid.uuid4()),
        "analyzedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "metadata": {
            "filename": original_filename,
            "fileSize": file_size,
            "sha256": sha256,
            "appName": app_name,
            "packageName": package_name,
            "versionName": version_name,
            "versionCode": version_code,
            "minSdkVersion": min_sdk,
            "targetSdkVersion": target_sdk,
            "minSdkLabel": _format_sdk_label(min_sdk),
            "targetSdkLabel": _format_sdk_label(target_sdk),
            "debuggable": debuggable,
            "allowBackup": allow_backup,
            "usesCleartextTraffic": uses_cleartext,
            "networkSecurityConfig": netsec_path or netsec_attr,
            "networkSecurityFindings": netsec_res["findings"],
            "signingSchemes": signing_schemes,
            "dexCount": dex_count,
            "nativeAbis": sorted(abi_set),
            "totalEntries": total_entries,
            "packageFormat": "APK",
        },
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "scoreBreakdown": [
            {
                "category": "Manifest & Transport Security",
                "points": capped_config,
                "maxPoints": 50,
                "summary": "Debuggable flag, cleartext traffic, backup rules, signing scheme, and SDK targets.",
            },
            {
                "category": "Exported Attack Surface",
                "points": capped_comp,
                "maxPoints": 25,
                "summary": "Unguarded exported activities, services, broadcast receivers, and content providers.",
            },
            {
                "category": "Sensitive Permissions Context",
                "points": permission_score,
                "maxPoints": 28,
                "summary": "Weighted review of dangerous and special permissions declared in manifest.",
            },
        ],
        "permissions": permissions,
        "exportedComponents": exported_components,
        "componentTotals": component_totals,
        "findings": findings,
        "recommendations": recommendations,
    }


def _infer_abis_from_splits(split_names: list[str]) -> list[str]:
    abis: set[str] = set()
    for name in split_names:
        base = os.path.basename(name).lower()
        for token, abi in KNOWN_SPLIT_ABIS.items():
            if token in base:
                abis.add(abi)
    return sorted(abis)


def analyze_package_file(
    file_path: str,
    original_filename: str,
    file_size: int,
    temp_dir: str,
) -> dict[str, Any]:
    if not original_filename.lower().endswith(".xapk"):
        return analyze_apk_file(file_path, original_filename, file_size)

    _verify_zip_magic(file_path)
    outer_sha256 = _compute_sha256(file_path)
    suspicious_entries: list[str] = []
    xapk_manifest: dict[str, Any] | None = None
    apk_entries: list[zipfile.ZipInfo] = []

    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise ApkValidationError("XAPK entry count exceeds safety limit.")

            for info in infos:
                name = info.filename
                if ".." in name or name.startswith("/"):
                    suspicious_entries.append(name)
                if name.lower().endswith(".apk") and not name.endswith("/"):
                    apk_entries.append(info)
                elif name == "manifest.json" and xapk_manifest is None:
                    try:
                        raw = _read_zip_member_bounded(zf, info, MAX_XAPK_MANIFEST_BYTES)
                        xapk_manifest = json.loads(raw.decode("utf-8"))
                    except Exception:
                        xapk_manifest = None

            if not apk_entries:
                raise ApkValidationError(
                    "No Android .apk package was found inside the uploaded .xapk bundle."
                )

            manifest_base = None
            if xapk_manifest and isinstance(xapk_manifest.get("split_apks"), list):
                for item in xapk_manifest["split_apks"]:
                    if isinstance(item, dict) and item.get("id") == "base" and isinstance(item.get("file"), str):
                        manifest_base = item["file"]
                        break

            pkg_apk_name = (
                f"{xapk_manifest['package_name']}.apk".lower()
                if xapk_manifest and isinstance(xapk_manifest.get("package_name"), str)
                else None
            )

            chosen = apk_entries[0]
            for info in apk_entries:
                if manifest_base and info.filename == manifest_base:
                    chosen = info
                    break
            else:
                for info in apk_entries:
                    if os.path.basename(info.filename).lower() == "base.apk":
                        chosen = info
                        break
                else:
                    for info in apk_entries:
                        if pkg_apk_name and os.path.basename(info.filename).lower() == pkg_apk_name:
                            chosen = info
                            break
                    else:
                        for info in apk_entries:
                            if not os.path.basename(info.filename).lower().startswith("config."):
                                chosen = info
                                break

            if chosen.file_size > MAX_BASE_APK_BYTES:
                raise ApkValidationError("Embedded base APK exceeds 150 MB safe extraction limit.")

            fd, base_tmp_path = tempfile.mkstemp(suffix=".xapk-base.apk.tmp", dir=temp_dir)
            os.close(fd)
            try:
                copied = 0
                with zf.open(chosen, "r") as src, open(base_tmp_path, "wb") as dst:
                    while chunk := src.read(65536):
                        copied += len(chunk)
                        if copied > MAX_BASE_APK_BYTES:
                            raise ApkValidationError("Embedded APK exceeded 150 MB decompressed size cap.")
                        dst.write(chunk)

                report = analyze_apk_file(base_tmp_path, original_filename, copied)
                split_names = [os.path.basename(i.filename) for i in apk_entries]
                merged_abis = sorted(set(report["metadata"]["nativeAbis"]) | set(_infer_abis_from_splits(split_names)))

                if (
                    xapk_manifest
                    and isinstance(xapk_manifest.get("name"), str)
                    and report["metadata"]["appName"] == report["metadata"]["packageName"]
                ):
                    report["metadata"]["appName"] = xapk_manifest["name"]

                report["metadata"]["filename"] = original_filename
                report["metadata"]["fileSize"] = file_size
                report["metadata"]["sha256"] = outer_sha256
                report["metadata"]["nativeAbis"] = merged_abis
                report["metadata"]["packageFormat"] = "XAPK"
                report["metadata"]["xapkSplitCount"] = len(split_names)
                report["metadata"]["xapkSplits"] = split_names

                if suspicious_entries and not any(f["id"] == "zip-path-traversal" for f in report["findings"]):
                    report["findings"].insert(
                        0,
                        {
                            "id": "zip-path-traversal",
                            "title": "Suspicious Archive Entry Paths Detected in XAPK Bundle",
                            "severity": "High",
                            "category": "Archive Integrity",
                            "evidence": f'{len(suspicious_entries)} entry path(s) containing ".." or leading "/"',
                            "explanation": "The XAPK ZIP directory contains relative parent traversal or absolute path characters.",
                            "whyItMatters": "Malformed ZIP paths can indicate tampering or Zip Slip payloads.",
                            "recommendation": "Verify bundle provenance and reject archives whose entry paths escape the bundle root.",
                            "scoreImpact": 15,
                        },
                    )
                    report["riskScore"] = min(100, report["riskScore"] + 15)
                    report["riskLevel"] = (
                        "High Risk"
                        if report["riskScore"] >= 60
                        else ("Medium Risk" if report["riskScore"] >= 30 else "Low Risk")
                    )

                return report
            finally:
                real_base = os.path.realpath(base_tmp_path)
                real_dir = os.path.realpath(temp_dir)
                if real_base.startswith(real_dir + os.sep) and os.path.exists(real_base):
                    try:
                        os.unlink(real_base)
                    except OSError:
                        pass
    except zipfile.BadZipFile as exc:
        raise ApkValidationError("Unable to parse XAPK archive. The file may be corrupted or not a valid ZIP bundle.") from exc
