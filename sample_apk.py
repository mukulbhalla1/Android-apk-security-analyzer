"""Builds a valid binary sample .apk archive in Python for classroom testing."""

from __future__ import annotations

import io
import struct
import zipfile
from typing import Any


def _build_sample_manifest_axml() -> bytes:
    root: dict[str, Any] = {
        "tag": "manifest",
        "attrs": [
            ("package", None, 0x03, "com.campus.notes.demo"),
            ("versionCode", 0x0101021B, 0x10, 14),
            ("versionName", 0x0101021C, 0x03, "1.4.2-demo"),
        ],
        "children": [
            {
                "tag": "uses-sdk",
                "attrs": [
                    ("minSdkVersion", 0x0101020C, 0x10, 23),
                    ("targetSdkVersion", 0x01010270, 0x10, 30),
                ],
                "children": [],
            },
            {"tag": "uses-permission", "attrs": [("name", 0x01010003, 0x03, "android.permission.INTERNET")], "children": []},
            {"tag": "uses-permission", "attrs": [("name", 0x01010003, 0x03, "android.permission.CAMERA")], "children": []},
            {"tag": "uses-permission", "attrs": [("name", 0x01010003, 0x03, "android.permission.ACCESS_FINE_LOCATION")], "children": []},
            {"tag": "uses-permission", "attrs": [("name", 0x01010003, 0x03, "android.permission.READ_CONTACTS")], "children": []},
            {"tag": "uses-permission", "attrs": [("name", 0x01010003, 0x03, "android.permission.SYSTEM_ALERT_WINDOW")], "children": []},
            {
                "tag": "application",
                "attrs": [
                    ("label", 0x01010001, 0x03, "Campus Notes Demo"),
                    ("debuggable", 0x0101000F, 0x12, True),
                    ("allowBackup", 0x01010280, 0x12, True),
                    ("usesCleartextTraffic", 0x0101053F, 0x12, True),
                ],
                "children": [
                    {
                        "tag": "activity",
                        "attrs": [
                            ("name", 0x01010003, 0x03, ".MainActivity"),
                            ("exported", 0x01010010, 0x12, True),
                        ],
                        "children": [
                            {
                                "tag": "intent-filter",
                                "attrs": [],
                                "children": [
                                    {"tag": "action", "attrs": [("name", 0x01010003, 0x03, "android.intent.action.MAIN")], "children": []},
                                    {"tag": "category", "attrs": [("name", 0x01010003, 0x03, "android.intent.category.LAUNCHER")], "children": []},
                                ],
                            }
                        ],
                    },
                    {
                        "tag": "receiver",
                        "attrs": [
                            ("name", 0x01010003, 0x03, ".SyncBroadcastReceiver"),
                            ("exported", 0x01010010, 0x12, True),
                        ],
                        "children": [],
                    },
                    {
                        "tag": "provider",
                        "attrs": [
                            ("name", 0x01010003, 0x03, ".NotesContentProvider"),
                            ("exported", 0x01010010, 0x12, True),
                            ("authorities", 0x01010018, 0x03, "com.campus.notes.demo.provider"),
                        ],
                        "children": [],
                    },
                ],
            },
        ],
    }

    strings: list[str] = []
    res_ids: list[int] = []
    str_map: dict[str, int] = {}

    def reg_attr(name: str, res_id: int | None) -> int:
        if name in str_map:
            return str_map[name]
        idx = len(strings)
        strings.append(name)
        res_ids.append(res_id or 0)
        str_map[name] = idx
        return idx

    def reg_str(val: str) -> int:
        if val in str_map:
            return str_map[val]
        idx = len(strings)
        strings.append(val)
        str_map[val] = idx
        return idx

    def walk_attrs(node: dict[str, Any]) -> None:
        for name, res_id, _, _ in node["attrs"]:
            if res_id is not None:
                reg_attr(name, res_id)
        for c in node["children"]:
            walk_attrs(c)

    def walk_strings(node: dict[str, Any]) -> None:
        reg_str(node["tag"])
        for name, _, dtype, val in node["attrs"]:
            reg_str(name)
            if dtype == 0x03:
                reg_str(str(val))
        for c in node["children"]:
            walk_strings(c)

    walk_attrs(root)
    walk_strings(root)

    encoded_records: list[bytes] = []
    offsets: list[int] = []
    cursor = 0
    for s in strings:
        offsets.append(cursor)
        body = s.encode("utf-16le")
        rec = struct.pack("<H", len(s)) + body + b"\x00\x00"
        encoded_records.append(rec)
        cursor += len(rec)

    str_data = b"".join(encoded_records)
    pad_len = (4 - (len(str_data) % 4)) % 4
    str_data += b"\x00" * pad_len

    sp_header_size = 28
    offsets_bytes = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = sp_header_size + len(offsets_bytes)
    sp_chunk_size = strings_start + len(str_data)
    sp_chunk = (
        struct.pack("<HHIIIII", 0x0001, sp_header_size, sp_chunk_size, len(strings), 0, 0, strings_start)
        + struct.pack("<I", 0)
        + offsets_bytes
        + str_data
    )

    res_map_size = 8 + len(res_ids) * 4
    res_map_chunk = struct.pack("<HHI", 0x0180, 8, res_map_size) + b"".join(
        struct.pack("<I", r & 0xFFFFFFFF) for r in res_ids
    )

    element_chunks: list[bytes] = []

    def emit(node: dict[str, Any]) -> None:
        attrs = node["attrs"]
        chunk_size = 16 + 20 + len(attrs) * 20
        parts = [
            struct.pack("<HHIIi", 0x0102, 16, chunk_size, 1, -1),
            struct.pack("<iiHHHHHH", -1, str_map[node["tag"]], 20, 20, len(attrs), 0, 0, 0),
        ]
        for name, _, dtype, val in attrs:
            raw_val_idx = str_map[str(val)] if dtype == 0x03 else -1
            if dtype == 0x03:
                data_val = raw_val_idx
            elif dtype == 0x12:
                data_val = -1 if val else 0
            else:
                data_val = int(val)
            parts.append(
                struct.pack("<iiiHBBIi", -1, str_map[name], raw_val_idx, 8, 0, dtype, 0, 0)[:-4]
                if False
                else struct.pack("<iiiHBBi", -1, str_map[name], raw_val_idx, 8, 0, dtype, data_val)
            )
        element_chunks.append(b"".join(parts))
        for c in node["children"]:
            emit(c)
        element_chunks.append(struct.pack("<HHIIiii", 0x0103, 16, 24, 1, -1, -1, str_map[node["tag"]]))

    emit(root)
    body = sp_chunk + res_map_chunk + b"".join(element_chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


_CACHED_SAMPLE_APK: bytes | None = None


def get_sample_demo_apk_bytes() -> bytes:
    global _CACHED_SAMPLE_APK
    if _CACHED_SAMPLE_APK is None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("AndroidManifest.xml", _build_sample_manifest_axml())
            zf.writestr("classes.dex", b"dex\n035\x00")
            zf.writestr("META-INF/CERT.RSA", b"SAMPLE-V1-CERT-PLACEHOLDER")
        _CACHED_SAMPLE_APK = buf.getvalue()
    return _CACHED_SAMPLE_APK
