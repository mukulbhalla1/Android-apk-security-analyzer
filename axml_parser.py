"""Pure-Python Android Binary XML (AXML) and resources.arsc parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201

TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

FLAG_UTF8 = 1 << 8
FLAG_COMPLEX = 0x0001

ANDROID_ATTR_IDS: dict[int, str] = {
    0x01010001: "label",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010018: "authorities",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x01010280: "allowBackup",
    0x010104EA: "networkSecurityConfig",
    0x0101053F: "usesCleartextTraffic",
    0x01010574: "compileSdkVersion",
}


class AxmlParseError(Exception):
    """Raised when Android Binary XML is malformed or truncated."""


@dataclass
class AxmlNode:
    tag: str
    attributes: dict[str, Any] = field(default_factory=dict)
    children: list["AxmlNode"] = field(default_factory=list)


def parse_string_pool(buf: bytes, offset: int, chunk_size: int) -> list[str]:
    if offset + 28 > len(buf) or offset + chunk_size > len(buf):
        raise AxmlParseError("Truncated string pool header")

    header_size = struct.unpack_from("<H", buf, offset + 2)[0]
    string_count, _style_count, flags, strings_start = struct.unpack_from("<IIII", buf, offset + 8)
    is_utf8 = (flags & FLAG_UTF8) != 0

    if string_count > 500_000:
        raise AxmlParseError("Excessive string pool count in binary XML")

    offsets_base = offset + header_size
    strings_base = offset + strings_start
    chunk_end = offset + chunk_size

    if offsets_base + string_count * 4 > chunk_end or strings_base > chunk_end:
        raise AxmlParseError("Invalid string pool offsets")

    strings: list[str] = [""] * string_count

    for i in range(string_count):
        str_offset = struct.unpack_from("<I", buf, offsets_base + i * 4)[0]
        pos = strings_base + str_offset
        if pos < strings_base or pos >= chunk_end:
            continue

        if is_utf8:
            if pos >= chunk_end:
                continue
            first_char_len = buf[pos]
            pos += 1
            if (first_char_len & 0x80) != 0 and pos < chunk_end:
                pos += 1

            if pos >= chunk_end:
                continue
            byte_len = buf[pos]
            pos += 1
            if (byte_len & 0x80) != 0:
                if pos >= chunk_end:
                    continue
                byte_len = ((byte_len & 0x7F) << 8) | buf[pos]
                pos += 1

            end_pos = min(pos + byte_len, chunk_end)
            strings[i] = buf[pos:end_pos].decode("utf-8", errors="replace")
        else:
            if pos + 2 > chunk_end:
                continue
            char_len = struct.unpack_from("<H", buf, pos)[0]
            pos += 2
            if (char_len & 0x8000) != 0:
                if pos + 2 > chunk_end:
                    continue
                char_len = ((char_len & 0x7FFF) << 16) | struct.unpack_from("<H", buf, pos)[0]
                pos += 2

            end_pos = min(pos + char_len * 2, chunk_end)
            strings[i] = buf[pos:end_pos].decode("utf-16le", errors="replace")

    return strings


def _decode_typed_value(
    data_type: int,
    raw_int: int,
    raw_uint: int,
    raw_float: float,
    raw_val_idx: int,
    strings: list[str],
) -> Any:
    if data_type == TYPE_STRING:
        if 0 <= raw_uint < len(strings):
            return strings[raw_uint]
        if 0 <= raw_val_idx < len(strings):
            return strings[raw_val_idx]
        return ""
    if data_type == TYPE_INT_BOOLEAN:
        return raw_int != 0
    if data_type == TYPE_INT_DEC:
        return raw_int
    if data_type == TYPE_INT_HEX:
        return f"0x{raw_uint:x}"
    if data_type == TYPE_REFERENCE:
        return f"@0x{raw_uint:08x}"
    if data_type == TYPE_FLOAT:
        return raw_float
    if 0 <= raw_val_idx < len(strings):
        return strings[raw_val_idx]
    return raw_int


def parse_axml(buf: bytes) -> AxmlNode:
    if len(buf) < 8:
        raise AxmlParseError("File is too small to be valid Android Binary XML")

    root_type, root_header_size = struct.unpack_from("<HH", buf, 0)
    if root_type != RES_XML_TYPE or root_header_size < 8:
        raise AxmlParseError("AndroidManifest.xml is not valid Android Binary XML (AXML)")

    strings: list[str] = []
    resource_map: list[int] = []
    stack: list[AxmlNode] = []
    root_node: AxmlNode | None = None

    offset = root_header_size
    chunk_count = 0

    while offset + 8 <= len(buf):
        chunk_count += 1
        if chunk_count > 250_000:
            raise AxmlParseError("AXML chunk count exceeded safety limit")

        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", buf, offset)
        if chunk_size < 8 or offset + chunk_size > len(buf):
            raise AxmlParseError("Malformed chunk boundaries in binary XML")

        if chunk_type == RES_STRING_POOL_TYPE:
            strings = parse_string_pool(buf, offset, chunk_size)
        elif chunk_type == RES_XML_RESOURCE_MAP_TYPE:
            map_start = offset + chunk_header_size
            map_end = offset + chunk_size
            resource_map = [
                struct.unpack_from("<I", buf, pos)[0]
                for pos in range(map_start, map_end - 3, 4)
            ]
        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            ext_offset = offset + chunk_header_size
            if ext_offset + 20 > offset + chunk_size:
                raise AxmlParseError("Truncated start element chunk")

            _ns_idx, name_idx = struct.unpack_from("<ii", buf, ext_offset)
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", buf, ext_offset + 8)
            tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else "unknown"
            attrs: dict[str, Any] = {}

            if attr_size >= 20 and attr_count <= 200:
                for i in range(attr_count):
                    attr_pos = ext_offset + attr_start + i * attr_size
                    if attr_pos + 20 > offset + chunk_size:
                        break
                    attr_name_idx, raw_val_idx = struct.unpack_from("<ii", buf, attr_pos + 4)
                    data_type = buf[attr_pos + 15]
                    raw_int = struct.unpack_from("<i", buf, attr_pos + 16)[0]
                    raw_uint = struct.unpack_from("<I", buf, attr_pos + 16)[0]
                    raw_float = struct.unpack_from("<f", buf, attr_pos + 16)[0]

                    res_id = resource_map[attr_name_idx] if 0 <= attr_name_idx < len(resource_map) else None
                    attr_name = strings[attr_name_idx] if 0 <= attr_name_idx < len(strings) else ""
                    if not attr_name and res_id is not None and res_id in ANDROID_ATTR_IDS:
                        attr_name = ANDROID_ATTR_IDS[res_id]
                    if not attr_name:
                        attr_name = f"attr_0x{res_id:x}" if res_id is not None else f"attr_{i}"

                    attrs[attr_name] = _decode_typed_value(
                        data_type, raw_int, raw_uint, raw_float, raw_val_idx, strings
                    )

            node = AxmlNode(tag=tag_name, attributes=attrs)
            if stack:
                stack[-1].children.append(node)
            elif root_node is None:
                root_node = node
            stack.append(node)
        elif chunk_type == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()

        offset += chunk_size

    if root_node is None:
        raise AxmlParseError("No root XML element found in AndroidManifest.xml")

    return root_node


def resolve_resource_strings(arsc_buf: bytes, target_ids: set[int]) -> dict[int, str]:
    resolved: dict[int, str] = {}
    if not target_ids or len(arsc_buf) < 12:
        return resolved

    table_type, table_header_size = struct.unpack_from("<HH", arsc_buf, 0)
    if table_type != RES_TABLE_TYPE or table_header_size < 12:
        return resolved

    global_strings: list[str] = []
    offset = table_header_size
    safety = 0

    while offset + 8 <= len(arsc_buf) and safety < 50_000:
        safety += 1
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", arsc_buf, offset)
        if chunk_size < 8 or offset + chunk_size > len(arsc_buf):
            break

        if chunk_type == RES_STRING_POOL_TYPE and not global_strings:
            try:
                global_strings = parse_string_pool(arsc_buf, offset, chunk_size)
            except AxmlParseError:
                return resolved
        elif chunk_type == RES_TABLE_PACKAGE_TYPE:
            if offset + chunk_header_size > len(arsc_buf):
                break
            package_id = struct.unpack_from("<I", arsc_buf, offset + 8)[0] & 0xFF
            pkg_offset = offset + chunk_header_size
            pkg_end = offset + chunk_size

            while pkg_offset + 8 <= pkg_end and safety < 100_000:
                safety += 1
                sub_type, sub_header_size, sub_size = struct.unpack_from("<HHI", arsc_buf, pkg_offset)
                if sub_size < 8 or pkg_offset + sub_size > pkg_end:
                    break

                if sub_type == RES_TABLE_TYPE_TYPE and pkg_offset + 20 <= pkg_end:
                    type_id = arsc_buf[pkg_offset + 8]
                    entry_count, entries_start = struct.unpack_from("<II", arsc_buf, pkg_offset + 12)
                    offsets_base = pkg_offset + sub_header_size
                    entries_base = pkg_offset + entries_start

                    if (
                        entry_count <= 100_000
                        and offsets_base + entry_count * 4 <= pkg_end
                        and entries_base <= pkg_end
                    ):
                        for entry_idx in range(entry_count):
                            res_id = ((package_id << 24) | (type_id << 16) | entry_idx) & 0xFFFFFFFF
                            if res_id not in target_ids or res_id in resolved:
                                continue

                            entry_offset = struct.unpack_from("<I", arsc_buf, offsets_base + entry_idx * 4)[0]
                            if entry_offset == 0xFFFFFFFF:
                                continue

                            entry_pos = entries_base + entry_offset
                            if entry_pos + 16 > pkg_end:
                                continue

                            entry_flags = struct.unpack_from("<H", arsc_buf, entry_pos + 2)[0]
                            if (entry_flags & FLAG_COMPLEX) != 0:
                                continue

                            data_type = arsc_buf[entry_pos + 11]
                            data = struct.unpack_from("<I", arsc_buf, entry_pos + 12)[0]
                            if data_type == TYPE_STRING and data < len(global_strings):
                                resolved[res_id] = global_strings[data]

                pkg_offset += sub_size

        offset += chunk_size

    return resolved
