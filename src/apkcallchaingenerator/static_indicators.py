"""Discover package-level permission and string indicators in decoded APK files.

These matches are contextual static signals. They are not callsites and do not
establish execution, data flow, or malicious intent.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from apkcallchaingenerator.catalogue import Behaviour


@dataclass(frozen=True)
class StaticIndicatorMatch:
    role: str
    kind: str
    value: str
    file: str
    line_number: int


_TEXT_SUFFIXES = {
    ".smali", ".xml", ".txt", ".json", ".properties", ".html", ".js",
    ".yaml", ".yml", ".cfg", ".ini",
}
_PERMISSION_TAGS = {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}
_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _groups(behaviour: Behaviour):
    return (
        ("source", behaviour.sources),
        ("transformation", behaviour.transformations),
        ("sink", behaviour.sinks),
        ("supporting", behaviour.supporting_indicators),
    )


def _line_for_value(lines: list[str], value: str) -> int:
    for number, line in enumerate(lines, start=1):
        if value in line:
            return number
    return 0


def _manifest_permissions(root: Path) -> list[tuple[str, int]]:
    manifest = root / "AndroidManifest.xml"
    if not manifest.is_file():
        return []
    try:
        raw = manifest.read_text(encoding="utf-8", errors="replace")
        document = ET.fromstring(raw)
    except (OSError, ET.ParseError):
        return []

    lines = raw.splitlines()
    found: set[str] = set()
    results: list[tuple[str, int]] = []
    for element in document.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag in _PERMISSION_TAGS:
            permission = element.attrib.get(f"{_ANDROID_NS}name")
        else:
            # A component's android:permission is a required permission, not
            # the component's android:name (which is a class or component ID).
            permission = element.attrib.get(f"{_ANDROID_NS}permission")
        if not permission:
            continue
        if permission in found:
            continue
        found.add(permission)
        results.append((permission, _line_for_value(lines, permission)))
    return results


def scan_static_indicators(
    decoded_root: str | Path,
    behaviour: Behaviour,
) -> tuple[StaticIndicatorMatch, ...]:
    """Find catalogue permission and string indicators in decoded APK text.

    Permission indicators are checked against manifest permission declarations.
    String indicators are searched literally in decoded text files, including
    Smali and decoded XML resources. Results preserve file and line locations.
    """
    root = Path(decoded_root).resolve()
    if not root.is_dir():
        raise ValueError(f"Decoded APK directory not found: {root}")

    permission_lookup: dict[str, list[tuple[str, str]]] = {}
    string_lookup: dict[str, list[tuple[str, str]]] = {}
    for role, group in _groups(behaviour):
        for permission in group.permissions:
            permission_lookup.setdefault(permission, []).append((role, permission))
        for indicator in group.strings:
            string_lookup.setdefault(indicator.value, []).append((role, indicator.value))

    matches: dict[tuple[str, str, str, str, int], StaticIndicatorMatch] = {}
    manifest_path = root / "AndroidManifest.xml"
    for permission, line_number in _manifest_permissions(root):
        for role, value in permission_lookup.get(permission, ()):
            match = StaticIndicatorMatch(
                role=role,
                kind="manifest_permission",
                value=value,
                file=manifest_path.relative_to(root).as_posix(),
                line_number=line_number,
            )
            matches[(role, match.kind, value, match.file, line_number)] = match

    string_match_counts: dict[tuple[str, str], int] = {}
    if string_lookup:
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in _TEXT_SUFFIXES:
                continue
            try:
                if path.stat().st_size > 5_000_000:
                    continue
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            relative = path.relative_to(root).as_posix()
            for line_number, line in enumerate(lines, start=1):
                for value, roles in string_lookup.items():
                    if value not in line:
                        continue
                    for role, _ in roles:
                        count_key = (role, value)
                        if string_match_counts.get(count_key, 0) >= 10:
                            continue
                        string_match_counts[count_key] = string_match_counts.get(count_key, 0) + 1
                        match = StaticIndicatorMatch(
                            role=role,
                            kind="string",
                            value=value,
                            file=relative,
                            line_number=line_number,
                        )
                        matches[(role, match.kind, value, relative, line_number)] = match

    return tuple(sorted(
        matches.values(),
        key=lambda item: (item.role, item.kind, item.file, item.line_number, item.value),
    ))
