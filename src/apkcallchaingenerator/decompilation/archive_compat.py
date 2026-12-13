"""Safely normalize APK ZIP metadata and Windows-incompatible asset paths.

The original APK is never modified. Rebuilding is allowed only after every
retained entry has been decoded and verified against its declared size and CRC.
"""
from __future__ import annotations

import hashlib
import struct
import zlib
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path


class ApkArchivePreparationError(RuntimeError):
    """Raised when an APK cannot be normalized without guessing."""


@dataclass(frozen=True)
class ArchivePreparationResult:
    apk_path: Path
    changed: bool
    original_sha256: str
    prepared_sha256: str
    cleared_encryption_flags: tuple[str, ...] = ()
    remapped_asset_paths: tuple[tuple[str, str], ...] = ()
    removed_signature_entries: tuple[str, ...] = ()
    warning: str | None = None

    def to_dict(self) -> dict:
        result = asdict(self)
        result["apk_path"] = str(self.apk_path)
        for key in (
            "cleared_encryption_flags",
            "removed_signature_entries",
        ):
            result[key] = list(result[key])
        result["remapped_asset_paths"] = [
            {"original": original, "prepared": prepared}
            for original, prepared in self.remapped_asset_paths
        ]
        return result


_LOCAL_HEADER = struct.Struct("<IHHHHHIIIHH")
_LOCAL_FILE_HEADER_SIGNATURE = 0x04034B50
_MAX_WINDOWS_COMPONENT = 240
_MAX_WINDOWS_RELATIVE_PATH = 200


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _local_header(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> tuple[int, int, int, int]:
    """Return local flags, method, filename length and extra length."""
    archive.fp.seek(info.header_offset)
    header = archive.fp.read(_LOCAL_HEADER.size)
    if len(header) != _LOCAL_HEADER.size:
        raise ApkArchivePreparationError(
            f"Truncated local ZIP header for entry {info.filename!r}."
        )
    fields = _LOCAL_HEADER.unpack(header)
    if fields[0] != _LOCAL_FILE_HEADER_SIGNATURE:
        raise ApkArchivePreparationError(
            f"Invalid local ZIP header for entry {info.filename!r}."
        )
    return fields[2], fields[3], fields[-2], fields[-1]


def _entry_has_encryption_flag(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo
) -> bool:
    local_flags, _, _, _ = _local_header(archive, info)
    return bool((info.flag_bits | local_flags) & 0x0001)


def _decode_flagged_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """Decode raw STORE/DEFLATE data, ignoring only the disputed encryption bit.

    Either ZIP header may carry the flag. The payload is accepted only when
    it independently decompresses and matches the central-directory size/CRC.
    """
    _, method, name_length, extra_length = _local_header(archive, info)
    if method != info.compress_type:
        raise ApkArchivePreparationError(
            f"Compression method mismatch for entry {info.filename!r}."
        )
    archive.fp.seek(info.header_offset + _LOCAL_HEADER.size + name_length + extra_length)
    compressed = archive.fp.read(info.compress_size)
    if len(compressed) != info.compress_size:
        raise ApkArchivePreparationError(
            f"Truncated compressed payload for entry {info.filename!r}."
        )
    try:
        if method == zipfile.ZIP_STORED:
            data = compressed
        elif method == zipfile.ZIP_DEFLATED:
            decoder = zlib.decompressobj(-zlib.MAX_WBITS)
            data = decoder.decompress(compressed) + decoder.flush()
            if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                raise zlib.error("incomplete or trailing DEFLATE payload")
        else:
            raise ApkArchivePreparationError(
                f"Cannot safely validate flagged entry {info.filename!r}: "
                f"unsupported compression method {method}."
            )
    except zlib.error as exc:
        raise ApkArchivePreparationError(
            f"Flagged entry {info.filename!r} is not valid unencrypted "
            "STORE/DEFLATE data; refusing to clear its encryption flag."
        ) from exc
    if len(data) != info.file_size or (zlib.crc32(data) & 0xFFFFFFFF) != info.CRC:
        raise ApkArchivePreparationError(
            f"Flagged entry {info.filename!r} failed size/CRC verification; "
            "refusing to clear its encryption flag."
        )
    return data


def _is_unsafe_asset_path(name: str) -> bool:
    normalized = name.replace("\\", "/").rstrip("/")
    parts = normalized.split("/")
    reserved = {"CON", "PRN", "AUX", "NUL"} | {
        f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10)
    }
    invalid_component = any(
        any(character in '<>:"|?*' for character in part)
        or part.endswith((".", " "))
        or part.split(".", 1)[0].upper() in reserved
        for part in parts
    )
    return (
        name.startswith(("/", "\\\\"))
        or any(part in ("", ".", "..") for part in parts)
        or invalid_component
        or max((len(part) for part in parts), default=0) > _MAX_WINDOWS_COMPONENT
        or len(name) > _MAX_WINDOWS_RELATIVE_PATH
    )

def _is_signature_entry(name: str) -> bool:
    upper = name.upper()
    if not upper.startswith("META-INF/"):
        return False
    leaf = upper.rsplit("/", 1)[-1]
    return leaf == "MANIFEST.MF" or leaf.endswith((".SF", ".RSA", ".DSA", ".EC"))


def prepare_apk_archive(
    apk_path: str | Path,
    staging_dir: str | Path,
) -> ArchivePreparationResult:
    """Return the original APK or a verified compatibility copy for Apktool.

    Only overlong/unsafe entries under assets/ are remapped to safe staging
    names; their bytes are preserved. Unsafe paths elsewhere are fatal. APK signing metadata is removed from a rebuilt
    copy because ZIP reconstruction invalidates APK signatures.
    """
    source = Path(apk_path).expanduser().resolve()
    if not source.is_file():
        raise ApkArchivePreparationError(f"APK file not found: {source}")
    original_hash = _sha256(source)
    try:
        archive = zipfile.ZipFile(source, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        # Keep the historical Apktool path for malformed/placeholder inputs;
        # Apktool remains responsible for producing its established decode error.
        return ArchivePreparationResult(
            source, False, original_hash, original_hash,
            warning=f"ZIP preflight unavailable; original APK passed to Apktool: {exc}",
        )

    with archive:
        infos = archive.infolist()
        encrypted = [
            item.filename for item in infos
            if _entry_has_encryption_flag(archive, item)
        ]
        unsafe_assets = [
            item.filename for item in infos
            if item.filename.lower().startswith("assets/")
            and _is_unsafe_asset_path(item.filename)
        ]
        unsafe_critical = [
            item.filename for item in infos
            if not item.filename.lower().startswith("assets/")
            and _is_unsafe_asset_path(item.filename)
        ]
        signatures = [item.filename for item in infos if _is_signature_entry(item.filename)]
        needs_rebuild = bool(encrypted or unsafe_assets or unsafe_critical)
        if not needs_rebuild:
            return ArchivePreparationResult(
                source, False, original_hash, original_hash
            )
        if unsafe_critical:
            raise ApkArchivePreparationError(
                "APK contains Windows-incompatible non-asset paths; refusing to "
                f"omit required entries: {unsafe_critical[:5]}"
            )

        signature_set = set(signatures)
        encrypted_set = set(encrypted)
        unsafe_asset_names = set(unsafe_assets)
        remap_by_offset: dict[int, str] = {}
        remapped_paths: list[tuple[str, str]] = []
        remapped_index = 0
        for info in infos:
            if info.filename not in unsafe_asset_names:
                continue
            remapped_index += 1
            suffix = Path(info.filename).suffix
            if len(suffix) > 16 or not suffix[1:].isalnum():
                suffix = ""
            safe_name = (
                f"assets/__apkcg_remapped__/entry_{remapped_index:05d}_"
                f"{hashlib.sha256(info.filename.encode('utf-8')).hexdigest()[:12]}{suffix}"
            )
            remap_by_offset[info.header_offset] = safe_name
            remapped_paths.append((info.filename, safe_name))
        destination_dir = Path(staging_dir).expanduser().resolve()
        destination_dir.mkdir(parents=True, exist_ok=True)
        destination = destination_dir / f"{source.stem}.prepared.apk"
        if destination == source:
            raise ApkArchivePreparationError("Prepared APK path must differ from the original.")
        temporary = destination.with_suffix(".tmp.apk")
        if temporary.exists():
            temporary.unlink()

        try:
            with zipfile.ZipFile(temporary, "w", allowZip64=True) as output:
                for info in infos:
                    name = info.filename
                    if name in signature_set:
                        continue
                    if info.is_dir():
                        data = b""
                    elif name in encrypted_set:
                        data = _decode_flagged_entry(archive, info)
                    else:
                        try:
                            data = archive.read(info)
                        except (RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
                            raise ApkArchivePreparationError(
                                f"Cannot safely read ZIP entry {name!r}: {exc}"
                            ) from exc
                    if len(data) != info.file_size or (
                        zlib.crc32(data) & 0xFFFFFFFF
                    ) != info.CRC:
                        raise ApkArchivePreparationError(
                            f"ZIP entry {name!r} failed size/CRC verification."
                        )
                    output_name = remap_by_offset.get(info.header_offset, name)
                    clone = zipfile.ZipInfo(output_name, date_time=info.date_time)
                    clone.compress_type = info.compress_type
                    clone.comment = info.comment
                    clone.external_attr = info.external_attr
                    clone.internal_attr = info.internal_attr
                    clone.create_system = info.create_system
                    clone.extra = b""
                    output.writestr(clone, data)
            with zipfile.ZipFile(temporary, "r") as check:
                bad_entry = check.testzip()
                if bad_entry is not None:
                    raise ApkArchivePreparationError(
                        f"Rebuilt APK failed CRC validation at {bad_entry!r}."
                    )
            temporary.replace(destination)
        except Exception:
            if temporary.exists():
                temporary.unlink()
            raise

    return ArchivePreparationResult(
        apk_path=destination,
        changed=True,
        original_sha256=original_hash,
        prepared_sha256=_sha256(destination),
        cleared_encryption_flags=tuple(sorted(encrypted)),
        remapped_asset_paths=tuple(remapped_paths),
        removed_signature_entries=tuple(sorted(signatures)),
    )
