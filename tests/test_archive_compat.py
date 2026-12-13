from __future__ import annotations

import struct
import zipfile
from pathlib import Path

from apkcallchaingenerator.decompilation.archive_compat import prepare_apk_archive


def _set_encryption_flag_on_first_entry(
    path: Path, *, local: bool = True, central: bool = True
) -> None:
    data = bytearray(path.read_bytes())
    local_offset = data.find(bytes.fromhex("504b0304"))
    central_offset = data.find(bytes.fromhex("504b0102"))
    assert local_offset >= 0 and central_offset >= 0
    if local:
        flags = struct.unpack_from("<H", data, local_offset + 6)[0]
        struct.pack_into("<H", data, local_offset + 6, flags | 1)
    if central:
        flags = struct.unpack_from("<H", data, central_offset + 8)[0]
        struct.pack_into("<H", data, central_offset + 8, flags | 1)
    path.write_bytes(data)


def test_valid_archive_is_not_rewritten(tmp_path: Path) -> None:
    apk = tmp_path / "plain.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("classes.dex", b"dex payload")

    result = prepare_apk_archive(apk, tmp_path / "prepared")

    assert result.changed is False
    assert result.apk_path == apk.resolve()
    assert result.original_sha256 == result.prepared_sha256


def test_verified_encryption_flag_is_cleared_and_payload_preserved(tmp_path: Path) -> None:
    apk = tmp_path / "flagged.apk"
    payload = b"manifest-like payload" * 20
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", payload)
    _set_encryption_flag_on_first_entry(apk)

    result = prepare_apk_archive(apk, tmp_path / "prepared")

    assert result.changed is True
    assert result.cleared_encryption_flags == ("AndroidManifest.xml",)
    assert apk.exists()
    with zipfile.ZipFile(result.apk_path) as archive:
        assert archive.read("AndroidManifest.xml") == payload
        assert archive.testzip() is None


def test_incompatible_asset_path_is_remapped_and_preserved(tmp_path: Path) -> None:
    apk = tmp_path / "long_asset.apk"
    unsafe_name = "assets/" + ("x" * 205) + ".dex"
    payload = b"embedded dex payload"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("classes.dex", b"dex payload")
        archive.writestr(unsafe_name, payload)

    result = prepare_apk_archive(apk, tmp_path / "prepared")

    assert result.changed is True
    assert len(result.remapped_asset_paths) == 1
    original_name, prepared_name = result.remapped_asset_paths[0]
    assert original_name == unsafe_name
    assert prepared_name.startswith("assets/__apkcg_remapped__/")
    assert prepared_name.endswith(".dex")
    with zipfile.ZipFile(result.apk_path) as archive:
        assert archive.read("classes.dex") == b"dex payload"
        assert archive.read(prepared_name) == payload
        assert archive.testzip() is None



def test_central_only_encryption_flag_is_verified_and_cleared(tmp_path: Path) -> None:
    apk = tmp_path / "central_flagged.apk"
    payload = b"central directory flag mismatch" * 30
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", payload)
    _set_encryption_flag_on_first_entry(apk, local=False, central=True)

    result = prepare_apk_archive(apk, tmp_path / "prepared")

    assert result.changed is True
    assert result.cleared_encryption_flags == ("AndroidManifest.xml",)
    with zipfile.ZipFile(result.apk_path) as archive:
        assert archive.read("AndroidManifest.xml") == payload
        assert archive.testzip() is None


def test_local_only_encryption_flag_is_verified_and_cleared(tmp_path: Path) -> None:
    apk = tmp_path / "local_flagged.apk"
    payload = b"local file header flag mismatch" * 30
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", payload)
    _set_encryption_flag_on_first_entry(apk, local=True, central=False)

    result = prepare_apk_archive(apk, tmp_path / "prepared")

    assert result.changed is True
    assert result.cleared_encryption_flags == ("AndroidManifest.xml",)
    with zipfile.ZipFile(result.apk_path) as archive:
        assert archive.read("AndroidManifest.xml") == payload
        assert archive.testzip() is None
