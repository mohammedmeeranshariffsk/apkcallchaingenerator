"""Run Apktool to decode an APK into a Smali project."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable
from pathlib import Path

from apkcallchaingenerator.configuration import ToolConfigError, ToolPaths
from apkcallchaingenerator.decompilation.archive_compat import prepare_apk_archive
from apkcallchaingenerator.stage_cache import sha256_file


class ApkDecompilationError(RuntimeError):
    """Raised when APK validation or Apktool execution fails."""


@dataclass(frozen=True)
class DecompilationResult:
    """Decoded APK location and the resource-decoding strategy used."""

    output_dir: Path
    resource_decoding: str
    fallback_used: bool
    primary_error: str | None = None
    archive_preparation: dict | None = None


def _run_apktool(command: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, capture_output=True, text=True)


def _has_smali(output_dir: Path) -> bool:
    """Require at least one extracted Smali source file before continuing."""
    return any(
        path.is_file() and path.suffix == ".smali"
        for smali_dir in output_dir.glob("smali*")
        if smali_dir.is_dir()
        for path in smali_dir.rglob("*.smali")
    )



def _decode_cache_fingerprint(apk: Path, apktool: Path) -> str:
    """Identify decoded output by the APK bytes and exact Apktool JAR bytes."""
    import hashlib

    digest = hashlib.sha256()
    digest.update(b"apktool-full-decode-cache-v1\\0")
    digest.update(sha256_file(apk).encode("ascii"))
    digest.update(b"\\0")
    digest.update(sha256_file(apktool).encode("ascii"))
    return digest.hexdigest()


def _write_decode_cache(marker: Path, metadata: dict) -> None:
    marker.parent.mkdir(parents=True, exist_ok=True)
    temporary = marker.with_suffix(marker.suffix + ".tmp")
    temporary.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    temporary.replace(marker)


def decompile_apk_with_result(
    apk_path: str | Path,
    tool_paths: ToolPaths,
    output_dir: str | Path | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> DecompilationResult:
    """Decode an APK, retrying without resources if normal decoding fails.

    Resource-free decoding preserves the raw manifest/resources where possible
    while allowing Apktool to baksmali DEX files. The result is accepted only
    when at least one Smali source file exists.
    """
    apk = Path(apk_path).expanduser()
    if not apk.is_file():
        raise ApkDecompilationError(f"APK file not found: {apk}")
    if apk.suffix.lower() != ".apk":
        raise ApkDecompilationError(f"Input file must have an .apk extension: {apk}")

    apktool = tool_paths.apktool_jar
    if not apktool.is_file():
        raise ToolConfigError(f"Configured Apktool JAR not found: {apktool}")

    destination = (
        Path(output_dir).expanduser()
        if output_dir is not None
        else Path("build") / "decompiled" / apk.stem
    ).resolve()

    if progress_callback:
        progress_callback("Inspecting APK ZIP structure and preparing a safe analysis copy if required.")
    preparation = prepare_apk_archive(apk, destination.parent / ".apk-prepared")
    apk_for_decode = preparation.apk_path
    if preparation.changed and progress_callback:
        progress_callback(
            "Prepared a verified APK compatibility copy "
            f"(cleared {len(preparation.cleared_encryption_flags)} verified encryption flags; "
            f"remapped {len(preparation.remapped_asset_paths)} incompatible asset paths)."
        )

    cache_fingerprint = _decode_cache_fingerprint(apk, apktool)
    cache_marker = destination / ".apkcallchaingenerator-decode-cache.json"
    try:
        cache_metadata = json.loads(cache_marker.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        cache_metadata = {}
    if (
        cache_metadata.get("fingerprint") == cache_fingerprint
        and _has_smali(destination)
    ):
        if progress_callback:
            progress_callback(f"Apktool decode cache hit; reusing decoded Smali in {destination}.")
        return DecompilationResult(
            output_dir=destination,
            resource_decoding=cache_metadata.get("resource_decoding", "full"),
            fallback_used=bool(cache_metadata.get("fallback_used", False)),
            primary_error=cache_metadata.get("primary_error"),
            archive_preparation=preparation.to_dict(),
        )

    # A stale or incomplete destination must never be mixed with fresh output.
    if destination.exists():
        shutil.rmtree(destination)

    base_command = [
        "java", "-jar", str(apktool), "d", str(apk_for_decode),
        "-o", str(destination), "-f",
    ]

    if progress_callback:
        progress_callback("Starting Apktool full decode (including resources).")
    try:
        _run_apktool(base_command)
        if not destination.is_dir() or not _has_smali(destination):
            raise ApkDecompilationError(
                "Apktool completed normal decoding but did not produce Smali source files."
            )
        _write_decode_cache(cache_marker, {
            "fingerprint": cache_fingerprint,
            "resource_decoding": "full",
            "fallback_used": False,
            "primary_error": None,
        })
        if progress_callback:
            progress_callback(f"Apktool full decode completed; Smali files are present in {destination}.")
        return DecompilationResult(destination, "full", False, archive_preparation=preparation.to_dict())
    except FileNotFoundError as exc:
        raise ApkDecompilationError(
            "Java was not found. Install a JDK/JRE and make sure 'java' is on PATH."
        ) from exc
    except subprocess.CalledProcessError as exc:
        primary_details = (exc.stderr or exc.stdout or "").strip()
        primary_error = (
            f"Apktool normal resource decoding failed with exit code {exc.returncode}."
        )
        if primary_details:
            primary_error = f"{primary_error}\n{primary_details}"
    except ApkDecompilationError as exc:
        primary_error = str(exc)

    if progress_callback:
        progress_callback("Full resource decode failed; cleaning partial output and retrying Apktool with -r.")

    # Normal decoding may leave a partially-created output tree. Remove it
    # before retrying so stale files cannot be mistaken for fallback output.
    if destination.exists():
        shutil.rmtree(destination)

    fallback_command = [*base_command[:4], "-r", *base_command[4:]]
    if progress_callback:
        progress_callback("Starting Apktool resource-free decode (-r).")
    try:
        _run_apktool(fallback_command)
    except FileNotFoundError as exc:
        raise ApkDecompilationError(
            "Java was not found. Install a JDK/JRE and make sure 'java' is on PATH."
        ) from exc
    except subprocess.CalledProcessError as exc:
        fallback_details = (exc.stderr or exc.stdout or "").strip()
        message = (
            "Apktool failed both normal and resource-free decoding. "
            "The APK could not be prepared for Smali analysis.\n"
            f"Normal decode: {primary_error}\n"
            f"Resource-free decode exit code: {exc.returncode}."
        )
        if fallback_details:
            message = f"{message}\n{fallback_details}"
        raise ApkDecompilationError(message) from exc

    if not destination.is_dir() or not _has_smali(destination):
        raise ApkDecompilationError(
            "Apktool resource-free decoding completed but produced no Smali source files. "
            f"Normal decode failure: {primary_error}"
        )

    _write_decode_cache(cache_marker, {
        "fingerprint": cache_fingerprint,
        "resource_decoding": "skipped",
        "fallback_used": True,
        "primary_error": primary_error,
    })
    if progress_callback:
        progress_callback(f"Resource-free decode completed; Smali files are present in {destination}.")
    return DecompilationResult(
        output_dir=destination,
        resource_decoding="skipped",
        fallback_used=True,
        primary_error=primary_error,
        archive_preparation=preparation.to_dict(),
    )


def decompile_apk(
    apk_path: str | Path,
    tool_paths: ToolPaths,
    output_dir: str | Path | None = None,
) -> Path:
    """Backward-compatible path-only wrapper around the detailed decoder."""
    return decompile_apk_with_result(apk_path, tool_paths, output_dir).output_dir
