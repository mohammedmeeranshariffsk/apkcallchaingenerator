"""Run JADX to decompile APK classes into Java source files."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


class JadxDecompilationError(RuntimeError):
    """Raised when JADX is unavailable or decompilation fails."""


def decompile_java(
    apk_path: str | Path,
    output_dir: str | Path,
    *,
    jadx_executable: str = "jadx",
) -> Path:
    apk = Path(apk_path).expanduser().resolve()
    if not apk.is_file() or apk.suffix.lower() != ".apk":
        raise JadxDecompilationError(f"APK file not found or invalid: {apk}")
    executable = shutil.which(jadx_executable)
    if executable is None:
        raise JadxDecompilationError(
            f"JADX executable '{jadx_executable}' was not found on PATH. "
            "Install JADX and add its bin directory to PATH."
        )
    destination = Path(output_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    command = [executable, "-d", str(destination), str(apk)]
    if Path(executable).suffix.lower() in {".bat", ".cmd"}:
        command = ["cmd.exe", "/c", *command]
    try:
        subprocess.run(command, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        details = (exc.stderr or exc.stdout or "").strip()
        raise JadxDecompilationError(
            f"JADX failed with exit code {exc.returncode}. {details}"
        ) from exc
    java_files = tuple(destination.rglob("*.java"))
    if not java_files:
        raise JadxDecompilationError(
            f"JADX completed but produced no Java files in {destination}"
        )
    sources_dir = destination / "sources"
    return sources_dir if sources_dir.is_dir() else destination
