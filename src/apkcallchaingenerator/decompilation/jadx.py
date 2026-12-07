"""Run JADX and preserve usable partial Java output when decompilation is imperfect."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


class JadxDecompilationError(RuntimeError):
    """Raised when JADX is unavailable or produces no usable Java output."""


@dataclass(frozen=True)
class JadxDecompilationResult:
    output_dir: Path
    status: str
    exit_code: int
    java_file_count: int
    stdout: str = ""
    stderr: str = ""

    @property
    def diagnostics(self) -> str:
        return "\\n".join(part for part in (self.stdout.strip(), self.stderr.strip()) if part)


def decompile_java_with_status(
    apk_path: str | Path,
    output_dir: str | Path,
    *,
    jadx_executable: str = "jadx",
) -> JadxDecompilationResult:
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

    exit_code = 0
    stdout = ""
    stderr = ""
    try:
        completed = subprocess.run(command, check=True, capture_output=True, text=True)
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
    except subprocess.CalledProcessError as exc:
        exit_code = int(exc.returncode)
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""

    java_files = tuple(destination.rglob("*.java"))
    if not java_files:
        details = "\\n".join(part.strip() for part in (stdout, stderr) if part.strip())
        raise JadxDecompilationError(
            f"JADX exited with code {exit_code} and produced no Java files in "
            f"{destination}. {details}"
        )

    sources_dir = destination / "sources"
    usable_root = sources_dir if sources_dir.is_dir() else destination
    return JadxDecompilationResult(
        output_dir=usable_root,
        status="complete" if exit_code == 0 else "partial",
        exit_code=exit_code,
        java_file_count=len(java_files),
        stdout=stdout,
        stderr=stderr,
    )


def decompile_java(
    apk_path: str | Path,
    output_dir: str | Path,
    *,
    jadx_executable: str = "jadx",
) -> Path:
    """Backward-compatible path-only wrapper around partial-aware decompilation."""
    return decompile_java_with_status(
        apk_path, output_dir, jadx_executable=jadx_executable
    ).output_dir
