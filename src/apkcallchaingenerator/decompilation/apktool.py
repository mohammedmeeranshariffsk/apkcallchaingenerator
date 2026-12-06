"""Run Apktool to decode an APK into a Smali project."""

from __future__ import annotations

import subprocess
from pathlib import Path

from apkcallchaingenerator.configuration import ToolConfigError, ToolPaths


class ApkDecompilationError(RuntimeError):
    """Raised when APK validation or Apktool execution fails."""


def decompile_apk(
    apk_path: str | Path,
    tool_paths: ToolPaths,
    output_dir: str | Path | None = None,
) -> Path:
    """Decode an APK with Apktool and return the output directory.

    Java is resolved through PATH. The APK path is supplied at runtime;
    it is never stored in the tool configuration.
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
    )
    destination = destination.resolve()

    command = [
        "java",
        "-jar",
        str(apktool),
        " d".strip(),
        str(apk.resolve()),
        "-o",
        str(destination),
        "-f",
    ]
    try:
        subprocess.run(command, check=True, capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise ApkDecompilationError(
            "Java was not found. Install a JDK/JRE and make sure 'java' is on PATH."
        ) from exc
    except subprocess.CalledProcessError as exc:
        details = (exc.stderr or exc.stdout or "").strip()
        message = f"Apktool failed with exit code {exc.returncode}."
        if details:
            message = f"{message}\n{details}"
        raise ApkDecompilationError(message) from exc

    if not destination.is_dir():
        raise ApkDecompilationError(
            f"Apktool completed but the expected output directory was not created: {destination}"
        )
    return destination
