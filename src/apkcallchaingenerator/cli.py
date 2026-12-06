"""Command-line entry point for APK decompilation."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from apkcallchaingenerator.configuration import ToolConfigError, load_tool_paths
from apkcallchaingenerator.decompilation import ApkDecompilationError, decompile_apk


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkcallchaingenerator",
        description="Decompile an Android APK into Smali using the configured Apktool JAR.",
    )
    parser.add_argument("apk", type=Path, help="Path to the APK file to analyse.")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output directory (default: build/decompiled/<apk-name>).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        tool_paths = load_tool_paths()
        output = decompile_apk(args.apk, tool_paths, args.output)
    except (ToolConfigError, ApkDecompilationError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"APK decompiled successfully: {output}")
    return 0
