from pathlib import Path
import subprocess

import pytest

from apkcallchaingenerator.configuration import ToolPaths
from apkcallchaingenerator.decompilation import (
    ApkDecompilationError,
    decompile_apk,
)


def make_inputs(tmp_path: Path):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"not a real apk; subprocess is mocked")
    apktool = tmp_path / "apktool.jar"
    apktool.write_bytes(b"")
    jadx = tmp_path / "jadx.bat"
    jadx.write_text("@echo off\n", encoding="utf-8")
    output = tmp_path / "decoded"
    return apk, ToolPaths(apktool, jadx), output


def test_runs_apktool_and_returns_output_directory(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        output.mkdir()
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = decompile_apk(apk, paths, output)

    assert result == output.resolve()
    assert captured["command"] == [
        "java", "-jar", str(paths.apktool_jar), "d", str(apk.resolve()),
        "-o", str(output.resolve()), "-f",
    ]
    assert captured["kwargs"]["check"] is True
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["text"] is True


def test_rejects_missing_apk(tmp_path):
    _, paths, output = make_inputs(tmp_path)

    with pytest.raises(ApkDecompilationError, match="APK file not found"):
        decompile_apk(tmp_path / "missing.apk", paths, output)


def test_rejects_non_apk_input(tmp_path):
    _, paths, output = make_inputs(tmp_path)
    text_file = tmp_path / "sample.txt"
    text_file.write_text("not an apk", encoding="utf-8")

    with pytest.raises(ApkDecompilationError, match=r"\.apk extension"):
        decompile_apk(text_file, paths, output)


def test_reports_missing_apktool_jar(tmp_path):
    apk, paths, output = make_inputs(tmp_path)
    missing_paths = ToolPaths(tmp_path / "missing.jar", paths.jadx_cli)

    with pytest.raises(ValueError, match="Apktool JAR not found"):
        decompile_apk(apk, missing_paths, output)


def test_reports_java_not_found(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)

    def fake_run(*args, **kwargs):
        raise FileNotFoundError("java")

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(ApkDecompilationError, match="Java was not found"):
        decompile_apk(apk, paths, output)


def test_reports_apktool_failure(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)

    def fake_run(command, **kwargs):
        raise subprocess.CalledProcessError(1, command, stderr="decode failed")

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(ApkDecompilationError, match="decode failed"):
        decompile_apk(apk, paths, output)


def test_requires_output_directory_after_success(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 0, "", ""),
    )

    with pytest.raises(ApkDecompilationError, match="output directory was not created"):
        decompile_apk(apk, paths, output)
