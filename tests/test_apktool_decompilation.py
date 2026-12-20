from pathlib import Path
import subprocess

import pytest

from apkcallchaingenerator.configuration import ToolPaths
from apkcallchaingenerator.decompilation import (
    ApkDecompilationError,
    decompile_apk,
    decompile_apk_with_result,
)


def make_inputs(tmp_path: Path):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"not a real apk; subprocess is mocked")
    apktool = tmp_path / "apktool.jar"
    apktool.write_bytes(b"")
    output = tmp_path / "decoded"
    return apk, ToolPaths(apktool), output


def create_smali(output: Path):
    smali = output / "smali" / "com" / "example"
    smali.mkdir(parents=True)
    (smali / "Main.smali").write_text(".class public Lcom/example/Main;\n", encoding="utf-8")


def test_runs_apktool_and_returns_output_directory(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        create_smali(output)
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


def test_reports_full_decode_result_when_normal_decode_succeeds(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)

    def fake_run(command, **kwargs):
        create_smali(output)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = decompile_apk_with_result(apk, paths, output)

    assert result.output_dir == output.resolve()
    assert result.resource_decoding == "full"
    assert result.fallback_used is False
    assert result.primary_error is None


def test_retries_without_resources_after_normal_decode_failure(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        if len(commands) == 1:
            output.mkdir()
            raise subprocess.CalledProcessError(1, command, stderr="resource table failed")
        assert command[4] == "-r"
        create_smali(output)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = decompile_apk_with_result(apk, paths, output)

    assert len(commands) == 2
    assert result.output_dir == output.resolve()
    assert result.resource_decoding == "skipped"
    assert result.fallback_used is True
    assert "resource table failed" in result.primary_error


def test_reports_both_decode_failures(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)
    calls = 0

    def fake_run(command, **kwargs):
        nonlocal calls
        calls += 1
        raise subprocess.CalledProcessError(
            1, command, stderr=f"decode attempt {calls} failed"
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(ApkDecompilationError, match="failed both normal and resource-free"):
        decompile_apk_with_result(apk, paths, output)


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
    apk, _, output = make_inputs(tmp_path)
    missing_paths = ToolPaths(tmp_path / "missing.jar")
    with pytest.raises(ValueError, match="Apktool JAR not found"):
        decompile_apk(apk, missing_paths, output)


def test_reports_java_not_found(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)

    def fake_run(*args, **kwargs):
        raise FileNotFoundError("java")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(ApkDecompilationError, match="Java was not found"):
        decompile_apk(apk, paths, output)


def test_requires_smali_output_after_both_commands_succeed(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)
    calls = 0

    def fake_run(command, **kwargs):
        nonlocal calls
        calls += 1
        output.mkdir(exist_ok=True)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(ApkDecompilationError, match="produced no Smali source files"):
        decompile_apk(apk, paths, output)
    assert calls == 2



def test_reuses_valid_decode_cache_without_running_apktool(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        create_smali(output)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    first = decompile_apk_with_result(apk, paths, output)
    messages = []

    def unexpected_run(*args, **kwargs):
        raise AssertionError("Apktool should not run on a valid decode-cache hit")

    monkeypatch.setattr(subprocess, "run", unexpected_run)
    second = decompile_apk_with_result(apk, paths, output, progress_callback=messages.append)

    assert len(calls) == 1
    assert first.output_dir == second.output_dir
    assert second.resource_decoding == "full"
    assert "cache hit" in " ".join(messages).lower()


def test_invalidates_decode_cache_when_apk_changes(tmp_path, monkeypatch):
    apk, paths, output = make_inputs(tmp_path)
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        create_smali(output)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    decompile_apk_with_result(apk, paths, output)
    apk.write_bytes(b"changed APK content")
    decompile_apk_with_result(apk, paths, output)

    assert len(calls) == 2
