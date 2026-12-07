from pathlib import Path
from subprocess import CalledProcessError
from types import SimpleNamespace

import pytest

from apkcallchaingenerator.decompilation.jadx import (
    JadxDecompilationError,
    decompile_java,
    decompile_java_with_status,
)


def _apk(tmp_path):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"apk")
    return apk


def test_successful_jadx_output_is_complete(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    output = tmp_path / "java"

    def run(command, **kwargs):
        (output / "sources").mkdir(parents=True)
        (output / "sources" / "Sample.java").write_text("class Sample {}")
        return SimpleNamespace(stdout="finished", stderr="")

    monkeypatch.setattr("apkcallchaingenerator.decompilation.jadx.shutil.which", lambda _: "/tools/jadx")
    monkeypatch.setattr("apkcallchaingenerator.decompilation.jadx.subprocess.run", run)

    result = decompile_java_with_status(apk, output)
    assert result.status == "complete"
    assert result.exit_code == 0
    assert result.java_file_count == 1
    assert result.output_dir == output.resolve() / "sources"


def test_nonzero_exit_with_java_files_is_usable_partial_output(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    output = tmp_path / "java"

    def run(command, **kwargs):
        (output / "sources").mkdir(parents=True)
        (output / "sources" / "Recovered.java").write_text("class Recovered {}")
        raise CalledProcessError(
            1, command, output="processing stopped", stderr="10 decompilation errors"
        )

    monkeypatch.setattr("apkcallchaingenerator.decompilation.jadx.shutil.which", lambda _: "/tools/jadx")
    monkeypatch.setattr("apkcallchaingenerator.decompilation.jadx.subprocess.run", run)

    result = decompile_java_with_status(apk, output)
    assert result.status == "partial"
    assert result.exit_code == 1
    assert result.java_file_count == 1
    assert result.output_dir == output.resolve() / "sources"
    assert "processing stopped" in result.diagnostics
    assert "10 decompilation errors" in result.diagnostics


def test_nonzero_exit_without_java_files_still_fails(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    output = tmp_path / "java"

    def run(command, **kwargs):
        raise CalledProcessError(1, command, output="stopped", stderr="fatal")

    monkeypatch.setattr("apkcallchaingenerator.decompilation.jadx.shutil.which", lambda _: "/tools/jadx")
    monkeypatch.setattr("apkcallchaingenerator.decompilation.jadx.subprocess.run", run)

    with pytest.raises(JadxDecompilationError, match="produced no Java files"):
        decompile_java_with_status(apk, output)


def test_legacy_function_returns_output_path_for_partial_result(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    output = tmp_path / "java"

    def run(command, **kwargs):
        (output / "Recovered.java").write_text("class Recovered {}")
        raise CalledProcessError(1, command, output="", stderr="partial")

    monkeypatch.setattr("apkcallchaingenerator.decompilation.jadx.shutil.which", lambda _: "/tools/jadx")
    monkeypatch.setattr("apkcallchaingenerator.decompilation.jadx.subprocess.run", run)

    assert decompile_java(apk, output) == output.resolve()
