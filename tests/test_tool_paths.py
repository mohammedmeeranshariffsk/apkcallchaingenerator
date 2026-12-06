from pathlib import Path

import pytest

from apkcallchaingenerator.configuration import (
    ToolConfigError,
    load_tool_paths,
    validate_tool_paths,
)


def test_loads_repository_tool_paths():
    paths = load_tool_paths()

    assert str(paths.apktool_jar) == r"C:\Users\meera\Desktop\apktool.jar"
    assert str(paths.jadx_cli) == r"C:\Users\meera\Documents\jadx-1.5.5\bin\jadx.bat"


def test_loads_paths_from_explicit_config(tmp_path):
    apktool = tmp_path / "apktool.jar"
    jadx = tmp_path / "jadx.bat"
    apktool.touch()
    jadx.touch()
    config = tmp_path / "tools.yaml"
    config.write_text(
        f"apktool_jar: '{apktool}'\njadx_cli: '{jadx}'\n",
        encoding="utf-8",
    )

    paths = load_tool_paths(config)
    validate_tool_paths(paths)

    assert paths.apktool_jar == apktool
    assert paths.jadx_cli == jadx


def test_rejects_gui_launcher_path(tmp_path):
    config = tmp_path / "tools.yaml"
    config.write_text(
        'apktool_jar: "apktool.jar"\njadx_cli: "jadx-gui.exe"\n',
        encoding="utf-8",
    )

    with pytest.raises(ToolConfigError, match="command-line script"):
        load_tool_paths(config)


def test_rejects_missing_or_empty_path(tmp_path):
    config = tmp_path / "tools.yaml"
    config.write_text('apktool_jar: ""\njadx_cli: "jadx.bat"\n', encoding="utf-8")

    with pytest.raises(ToolConfigError, match="apktool_jar"):
        load_tool_paths(config)


def test_reports_nonexistent_tool_files(tmp_path):
    paths = load_tool_paths_from_values(tmp_path)

    with pytest.raises(ToolConfigError, match="not found"):
        validate_tool_paths(paths)


def load_tool_paths_from_values(directory: Path):
    config = directory / "tools.yaml"
    config.write_text(
        'apktool_jar: "missing.jar"\njadx_cli: "missing.bat"\n',
        encoding="utf-8",
    )
    return load_tool_paths(config)


def test_missing_config_is_reported(tmp_path):
    with pytest.raises(ToolConfigError, match="not found"):
        load_tool_paths(tmp_path / "missing.yaml")
