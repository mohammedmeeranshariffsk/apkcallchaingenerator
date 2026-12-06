from pathlib import Path

import pytest

from apkcallchaingenerator.configuration import (
    ToolConfigError,
    load_tool_paths,
    validate_tool_paths,
)


def test_loads_repository_tool_paths():
    paths = load_tool_paths()
    assert paths.apktool_jar == Path("C:/tools/apktool.jar")


def test_loads_path_from_explicit_config(tmp_path):
    apktool = tmp_path / "apktool.jar"
    apktool.touch()
    config = tmp_path / "tools.yaml"
    config.write_text(f"apktool_jar: '{apktool}'\n", encoding="utf-8")

    paths = load_tool_paths(config)
    validate_tool_paths(paths)
    assert paths.apktool_jar == apktool


def test_rejects_non_jar_path(tmp_path):
    config = tmp_path / "tools.yaml"
    config.write_text('apktool_jar: "apktool.exe"\n', encoding="utf-8")
    with pytest.raises(ToolConfigError, match=".jar file"):
        load_tool_paths(config)


def test_rejects_missing_or_empty_path(tmp_path):
    config = tmp_path / "tools.yaml"
    config.write_text('apktool_jar: ""\n', encoding="utf-8")
    with pytest.raises(ToolConfigError, match="apktool_jar"):
        load_tool_paths(config)


def test_reports_nonexistent_tool_file(tmp_path):
    config = tmp_path / "tools.yaml"
    config.write_text('apktool_jar: "missing.jar"\n', encoding="utf-8")
    with pytest.raises(ToolConfigError, match="not found"):
        validate_tool_paths(load_tool_paths(config))


def test_missing_config_is_reported(tmp_path):
    with pytest.raises(ToolConfigError, match="not found"):
        load_tool_paths(tmp_path / "missing.yaml")
