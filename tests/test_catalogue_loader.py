from pathlib import Path

import pytest

from apkcallchaingenerator.catalogue import CatalogueError, load_catalogue


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def test_loads_repository_behaviour_catalogue():
    catalogue = load_catalogue(
        REPOSITORY_ROOT / "config" / "behaviour_catalogue.yaml"
    )

    assert catalogue.version == 1
    assert "sms_exfiltration" in catalogue.behaviours


def test_sms_exfiltration_indicators_are_accessible():
    behaviour = load_catalogue().behaviours["sms_exfiltration"]

    assert "android.permission.READ_SMS" in behaviour.sources.permissions
    assert "content://sms/inbox" in tuple(
        indicator.value for indicator in behaviour.sources.strings
    )
    assert any(
        api.class_descriptor == "Landroid/content/ContentResolver;"
        and "query" in api.methods
        for api in behaviour.supporting_indicators.apis
    )
    assert any(
        api.class_descriptor == "Ljava/io/OutputStream;"
        and "write" in api.methods
        for api in behaviour.sinks.apis
    )


def test_empty_transformations_are_valid(tmp_path):
    catalogue_file = tmp_path / "empty_transformations.yaml"
    catalogue_file.write_text(
        """
version: 1
behaviours:
  example:
    title: Example behaviour
    description: A behaviour used to test optional empty groups.
    transformations: {}
""",
        encoding="utf-8",
    )

    behaviour = load_catalogue(catalogue_file).behaviours["example"]

    assert behaviour.transformations.apis == ()
    assert behaviour.transformations.strings == ()
    assert behaviour.transformations.permissions == ()


def test_string_indicators_must_use_simple_string_values(tmp_path):
    invalid_catalogue = tmp_path / "invalid_strings.yaml"
    invalid_catalogue.write_text(
        """
version: 1
behaviours:
  example:
    title: Example
    description: Example behaviour
    sources:
      strings:
        - value: "content://sms"
          match: exact
""",
        encoding="utf-8",
    )

    with pytest.raises(CatalogueError, match="strings must be a list of non-empty strings"):
        load_catalogue(invalid_catalogue)


def test_missing_catalogue_raises_clear_error(tmp_path):
    with pytest.raises(CatalogueError, match="not found"):
        load_catalogue(tmp_path / "missing.yaml")


def test_invalid_yaml_structure_is_rejected(tmp_path):
    invalid_catalogue = tmp_path / "invalid.yaml"
    invalid_catalogue.write_text(
        "version: 1\nbehaviours: []\n",
        encoding="utf-8",
    )

    with pytest.raises(CatalogueError, match="behaviours must be a YAML mapping"):
        load_catalogue(invalid_catalogue)



def test_duplicate_yaml_keys_are_rejected(tmp_path):
    invalid_catalogue = tmp_path / "duplicate_keys.yaml"
    invalid_catalogue.write_text(
        """
version: 1
behaviours:
  example:
    title: Example
    description: Example behaviour
    sources:
      apis:
        - class: Landroid/content/ContentResolver;
          methods: [query]
          methods: [insert]
""",
        encoding="utf-8",
    )

    with pytest.raises(CatalogueError, match="duplicate key"):
        load_catalogue(invalid_catalogue)


def test_dynamic_code_loading_includes_reflective_constructor_sink():
    behaviour = load_catalogue().behaviours["dynamic_code_loading"]

    assert any(
        api.class_descriptor == "Ljava/lang/reflect/Constructor;"
        and "newInstance" in api.methods
        for api in behaviour.sinks.apis
    )
