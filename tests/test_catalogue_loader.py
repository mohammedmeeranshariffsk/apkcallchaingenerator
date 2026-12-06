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
        for api in behaviour.sources.apis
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


def test_catalogue_exposes_source_return_and_sink_argument_semantics():
    behaviour = load_catalogue().behaviours["sms_exfiltration"]
    query_source = next(
        api for api in behaviour.sources.apis
        if api.class_descriptor == "Landroid/content/ContentResolver;"
        and "query" in api.methods
    )
    cursor_transform = next(
        api for api in behaviour.transformations.apis
        if api.class_descriptor == "Landroid/database/Cursor;"
        and "getString" in api.methods
    )
    output_sink = next(
        api for api in behaviour.sinks.apis
        if api.class_descriptor == "Ljava/io/OutputStream;"
        and "write" in api.methods
    )

    assert query_source.return_tainted is True
    assert cursor_transform.return_tainted is True
    assert output_sink.sink_arguments == (0,)


def test_overloaded_sink_argument_positions_are_descriptor_specific():
    behaviour = load_catalogue().behaviours["sms_exfiltration"]
    request_body = next(
        api for api in behaviour.sinks.apis
        if api.class_descriptor == "Lokhttp3/RequestBody;"
    )

    assert request_body.sink_arguments_for(
        "(Lokhttp3/MediaType;Ljava/lang/String;)Lokhttp3/RequestBody;"
    ) == (1,)
    assert request_body.sink_arguments_for(
        "(Lokhttp3/MediaType;Lokio/ByteString;)Lokhttp3/RequestBody;"
    ) == (1,)
    assert request_body.sink_arguments_for("()V") == ()


def test_generic_exposure_catalogue_covers_multiple_source_and_sink_categories():
    catalogue = load_catalogue()
    behaviour = catalogue.behaviours["sensitive_data_exposure"]

    source_classes = {api.class_descriptor for api in behaviour.sources.apis}
    sink_classes = {api.class_descriptor for api in behaviour.sinks.apis}
    intent_summary = next(
        api for api in behaviour.transformations.apis
        if api.class_descriptor == "Landroid/content/Intent;"
        and "putExtra" in api.methods
    )

    assert "Landroid/location/Location;" in source_classes
    assert "Landroid/telephony/TelephonyManager;" in source_classes
    assert "Landroid/util/Log;" in sink_classes
    assert "Landroid/content/Context;" in sink_classes
    assert intent_summary.mutates_receiver is True
