from pathlib import Path

import pytest

from apkcallchaingenerator.smali import (
    SmaliExtractionError,
    extract_smali_tree,
    extract_smali_tree_cached,
    parse_smali_file,
)


def test_parses_methods_and_preserves_invocation_owner_and_location(tmp_path: Path):
    smali = tmp_path / "smali" / "com" / "example" / "Main.smali"
    smali.parent.mkdir(parents=True)
    smali.write_text(
        """.class public Lcom/example/Main;
.super Ljava/lang/Object;

.method public onCreate(Landroid/os/Bundle;)V
    .locals 2
    invoke-static {p0}, Lcom/example/SmsHelper;->readSms(Landroid/content/Context;)V
    invoke-virtual/range {p0 .. p1}, Landroid/content/ContentResolver;->query(Landroid/net/Uri;)Landroid/database/Cursor;
.end method

.method private static helper([Ljava/lang/String;I)Ljava/lang/String;
    .locals 0
    # invoke-static {v0}, Lignored/Comment;->skip()V
    return-object p0
.end method
""",
        encoding="utf-8",
    )

    methods = parse_smali_file(smali, relative_to=tmp_path)
    assert len(methods) == 2

    first = methods[0]
    assert first.method.class_descriptor == "Lcom/example/Main;"
    assert first.method.name == "onCreate"
    assert first.method.descriptor == "(Landroid/os/Bundle;)V"
    assert first.smali_file == "smali/com/example/Main.smali"
    assert len(first.invocations) == 2

    invocation = first.invocations[0]
    assert invocation.opcode == "invoke-static"
    assert invocation.target.class_descriptor == "Lcom/example/SmsHelper;"
    assert invocation.target.name == "readSms"
    assert invocation.target.descriptor == "(Landroid/content/Context;)V"
    assert invocation.registers == ("p0",)
    assert invocation.line_number == 6

    ranged = first.invocations[1]
    assert ranged.opcode == "invoke-virtual/range"
    assert ranged.registers == ("p0 .. p1",)

    second = methods[1]
    assert second.method.descriptor == "([Ljava/lang/String;I)Ljava/lang/String;"
    assert second.invocations == ()


def test_parses_class_declaration_without_access_flags(tmp_path: Path):
    source = tmp_path / "NoFlags.smali"
    source.write_text(
        ".class Lexample/NoFlags;\n"
        ".super Ljava/lang/Object;\n"
        ".method public run()V\n"
        ".end method\n",
        encoding="utf-8",
    )

    methods = parse_smali_file(source)

    assert len(methods) == 1
    assert methods[0].method.class_descriptor == "Lexample/NoFlags;"
    assert methods[0].access_flags == ("public",)


def test_extracts_all_smali_dex_directories_recursively(tmp_path: Path):
    for folder, class_name in (("smali", "First"), ("smali_classes2", "Second")):
        target = tmp_path / folder / f"{class_name}.smali"
        target.parent.mkdir(parents=True)
        target.write_text(
            f".class public Lexample/{class_name};\n"
            ".super Ljava/lang/Object;\n"
            ".method public run()V\n"
            ".end method\n",
            encoding="utf-8",
        )

    methods = extract_smali_tree(tmp_path)
    assert [item.method.class_descriptor for item in methods] == [
        "Lexample/First;",
        "Lexample/Second;",
    ]


def test_rejects_missing_smali_directory(tmp_path: Path):
    with pytest.raises(SmaliExtractionError, match="directory not found"):
        extract_smali_tree(tmp_path / "missing")


def test_rejects_tree_without_smali_files(tmp_path: Path):
    (tmp_path / "res").mkdir()
    with pytest.raises(SmaliExtractionError, match="No .smali files"):
        extract_smali_tree(tmp_path)


def test_reports_unterminated_method(tmp_path: Path):
    source = tmp_path / "Broken.smali"
    source.write_text(
        ".class public Lexample/Broken;\n"
        ".method public run()V\n",
        encoding="utf-8",
    )
    with pytest.raises(SmaliExtractionError, match="Unterminated method"):
        parse_smali_file(source)



def test_cached_smali_extraction_reuses_and_invalidates_by_content(tmp_path: Path):
    smali = tmp_path / "smali" / "Main.smali"
    smali.parent.mkdir(parents=True)
    smali.write_text(
        ".class public Lexample/Main;\\n"
        ".method public first()V\\n"
        ".end method\\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"

    first, first_hit = extract_smali_tree_cached(tmp_path, cache_dir)
    second, second_hit = extract_smali_tree_cached(tmp_path, cache_dir)

    assert first_hit is False
    assert second_hit is True
    assert second == first

    smali.write_text(
        ".class public Lexample/Main;\\n"
        ".method public second()V\\n"
        ".end method\\n",
        encoding="utf-8",
    )
    third, third_hit = extract_smali_tree_cached(tmp_path, cache_dir)

    assert third_hit is False
    assert third[0].method.name == "second"
