from apkcallchaingenerator.catalogue import Behaviour, IndicatorGroup, StringIndicator
from apkcallchaingenerator.static_indicators import scan_static_indicators


def _behaviour():
    return Behaviour(
        key="sms_exfiltration",
        title="SMS access and exfiltration",
        description="Test behaviour",
        sources=IndicatorGroup(
            permissions=("android.permission.READ_SMS",),
            strings=(StringIndicator("content://sms/inbox"),),
        ),
        transformations=IndicatorGroup(),
        sinks=IndicatorGroup(
            permissions=("android.permission.SEND_SMS",),
            strings=(StringIndicator("https://"),),
        ),
        supporting_indicators=IndicatorGroup(
            strings=(StringIndicator("SMS_RECEIVED"),),
        ),
    )


def test_scans_manifest_permissions_and_decoded_strings(tmp_path):
    (tmp_path / "AndroidManifest.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.SEND_SMS" />
</manifest>
""",
        encoding="utf-8",
    )
    smali = tmp_path / "smali" / "app" / "Reader.smali"
    smali.parent.mkdir(parents=True)
    smali.write_text(
        '.class public Lapp/Reader;\n'
        '.method public read()V\n'
        '    const-string v0, "content://sms/inbox"\n'
        '    const-string v1, "SMS_RECEIVED"\n'
        '    const-string v2, "https://example.invalid"\n'
        '.end method\n',
        encoding="utf-8",
    )

    matches = scan_static_indicators(tmp_path, _behaviour())

    observed = {(item.role, item.kind, item.value, item.file) for item in matches}
    assert ("source", "manifest_permission", "android.permission.READ_SMS", "AndroidManifest.xml") in observed
    assert ("sink", "manifest_permission", "android.permission.SEND_SMS", "AndroidManifest.xml") in observed
    assert ("source", "string", "content://sms/inbox", "smali/app/Reader.smali") in observed
    assert ("supporting", "string", "SMS_RECEIVED", "smali/app/Reader.smali") in observed
    assert ("sink", "string", "https://", "smali/app/Reader.smali") in observed
    assert all(item.line_number > 0 for item in matches)


def test_missing_manifest_is_not_fatal_and_strings_still_scan(tmp_path):
    smali = tmp_path / "smali" / "Reader.smali"
    smali.parent.mkdir(parents=True)
    smali.write_text('const-string v0, "content://sms/inbox"\n', encoding="utf-8")

    matches = scan_static_indicators(tmp_path, _behaviour())

    assert any(item.value == "content://sms/inbox" for item in matches)
    assert not any(item.kind == "manifest_permission" for item in matches)


def test_rejects_missing_decoded_root(tmp_path):
    import pytest

    with pytest.raises(ValueError, match="Decoded APK directory not found"):
        scan_static_indicators(tmp_path / "missing", _behaviour())
