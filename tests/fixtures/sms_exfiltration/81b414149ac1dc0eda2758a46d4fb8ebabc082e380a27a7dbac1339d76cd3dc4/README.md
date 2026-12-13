# SMS exfiltration benchmark

This fixture preserves the expected static-analysis result and report for the
SMS exfiltration benchmark. The APK binary is intentionally excluded from Git.

Obtain the APK separately and place it at:

```text
samples/sms_exfiltration/81b414149ac1dc0eda2758a46d4fb8ebabc082e380a27a7dbac1339d76cd3dc4.apk
```

Verify the file before running the benchmark:

```text
SHA-256: 81b414149ac1dc0eda2758a46d4fb8ebabc082e380a27a7dbac1339d76cd3dc4
```

The APK is locally ignored by Git; only this documentation, the expected
result, and the analysis report are preserved in the repository. The expected
assessment is a method-level static call-graph result, not proof of
register-level data flow, runtime execution, or malicious intent.
