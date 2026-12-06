# APK Call Chain Generator

A Python tool for analysing Android APK code using Apktool-generated Smali. The project focuses on behaviour-indicator discovery and method-level call-chain evidence.

## Current status

Implemented:
- APK decompilation through Apktool.
- Smali parsing across multidex directories.
- Method references and invocation locations with declaring class, signature, opcode, registers, file, and line number.
- Method-level call-graph construction, retaining both internal and external calls.
- YAML behaviour catalogue loading and validation.
- Candidate call paths between configured source and sink API indicators.
- Deterministic grouping and heuristic ranking of candidate paths.

Not implemented yet:
- End-to-end LLM evaluation of candidate chains.
- Automatic extraction and packaging of complete Smali method bodies for LLM review.
- A final behaviour-analysis report.

A call path shows call-graph reachability only. It does **not** prove that data from a source reaches a sink or that the path executes at runtime. The planned LLM stage must assess the actual Smali evidence and clearly report uncertainty.

## Requirements

- Python 3.10+
- Java available on `PATH`
- Apktool JAR

## Setup (Windows)

1. Install the project in your existing Python environment:

   ```cmd
   python -m pip install -e ".[dev]"
   ```

2. Open `config/tool_paths.yaml` and set `apktool_jar` to the actual location of your Apktool JAR. Example:

   ```yaml
   apktool_jar: 'C:/Users/your-user/tools/apktool.jar'
   ```

3. Confirm Java is available:

   ```cmd
   java -version
   ```

## Run

Decode an APK into Smali:

```cmd
python -m apkcallchaingenerator path\to\sample.apk
```

By default, decoded output is written under `build/decompiled/<apk-name>`. Override it with:

```cmd
python -m apkcallchaingenerator path\to\sample.apk --output path\to\decoded
```

The current CLI performs APK decompilation. The parser, call-graph, catalogue, and candidate-path modules are available as Python APIs; they are not yet connected into a complete one-command analysis pipeline.

## Behaviour catalogue

Edit `config/behaviour_catalogue.yaml` to add behaviour-specific:
- source indicators (permissions, strings, APIs),
- transformation APIs,
- sink APIs,
- supporting indicators.

Catalogue matches are discovery signals, not findings by themselves. Keep behaviour definitions generic; do not encode APK-specific obfuscated class or method names.

## Tests

Run the test suite:

```cmd
python -m pytest -q
```

## Repository layout

```text
config/
  behaviour_catalogue.yaml
  tool_paths.yaml
src/apkcallchaingenerator/
  catalogue/       # YAML catalogue parsing and validation
  configuration/  # Apktool path configuration
  decompilation/  # Apktool integration
  smali/           # Smali method and invocation parser
  behaviour_analysis.py
  callgraph.py
  candidate_ranking.py
  cli.py
tests/
```
