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
- Bounded Smali evidence extraction for ranked candidate routes, including full method bodies, source/sink API callsites, and internal route calls.

Not implemented yet:
- End-to-end LLM evaluation of candidate chains.
- A final behaviour-analysis report.

A call path shows call-graph reachability only. It does **not** prove that data from a source reaches a sink or that the path executes at runtime. Extracted Smali is evidence for review; downstream analysis must distinguish supported, inconclusive, and unsupported interpretations.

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

The current CLI performs APK decompilation. The parser, call-graph, catalogue, candidate-path, and evidence-extraction modules are available as Python APIs; they are not yet connected into a complete one-command analysis pipeline.

## Evidence extraction API

After extracting Smali methods and building/ranking candidate paths, call `build_candidate_evidence` from `apkcallchaingenerator.evidence` with:
- the decoded Smali root directory,
- parsed `MethodDefinition` objects,
- one `CandidatePathGroup`,
- the behaviour catalogue key.

The result contains route-ordered method source, source/sink and supporting API callsites, internal route-call metadata, rank, heuristic score, and truncation status. Default limits are 12,000 characters per method and 40,000 characters total. These limits can be overridden by the caller.

The extractor reads method bodies from their parsed source-file locations and rejects paths that escape the decoded Smali root. It does not infer data propagation.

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
  evidence.py      # Bounded candidate method evidence extraction
  behaviour_analysis.py
  callgraph.py
  candidate_ranking.py
  cli.py
tests/
```
