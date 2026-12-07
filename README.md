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
- Gemini-based candidate evidence evaluation with structured response validation and evidence-reference checking.

Not implemented yet:
- Connecting decompilation, catalogue analysis, evidence extraction, and LLM evaluation into the end-to-end CLI.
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

## LLM candidate evaluation

Install the optional Google GenAI dependency:

```cmd
python -m pip install -e ".[llm]"
```

Set your Gemini API key in the current Windows CMD session (do not commit the key):

```cmd
set GEMINI_API_KEY=your-api-key
```

Use `GeminiCandidateEvaluator` from `apkcallchaingenerator.evaluation` and pass it a `CandidateEvidence` returned by `build_candidate_evidence`:

```python
from apkcallchaingenerator.evaluation import GeminiCandidateEvaluator, evaluation_to_dict

evaluator = GeminiCandidateEvaluator()
result = evaluator.evaluate(candidate_evidence)
print(evaluation_to_dict(result))
```

The default model is `gemini-2.5-flash`; it can be overridden with the `model` constructor argument. The evaluator requests structured JSON and validates the assessment, confidence range, required fields, and every cited evidence ID. Assessments are `supported`, `inconclusive`, or `not_supported`. A supported assessment means supported by the supplied static evidence, not proof of runtime execution. The evaluator does not send the APK itself, only the bounded method evidence package.

## LLM observability with Arize Phoenix

Gemini calls can be traced to Arize Phoenix using OpenInference instrumentation. Install the optional dependencies:

```cmd
python -m pip install -e ".[llm,observability]"
```

Start Phoenix locally in a separate terminal:

```cmd
python -m pip install arize-phoenix
phoenix serve
```

Enable tracing in the CMD session before running analysis:

```cmd
set PHOENIX_ENABLED=true
set PHOENIX_COLLECTOR_ENDPOINT=http://127.0.0.1:4317
```

By default, Phoenix traces hide prompt and response content while retaining call metadata and available token/latency information. To explicitly capture the full candidate evidence prompt and model response, set:

```cmd
set PHOENIX_CAPTURE_CONTENT=true
```

Candidate evidence can contain proprietary APK code. Only enable content capture when the Phoenix instance and its data retention/access controls are appropriate for that data. Tracing is disabled by default and does not affect Gemini evaluation when disabled. Phoenix tracing dependencies are optional.

Phoenix UI: http://127.0.0.1:6006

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
  evaluation.py    # Gemini evaluation and response validation
  behaviour_analysis.py
  callgraph.py
  candidate_ranking.py
  cli.py
tests/
```
