# APK Call Chain Generator

A Python tool for analysing Android APKs with Apktool Smali, JADX Java reconstruction, catalogue-driven call-chain discovery, Gemini evidence evaluation, token budgeting, structured reports, and optional Arize Phoenix observability.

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

The CLI now runs the complete APK analysis pipeline. See End-to-end analysis below for required tools, configuration, and options.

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


## End-to-end analysis

Install the complete feature set into your existing Python environment:

```cmd
python -m pip install -e ".[dev,llm,observability]"
```

External tools required:
- Java/JDK on PATH.
- Apktool JAR configured in `config/tool_paths.yaml`.
- JADX installed and its executable available on PATH (or pass `--jadx`).

Set your Gemini key in CMD:

```cmd
set GEMINI_API_KEY=your-api-key
```

Run a complete analysis:

```cmd
python -m apkcallchaingenerator path\to\sample.apk --behaviour sms_exfiltration --token-budget 12000 --max-candidates 30 --max-retries 2
```

Optional arguments:
- `--output path\to\report.json`
- `--model gemini-2.5-flash`
- `--jadx path\to\jadx.bat`
- `--apktool-output path\to\smali-output`
- `--jadx-output path\to\java-output`
- `--max-depth 30`

The pipeline decodes the APK with Apktool and JADX, parses the Smali methods, builds the method call graph, matches the selected behaviour catalogue entry, groups/ranks candidate routes, and prepares per-candidate evidence. JADX Java method source is the readable primary evidence where a matching declaration can be extracted. Smali method bodies and API invocation metadata remain supplementary bytecode evidence. When JADX method extraction is unavailable for a method, its Java evidence is omitted and the Smali method body remains available; the report records Java method availability per candidate. JADX is allowed to exit with a non-zero code when it has still produced `.java` files: in that case the pipeline continues with the recovered Java sources, marks `decompilation.jadx_status` as `partial`, and records the exit code, recovered file count, and bounded diagnostics in the report. If no Java files were produced, the pipeline fails because there is no Java output to use; Apktool Smali is not silently treated as a substitute for a failed JADX stage.

The token budget applies independently to each candidate prompt. The pipeline uses Gemini's token-count endpoint when available; if counting is unavailable, it uses a conservative 3-characters-per-token estimate and labels that estimate in the report. Candidates exceeding the configured budget are recorded as `budget_exceeded`, not silently sent. Model evaluation is retried up to `--max-retries` times after validation or request errors.

The JSON report includes APK SHA-256, decompilation paths, extraction and discovery counts, candidate routes, token measurements, Java/Smali availability, model assessments, cited evidence IDs, retries, latency, failures, and interpretation limits.

## Arize Phoenix observability

Tracing is opt-in and spans the analysis run, decompilation, candidate discovery, evidence preparation, and Gemini candidate evaluation. Gemini SDK instrumentation adds provider-level LLM spans and token/latency metadata where returned by the SDK.

Start Phoenix in another CMD window:

```cmd
phoenix serve
```

Enable tracing in the analysis terminal:

```cmd
set PHOENIX_ENABLED=true
set PHOENIX_COLLECTOR_ENDPOINT=http://127.0.0.1:4317
```

Open http://127.0.0.1:6006. Prompt and response contents are hidden by default. To capture full prompts and outputs (which may include decompiled APK code), explicitly set:

```cmd
set PHOENIX_CAPTURE_CONTENT=true
```

Use content capture only with an appropriately secured Phoenix instance and retention policy. The optional observability dependencies are installed with the `observability` extra.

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
  decompilation/  # Apktool and JADX integration
  smali/           # Smali method and invocation parser
  evidence.py      # Bounded candidate method evidence extraction
  pipeline.py      # End-to-end analysis orchestration
  token_budget.py  # Token measurement and per-candidate budgets
  reporting.py     # Structured JSON report generation
  observability.py # Optional Arize Phoenix tracing
  evaluation.py    # Gemini evaluation and response validation
  behaviour_analysis.py
  callgraph.py
  candidate_ranking.py
  cli.py
tests/
```
