# APK Call Chain Generator

A Python tool for analysing Android APKs using Apktool Smali, catalogue-driven call-chain discovery, Gemini evidence evaluation, token budgeting, structured reports, and optional Arize Phoenix observability.

## Current status

Implemented:
- APK decoding through Apktool.
- Smali parsing across multidex directories.
- Method references and invocation locations with declaring class, signature, opcode, registers, file, and line number.
- Method-level call-graph construction, retaining internal and external calls.
- YAML behaviour catalogue loading and validation.
- Candidate call paths between configured source and sink API indicators.
- Deterministic grouping and heuristic ranking of candidate paths.
- Bounded Smali evidence extraction for ranked candidate routes, including method bodies, source/sink API callsites, and internal route calls.
- Gemini-based candidate evidence evaluation with structured response validation and evidence-reference checking.
- Optional Arize Phoenix tracing for pipeline and LLM calls.

A call path shows method-level call-graph reachability only. It does **not** prove that data from a source reaches a sink or that the path executes at runtime. Gemini evaluates the supplied static evidence; its conclusions require analyst validation.

## Requirements

- Python 3.10+
- Java available on `PATH`
- Apktool JAR
- Gemini API key for LLM evaluation

## Setup (Windows)

Install the project in your existing Python environment:

```cmd
python -m pip install -e ".[dev,llm]"
```

Configure the Apktool JAR in `config/tool_paths.yaml`:

```yaml
apktool_jar: 'C:/Users/your-user/tools/apktool.jar'
```

Confirm Java is available:

```cmd
java -version
```

Set your Gemini key in the current CMD session (do not commit it):

```cmd
set GEMINI_API_KEY=your-api-key
```

## Run a complete analysis

```cmd
python -m apkcallchaingenerator path\to\sample.apk --behaviour sms_exfiltration --token-budget 12000 --max-candidates 30 --max-retries 2
```

Optional arguments:
- `--output path\to\report.json`
- `--model gemini-2.5-flash`
- `--apktool-output path\to\smali-output`
- `--max-depth 30`

The pipeline:
1. Decodes the APK with Apktool.
2. Parses Smali methods and builds the method call graph.
3. Matches the selected behaviour catalogue entry.
4. Groups and ranks candidate call chains.
5. Extracts bounded Smali methods and callsite metadata for each candidate.
6. Measures the prompt token count and sends candidates within budget to Gemini.
7. Validates the model's structured assessment and evidence references.
8. Writes a JSON report with assessments, evidence locations, failures, retries, and interpretation limits.

**JADX and Java decompilation are not used.** Smali bytecode is the sole code evidence source supplied to Gemini. The evaluator does not receive the APK itself.

## Evidence extraction

The `build_candidate_evidence` function in `apkcallchaingenerator.evidence` accepts:
- the decoded Smali root directory,
- parsed `MethodDefinition` objects,
- one `CandidatePathGroup`,
- the behaviour catalogue key.

The result contains route-ordered method source, source/sink and supporting API callsites, internal route-call metadata, rank, heuristic score, and truncation status. Default limits are 12,000 characters per method and 40,000 characters total. These limits can be overridden by the caller.

The extractor reads method bodies from their parsed source-file locations and rejects paths that escape the decoded Smali root. It does not infer data propagation.

## LLM candidate evaluation

The default model is `gemini-2.5-flash`. The model can be overridden with `--model`. The evaluator requests structured JSON and validates the assessment, confidence range, required fields, and every cited evidence ID.

Assessments are:
- `supported`: the supplied Smali evidence contains a coherent static explanation for the behaviour.
- `inconclusive`: the evidence is incomplete or ambiguous.
- `not_supported`: the supplied evidence does not support the candidate hypothesis; this does not prove the behaviour is absent elsewhere.

A supported assessment is **not proof of runtime execution or successful exfiltration**. The model must distinguish call-graph reachability from actual value propagation and must cite only supplied evidence identifiers.

The token budget applies independently to each candidate prompt. The pipeline uses Gemini's token-count endpoint when available; otherwise it uses a conservative 3-characters-per-token estimate and labels that estimate in the report. Candidates exceeding the configured budget are recorded as `budget_exceeded`, not silently sent. Model evaluation is retried up to `--max-retries` times after request or validation errors.

## LLM observability with Arize Phoenix

Tracing is optional. Install the observability dependencies:

```cmd
python -m pip install -e ".[llm,observability]"
```

Start Phoenix in a separate CMD window:

```cmd
phoenix serve
```

Enable tracing in the analysis terminal:

```cmd
set PHOENIX_ENABLED=true
set PHOENIX_COLLECTOR_ENDPOINT=http://127.0.0.1:4317
```

Open http://127.0.0.1:6006.

Prompt and response contents are hidden by default. To capture full prompts and outputs (which contain decompiled Smali code), explicitly set:

```cmd
set PHOENIX_CAPTURE_CONTENT=true
```

Only enable content capture when the Phoenix instance and its data retention/access controls are appropriate for the APK code. Tracing is disabled by default and does not affect Gemini evaluation when disabled.

## Local agentic investigation (llama.cpp)

A bounded local-LLM investigation mode is available through `--local-agentic`. It uses read-only Smali/call-graph tools, validates evidence references, and writes an evidence-led JSON report. It does not prove runtime execution. See [the local investigation guide](docs/LOCAL_AGENTIC_INVESTIGATION.md) for server setup, command examples, and current tool limitations.

## Behaviour catalogue

Edit `config/behaviour_catalogue.yaml` to add behaviour-specific:
- source indicators (permissions, strings, APIs),
- transformation APIs,
- sink APIs,
- supporting indicators.

Catalogue matches are discovery signals, not findings by themselves. Keep behaviour definitions generic; do not encode APK-specific obfuscated class or method names.

## Tests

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
  decompilation/  # Apktool integration only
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
```
