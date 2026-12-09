# Phoenix observability

Phoenix tracing is optional and disabled unless `PHOENIX_ENABLED=true`.

## Start Phoenix tracing

In Windows CMD:

```cmd
set PHOENIX_ENABLED=true
set PHOENIX_COLLECTOR_ENDPOINT=http://127.0.0.1:4317
```

Run the APK analysis command normally. The OTLP exporter is flushed during process shutdown.

## Content privacy

Prompt and response bodies are hidden by default. This still records model/provider metadata, token counts, span timing, candidate metadata, and evidence structure.

Only when you explicitly need to inspect the actual prompt and model response, enable content capture:

```cmd
set PHOENIX_CAPTURE_CONTENT=true
```

Content capture can send complete Smali excerpts and APK-derived strings to Phoenix. Use it only with samples you are authorised to inspect and store. Turn it off again with:

```cmd
set PHOENIX_CAPTURE_CONTENT=false
```

## Trace structure and recorded metadata

| Span | Important attributes |
|---|---|
| `apk_analysis.run` | APK filename/size, behaviour, model, configured limits, selected/evaluated/skipped/failed counts, report assessment totals |
| `apk_analysis.decompile.apktool` | Decompilation output directory, resource-decoding mode (`full` or `skipped`), whether fallback was used, primary decode error when applicable, and duration |
| `apk_analysis.extract_smali` | Extracted method count, call-graph method count and edge count |
| `apk_analysis.discover_candidates` | Source/sink/transformation/supporting match counts and API descriptors, candidate path count, path cap, ranked groups, selected candidates, candidate cap |
| `apk_analysis.candidate.prepare_evidence` | Stable candidate ID, rank, heuristic score, method/path counts, evidence method/API/route-call descriptors and locations, character count, truncation counts |
| `apk_analysis.candidate.measure_tokens` | Token count, budget, within-budget result, and whether Gemini token counting or the character estimate was used |
| `apk_analysis.llm.evaluate_candidate.attempt_N` | Candidate ID/rank, retry index/limit, input tokens, assessment, confidence, model and evidence-reference/limitation counts |
| `GenerateContent` | Google GenAI instrumentation data, including model and token usage; prompt/response content only when content capture is enabled |

Successful pipeline spans are marked `OK`; exceptions escaping a span are recorded as errors by OpenTelemetry.

## Interpreting discovery limits

- `discovery.path_limit_reached=true` means path enumeration reached its configured cap. Discovery may have more paths that were not enumerated.
- `discovery.candidate_limit_applied=true` means more ranked groups existed than the configured maximum, so only the highest-ranked groups were evaluated.
- `evidence.truncated=true` means at least one method body was shortened to fit the evidence character limits. This is distinct from path or candidate caps.
- A candidate assessment is an LLM review of supplied static evidence, not proof of runtime execution or data flow.

The trace deliberately records evidence structure and source locations rather than duplicating all Smali source into custom span attributes. Use the explicit content-capture option only when source-level prompt inspection is necessary.


## Package-level static indicators

The pipeline now creates an `apk_analysis.scan_static_indicators` span after
Apktool decoding. It records match counts and file/line summaries for catalogue
permission and string indicators.

- Permission indicators are matched against decoded manifest permission
  declarations, including uses-permission entries and component-level required
  permissions.
- String indicators are searched literally in decoded Smali and text resources
  such as XML. Repeated matches are bounded to ten locations per role/value.
- Candidate evidence includes these matches as separate `S1`, `S2`, ... evidence
  references. They are explicitly labelled package-level context, not callsites.
- The LLM prompt must not treat a permission or string as proof of data flow or
  connect it to a candidate route without supporting Smali evidence.

These indicators are attached to candidates that already have a source-to-sink
call route. They do not independently create a call-chain candidate. Manifest
strings are decoded text observations; this stage does not inspect icon image
pixels or prove visual masquerading.


## Apktool resource-decoding fallback

The pipeline first attempts normal Apktool decoding. If that fails, it retries with
resource decoding disabled (`-r`). This can recover Smali from APKs whose binary
resource table cannot be parsed.

The fallback is accepted only when at least one `.smali` file is present in an
Apktool `smali*` directory. The report pipeline then continues with the raw
manifest/resources that Apktool preserved; resource-derived indicators may be
incomplete or unavailable.

Inspect these attributes:

- `decompilation.resource_decoding=full`: normal resource decoding succeeded.
- `decompilation.resource_decoding=skipped`: the resource-free retry succeeded.
- `decompilation.fallback_used=true`: normal decoding failed and the retry was used.
- `decompilation.primary_error`: diagnostic from the normal decode attempt.
- `analysis.decompilation_resource_fallback`: run-level boolean summary.

If both attempts fail, or the fallback produces no Smali source files, analysis
stops with a decompilation error. A resource-free decode is not equivalent to a
complete APK decode: manifest and resource-based static indicators can be
missing or incomplete even when Smali analysis succeeds.


## Live CLI progress output

The CLI prints timestamped progress messages for validation, Phoenix setup, Apktool decoding (including resource-free fallback), Smali extraction, call-graph construction, catalogue loading, static-indicator scanning, API matching, path grouping/ranking, candidate evidence preparation, token measurement, each LLM attempt, and report writing. Messages are emitted through an optional pipeline callback, so library callers can omit progress output. A zero-candidate run explicitly reports that no connected candidate paths were selected; detailed source/sink/path counts remain available in Phoenix.
