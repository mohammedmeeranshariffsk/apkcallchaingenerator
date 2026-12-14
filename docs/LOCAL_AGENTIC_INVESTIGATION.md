# Local agentic investigation (llama.cpp)

This first implementation adds a bounded, read-only investigation loop backed by
a local OpenAI-compatible llama.cpp server. It is intentionally separate from
the existing Gemini candidate-evaluation pipeline.

## Start llama.cpp

After downloading Qwen2.5-Coder-7B-Instruct Q4_K_M, start the server. Replace
the model path with the location of the downloaded GGUF shard:

```powershell
llama-server -m "C:\\models\\qwen2.5-coder-7b-instruct-q4_k_m-00001-of-00002.gguf" `
  -c 4096 -ngl 99 -t 2 --host 127.0.0.1 --port 8080
```

The server exposes an OpenAI-compatible endpoint at
`http://127.0.0.1:8080/v1`. Keep the server running while analysing an APK.
If your downloaded filenames differ, use the exact first shard filename.

## Run the local investigator

Install the project in the existing Python environment as usual, then run:

```powershell
python -m apkcallchaingenerator "C:\\path\\to\\sample.apk" `
  --local-agentic `
  --behaviour dynamic_code_loading `
  --hypothesis "The application extracts an embedded asset and prepares it for dynamic code loading." `
  --local-base-url http://127.0.0.1:8080/v1 `
  --investigation-rounds 8 `
  --max-tool-calls 24 `
  --output "build\\reports\\local-investigation.json"
```

The agent provides the following allow-listed tools:

- `search_methods`: search method signatures and Smali bodies.
- `get_method`: retrieve one complete, bounded method body.
- `find_callers`: find direct and statically inferred callers.
- `find_callees`: inspect a method's outgoing call edges.
- `search_api_calls`: locate direct invocation edges by API descriptor substring.\n- `search_smali`: search method bodies for string constants, reflection APIs, and code fragments.\n- `search_assets`: locate decoded APK assets by path/name and report file sizes.\n- `inspect_asset`: inspect bounded UTF-8 text assets; binary or oversized assets are metadata-only.

Every tool result receives an evidence ID. The final JSON includes the evidence
ledger, referenced IDs, missing evidence, limitations, model label, and round
count. Unknown evidence references are rejected.

## Scope and limitations

- The investigator operates on decoded Smali and the existing method call graph.
- The APK is never executed by the agent.
- The initial toolset does not yet perform register-level data-flow, string
  deobfuscation, reflection resolution, asset extraction correlation, or manifest
  inspection. Those are planned deterministic tools, not capabilities to assume.
- A `supported` result means that the cited static evidence supports the stated
  claim. It does not prove successful runtime loading or execution.
- Treat model output as analyst assistance. Validate the evidence and conclusions.

The investigation loop is bounded by `--investigation-rounds` and
`--max-tool-calls`; tool results and method bodies are also size-limited.

## Live investigation trace

The local investigator writes each raw model response, every tool name and
argument object, and the complete tool result to the terminal with immediate
flushing. This makes the observe/plan/tool/result cycle visible while the run
is in progress. The JSON report also retains the complete evidence ledger
(tool name, reason, evidence ID, and result) alongside the final assessment.

Known model argument aliases such as `search_string`, `search_query`, and
`pattern` are normalized to the canonical `query` argument; method and result
limit aliases are normalized similarly. Unknown or conflicting arguments are
rejected with an explicit error. The prompt also lists each tool's exact
argument schema to reduce malformed calls.

## Local LLM request timeout

Each request to the local llama.cpp server has a configurable timeout. The
default is 1,500 seconds (25 minutes), which is intended to accommodate slow
CPU inference. Override it with `--local-timeout-seconds`; for example:

```powershell
  --local-timeout-seconds 1800
```

This sets a 30-minute timeout **per LLM request**, not a total wall-clock
limit for the entire investigation. The investigation remains bounded by its
round and tool-call limits.


## Candidate-by-candidate local evaluation

The `--local-agentic` option now uses the normal static-analysis pipeline:
candidate discovery, call-graph path grouping, and ranking remain static and
deterministic. Each ranked candidate is then evaluated independently by the
local model. Its initial prompt contains the complete Smali method body for
every method in that candidate, together with source file/line ranges, API
callsites, and direct versus inferred route edges. Method-body character
limits are opt-in; the normal pipeline does not silently truncate a method.

For each candidate, the local model may request at most four additional
read-only evidence calls: `find_callers`, `find_callees`, `get_method`,
and `search_smali`. The budget resets for the next candidate. Tool results
add evidence only; they cannot add, remove, or rewrite static call-graph edges.
The final candidate record contains a 0-100 maliciousness score, one of
`malicious`, `suspicious`, `likely_benign`, or `inconclusive`, reasoning,
evidence references, and the additional tool evidence.

Example:

```powershell
python -m apkcallchaingenerator $apk `
    --local-agentic `
    --behaviour dynamic_code_loading `
    --hypothesis "Inspect each DexClassLoader route and its reflective callers." `
    --local-base-url "http://127.0.0.1:8080/v1" `
    --local-model $modelId `
    --max-tool-calls 4 `
    --token-budget 16000 `
    --local-timeout-seconds 1800
```
