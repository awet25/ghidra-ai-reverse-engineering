# Ghidra AI

A general-purpose reverse-engineering assistant for analyzing an analyst-selected
function in Ghidra using a local Qwen model through Ollama. Analysis is advisory:
review generated claims against the supplied code and evidence.

## Production workflow

Java panel -> selected root + optional direct supports -> bundled Python script
-> FunctionAnalyzer -> ContextExtractor -> PromptBuilder -> Ollama
-> bounded JSON ResponseParser -> source checks -> four formatted Java sections.

Analysis normally makes one model request. Ollama's JSON schema constrains the
four report fields, and the parser validates them before display. Incomplete
responses are rejected; fragments from separate requests are never concatenated.

The analyst chooses every function. Up to **5 direct internal supporting functions**
may be included. There is no automatic selection, ranking, recursive expansion,
or program-wide analysis. Production logic does not depend on executable format,
architecture, API families, particular names, or fixed addresses.

## Requirements

- Ghidra 12.1.3 and its required JDK (JDK 21 or newer for this release).
- Python 3.11+ with PyGhidra and requests, installed through this project's package.
- Ollama with `qwen2.5-coder:7b-instruct` installed locally.
- A Ghidra session started with PyGhidra using the Python environment containing
  this package.

The Gradle wrapper is included. Windows has been exercised with the desktop
plugin; equivalent Linux/ARM analysis has not yet been validated end to end.

The extension's `gradlew.bat check` (or `./gradlew check`) runs headless function-list
regression checks, including delayed discovery, refresh, filtering and listener cleanup.

## Install and build

From the repository root, create an environment and install the Python backend:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
$env:GHIDRA_INSTALL_DIR = 'C:\path\to\ghidra_12.1.3_PUBLIC'
```

On Linux, activate with `source .venv/bin/activate` and set
`GHIDRA_INSTALL_DIR` to the installation directory using `export`.

To install the Python test dependency as well, use
`python -m pip install -e ".[test]"` instead of `python -m pip install -e .`.
Run the Python tests from the repository root with `python -m pytest`.
The optional local Ollama smoke test is skipped by default; run it with
`$env:GHIDRA_AI_RUN_OLLAMA_SMOKE = '1'; python -m pytest tests/integration`
in PowerShell, or `GHIDRA_AI_RUN_OLLAMA_SMOKE=1 python -m pytest tests/integration`
on Linux.

### Run the project test suites

After installing `.[test]` and setting `GHIDRA_INSTALL_DIR`, Windows users can run:

```powershell
# Python unit tests, Java unit tests, and Java function-list regressions
.\scripts\test-project.ps1

# Also compile/import the fixture and test the installed extension end to end
.\scripts\test-project.ps1 -System

# Also call the configured Ollama model and evaluate its conclusions
.\scripts\test-project.ps1 -LiveModel
```

The runner prints its report directory under `tmp-test-reports/run-*`. It creates
Python unit/system JUnit XML, a Python backend coverage HTML report, and
`coverage.xml`. With `-System`, coverage combines the unit tests with execution
inside the separate real Ghidra process. This measures Python statements and
branches, not Java coverage or correctness of model conclusions. The bundled
script also has dedicated unit tests, outside the backend coverage measurement.

Java uses [JUnit 4](https://junit.org/junit4/dependency-info.html). From
`ghidra_extension/GhidraAI`, run `.\gradlew.bat check` independently
(`./gradlew check` on Linux). Java HTML results are in
`ghidra_extension/GhidraAI/build/reports/tests/test/index.html`, with XML in
`build/test-results/test/` under the same extension. The existing asynchronous
function-list regression runner also participates in `check`.

| Area | Verification |
| --- | --- |
| Python Ollama client and report contract | Request/schema settings, HTTP and malformed-data failures, output limits, exact source quotation, unsupported CVEs/CVSS, invalid/duplicate/missing fields |
| Context extraction | Direct callees, aliases, selection limits, bounded supporting code/strings, partial failures, cancellation, call provenance and unresolved indirect calls; real Ghidra extraction in system tests |
| Prompting, analysis, verification and provenance | Source IDs, untrusted input preservation, prompt budgets, support snapshots, verifier fallback/cancellation, citation syntax and resource cleanup |
| Bundled Python script | Host preconditions, support argument parsing, output sections, backend failures and decompiler cleanup |
| Java report formatter | HTML escaping, multi-line code indentation, incomplete output, cancellation and readable error messages |
| Java Swing panels | Root filtering, button/callback state, supporting selections and their maximum, sorted script arguments, root/program changes, pending checkbox edits, refresh and listener cleanup |
| Java plugin/script boundary | Bundled-script lookup plus real installed Java → Python → HTTP → parser → HTML execution, including failure and pre-cancelled paths |
| Ghidra docking adapter and task lifecycle | Manual GUI checks below; a full CodeBrowser window and background task lifecycle are not automated by this headless suite |

The controlled system server returns deliberately fixed fixture data over real
local HTTP. Those tests measure software behavior and require no Ollama process.
They do not measure vulnerability detection. Live model conclusions have the
separate `model_accuracy` marker; keep those assertions when evaluating models.
Passing software tests does not resolve the model errors described below.

### System tests

The opt-in system suite additionally requires GCC or Clang on `PATH`,
`GHIDRA_INSTALL_DIR`, and a freshly built extension ZIP. Build the extension using
the instructions below before running these commands from the repository root:

```powershell
$env:GHIDRA_AI_RUN_SYSTEM = '1'
python -m pytest tests/system -q -s
```

This compiles `tests/system/fixtures/workflow_sample.c` without executing it,
imports it into a separate Ghidra project, and checks real decompilation,
supporting-function selection, an unavailable endpoint, controlled HTTP success
and error responses, prompt preflight and pre-cancellation. It executes the
installed Java runner and bundled Python script with a local endpoint injected
for deterministic responses; the real HTTP client, extractor, prompt builder,
parser and Java formatter run. A child Python/JVM process isolates real Ghidra
from the unit tests' simulated modules.

To also evaluate the configured local model and the Java-to-bundled-script
and report-formatting path, start Ollama and run:

```powershell
$env:GHIDRA_AI_RUN_LIVE_SYSTEM = '1'
python -m pytest tests/system -q -s
```

The suite uses the newest ZIP in `ghidra_extension/GhidraAI/dist/`; set
`GHIDRA_AI_EXTENSION_ZIP` to choose a specific ZIP. It installs that extension
into a separate test profile. The evidence directory is printed at completion
and contains `results.json`, `worker.log`, and the analyzed Ghidra project.
Optionally set `GHIDRA_AI_SYSTEM_OUTPUT` to a fresh directory to retain results
at a chosen location; Ghidra project paths cannot contain directories beginning
with a dot.

Live tests retain reports, source context, latency, and model diagnostics. Their
text-based vulnerable/safe comparison is only an evaluation signal for this small
fixture. Review all claims against the C fixture and decompiled code; passing
these checks does not establish general detection accuracy or verify a patch.
To recheck a completed run without making new model requests, set
`GHIDRA_AI_SYSTEM_RESULTS` to that run's `results.json`, keep the same system/live
flags enabled, and rerun `python -m pytest tests/system -q -s`. Remove that
environment variable before collecting a new run.
For recorded live evidence from an older harness, select only the accuracy
checks with `python -m pytest tests/system -m model_accuracy -q -s`; this avoids
requiring controlled-server results that the older recording did not collect.
Set `GHIDRA_AI_SYSTEM_COVERAGE=1` to collect coverage inside the worker when using
the direct pytest commands. The project runner configures this automatically.

The automated suite does not click the desktop UI. Complete these manual system
checks for the docking provider and background-task lifecycle:

1. Open an already analyzed binary, enable/open the AI panel, and confirm its
   functions load. Toggle Follow CodeBrowser location and move between functions.
2. Select `delegate_write`, check its `slot_write` support, refresh, and confirm
   the choice remains. Change the root or program and confirm choices clear.
3. Start analysis and confirm Analyze disables. Attempt another click and confirm
   it does not start a second request. Review all four displayed sections.
4. Cancel an active request and confirm the panel recovers. This active-request
   cancellation differs from the automated pre-cancelled-run check.
5. Switch or close a program during analysis, then reopen the panel and confirm
   it remains usable. Check success and failure display in the actual CodeBrowser.

Build the Java extension using a JDK supported by Ghidra:

```powershell
cd ghidra_extension/GhidraAI
.\gradlew.bat buildExtension
```

On Linux, use `./gradlew buildExtension`. The installable ZIP is written to
`ghidra_extension/GhidraAI/dist/`.

In Ghidra, open **File > Install Extensions**, install the generated ZIP, and restart
when requested. In CodeBrowser, enable **AI Reverse Engineering Assistant** under
**File > Configure**, then open its panel from **Window**.

Start the GUI with the installed Python environment, for example from the
repository root:

```powershell
python -m pyghidra --gui
```

The ZIP includes Java classes and the matching `AnalyzeCurrentFunction.py` entry
script. The Python package is installed separately. Java resolves the script only
inside its installed extension; it never falls back to a same-named script in
another checkout. Keep the extension and Python backend versions together.

## Ollama configuration

Start Ollama before analyzing. The service uses:

| Setting | Default |
| --- | --- |
| Endpoint | `http://localhost:11434/api/generate` |
| Model | `qwen2.5-coder:7b-instruct` |
| Model output | Four bounded JSON fields, displayed as four report sections |
| Transport | Non-streaming |
| Context window (`num_ctx`) | 16,384 tokens |
| Maximum output (`num_predict`) | 1,536 tokens |
| Temperature | 0 |
| HTTP timeout | 480 seconds |

Defaults are declared in `src/ghidra_ai/ai_service.py`. Python callers may configure
`AIService(model=..., base_url=..., num_ctx=..., num_predict=..., timeout=...)`.
Set `GHIDRA_AI_MODEL` before starting PyGhidra to override the default model, or
pass `model=...` explicitly in Python. Temperature is fixed at zero to reduce
sampling variation; other sampling settings use the model configuration. Normal mode
makes no transport retries or continuation requests. Responses marked by Ollama
as reaching the output-token limit raise an error.

The baseline model is the default after the local evaluation exposed unsupported
CVE claims with the existing `ghidra-re` model. That model is still available:
set `GHIDRA_AI_MODEL=ghidra-re` explicitly to evaluate it. No model is downloaded,
renamed, overwritten or silently substituted during analysis. Changing the model
or updating Python backend code requires restarting an already running PyGhidra
session because imported modules remain cached. Install the default with
`ollama pull qwen2.5-coder:7b-instruct` if it is not already present.

Local evaluation has also produced false positives on guarded array accesses
and missed unsafe behavior in an explicitly supplied helper with this baseline.
Changing the default and enforcing the report contract do not resolve model
accuracy. The live system suite deliberately retains these fixtures to expose
such failures; review its recorded reports before a demo.

The JSON contract limits classification to 240 characters, code isolation to
700, root cause/impact to 650, and remediation to 450. The model generates its
observations before its classification, while the UI retains its four-section
presentation order. The parser enforces field types, completeness and lengths.
Remediation is constrained to one prose paragraph without replacement functions
or code fences; suggested changes and tests still require human review.

`FunctionAnalyzer(program, max_prompt_chars=...)` defaults to a 30,000-character
preflight. Oversized prompts shorten supporting code with an equal per-function
cap and explicit truncation metadata. The root, selected support identities,
relationships, strings and source IDs are preserved. If protected context cannot
fit, analysis stops before sending. Character budgeting is a heuristic, not exact
token counting; adjust it together with the context/output settings.

## Analyze a function

1. Open a binary and allow Ghidra analysis to complete.
2. Search/filter the root function list and select one root, or enable
   **Follow CodeBrowser location**.
   Opening the AI panel also loads the currently active binary, including when
   the binary was opened before the panel was enabled.
   The list refreshes automatically as Ghidra adds, removes, or renames functions.
   Use **Refresh** to reload it manually; your filter and available root selection
   are preserved.
   **Listed X of Y internal functions** shows how many entries match the filter
   out of all internal functions in the latest refresh. Clear the filter to list
   all Y entries and scroll to reach them. External/imported function definitions
   are excluded; this count does not establish that Ghidra has discovered every
   function in the binary.
3. Optionally check up to five entries in **Supporting Functions**. Nothing is
   preselected; changing the root or program clears previous choices.
4. Click **Analyze Function**. The button is disabled while analysis runs.
5. Review Vulnerability Classification, Vulnerable Code Isolation, Root Cause &
   Impact Analysis, and Remediation & Patch Verification. No code or program
   edits are applied.

Java passes checked entries as `support=<entry-address>` script arguments. Python
validates exact entries against the root's resolved direct internal callees.
Unrelated, external, root, duplicate and excess selections are skipped with reasons
retained in context metadata. Thunks preserve the called entry while supporting
code comes from the resolved implementation; aliases share one supporting context.

Supporting code is limited to 16,000 characters per implementation before prompt
budgeting. Supporting strings are limited to 12 entries of 160 characters each.
Cuts and extraction failures are explicit. A supporting decompilation failure does
not fail root analysis. External implementations and descendants are not expanded.

The script can also be run directly through Ghidra's PyGhidra Script Manager for
the function containing the cursor, with optional explicit support arguments.

## Context and evidence provenance

ContextExtractor uses Ghidra instruction call references for relationships and
static call-site counts. Root High P-code augments these with argument counts,
shallow provenance and conservative return-use observations. Unresolved CALLIND
sites are recorded without invented targets. Direct internal callee previews use
Listing, raw instruction P-code and optional block/signature metadata; they do not
decompile descendants. Detailed previews and High P-code metadata are not sent to
the model. Only the root and explicitly accepted supporting implementations enter the
prompt.

Source IDs are local to each prompt:

| IDs | Source |
| --- | --- |
| `R0` | Root identity, callers and implementation |
| `RCn` | Root call relationships, including known thunk/support links |
| `RSn` | Root strings |
| `Sn` | Selected supporting implementations and completeness metadata |
| `Sn-STRn` | Supporting strings |

The source catalog is retained for evaluation and traceability. Source checks
reject CVE identifiers absent from supplied sources and reject CVSS scoring.
For a potential finding, the request-specific schema constrains code isolation
to one actual line from the supplied root or selected supporting implementation.
The parser independently checks source membership; metadata and strings cannot
substitute for implementation code. Reports without an
established finding use `Not applicable.` for code isolation. Historical Markdown
reports remain readable, but production generation uses the JSON schema.

These checks establish structure and source membership, not the truth of a
vulnerability claim. A valid code quotation may still be interpreted incorrectly;
human review of types, bounds, guards and missing context remains necessary.

## Limitations and research mode

Decompiler output and recovered signatures can be incomplete. Indirect targets,
conditional execution, runtime effects and unavailable implementations may remain
unknown. Function/API names and strings alone do not establish intent. The model can
still hallucinate. Large prompts can be slow, and output limits can produce an
incomplete response. Human review remains necessary.

Normal `analyze(function, monitor, supporting_functions=None, verify=False)` makes
one model request, with no automatic continuation.
An experimental second-pass verifier is retained for capstone evaluation and is
not exposed in the Java UI:

```python
result = analyzer.analyze(function, monitor,
                          supporting_functions=[helper_a, helper_b], verify=True)
```

Research mode makes two requests against the same supplied sources, without extra
extraction. It is disabled by default because evaluation did not improve semantic
correctness and significantly increased latency. Failures return the original
unverified draft with separate verification diagnostics. The experimental verifier
uses the same bounded JSON response contract and source checks, and remains available for
explicit research use.

For explicit evaluation, inspect `analyzer.last_source_catalog`,
`last_verification`, `last_prompt_budget_diagnostics`, and
`analyzer.ai_service.last_diagnostics`. The latter captures optional Ollama
`prompt_eval_count`, `eval_count`, and `total_duration` (nanoseconds).
An explicit `AIService(diagnostic_output=...)` callback can log token counts.
Evaluation diagnostics are quiet in normal plugin output; Python evaluation
logging can be enabled with an explicit handler on `ghidra_ai.function_analyzer`.
