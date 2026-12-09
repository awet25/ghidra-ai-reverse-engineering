"""Run real Ghidra in a child process, isolated from unit-test import stubs.

The compiled fixture is imported for static analysis and is never executed.
"""

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import socket
from time import perf_counter

from controlled_endpoint import controlled_endpoint


def java_method(class_name, name):
    import jpype

    matches = [method for method in jpype.JClass(class_name).class_.getDeclaredMethods()
               if str(method.getName()) == name]
    if len(matches) != 1:
        raise RuntimeError(f"Expected one Java method {class_name}.{name}")
    matches[0].setAccessible(True)
    return matches[0]


def run_controlled_cases(project, program, functions, analyzer):
    """Keep Ghidra, Java, script, HTTP client and parsing real; control HTTP data only."""
    import jpype
    from ghidra.app.script import GhidraState
    from ghidra.program.util import ProgramLocation
    from ghidra_ai.ai_service import AIService
    from ghidra_ai.function_analyzer import FunctionAnalyzer
    import ghidra_ai.function_analyzer as analyzer_module
    import pyghidra

    safe = {
        "vulnerability_classification": "No vulnerability established.",
        "vulnerable_code_isolation": "Not applicable.",
        "root_cause_impact_analysis": "Controlled fixture response for testing the report pipeline.",
        "remediation_patch_verification": "No patch is indicated by this fixture response.",
    }
    finding = {**safe, "vulnerability_classification": "Potential vulnerability: unchecked array write.",
               "vulnerable_code_isolation": "slots[index] = value;"}
    cve = {**safe, "root_cause_impact_analysis": "Invented CVE-2026-12345."}
    fabricated = {**finding, "vulnerable_code_isolation": "strcpy(destination, input);"}
    cases = {
        "safe_report": {"body": {"response": json.dumps(safe)}},
        "support_report": {"body": {"response": json.dumps(finding)}, "support": True},
        "http_failure": {"body": {"error": "controlled service failure"}, "status": 503},
        "malformed_transport": {"body": b"{not-json"},
        "invalid_response_field": {"body": {"response": None}},
        "incomplete_report": {"body": {"response": "{}"}},
        "output_limit": {"body": {"response": json.dumps(safe), "done_reason": "length"}},
        "invented_cve": {"body": {"response": json.dumps(cve)}},
        "fabricated_code": {"body": {"response": json.dumps(fabricated)}},
    }
    evidence = {"mode": "real Ghidra and HTTP with controlled fixture responses", "backend": {}, "java_bridge": {}}
    with controlled_endpoint() as endpoint:
        for name, scenario in cases.items():
            endpoint.body, endpoint.status = scenario["body"], scenario.get("status", 200)
            selected = functions["delegate_write"] if scenario.get("support") else functions["guarded_write"]
            supports = [functions["slot_write"]] if scenario.get("support") else None
            analyzer.ai_service = AIService(base_url=endpoint.url, timeout=5)
            before = len(endpoint.requests)
            try:
                report = analyzer.analyze(selected, pyghidra.task_monitor(), supporting_functions=supports)
                outcome = {"report": asdict(report)}
            except Exception as error:
                outcome = {"error_type": type(error).__name__, "message": str(error)}
            outcome.update(requests=endpoint.requests[before:], source_catalog=analyzer.last_source_catalog)
            evidence["backend"][name] = outcome

        # Exercise preflight with real extracted context, and prove it sends no HTTP request.
        before = len(endpoint.requests)
        limited = FunctionAnalyzer(program, max_prompt_chars=100)
        limited.ai_service = AIService(base_url=endpoint.url, timeout=5)
        try:
            limited.analyze(functions["guarded_write"], pyghidra.task_monitor())
            evidence["backend"]["prompt_budget"] = {"unexpected_success": True}
        except Exception as error:
            evidence["backend"]["prompt_budget"] = {
                "error_type": type(error).__name__, "message": str(error),
                "requests": endpoint.requests[before:],
            }
        finally:
            limited.close()

        # Redirect endpoint configuration only. The actual Java runner, bundled
        # script, FunctionAnalyzer, extractor, service implementation and parser execute.
        original_service = analyzer_module.AIService
        analyzer_module.AIService = lambda: AIService(base_url=endpoint.url, timeout=5)
        try:
            for name, scenario in cases.items():
                endpoint.body, endpoint.status = scenario["body"], scenario.get("status", 200)
                selected = functions["delegate_write"] if scenario.get("support") else functions["guarded_write"]
                state = GhidraState(None, project, program, ProgramLocation(program, selected.getEntryPoint()), None, None)
                arguments = ["support=" + str(functions["slot_write"].getEntryPoint())] if scenario.get("support") else []
                script_args = jpype.JArray(jpype.JString)(arguments)
                before = len(endpoint.requests)
                output = java_method("ghidraai.GhidraAIPlugin", "runAnalysisScript").invoke(
                    None, state, pyghidra.task_monitor(), script_args)
                html = java_method("ghidraai.AnalysisOutputFormatter", "format").invoke(None, output)
                evidence["java_bridge"][name] = {
                    "output": str(output), "html": str(html), "requests": endpoint.requests[before:]}

            before = len(endpoint.requests)
            cancelled = jpype.JClass("ghidra.util.task.TaskMonitorAdapter")(True)
            cancelled.cancel()
            if not cancelled.isCancelled():
                raise AssertionError("The cancellation fixture must be cancelled before Java execution")
            output = java_method("ghidraai.GhidraAIPlugin", "runAnalysisScript").invoke(
                None, state, cancelled, jpype.JArray(jpype.JString)([]))
            html = java_method("ghidraai.AnalysisOutputFormatter", "format").invoke(None, output)
            evidence["java_bridge"]["cancelled"] = {
                "output": str(output), "html": str(html), "requests": endpoint.requests[before:]}
        finally:
            analyzer_module.AIService = original_service
    return evidence


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()

    import jpype
    import pyghidra

    launcher = pyghidra.HeadlessPyGhidraLauncher()
    launcher.add_vmargs(f"-Dapplication.settingsdir={args.work / 'settings'}",
                        f"-Dapplication.cachedir={args.work / 'cache'}")
    launcher.start()

    from ghidra.app.script import GhidraState
    from ghidra.program.util import ProgramLocation
    from ghidra_ai.ai_service import AIService
    from ghidra_ai.function_analyzer import FunctionAnalyzer
    from ghidra_ai.prompt_builder import PromptBuilder
    import requests

    class RecordingAIService(AIService):
        def __init__(self):
            super().__init__()
            self.responses = []

        def analyze(self, prompt, **kwargs):
            response = super().analyze(prompt, **kwargs)
            self.responses.append(response)
            return response

    configured_service = AIService()
    result = {
        "extension_path": str(launcher.extension_path),
        "configuration": {"model": configured_service.model,
                          "num_ctx": configured_service.num_ctx,
                          "num_predict": configured_service.num_predict,
                          "response_contract": "bounded-json-v1", "temperature": 0},
        "live": {},
    }

    def save():
        args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")

    args.work.mkdir(parents=True, exist_ok=True)
    with pyghidra.open_project(args.work, "WorkflowSystemTest", create=True) as project:
        with pyghidra.program_loader().project(project).source(str(args.binary)).load() as loaded:
            loaded.save(pyghidra.task_monitor())
        with pyghidra.program_context(project, f"/{args.binary.name}") as program:
            print("Analyzing compiled fixture with Ghidra...", flush=True)
            result["analysis_log"] = pyghidra.analyze(program)
            program.save("System test fixture analysis", pyghidra.task_monitor())
            functions = {}
            for function in program.getFunctionManager().getFunctions(True):
                name = str(function.getName()).lstrip("_")
                if name in {"slot_write", "guarded_write", "delegate_write", "unrelated_leaf"}:
                    functions[name] = function
            required = {"slot_write", "guarded_write", "delegate_write", "unrelated_leaf"}
            if set(functions) != required:
                raise RuntimeError(f"Fixture symbols not recovered: {required - set(functions)}")
            result["functions"] = {
                name: str(function.getEntryPoint()) for name, function in functions.items()
            }
            analyzer = FunctionAnalyzer(program)
            try:
                contexts = {
                    name: analyzer.extractor.extract(functions[name], pyghidra.task_monitor())
                    for name in required
                }
                selected = analyzer.extractor.extract(
                    functions["delegate_write"], pyghidra.task_monitor(),
                    supporting_functions=[functions["slot_write"], functions["unrelated_leaf"],
                                          functions["delegate_write"], functions["slot_write"]],
                )
                result["selection"] = asdict(selected)
                result["without_support"] = asdict(contexts["delegate_write"])
                result["selection_prompt"] = PromptBuilder().build_prompt(selected)
                result["contexts"] = {name: asdict(context) for name, context in contexts.items()}
                save()

                # A bound, non-listening local socket reserves an unavailable endpoint.
                # No shared Ollama process is stopped or reconfigured.
                with socket.socket() as endpoint:
                    endpoint.bind(("127.0.0.1", 0))
                    port = endpoint.getsockname()[1]
                    analyzer.ai_service = AIService(base_url=f"http://127.0.0.1:{port}", timeout=2)
                    try:
                        analyzer.analyze(functions["guarded_write"], pyghidra.task_monitor())
                    except requests.ConnectionError as error:
                        result["offline"] = {"error_type": type(error).__name__,
                                             "message": str(error),
                                             "extracted_root": "R0" in analyzer.last_source_catalog}
                    else:
                        raise AssertionError("An unavailable Ollama endpoint must fail")
                save()

                print("Running controlled HTTP and installed Java/script system cases...", flush=True)
                result["controlled"] = run_controlled_cases(project, program, functions, analyzer)
                save()

                if args.live:
                    for name, supports in (("slot_write", None), ("guarded_write", None),
                                           ("delegate_write", [functions["slot_write"]])):
                        print(f"Requesting live Ollama report: {name}...", flush=True)
                        analyzer.ai_service = RecordingAIService()
                        started = perf_counter()
                        try:
                            analysis = analyzer.analyze(functions[name], pyghidra.task_monitor(),
                                                        supporting_functions=supports)
                            result["live"][name] = {
                                "report": asdict(analysis),
                                "source_catalog": analyzer.last_source_catalog,
                            }
                        except Exception as error:
                            result["live"][name] = {"error_type": type(error).__name__,
                                                    "message": str(error)}
                        result["live"][name]["seconds"] = round(perf_counter() - started, 2)
                        result["live"][name]["diagnostics"] = analyzer.ai_service.last_diagnostics
                        result["live"][name]["responses"] = analyzer.ai_service.responses
                        result["live"][name]["source_catalog"] = analyzer.last_source_catalog
                        save()

                    # Execute the actual Java -> bundled PyGhidra script -> formatter path.
                    # Reflection grants the test access to package-private entry points;
                    # the production classes, script and model are not replaced.
                    print("Running installed Java/script/report bridge...", flush=True)
                    state = GhidraState(None, project, program,
                                        ProgramLocation(program, functions["guarded_write"].getEntryPoint()),
                                        None, None)
                    script_args = jpype.JArray(jpype.JString)([])
                    output = java_method("ghidraai.GhidraAIPlugin", "runAnalysisScript").invoke(
                        None, state, pyghidra.task_monitor(), script_args)
                    html = java_method("ghidraai.AnalysisOutputFormatter", "format").invoke(
                        None, output)
                    result["script_bridge"] = {"output": str(output), "html": str(html)}
                    save()
            finally:
                analyzer.close()


if __name__ == "__main__":
    main()
