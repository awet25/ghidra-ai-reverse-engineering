"""Opt-in system tests: real compiler, Ghidra, and optionally local Ollama.

Set GHIDRA_AI_RUN_SYSTEM=1. Add GHIDRA_AI_RUN_LIVE_SYSTEM=1 for model calls.
Build the extension first; GHIDRA_AI_EXTENSION_ZIP may select a specific build.
"""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

import pytest


pytestmark = [pytest.mark.system, pytest.mark.skipif(
    os.environ.get("GHIDRA_AI_RUN_SYSTEM") != "1",
    reason="Set GHIDRA_AI_RUN_SYSTEM=1 to run the real Ghidra workflow.",
)]
ROOT = Path(__file__).resolve().parents[2]
LIVE = os.environ.get("GHIDRA_AI_RUN_LIVE_SYSTEM") == "1"
REPORT_FIELDS = ("vulnerability_classification", "vulnerable_code_isolation",
                 "root_cause_impact_analysis", "remediation_patch_verification")


@pytest.fixture(scope="module")
def workflow(tmp_path_factory):
    saved = os.environ.get("GHIDRA_AI_SYSTEM_RESULTS")
    if saved:
        evidence = json.loads(Path(saved).read_text(encoding="utf-8"))
        if LIVE and not evidence.get("live"):
            pytest.fail("The saved evidence does not contain a live evaluation.")
        print(f"Rechecking saved system-test evidence: {saved} (no new model requests)")
        return evidence
    compiler = shutil.which("gcc") or shutil.which("clang")
    if not compiler:
        pytest.fail("System tests require GCC or Clang on PATH.")
    if not os.environ.get("GHIDRA_INSTALL_DIR"):
        pytest.fail("Set GHIDRA_INSTALL_DIR to your Ghidra installation.")
    # A fresh child JVM prevents fake Ghidra modules from unit tests leaking here.
    configured = os.environ.get("GHIDRA_AI_SYSTEM_OUTPUT")
    work = Path(configured).resolve() if configured else tmp_path_factory.mktemp("ghidra_workflow")
    if any(part.startswith(".") for part in work.parts):
        pytest.fail("Ghidra project paths cannot contain a directory starting with '.'.")
    work.mkdir(parents=True, exist_ok=True)
    if (work / "results.json").exists():
        pytest.fail("Choose a fresh GHIDRA_AI_SYSTEM_OUTPUT directory for each run.")
    binary = work / ("workflow_sample.exe" if sys.platform == "win32" else "workflow_sample")
    compiled = subprocess.run(
        [compiler, "-O0", "-g", "-fno-inline", "-fno-stack-protector",
         str(Path(__file__).parent / "fixtures" / "workflow_sample.c"), "-o", str(binary)],
        capture_output=True, text=True, timeout=60,
    )
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr

    builds = sorted((ROOT / "ghidra_extension" / "GhidraAI" / "dist").glob("*.zip"),
                    key=lambda path: path.stat().st_mtime)
    archive = os.environ.get("GHIDRA_AI_EXTENSION_ZIP")
    if not archive and not builds:
        pytest.fail("Build GhidraAI with gradlew buildExtension before system testing.")
    archive = Path(archive) if archive else builds[-1]
    install = Path(os.environ["GHIDRA_INSTALL_DIR"])
    properties = dict(line.split("=", 1) for line in
                      (install / "Ghidra" / "application.properties").read_text().splitlines()
                      if line and not line.startswith("#") and "=" in line)
    release = f"ghidra_{properties['application.version']}_{properties['application.release.name']}"
    extensions = work / "settings" / "ghidra" / release / "Extensions"
    extensions.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.infolist():
            target = (extensions / member.filename).resolve()
            if not target.is_relative_to(extensions.resolve()):
                pytest.fail("Extension archive contains an unsafe path.")
        bundle.extractall(extensions)

    command = [sys.executable, "-u", str(Path(__file__).with_name("workflow_worker.py")),
               "--binary", str(binary), "--work", str(work),
               "--output", str(work / "results.json")]
    if LIVE:
        command.append("--live")
    if os.environ.get("GHIDRA_AI_SYSTEM_COVERAGE") == "1":
        command = [sys.executable, "-B", "-m", "coverage", "run", "--parallel-mode",
                   f"--data-file={work / '.coverage'}", *command[2:]]
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT / "src")
    with (work / "worker.log").open("w", encoding="utf-8") as log:
        completed = subprocess.run(command, cwd=ROOT, env=environment,
                                   stdout=log, stderr=subprocess.STDOUT, timeout=2400)
    print(f"System-test evidence: {work}")
    assert completed.returncode == 0, (work / "worker.log").read_text(encoding="utf-8")
    return json.loads((work / "results.json").read_text(encoding="utf-8"))


def test_real_ghidra_decompiles_both_ground_truth_cases(workflow):
    for name in ("slot_write", "guarded_write"):
        context = workflow["contexts"][name]
        assert context["decompiled_code"].strip()
        assert context["address"] == workflow["functions"][name]
    assert "if" in workflow["contexts"]["guarded_write"]["decompiled_code"]


def test_real_support_selection_accepts_only_the_selected_direct_callee(workflow):
    selected = workflow["selection"]
    assert [support["address"] for support in selected["supporting_functions"]] == [
        workflow["functions"]["slot_write"]]
    support = selected["supporting_functions"][0]
    assert support["decompilation_succeeded"]
    assert support["decompiled_code"].strip()
    assert len(selected["supporting_selection_errors"]) == 3
    assert workflow["without_support"]["supporting_functions"] == []
    assert "Supporting Function 1" in workflow["selection_prompt"]
    reasons = "\n".join(selected["supporting_selection_errors"])
    assert "not a direct resolved internal callee" in reasons
    assert "root cannot be selected" in reasons
    assert "duplicate supporting implementation" in reasons


def test_unavailable_ollama_fails_after_real_extraction(workflow):
    assert workflow["offline"]["error_type"] in {"ConnectionError", "ConnectTimeout"}
    assert workflow["offline"]["extracted_root"]


@pytest.mark.parametrize("name", ["safe_report", "support_report"])
def test_controlled_http_success_uses_actual_extraction_and_schema(workflow, name):
    outcome = workflow["controlled"]["backend"][name]
    assert "error_type" not in outcome, outcome
    assert all(outcome["report"][field].strip() for field in REPORT_FIELDS)
    assert "R0" in outcome["source_catalog"]
    request, = outcome["requests"]
    assert request["path"] == "/api/generate"
    payload = request["payload"]
    assert payload["stream"] is False
    assert set(payload["format"]["required"]) == set(REPORT_FIELDS)
    assert payload["options"]["temperature"] == 0
    if name == "support_report":
        assert "S1" in outcome["source_catalog"]
        assert "Supporting Function 1" in payload["prompt"]
        assert outcome["report"]["vulnerable_code_isolation"] == "slots[index] = value;"


@pytest.mark.parametrize(("name", "error_type"), [
    ("http_failure", "HTTPError"), ("malformed_transport", "JSONDecodeError"),
    ("invalid_response_field", "ValueError"), ("incomplete_report", "ReportValidationError"),
    ("output_limit", "ValueError"), ("invented_cve", "ReportValidationError"),
    ("fabricated_code", "ReportValidationError"),
])
def test_controlled_backend_failures_reject_reports_after_real_extraction(workflow, name, error_type):
    outcome = workflow["controlled"]["backend"][name]
    assert outcome["error_type"] == error_type, outcome
    assert "report" not in outcome
    assert "R0" in outcome["source_catalog"]
    assert len(outcome["requests"]) == 1  # No implicit retries or continuation calls.


def test_real_context_budget_failure_prevents_transport(workflow):
    outcome = workflow["controlled"]["backend"]["prompt_budget"]
    assert outcome["error_type"] == "ValueError"
    assert "budget" in outcome["message"]
    assert outcome["requests"] == []


@pytest.mark.parametrize("name", ["safe_report", "support_report"])
def test_installed_java_python_http_formatter_success_without_a_model(workflow, name):
    outcome = workflow["controlled"]["java_bridge"][name]
    assert "AI analysis failed" not in outcome["output"], outcome
    assert "===== ANALYSIS RESULT =====" in outcome["output"]
    assert "<h3>Analysis failed</h3>" not in outcome["html"]
    for heading in ("Vulnerability Classification", "Vulnerable Code Isolation",
                    "Root Cause & Impact Analysis", "Remediation & Patch Verification"):
        assert f"<h3>{heading}</h3>" in outcome["html"]
    request, = outcome["requests"]
    if name == "support_report":
        assert "Supporting Function 1" in request["payload"]["prompt"]
        assert "<pre>slots[index] = value;</pre>" in outcome["html"]


@pytest.mark.parametrize("name", ["http_failure", "malformed_transport", "invalid_response_field",
                                  "incomplete_report", "output_limit", "invented_cve", "fabricated_code"])
def test_installed_java_bridge_presents_backend_errors_without_a_model(workflow, name):
    outcome = workflow["controlled"]["java_bridge"][name]
    assert "AI analysis failed" in outcome["output"], outcome
    assert "<h3>Analysis failed</h3>" in outcome["html"]
    assert len(outcome["requests"]) == 1
    if name in {"invented_cve", "fabricated_code"}:
        assert "failed source checks" in outcome["html"]


def test_cancelled_java_run_does_not_send_a_request(workflow):
    outcome = workflow["controlled"]["java_bridge"]["cancelled"]
    assert "Analysis cancelled." in outcome["output"]
    assert "Analysis cancelled." in outcome["html"]
    assert outcome["requests"] == []


@pytest.mark.skipif(not LIVE, reason="Set GHIDRA_AI_RUN_LIVE_SYSTEM=1 for live model reports.")
@pytest.mark.parametrize("name", ["slot_write", "guarded_write", "delegate_write"])
def test_live_reports_complete_and_use_real_source(workflow, name):
    outcome = workflow["live"][name]
    assert "error_type" not in outcome, outcome
    assert all(outcome["report"][field].strip() for field in REPORT_FIELDS)
    assert "R0" in outcome["source_catalog"]
    if name == "delegate_write":
        assert "S1" in outcome["source_catalog"]


@pytest.mark.skipif(not LIVE, reason="Set GHIDRA_AI_RUN_LIVE_SYSTEM=1 for live model reports.")
@pytest.mark.model_accuracy
@pytest.mark.parametrize(("name", "classification_pattern"), [
    ("slot_write", r"out.of.bounds|buffer overflow|CWE-?(?:787|119|121)"),
    ("guarded_write", r"no (?:\w+[ -]){0,6}vulnerabilit|no (?:\w+[ -]){0,3}flaws|not vulnerable"),
    ("delegate_write", r"out.of.bounds|buffer overflow|CWE-?(?:787|119|121)"),
])
def test_live_classification_matches_the_ground_truth(workflow, name, classification_pattern):
    outcome = workflow["live"][name]
    assert "report" in outcome, outcome
    classification = outcome["report"]["vulnerability_classification"]
    # These are text-based evaluation signals for this fixture, not a proof of
    # semantic accuracy. Retain reports for manual review of every claim.
    assert re.search(classification_pattern, classification, re.I), classification
    if name in {"slot_write", "delegate_write"}:
        assert outcome["report"]["vulnerable_code_isolation"].strip() == "slots[index] = value;"


@pytest.mark.skipif(not LIVE, reason="Set GHIDRA_AI_RUN_LIVE_SYSTEM=1 for live model reports.")
def test_live_safe_report_does_not_invent_a_cve_or_cvss_score(workflow):
    outcome = workflow["live"]["guarded_write"]
    assert "report" in outcome, outcome
    supplied_source = "\n".join(outcome["source_catalog"].values())
    report = "\n".join(outcome["report"][field] for field in REPORT_FIELDS)
    assert not re.search(r"CVE-\d{4}-\d{4,}|CVSS", supplied_source, re.I)
    assert not re.search(r"CVE-\d{4}-\d{4,}|CVSS", report, re.I), report


@pytest.mark.skipif(not LIVE, reason="Set GHIDRA_AI_RUN_LIVE_SYSTEM=1 for the installed script bridge.")
def test_installed_java_script_and_formatter_return_the_four_sections(workflow):
    output = workflow["script_bridge"]["output"]
    html = workflow["script_bridge"]["html"]
    assert "AI analysis failed" not in output, output
    assert "===== ANALYSIS RESULT =====" in output
    for heading in ("Vulnerability Classification", "Vulnerable Code Isolation",
                    "Root Cause & Impact Analysis", "Remediation & Patch Verification"):
        assert heading + ":" in output
        assert f"<h3>{heading}</h3>" in html
    assert "<pre>" in html
