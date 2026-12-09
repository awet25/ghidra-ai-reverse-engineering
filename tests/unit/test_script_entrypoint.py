"""Exercise the bundled script as Ghidra invokes it, with an isolated host context."""

from pathlib import Path
import runpy
import sys
import types
from types import SimpleNamespace

import pytest

from ghidra_ai.models import AnalysisResult


SCRIPT = Path(__file__).resolve().parents[2] / "ghidra_scripts" / "AnalyzeCurrentFunction.py"


@pytest.fixture
def host(monkeypatch, capsys):
    root = SimpleNamespace(getName=lambda: "root", getEntryPoint=lambda: "1000")
    helper = SimpleNamespace(getName=lambda: "helper", getEntryPoint=lambda: "2000")
    manager = SimpleNamespace(getFunctionAt=lambda address: {"1000": root, "2000": helper}.get(address),
                              getFunctionContaining=lambda address: root if address == "1001" else None)
    program = SimpleNamespace(getFunctionManager=lambda: manager,
                              getAddressFactory=lambda: SimpleNamespace(
                                  getAddress=lambda value: value if value.isdigit() else None))
    instances = []

    class Analyzer:
        def __init__(self, supplied_program):
            self.program = supplied_program
            self.closed = False
            self.calls = []
            instances.append(self)

        def analyze(self, function, monitor, **kwargs):
            self.calls.append((function, monitor, kwargs))
            if host.error:
                raise host.error
            return AnalysisResult(vulnerability_classification="No vulnerability established.",
                                  vulnerable_code_isolation="Not applicable.",
                                  root_cause_impact_analysis="The access is guarded.",
                                  remediation_patch_verification="No patch is indicated.")

        def close(self):
            self.closed = True

    module = types.ModuleType("ghidra_ai.function_analyzer")
    module.FunctionAnalyzer = Analyzer
    with monkeypatch.context() as isolated:
        isolated.setitem(sys.modules, module.__name__, module)
        namespace = runpy.run_path(str(SCRIPT), init_globals={"currentProgram": None})
    capsys.readouterr()  # Discard the deliberate no-program invocation during loading.
    scope = namespace["main"].__globals__
    scope.update(currentProgram=program, currentAddress="1001", monitor=object(), getScriptArgs=lambda: [])
    host = SimpleNamespace(scope=scope, program=program, root=root, helper=helper,
                           instances=instances, error=None)
    return host


@pytest.mark.parametrize("argument", ["", "support", "support=", "support= ", "other=2000", "support=bad", "support=2001"])
def test_script_rejects_malformed_or_non_entry_addresses(host, argument):
    diagnostics = []
    resolved = host.scope["parse_supporting_functions"]([argument], host.program, diagnostics.append)
    assert resolved == []
    assert len(diagnostics) == 1
    assert "Ignored" in diagnostics[0]


def test_script_preserves_explicit_selection_order_and_leaves_policy_to_backend(host):
    resolved = host.scope["parse_supporting_functions"](
        ["support= 2000 ", "support=1000", "support=2000"], host.program)
    assert resolved == [host.helper, host.root, host.helper]


@pytest.mark.parametrize(("program", "address", "message"), [
    (False, "1001", "No program is currently open."),
    (True, None, "Place the cursor inside a function."),
    (True, "9999", "No function found at address:"),
])
def test_script_stops_before_constructing_analyzer_when_host_has_no_target(host, capsys, program, address, message):
    host.scope.update(currentProgram=host.program if program else None, currentAddress=address)
    host.scope["main"]()
    assert message in capsys.readouterr().out
    assert host.instances == []


@pytest.mark.parametrize("with_support", [False, True])
def test_script_prints_four_result_sections_for_the_selected_root_and_closes_backend(host, capsys, with_support):
    host.scope["getScriptArgs"] = lambda: ["support=2000"] if with_support else []
    host.scope["main"]()
    output = capsys.readouterr().out
    instance, = host.instances
    function, monitor, kwargs = instance.calls[0]
    assert instance.program is host.program
    assert function is host.root
    assert monitor is host.scope["monitor"]
    assert kwargs == ({"supporting_functions": [host.helper]} if with_support else {})
    assert instance.closed
    assert "===== ANALYSIS RESULT =====" in output
    for heading in ("Vulnerability Classification", "Vulnerable Code Isolation",
                    "Root Cause & Impact Analysis", "Remediation & Patch Verification"):
        assert output.count(heading + ":") == 1


@pytest.mark.parametrize("error", [ConnectionError("offline"), ValueError("invalid model report")])
def test_script_reports_backend_failures_and_always_releases_decompiler(host, capsys, error):
    host.error = error
    host.scope["main"]()
    output = capsys.readouterr().out
    assert "AI analysis failed:" in output
    assert str(error) in output
    assert "===== ANALYSIS RESULT =====" not in output
    assert host.instances[0].closed
