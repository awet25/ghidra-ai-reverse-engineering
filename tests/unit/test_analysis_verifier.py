import json
from types import SimpleNamespace

import pytest

from ghidra_ai.analysis_verifier import AnalysisVerifier
from ghidra_ai.models import AnalysisResult, AnalysisVerificationResult, PromptBuildResult


def draft():
    return AnalysisResult(vulnerability_classification="No vulnerability established.",
                          vulnerable_code_isolation="Not applicable.",
                          root_cause_impact_analysis="No unsafe operation is shown.",
                          remediation_patch_verification="No patch is indicated.")


def built():
    return PromptBuildResult("Original prompt", {"R0": "Decompiler output:\nreturn 1;"})


class Service:
    def __init__(self, response=None, error=None):
        self.response, self.error, self.calls = response, error, []

    def analyze(self, prompt, **kwargs):
        self.calls.append((prompt, kwargs))
        if self.error:
            raise self.error
        return self.response


def response():
    item = draft()
    return json.dumps({field: getattr(item, field) for field in (
        "vulnerability_classification", "vulnerable_code_isolation",
        "root_cause_impact_analysis", "remediation_patch_verification")})


def test_review_uses_only_original_sources_and_the_same_source_constrained_contract():
    service = Service(response())
    original = draft()
    result = AnalysisVerifier(service).verify(built(), original)
    assert result.status == "completed"
    assert result.result is result.verified_result
    assert result.draft is original
    assert result.latency_seconds >= 0
    prompt, options = service.calls[0]
    assert json.dumps(built().source_catalog, indent=2) in prompt
    assert "return 1;" in options["response_schema"]["properties"]["vulnerable_code_isolation"]["enum"]
    assert "Original prompt" not in prompt  # No second extraction or uncontrolled context expansion.


@pytest.mark.parametrize("service", [Service(error=TimeoutError("slow")), Service("not JSON or Markdown")])
def test_failed_review_preserves_original_draft_and_records_diagnostics(service):
    original = draft()
    result = AnalysisVerifier(service).verify(built(), original)
    assert result.status == "unavailable"
    assert result.result is original
    assert result.verified_result is None
    assert result.failure
    assert result.latency_seconds >= 0


def test_review_cannot_introduce_unsupported_sources_or_cves():
    fields = json.loads(response())
    fields["root_cause_impact_analysis"] = "CVE-2026-12345 applies."
    result = AnalysisVerifier(Service(json.dumps(fields))).verify(built(), draft())
    assert result.status == "unavailable"
    assert "unsupported CVE" in result.failure


@pytest.mark.parametrize("cancel_after", [0, 1])
def test_cancellation_before_or_after_request_propagates_instead_of_becoming_a_draft(cancel_after):
    class Cancelled(Exception):
        pass

    calls = []
    def check():
        calls.append(True)
        if len(calls) > cancel_after:
            raise Cancelled()

    service = Service(response())
    with pytest.raises(Cancelled):
        AnalysisVerifier(service).verify(built(), draft(), SimpleNamespace(checkCancelled=check))
    assert len(service.calls) == cancel_after


def test_incomplete_verification_result_never_replaces_the_draft():
    original = draft()
    assert AnalysisVerificationResult(draft=original, status="completed").result is original
    assert AnalysisVerificationResult(draft=original, status="unavailable", verified_result=draft()).result is original
