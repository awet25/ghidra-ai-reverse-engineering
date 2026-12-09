import json

import pytest

from ghidra_ai.response_parser import ReportValidationError, ResponseParser
from ghidra_ai.report_contract import report_schema_for_sources


SOURCE = {"R0": "Function: store\nDecompiler output:\nint store(unsigned index, int value) {\n"
          "  int slots[4] = {0};\n  slots[index] = value;\n  return slots[0];\n}"}


def test_code_choices_come_from_implementations_and_exclude_strings_and_metadata():
    sources = {**SOURCE, "RS1": "invented_code();",
               "S1": "Name: helper\nDecompiler output:\n  helper_operation();"}
    choices = report_schema_for_sources(sources)["properties"]["vulnerable_code_isolation"]["enum"]
    assert "slots[index] = value;" in choices
    assert "helper_operation();" in choices
    assert "Not applicable." in choices
    assert "invented_code();" not in choices
    assert "Name: helper" not in choices


def test_ghidra_signature_and_braces_cannot_substitute_for_an_operation():
    choices = report_schema_for_sources({
        "R0": "Decompiler output:\nint store(uint index, int value)\n{\n"
              "  /* decompiler comment */\n  slots[index] = value;\n}\n"
    })["properties"]["vulnerable_code_isolation"]["enum"]
    assert choices == ["Not applicable.", "slots[index] = value;"]


def report(**changes):
    fields = {
        "vulnerability_classification": "Potential vulnerability: out-of-bounds write.",
        "vulnerable_code_isolation": "slots[index] = value;",
        "root_cause_impact_analysis": "The unsigned index is not bounded before the write into four slots.",
        "remediation_patch_verification": "Check the upper bound before the write; test both boundary values.",
    }
    fields.update(changes)
    return json.dumps(fields)


def test_structured_report_keeps_the_four_visible_sections_and_real_code():
    parsed = ResponseParser().parse(report(), source_catalog=SOURCE)
    assert parsed.vulnerable_code_isolation == "slots[index] = value;"
    assert "out-of-bounds" in parsed.vulnerability_classification


def test_structured_report_accepts_a_no_finding_assessment_without_fabricated_code():
    parsed = ResponseParser().parse(report(
        vulnerability_classification="No vulnerability established.",
        vulnerable_code_isolation="Not applicable.",
        root_cause_impact_analysis="The supplied guard restricts the unsigned index before the access.",
        remediation_patch_verification="No patch is indicated by this context.",
    ), source_catalog={"R0": "Decompiler output:\nif (index < count) return data[index];"})
    assert parsed.vulnerable_code_isolation == "Not applicable."


@pytest.mark.parametrize(("changes", "message"), [
    ({"vulnerability_classification": "Potential vulnerability: CVE-2018-7395."}, "unsupported CVE"),
    ({"root_cause_impact_analysis": "CVSS Score: 4.6"}, "unsupported CVSS"),
    ({"vulnerable_code_isolation": "strcpy(destination, source);"}, "unsupported code"),
    ({"vulnerable_code_isolation": "Function: store"}, "unsupported code"),
    ({"vulnerable_code_isolation": "slots[index]"}, "unsupported code"),
    ({"vulnerable_code_isolation": "slots[index]=value;"}, "unsupported code"),
    ({"vulnerability_classification": "No vulnerability established."}, "without an established finding"),
    ({"root_cause_impact_analysis": "x" * 651}, "exceeds"),
    ({"root_cause_impact_analysis": []}, "non-empty string"),
    ({"vulnerability_classification": "Insufficient context:"}, "must explain"),
    ({"vulnerability_classification": "Potential vulnerability:"}, "must explain"),
    ({"remediation_patch_verification": "```c\nint replacement() { return 0; }\n```"}, "prose paragraph"),
])
def test_rejects_unsupported_or_invalid_reports(changes, message):
    with pytest.raises(ReportValidationError, match=message):
        ResponseParser().parse(report(**changes), source_catalog=SOURCE)


def test_truncated_json_is_rejected_without_treating_it_as_a_markdown_fragment():
    with pytest.raises(ReportValidationError, match="not complete valid JSON"):
        ResponseParser().parse(report()[:-1], source_catalog=SOURCE)


def test_duplicate_json_fields_cannot_hide_a_second_classification():
    duplicate = report()[:-1] + ', "vulnerability_classification": "No vulnerability established."}'
    with pytest.raises(ReportValidationError, match="duplicate field"):
        ResponseParser().parse(duplicate, source_catalog=SOURCE)


def test_missing_report_section_is_rejected_even_when_json_is_valid():
    fields = json.loads(report())
    del fields["remediation_patch_verification"]
    with pytest.raises(ReportValidationError, match="exactly the four report fields"):
        ResponseParser().parse(json.dumps(fields), source_catalog=SOURCE)


def test_legacy_markdown_cannot_bypass_the_cve_guard():
    markdown = "\n".join(
        f"### {heading}\n{value}" for heading, value in zip(
            ["Vulnerability Classification", "Vulnerable Code Isolation",
             "Root Cause & Impact Analysis", "Remediation & Patch Verification"],
            json.loads(report(vulnerability_classification="CVE-2018-7395")).values(),
        )
    )
    with pytest.raises(ReportValidationError, match="unsupported CVE"):
        ResponseParser().parse(markdown, source_catalog=SOURCE)
