import json
import re

from .models import AnalysisResult
from .report_contract import REPORT_LIMITS, implementation_bodies


class ReportValidationError(ValueError):
    """A model report failed structural or source-grounding checks."""


class IncompleteReportError(ValueError):
    def __init__(self, missing_headings):
        self.missing_headings = tuple(missing_headings)
        super().__init__(
            "AI response is missing required report heading(s): "
            + ", ".join(self.missing_headings)
        )


class ResponseParser:
    _headings = (
        (
            "vulnerability_classification",
            "Vulnerability Classification",
            re.compile(r"^\s*#{1,6}\s*(?:1[.)]\s*)?Vulnerability Classification\s*#*\s*$", re.I),
        ),
        (
            "vulnerable_code_isolation",
            "Vulnerable Code Isolation",
            re.compile(r"^\s*#{1,6}\s*(?:2[.)]\s*)?Vulnerable Code Isolation\s*#*\s*$", re.I),
        ),
        (
            "root_cause_impact_analysis",
            "Root Cause & Impact Analysis",
            re.compile(r"^\s*#{1,6}\s*(?:3[.)]\s*)?Root Cause & Impact Analysis\s*#*\s*$", re.I),
        ),
        (
            "remediation_patch_verification",
            "Remediation & Patch Verification",
            re.compile(r"^\s*#{1,6}\s*(?:4[.)]\s*)?Remediation & Patch Verification\s*#*\s*$", re.I),
        ),
    )

    def parse(self, response, *, source_catalog=None):
        if isinstance(response, str) and response.lstrip().startswith(("{", "[")):
            result = self._parse_json(response)
            structured = True
        else:
            # Retain historical Markdown parsing for saved reports and callers.
            # Production requests use the JSON schema; fragments are never joined.
            result = self._parse_markdown(response)
            structured = False
        self._validate_grounding(result, source_catalog, structured=structured)
        return result

    def _parse_json(self, response):
        def unique_fields(pairs):
            fields = {}
            for key, value in pairs:
                if key in fields:
                    raise ReportValidationError(f"AI structured report has duplicate field '{key}'.")
                fields[key] = value
            return fields

        try:
            data = json.loads(response, object_pairs_hook=unique_fields)
        except json.JSONDecodeError as error:
            raise ReportValidationError("AI structured report is not complete valid JSON.") from error
        if not isinstance(data, dict) or set(data) != set(REPORT_LIMITS):
            raise ReportValidationError("AI structured report must contain exactly the four report fields.")
        for field, limit in REPORT_LIMITS.items():
            value = data[field]
            if not isinstance(value, str) or not value.strip():
                raise ReportValidationError(f"AI structured report field '{field}' must be a non-empty string.")
            if len(value) > limit:
                raise ReportValidationError(f"AI structured report field '{field}' exceeds {limit} characters.")
        if re.search(r"[{}\x60\n\r]", data["remediation_patch_verification"]):
            raise ReportValidationError("AI structured report remediation must be a prose paragraph without replacement code.")
        classification = data["vulnerability_classification"]
        if not classification.startswith(("Potential vulnerability:", "No vulnerability established.",
                                          "Insufficient context:")):
            raise ReportValidationError("AI structured report is missing an explicit assessment status.")
        for prefix in ("Potential vulnerability:", "Insufficient context:"):
            if classification.startswith(prefix) and not classification[len(prefix):].strip():
                raise ReportValidationError("AI structured report assessment must explain its finding or missing context.")
        return AnalysisResult(**data)

    def _validate_grounding(self, result, source_catalog, *, structured):
        text = "\n".join(getattr(result, field) for field in REPORT_LIMITS)
        if re.search(r"\bCVSS\b", text, re.I):
            raise ReportValidationError("AI report contains unsupported CVSS scoring; the report was rejected.")
        if source_catalog is None:
            return
        supplied = "\n".join(source_catalog.values())
        cve_pattern = r"\bCVE-\d{4}-\d{4,}\b"
        invented = ({value.upper() for value in re.findall(cve_pattern, text, re.I)}
                    - {value.upper() for value in re.findall(cve_pattern, supplied, re.I)})
        if invented:
            raise ReportValidationError("AI report contains unsupported CVE identifiers; the report was rejected.")
        if not structured:
            return
        snippet = result.vulnerable_code_isolation.strip()
        if not result.vulnerability_classification.startswith("Potential vulnerability:"):
            if snippet != "Not applicable.":
                raise ReportValidationError("AI report quotes vulnerable code without an established finding.")
            return
        # Check only implementation bodies, not names, strings or call metadata.
        # A verbatim quote proves source membership, not the correctness of a claim.
        implementations = implementation_bodies(source_catalog)
        source_lines = {line.strip() for code in implementations for line in code.splitlines()
                        if line.strip()}
        if snippet not in source_lines:
            raise ReportValidationError("AI report contains unsupported code; its quotation is not in the supplied implementations.")

    def _parse_markdown(self, response):
        if not isinstance(response, str):
            raise ValueError("AI response must be a four-section Markdown report.")

        lines = response.strip().splitlines()
        if len(lines) >= 2 and lines[0].strip().lower() in {
            "```", "```markdown", "```md",
        } and lines[-1].strip() == "```":
            lines = lines[1:-1]

        found = {}
        in_code_fence = False
        for index, line in enumerate(lines):
            if line.strip().startswith("```"):
                in_code_fence = not in_code_fence
                continue
            if in_code_fence:
                continue
            for field, heading, pattern in self._headings:
                if pattern.fullmatch(line):
                    if field in found:
                        raise ValueError(f"AI response has duplicate report heading '{heading}'.")
                    found[field] = (heading, index)
                    break

        if not found:
            raise ValueError("AI response must be a four-section Markdown report.")

        missing = [
            heading for field, heading, _ in self._headings
            if field not in found
        ]
        if missing:
            found_fields = [field for field, _, _ in self._headings if field in found]
            is_trailing_incomplete = (
                found_fields == [field for field, _, _ in self._headings[:len(found_fields)]]
                and not in_code_fence
            )
            if is_trailing_incomplete:
                self._validate_nonempty_sections(lines, found)
                raise IncompleteReportError(missing)
            raise ValueError(
                "AI response is missing required report heading(s): " + ", ".join(missing)
            )
        heading_positions = [found[field][1] for field, _, _ in self._headings]
        if heading_positions != sorted(heading_positions):
            raise ValueError("AI response report headings are out of order.")

        sections = self._extract_sections(lines, found)
        return AnalysisResult(**sections)

    def _validate_nonempty_sections(self, lines, found):
        for field, heading, _ in self._headings:
            if field not in found:
                break
            start = found[field][1] + 1
            next_fields = [item[0] for item in self._headings]
            position = next_fields.index(field)
            end = (found[next_fields[position + 1]][1]
                   if position + 1 < len(next_fields)
                   and next_fields[position + 1] in found else len(lines))
            if not "\n".join(lines[start:end]).strip():
                raise ValueError(f"AI response section '{heading}' is empty.")

    def _extract_sections(self, lines, found):
        sections = {}
        for position, (field, heading, _) in enumerate(self._headings):
            start = found[field][1] + 1
            end = (found[self._headings[position + 1][0]][1]
                   if position + 1 < len(self._headings) else len(lines))
            content = "\n".join(lines[start:end]).strip()
            if not content:
                raise ValueError(f"AI response section '{heading}' is empty.")
            sections[field] = content
        return sections
