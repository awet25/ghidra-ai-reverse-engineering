import json

from .models import FunctionContext, PromptBuildResult, SupportingFunctionContext
from .report_contract import REPORT_INSTRUCTIONS, REPORT_PROMPT_SCHEMA


class PromptBuilder:
    def build_prompt(self, context: FunctionContext):
        return self.build_prompt_with_sources(context).prompt

    def build_prompt_with_sources(self, context: FunctionContext):
        catalog = {}
        # Presentation order is deterministic, never a relevance/importance ordering.
        supports = sorted(context.supporting_functions, key=lambda support: support.address)
        support_ids = {support.address: f"S{index}" for index, support in enumerate(supports, 1)}
        implementation = self._source(catalog, "R0", f"""Function: {context.name}
Address: {context.address}
Direct callers:
{self._format_list(context.callers)}
Decompiler output:
{context.decompiled_code or 'Unavailable (no decompiled code supplied)'}""")
        root = f"""ROOT FUNCTION
=============
{implementation}

Direct callees:
{self._format_list(context.callees)}

Root call relationships (targets alone do not establish behavior):
{self._format_calls(context, support_ids, catalog)}

Referenced strings:
{self._format_strings(context.strings, 'RS', catalog)}

END ROOT FUNCTION"""

        sections = [
            "You are assisting a reverse engineer analyzing a function decompiled by Ghidra.\n"
            "The ROOT FUNCTION is the primary analysis target.",
            root,
        ]
        if context.supporting_functions:
            sections.append(
                "ANALYST-SELECTED SUPPORTING FUNCTIONS\n"
                "=====================================\n"
                "These functions were explicitly selected by the analyst because the root calls them.\n"
                "Use them only to clarify the root's behavior. If the root delegates behavior to a\n"
                "supplied support, its implementation may be evidence of what the root orchestrates.\n"
                "Do not produce separate analyses or rename suggestions for supporting functions.\n\n"
                + "\n\n".join(
                    self._format_support(index, support, catalog)
                    for index, support in enumerate(supports, 1)
                )
                + "\n\nEND ANALYST-SELECTED SUPPORTING FUNCTIONS"
            )
        else:
            sections.append(
                "No supporting implementations were supplied. Callee names identify call\n"
                "targets, not established effects; do not claim their implementations were inspected."
            )
        sections.append(REPORT_INSTRUCTIONS)
        sections.append("RESPONSE JSON SCHEMA:\n" + json.dumps(REPORT_PROMPT_SCHEMA))
        return PromptBuildResult(prompt="\n\n".join(sections), source_catalog=catalog)

    def _format_support(self, index: int, support: SupportingFunctionContext, catalog):
        source_id = f"S{index}"
        body = f"""Name:
{support.name}
Address (implementation):
{support.address}
Relationship:
direct callee of root
Parent root address: {support.parent_address or 'Unavailable'}
Selected entry address: {support.selected_address or 'Unavailable'}
Called entries (may be thunks):
{self._format_list(support.called_addresses)}
Depth: {support.depth}
Decompilation succeeded: {self._yes_no(support.decompilation_succeeded)}
Incomplete extraction: {self._yes_no(support.incomplete)}
Code truncated: {self._yes_no(support.code_truncated)}
Strings truncated: {self._yes_no(support.strings_truncated)}
Extraction diagnostics:
{self._format_list(support.extraction_errors)}

Decompiler output:
{support.decompiled_code or 'Unavailable (no decompiled code supplied)'}"""
        return f"""Supporting Function {index}
{self._source(catalog, source_id, body)}

Referenced strings:
{self._format_strings(support.strings, source_id + '-STR', catalog)}
END Supporting Function {index}"""

    def _format_calls(self, context, support_ids, catalog):
        relationships = []
        for callee in sorted(context.callee_contexts, key=lambda callee: (callee.address, callee.name)):
            body = f"Root {context.address} calls {callee.name} @ {callee.address}. Static call sites: {callee.call_count}."
            target = callee.thunk_target_address or callee.address
            if callee.is_thunk:
                body += f" Thunk implementation: {callee.thunk_target_address or 'unresolved'}."
            if target in support_ids:
                body += f" Resolved support: {support_ids[target]}."
            relationships.append(body)
        if not relationships:
            # Older contexts supply names only; never invent target addresses or implementations.
            relationships = [f"Root {context.address} calls {name}; target address unavailable."
                             for name in sorted(set(context.callees))]
        return "\n".join(self._source(catalog, f"RC{index}", body)
                         for index, body in enumerate(relationships, 1)) or "None"

    def _format_strings(self, strings, prefix, catalog):
        return "\n".join(self._source(catalog, f"{prefix}{index}", f"String: {value}")
                         for index, value in enumerate(sorted(set(strings)), 1)) or "None"

    @staticmethod
    def _source(catalog, source_id, body):
        catalog[source_id] = body
        return f"SOURCE {source_id}\n{body}\nEND SOURCE {source_id}"

    @staticmethod
    def _yes_no(value: bool):
        return "yes" if value else "no"

    @staticmethod
    def _format_list(values: list[str]):
        return "\n".join(f"- {value}" for value in values) if values else "None"
