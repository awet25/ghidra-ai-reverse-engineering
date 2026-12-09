import pytest

from ghidra_ai.models import CalleeContext, CalleePreview, CallSiteContext, FunctionContext, SupportingFunctionContext


def complete_preview(**changes):
    fields = dict(name="helper", address="2000", body_size=16, instruction_count=4,
                  pcode_counts={"CALLIND": 0}, basic_block_count=1, parameter_count=0, has_return_value=False)
    fields.update(changes)
    return CalleePreview(**fields)


def test_zero_parameters_and_void_returns_are_complete_metadata():
    assert not complete_preview().metadata_incomplete
    assert complete_preview().contains_callind is False
    assert complete_preview(pcode_counts={"CALLIND": 2}).contains_callind is True
    assert complete_preview(pcode_counts=None).contains_callind is None


@pytest.mark.parametrize("changes", [{"errors": ["unavailable"]}, {"strings_truncated": True},
    {"pcode_counts": None}, {"basic_block_count": None}, {"parameter_count": None},
    {"has_return_value": None}, {"instruction_count": 0}])
def test_missing_or_truncated_preview_metadata_is_explicit(changes):
    assert complete_preview(**changes).metadata_incomplete


def test_context_lists_do_not_leak_between_functions_or_extractions():
    first, second = FunctionContext("a", "1000", "a"), FunctionContext("b", "2000", "b")
    first.strings.append("only a")
    first.supporting_functions.append(SupportingFunctionContext("helper", "3000"))
    assert second.strings == [] and second.supporting_functions == []
    a, b = CalleeContext("a", "1000"), CalleeContext("b", "2000")
    a.call_sites.append(CallSiteContext("1010", "CALL", 1))
    assert a.pcode_call_count == 1 and b.pcode_call_count == 0
