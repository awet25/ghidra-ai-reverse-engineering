import importlib
import sys
import types
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ghidra_ai.models import CalleeContext, CalleePreview, FunctionContext, SupportingFunctionContext


def _load_context_extractor_without_ghidra():
    module_names = (
        "ghidra",
        "ghidra.app",
        "ghidra.app.decompiler",
        "ghidra.program",
        "ghidra.program.model",
        "ghidra.program.model.block",
        "ghidra.program.model.data",
        "ghidra.program.model.pcode",
        "ghidra.program.model.symbol",
        "ghidra.util",
        "ghidra.util.task",
    )
    previous = {name: sys.modules.get(name) for name in module_names}
    stubs = {name: types.ModuleType(name) for name in module_names}
    for name in module_names:
        if name in {
            "ghidra", "ghidra.app", "ghidra.program", "ghidra.program.model",
            "ghidra.util",
        }:
            stubs[name].__path__ = []
    for module_name, class_names in {
        "ghidra.app.decompiler": ("DecompInterface", "DecompileOptions"),
        "ghidra.program.model.block": ("BasicBlockModel",),
        "ghidra.program.model.data": (
            "StringDataInstance", "TypeDef", "Undefined", "VoidDataType",
        ),
        "ghidra.program.model.pcode": ("HighGlobal", "HighLocal", "HighParam", "PcodeOp"),
        "ghidra.program.model.symbol": ("SourceType",),
        "ghidra.util.task": ("TaskMonitor",),
    }.items():
        for class_name in class_names:
            setattr(stubs[module_name], class_name, type(class_name, (), {}))
    sys.modules.update(stubs)
    extractor_module = "ghidra_ai.context_extractor"
    original_extractor = sys.modules.pop(extractor_module, None)
    try:
        return importlib.import_module(extractor_module).ContextExtractor
    finally:
        sys.modules.pop(extractor_module, None)
        if original_extractor is not None:
            sys.modules[extractor_module] = original_extractor
        for name, module in previous.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module


ContextExtractor = _load_context_extractor_without_ghidra()


class FakeFunction:
    def __init__(self, name, address, *, external=False, thunk_target=None, program=None):
        self.name = name
        self.address = address
        self.external = external
        self.thunk_target = thunk_target
        self.program = program

    def getName(self):
        return self.name

    def getEntryPoint(self):
        return self.address

    def isExternal(self):
        return self.external

    def isThunk(self):
        return self.thunk_target is not None

    def getThunkedFunction(self, _recursive):
        return self.thunk_target

    def getProgram(self):
        return self.program


class FakeProgram:
    def __init__(self, functions):
        self.functions = {function.address: function for function in functions}

    def getFunctionManager(self):
        return self

    def getAddressFactory(self):
        return self

    def getAddress(self, address):
        return address

    def getFunctionAt(self, address):
        return self.functions.get(str(address))


def _make_extractor(functions, *, extracted):
    extractor = ContextExtractor.__new__(ContextExtractor)
    extractor.program = FakeProgram(functions)

    def mark_extracted(support, _function, _monitor):
        support.decompilation_succeeded = True
        extracted.append(support.address)

    extractor._extract_supporting_function = mark_extracted
    return extractor


def test_supporting_selection_accepts_only_direct_internal_callees():
    root = FakeFunction("root", "1000")
    internal = FakeFunction("internal", "2000")
    external = FakeFunction("external", "3000", external=True)
    unrelated = FakeFunction("unrelated", "4000")
    extracted = []
    extractor = _make_extractor([root, internal, external, unrelated], extracted=extracted)
    context = FunctionContext(
        name="root",
        address="1000",
        decompiled_code="root implementation",
        callee_contexts=[
            CalleeContext(name="internal", address="2000"),
            CalleeContext(name="external", address="3000", is_external=True),
        ],
    )

    extractor._add_supporting_functions(
        context, ["2000", "3000", "4000", "1000", "9999", "2000"], None
    )

    assert [support.address for support in context.supporting_functions] == ["2000"]
    assert extracted == ["2000"]
    assert len(context.supporting_selection_errors) == 5
    assert any("external functions cannot" in error for error in context.supporting_selection_errors)
    assert any("not a direct resolved internal callee" in error
               for error in context.supporting_selection_errors)
    assert any("root cannot be selected" in error for error in context.supporting_selection_errors)
    assert any("no Function at exact entry address" in error
               for error in context.supporting_selection_errors)
    assert any("duplicate supporting implementation" in error
               for error in context.supporting_selection_errors)


def test_thunk_and_implementation_selections_share_one_support_identity():
    root = FakeFunction("root", "1000")
    implementation = FakeFunction("implementation", "2000")
    thunk = FakeFunction("thunk", "2100", thunk_target=implementation)
    extracted = []
    extractor = _make_extractor([root, implementation, thunk], extracted=extracted)
    context = FunctionContext(
        name="root",
        address="1000",
        decompiled_code="root implementation",
        callee_contexts=[
            CalleeContext(
                name="thunk",
                address="2100",
                is_thunk=True,
                thunk_target_address="2000",
                thunk_target_is_external=False,
            ),
        ],
    )

    extractor._add_supporting_functions(context, ["2100", "2000"], None)

    assert len(context.supporting_functions) == 1
    support = context.supporting_functions[0]
    assert support.address == "2000"
    assert support.selected_address == "2100"
    assert support.called_addresses == ["2100"]
    assert extracted == ["2000"]
    assert len(context.supporting_selection_errors) == 1
    assert "duplicate supporting implementation" in context.supporting_selection_errors[0]


def test_supporting_selection_enforces_the_maximum_count():
    root = FakeFunction("root", "1000")
    supports = [FakeFunction(f"support_{i}", f"{2000 + i}") for i in range(6)]
    extracted = []
    extractor = _make_extractor([root, *supports], extracted=extracted)
    context = FunctionContext(
        name="root",
        address="1000",
        decompiled_code="root implementation",
        callee_contexts=[
            CalleeContext(name=support.name, address=support.address)
            for support in supports
        ],
    )

    extractor._add_supporting_functions(
        context, [support.address for support in supports], None
    )

    assert len(context.supporting_functions) == ContextExtractor.MAX_SUPPORTING_FUNCTIONS
    assert len(extracted) == ContextExtractor.MAX_SUPPORTING_FUNCTIONS
    assert len(context.supporting_selection_errors) == 1
    assert "maximum 5 supporting functions" in context.supporting_selection_errors[0]


class JavaIterator:
    def __init__(self, values):
        self.values = iter(values)
        self.pending = None

    def hasNext(self):
        if self.pending is None:
            self.pending = next(self.values, None)
        return self.pending is not None

    def next(self):
        if not self.hasNext():
            raise StopIteration
        value, self.pending = self.pending, None
        return value


@pytest.mark.parametrize("opened", [True, False])
def test_decompiler_setup_and_disposal_and_failed_open_diagnostics(monkeypatch, opened):
    decompiler = Mock()
    decompiler.openProgram.return_value = opened
    monkeypatch.setitem(ContextExtractor.__init__.__globals__, "DecompInterface", lambda: decompiler)
    program = object()
    extractor = ContextExtractor(program)
    assert extractor.program is program
    if not opened:
        with pytest.raises(RuntimeError, match="Could not open program"):
            extractor._decompile_function(object(), None)
        decompiler.decompileFunction.assert_not_called()
    extractor.close()
    decompiler.dispose.assert_called_once()


def test_failed_decompilation_retains_the_ghidra_error_instead_of_reading_nonexistent_c():
    extractor = ContextExtractor.__new__(ContextExtractor)
    extractor._decompiler_error = None
    extractor.decompiler = Mock()
    extractor.decompiler.decompileFunction.return_value = SimpleNamespace(
        decompileCompleted=lambda: False, getErrorMessage=lambda: "timed out during decompilation")
    with pytest.raises(RuntimeError, match="timed out during decompilation"):
        extractor._decompile_function(object(), None)


def test_callee_discovery_deduplicates_per_instruction_and_shares_thunk_preview():
    root = FakeFunction("root", "1000")
    target = FakeFunction("helper", "2000")
    thunk = FakeFunction("alias", "2100", thunk_target=target)
    external = FakeFunction("imported", "3000", external=True)
    root.getBody = lambda: object()
    extractor = _make_extractor([root, target, thunk, external], extracted=[])
    def reference(address, call=True):
        return SimpleNamespace(getReferenceType=lambda: SimpleNamespace(isCall=lambda: call),
                               getToAddress=lambda: address)
    instructions = [SimpleNamespace(getReferencesFrom=lambda: [reference("2000"), reference("2000"),
                    reference("9999"), reference("3000"), reference("2000", False)]),
                    SimpleNamespace(getReferencesFrom=lambda: [reference("2000"), reference("2100")])]
    listing = SimpleNamespace(getInstructions=lambda *args: JavaIterator(instructions))
    extractor.program.getListing = lambda: listing
    previews = []
    def preview(function, monitor):
        previews.append(function.address)
        return CalleePreview(function.name, function.address, body_size=8)
    extractor._get_callee_preview = preview
    contexts = {item.address: item for item in extractor.get_callee_contexts(root, None)}
    assert set(contexts) == {"2000", "2100", "3000"}
    assert contexts["2000"].call_count == 2
    assert contexts["2100"].thunk_target_address == "2000"
    assert contexts["2100"].preview is contexts["2000"].preview
    assert contexts["3000"].preview is None
    assert previews == ["2000"]


def test_support_extraction_bounds_code_and_strings_and_marks_incomplete():
    extractor = ContextExtractor.__new__(ContextExtractor)
    code = "x" * (extractor.MAX_SUPPORTING_CODE_CHARS + 10)
    extractor._decompile_function = lambda *args: SimpleNamespace(
        getDecompiledFunction=lambda: SimpleNamespace(getC=lambda: code))
    extractor.get_strings = lambda function: ["s" * 200] * 14
    support = SupportingFunctionContext("helper", "2000")
    extractor._extract_supporting_function(support, object(), None)
    assert support.decompilation_succeeded
    assert len(support.decompiled_code) == extractor.MAX_SUPPORTING_CODE_CHARS
    assert len(support.strings) == extractor.PREVIEW_MAX_STRINGS
    assert all(len(value) == extractor.PREVIEW_MAX_STRING_LENGTH for value in support.strings)
    assert support.code_truncated and support.strings_truncated and support.incomplete


def test_support_decompiler_and_string_failures_are_retained_without_crashing_root_analysis():
    extractor = ContextExtractor.__new__(ContextExtractor)
    def fail(*args):
        raise RuntimeError("unavailable")
    extractor._decompile_function = fail
    extractor.get_strings = fail
    support = SupportingFunctionContext("helper", "2000")
    extractor._extract_supporting_function(support, object(), None)
    assert not support.decompilation_succeeded
    assert support.incomplete
    assert len(support.extraction_errors) == 2


def test_root_decompilation_failure_still_retains_relationships_and_selected_support():
    root = FakeFunction("root", "1000")
    helper = FakeFunction("helper", "2000")
    extracted = []
    extractor = _make_extractor([root, helper], extracted=extracted)
    extractor.get_called_functions = lambda *args: ["helper"]
    extractor.get_calling_functions = lambda *args: ["caller"]
    extractor.get_strings = lambda *args: ["root string"]
    extractor.get_callee_contexts = lambda *args: [CalleeContext("helper", "2000")]
    def fail(*args):
        raise RuntimeError("decompiler unavailable")
    extractor._decompile_function = fail
    context = extractor.extract(root, None, ["2000"])
    assert context.decompiled_code == ""
    assert context.callers == ["caller"] and context.callees == ["helper"]
    assert context.strings == ["root string"]
    assert "Decompilation unavailable" in context.extraction_errors[0]
    assert extracted == ["2000"]


@pytest.mark.parametrize(("constant", "high_type", "expected"), [
    (True, None, "constant"), (False, "HighParam", "parameter"),
    (False, "HighGlobal", "global/address"), (False, "HighLocal", "local/temporary"),
    (False, None, "unknown"),
])
def test_argument_provenance_does_not_guess_that_numeric_constants_are_pointers(constant, high_type, expected):
    namespace = ContextExtractor._argument_provenance.__globals__
    high = namespace[high_type]() if high_type else None
    node = SimpleNamespace(isConstant=lambda: constant, getHigh=lambda: high)
    assert ContextExtractor._argument_provenance(node) == expected


@pytest.mark.parametrize(("output", "expected"), [(None, "no_output"), (object(), "unused_output")])
def test_call_return_metadata_distinguishes_no_result_from_unused_result(output, expected):
    assert ContextExtractor._return_uses(output, []) == [expected]


def test_call_return_uses_record_memory_control_flow_and_call_arguments(monkeypatch):
    opcodes = ContextExtractor._return_uses.__globals__["PcodeOp"]
    for index, name in enumerate(("CALL", "CALLIND", "STORE", "CBRANCH", "BRANCHIND", "PTRADD", "PTRSUB", "PIECE", "SUBPIECE")):
        monkeypatch.setattr(opcodes, name, index, raising=False)
    output = object()
    def operation(opcode, inputs, mnemonic="OTHER", result=None):
        return SimpleNamespace(getOpcode=lambda: opcode, getInput=lambda index: inputs[index],
                               getNumInputs=lambda: len(inputs), getMnemonic=lambda: mnemonic,
                               getOutput=lambda: result)
    branch = SimpleNamespace(getParent=lambda: object(), getOpcode=lambda: opcodes.CBRANCH)
    compare_result = SimpleNamespace(getDescendants=lambda: [branch])
    uses = ContextExtractor._return_uses(output, [
        operation(opcodes.STORE, [None, None, output]),
        operation(opcodes.CALL, [None, output]),
        operation(100, [output], "INT_EQUAL", compare_result),
    ])
    assert set(uses) == {"stored_to_memory", "passed_to_call", "computation", "conditional/control_flow"}


def test_cancellation_during_selection_is_not_converted_to_a_skipped_support():
    extractor = _make_extractor([], extracted=[])
    class Cancelled(Exception):
        pass
    def cancelled():
        raise Cancelled()
    context = FunctionContext("root", "1000", "return 1;")
    with pytest.raises(Cancelled):
        extractor._add_supporting_functions(context, ["2000"], SimpleNamespace(checkCancelled=cancelled))
    assert context.supporting_selection_errors == []


def test_preview_errors_are_cached_and_do_not_abort_root_relationship_extraction():
    extractor = ContextExtractor.__new__(ContextExtractor)
    calls = []
    def fail(function, monitor):
        calls.append(function.address)
        raise RuntimeError("preview unavailable")
    extractor._get_callee_preview = fail
    target = FakeFunction("helper", "2000")
    first, second = CalleeContext("alias_one", "2100"), CalleeContext("alias_two", "2200")
    cache = {}
    extractor._attach_preview(first, target, cache, None)
    extractor._attach_preview(second, target, cache, None)
    assert calls == ["2000"]
    assert first.preview is None and second.preview is None
    assert first.preview_error == second.preview_error == "preview unavailable"


@pytest.mark.parametrize(("data_reference", "at_start", "inside", "expected"), [
    (False, "hello", None, None), (True, None, None, None),
    (True, "hello", None, "hello"), (True, None, "containing string", "containing string"),
    (True, 123, None, None),
])
def test_string_extraction_uses_only_data_references_and_supports_interior_addresses(
        monkeypatch, data_reference, at_start, inside, expected):
    strings = ContextExtractor._get_reference_string.__globals__["StringDataInstance"]
    monkeypatch.setattr(strings, "isString", lambda data: isinstance(data, str), raising=False)
    monkeypatch.setattr(strings, "getStringDataInstance", lambda data: SimpleNamespace(getStringValue=lambda: data), raising=False)
    listing = SimpleNamespace(getDataAt=lambda address: at_start, getDataContaining=lambda address: inside)
    reference = SimpleNamespace(getReferenceType=lambda: SimpleNamespace(isData=lambda: data_reference),
                                getToAddress=lambda: "3000")
    assert ContextExtractor._get_reference_string(reference, listing) == expected


def test_strings_are_unique_sorted_and_confined_to_the_selected_body():
    extractor = ContextExtractor.__new__(ContextExtractor)
    selected_body = object()
    function = SimpleNamespace(getBody=lambda: selected_body)
    references = ["zeta", "alpha", "alpha", None]
    instruction = SimpleNamespace(getNumOperands=lambda: 1, getOperandReferences=lambda index: references)
    def instructions(body, forward):
        assert body is selected_body
        return JavaIterator([instruction])
    listing = SimpleNamespace(getInstructions=instructions)
    extractor.program = SimpleNamespace(getListing=lambda: listing)
    extractor._get_reference_string = lambda reference, supplied_listing: reference
    assert extractor.get_strings(function) == ["alpha", "zeta"]


def test_called_function_names_resolve_aliases_without_expanding_descendants():
    extractor = ContextExtractor.__new__(ContextExtractor)
    helper = FakeFunction("helper", "2000")
    alias = FakeFunction("alias", "2100", thunk_target=helper)
    unresolved = FakeFunction("unresolved_alias", "2200")
    root = SimpleNamespace(getCalledFunctions=lambda monitor: [helper, alias, unresolved])
    assert extractor.get_called_functions(root, None) == ["helper", "unresolved_alias"]


def test_callers_of_thunks_are_included_and_deduplicated_by_entry_address():
    caller = FakeFunction("caller", "1000")
    other = FakeFunction("other", "1100")
    thunk = SimpleNamespace(getCallingFunctions=lambda monitor: [caller, other])
    target = SimpleNamespace(getCallingFunctions=lambda monitor: [caller],
                             getFunctionThunkAddresses=lambda recursive: ["2100", "9999"])
    manager = SimpleNamespace(getFunctionAt=lambda address: thunk if address == "2100" else None)
    extractor = ContextExtractor.__new__(ContextExtractor)
    extractor.program = SimpleNamespace(getFunctionManager=lambda: manager)
    assert extractor.get_calling_functions(target, None) == ["caller", "other"]


def test_high_pcode_keeps_indirect_and_unmatched_calls_separate_from_resolved_calls(monkeypatch):
    opcodes = ContextExtractor._augment_call_sites.__globals__["PcodeOp"]
    monkeypatch.setattr(opcodes, "CALL", 1, raising=False)
    monkeypatch.setattr(opcodes, "CALLIND", 2, raising=False)
    target = FakeFunction("helper", "2000")
    extractor = _make_extractor([target], extracted=[])
    extractor.program.getListing = lambda: SimpleNamespace(getInstructionAt=lambda address: None)
    def operation(kind, address, attached=True):
        return SimpleNamespace(getOpcode=lambda: kind, getParent=lambda: object() if attached else None,
            getSeqnum=lambda: SimpleNamespace(getTarget=lambda: "1010", getTime=lambda: 7),
            getOutput=lambda: None, getNumInputs=lambda: 1,
            getInput=lambda index: SimpleNamespace(getAddress=lambda: address))
    high = SimpleNamespace(getPcodeOps=lambda: JavaIterator([
        operation(1, "2000"), operation(2, "2000"), operation(1, "9999"), operation(1, "2000", False)]))
    context = FunctionContext("root", "1000", "code", callee_contexts=[CalleeContext("helper", "2000")])
    extractor._augment_call_sites(context, high, None)
    resolved, = context.callee_contexts[0].call_sites
    assert resolved.target_status == "resolved" and resolved.target_address == "2000"
    assert resolved.argument_count == 0 and resolved.return_uses == ["no_output"]
    indirect, = context.indirect_call_sites
    assert indirect.call_kind == "CALLIND" and indirect.target_status == "unresolved"
    assert indirect.target_address is None
    unmatched, = context.unmatched_call_sites
    assert unmatched.target_status == "unresolved"
    assert context.extraction_errors == []


def test_same_instruction_thunk_references_must_be_unambiguous():
    contexts = {"2100": CalleeContext("alias_a", "2100", is_thunk=True, thunk_target_address="2000"),
                "2200": CalleeContext("alias_b", "2200", is_thunk=True, thunk_target_address="2000")}
    referenced = ["2100"]
    instruction = SimpleNamespace(getReferencesFrom=lambda: [SimpleNamespace(
        getReferenceType=lambda: SimpleNamespace(isCall=lambda: True), getToAddress=lambda address=address: address)
        for address in referenced])
    extractor = ContextExtractor.__new__(ContextExtractor)
    extractor.program = SimpleNamespace(getListing=lambda: SimpleNamespace(getInstructionAt=lambda address: instruction))
    operation = SimpleNamespace(getSeqnum=lambda: SimpleNamespace(getTarget=lambda: "1010"))
    assert extractor._match_pcode_callee(operation, "2000", contexts) is contexts["2100"]
    referenced.append("2200")
    assert extractor._match_pcode_callee(operation, "2000", contexts) is None
