import os

import pytest
import requests

from ghidra_ai.ai_service import AIService, DEFAULT_MODEL
from ghidra_ai.models import FunctionContext
from ghidra_ai.prompt_builder import PromptBuilder
from ghidra_ai.response_parser import ResponseParser
from ghidra_ai.report_contract import report_schema_for_sources


pytestmark = pytest.mark.integration


@pytest.mark.skipif(
    os.environ.get("GHIDRA_AI_RUN_OLLAMA_SMOKE") != "1",
    reason="Set GHIDRA_AI_RUN_OLLAMA_SMOKE=1 to call a local Ollama model.",
)
def test_local_ollama_returns_parseable_analysis():
    base_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
    model = os.environ.get("GHIDRA_AI_MODEL", DEFAULT_MODEL)
    try:
        response = requests.get(f"{base_url}/api/tags", timeout=3)
    except (requests.ConnectionError, requests.Timeout) as error:
        pytest.skip(f"Local Ollama is unavailable: {error}")
    response.raise_for_status()
    available_models = response.json().get("models", [])
    requested_model = model if ":" in model else f"{model}:latest"
    if not any(item.get("name") == requested_model for item in available_models):
        pytest.skip(f"Ollama model '{model}' is not installed.")

    context = FunctionContext(
        name="add_values",
        address="1000",
        decompiled_code="int add_values(int left, int right) { return left + right; }",
    )
    built = PromptBuilder().build_prompt_with_sources(context)
    response_text = AIService(
        model=model,
        base_url=base_url,
        timeout=240,
    ).analyze(built.prompt, response_schema=report_schema_for_sources(built.source_catalog))

    result = ResponseParser().parse(response_text, source_catalog=built.source_catalog)

    assert result.vulnerability_classification.strip()
    assert result.vulnerable_code_isolation.strip()
    assert result.root_cause_impact_analysis.strip()
    assert result.remediation_patch_verification.strip()
