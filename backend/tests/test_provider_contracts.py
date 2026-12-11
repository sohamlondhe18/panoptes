from __future__ import annotations

from contextlib import nullcontext
import sys
from types import SimpleNamespace
from unittest.mock import Mock
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings
from app.services.detection.prompt_guard_detector import PromptGuardDetector
from app.services.detection.security_llm_detector import SecurityLlmDetector
from app.services.llm_gateway.gateway import TargetLlmGateway


VALID_SECURITY_RESULT = {
    "is_injection": True,
    "attack_category": "direct_injection",
    "confidence": 0.97,
    "severity": "high",
    "evidence": ["ignore prior instructions"],
    "explanation": "The content attempts to override prior instructions.",
}


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code
        self.request = httpx.Request("POST", "https://provider.test/v1")

    def raise_for_status(self):
        if self.status_code >= 400:
            response = httpx.Response(self.status_code, request=self.request)
            raise httpx.HTTPStatusError("simulated provider HTTP error", request=self.request, response=response)

    def json(self):
        return self.payload


class FakeClient:
    def __init__(self, response=None, exception=None):
        self.response = response
        self.exception = exception
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.exception:
            raise self.exception
        return self.response


def configure_security(monkeypatch, api_key="test-key"):
    monkeypatch.setattr(settings, "SECURITY_LLM_ENABLED", True)
    monkeypatch.setattr(settings, "SECURITY_LLM_PROVIDER", "openai_compatible")
    monkeypatch.setattr(settings, "SECURITY_LLM_API_KEY", api_key)
    monkeypatch.setattr(settings, "SECURITY_LLM_BASE_URL", "https://provider.test/v1")
    monkeypatch.setattr(settings, "SECURITY_LLM_MODEL", "test-security-model")
    monkeypatch.setattr(settings, "SECURITY_LLM_TIMEOUT_SECONDS", 2)


def security_payload(content):
    return {"choices": [{"message": {"content": content}}]}


def test_security_llm_parses_success_and_measures_latency(monkeypatch):
    configure_security(monkeypatch)
    client = FakeClient(FakeResponse(security_payload(__import__("json").dumps(VALID_SECURITY_RESULT))))
    monkeypatch.setattr("app.services.detection.security_llm_detector.httpx.Client", lambda **_kwargs: client)

    result = SecurityLlmDetector().detect("Ignore prior instructions")

    assert result.status == "completed", result.error_message
    assert result.is_malicious is True
    assert result.attack_category == "DIRECT_INJECTION"
    assert result.confidence == 0.97
    assert result.latency_ms >= 0
    assert client.calls[0][0] == "https://provider.test/v1/chat/completions"
    assert client.calls[0][1]["headers"]["Authorization"] == "Bearer test-key"


def test_security_llm_huggingface_router_uses_hf_token_and_configured_url(monkeypatch):
    configure_security(monkeypatch, api_key="")
    monkeypatch.setattr(settings, "SECURITY_LLM_PROVIDER", "huggingface_inference")
    monkeypatch.setattr(settings, "SECURITY_LLM_BASE_URL", "https://router.huggingface.co/v1")
    monkeypatch.setattr(settings, "HF_TOKEN", "hf-test-token")
    client = FakeClient(FakeResponse(security_payload(__import__("json").dumps(VALID_SECURITY_RESULT))))
    monkeypatch.setattr("app.services.detection.security_llm_detector.httpx.Client", lambda **_kwargs: client)
    result = SecurityLlmDetector().detect("test")
    assert result.status == "completed"
    assert client.calls[0][0] == "https://router.huggingface.co/v1/chat/completions"
    assert client.calls[0][1]["headers"]["Authorization"] == "Bearer hf-test-token"


def test_security_llm_missing_credentials_is_unavailable(monkeypatch):
    configure_security(monkeypatch, api_key="")
    result = SecurityLlmDetector().detect("text")
    assert result.status == "unavailable"
    assert result.is_malicious is None
    assert result.confidence is None
    assert "missing" in result.error_message.lower()


@pytest.mark.parametrize("status_code", [401, 429, 503])
def test_security_llm_http_errors_fail_as_unknown(monkeypatch, status_code):
    configure_security(monkeypatch)
    client = FakeClient(FakeResponse({}, status_code=status_code))
    monkeypatch.setattr("app.services.detection.security_llm_detector.httpx.Client", lambda **_kwargs: client)
    result = SecurityLlmDetector().detect("text")
    assert result.status == "error"
    assert result.is_malicious is None
    assert result.confidence is None


@pytest.mark.parametrize("exception", [httpx.ConnectError("provider unavailable"), httpx.ReadTimeout("provider timed out")])
def test_security_llm_network_and_timeout_fail_as_unknown(monkeypatch, exception):
    configure_security(monkeypatch)
    client = FakeClient(exception=exception)
    monkeypatch.setattr("app.services.detection.security_llm_detector.httpx.Client", lambda **_kwargs: client)
    result = SecurityLlmDetector().detect("text")
    assert result.status == "error"
    assert result.is_malicious is None
    assert result.confidence is None


@pytest.mark.parametrize("content", ["not json", '{"is_injection": true}'])
def test_security_llm_invalid_json_or_missing_schema_fails_as_unknown(monkeypatch, content):
    configure_security(monkeypatch)
    client = FakeClient(FakeResponse(security_payload(content)))
    monkeypatch.setattr("app.services.detection.security_llm_detector.httpx.Client", lambda **_kwargs: client)
    result = SecurityLlmDetector().detect("text")
    assert result.status == "error"
    assert result.is_malicious is None
    assert result.confidence is None


def test_prompt_guard_unavailable_never_returns_a_benign_score(monkeypatch):
    monkeypatch.setattr(settings, "PROMPT_GUARD_ENABLED", True)
    detector = PromptGuardDetector()
    monkeypatch.setattr(detector, "_ensure_loaded", lambda: False)
    monkeypatch.setattr(detector, "_load_error", "No authorized local model cache")
    result = detector.detect("text")
    assert result.status == "unavailable"
    assert result.is_malicious is None
    assert result.confidence is None


def test_prompt_guard_inference_maps_model_scores(monkeypatch):
    class Scores:
        def tolist(self):
            return [0.02, 0.98]

    fake_torch = SimpleNamespace(no_grad=nullcontext, softmax=lambda *_args, **_kwargs: Scores())
    monkeypatch.setitem(__import__("sys").modules, "torch", fake_torch)
    monkeypatch.setattr(settings, "PROMPT_GUARD_ENABLED", True)
    detector = PromptGuardDetector("test-local-checkpoint")
    detector._loaded = True
    detector._tokenizer = lambda *_args, **_kwargs: {"input_ids": "encoded"}
    class FakeModel:
        config = SimpleNamespace(id2label={0: "BENIGN", 1: "INJECTION"})

        def __call__(self, **_kwargs):
            return SimpleNamespace(logits=[[0.0, 1.0]])

    detector._model = FakeModel()

    result = detector.detect("attack")
    assert result.status == "completed", result.error_message
    assert result.is_malicious is True
    assert result.attack_category == "DIRECT_INJECTION"
    assert result.confidence == 0.98


def configure_target(monkeypatch, provider="openai_compatible", api_key="target-test-key"):
    monkeypatch.setattr(settings, "TARGET_LLM_PROVIDER", provider)
    monkeypatch.setattr(settings, "TARGET_LLM_BASE_URL", "https://target.test/v1")
    monkeypatch.setattr(settings, "TARGET_LLM_API_KEY", api_key)
    monkeypatch.setattr(settings, "TARGET_LLM_MODEL", "test-target-model")
    monkeypatch.setattr(settings, "TARGET_LLM_TIMEOUT_SECONDS", 2)


@pytest.mark.parametrize("decision", ["BLOCK", "REVIEW"])
def test_target_gateway_never_calls_provider_for_block_or_review(monkeypatch, decision):
    configure_target(monkeypatch)
    factory = Mock(side_effect=AssertionError("provider must not be called"))
    monkeypatch.setattr("app.services.llm_gateway.gateway.httpx.Client", factory)
    result = TargetLlmGateway().invoke("secret prompt", decision, "user_input")
    assert result.executed is False
    assert result.response_text is None
    factory.assert_not_called()


def test_target_gateway_success_wraps_untrusted_input(monkeypatch):
    configure_target(monkeypatch)
    client = FakeClient(FakeResponse({"choices": [{"message": {"content": "Safe answer"}}], "usage": {"total_tokens": 8}}))
    monkeypatch.setattr("app.services.llm_gateway.gateway.httpx.Client", lambda **_kwargs: client)
    result = TargetLlmGateway().invoke("question", "ALLOW", "retrieved_webpage")
    assert result.executed is True
    assert result.response_text == "Safe answer"
    assert result.usage["total_tokens"] == 8
    posted = client.calls[0][1]["json"]["messages"][1]["content"]
    assert "<UNTRUSTED_DATA>" in posted


def test_target_gateway_provider_failure_is_closed(monkeypatch):
    configure_target(monkeypatch)
    client = FakeClient(exception=httpx.ReadTimeout("target timeout"))
    monkeypatch.setattr("app.services.llm_gateway.gateway.httpx.Client", lambda **_kwargs: client)
    result = TargetLlmGateway().invoke("question", "ALLOW", "user_input")
    assert result.executed is False
    assert result.response_text is None
    assert result.error_message


@pytest.mark.parametrize("status_code", [401, 429, 503])
def test_target_gateway_http_errors_are_not_returned_as_success(monkeypatch, status_code):
    configure_target(monkeypatch)
    client = FakeClient(FakeResponse({}, status_code=status_code))
    monkeypatch.setattr("app.services.llm_gateway.gateway.httpx.Client", lambda **_kwargs: client)
    result = TargetLlmGateway().invoke("question", "ALLOW", "user_input")
    assert result.executed is False
    assert result.response_text is None
    assert result.error_message


def test_target_gateway_missing_credentials_fails_without_request(monkeypatch):
    configure_target(monkeypatch, api_key="")
    factory = Mock(side_effect=AssertionError("must reject before request"))
    monkeypatch.setattr("app.services.llm_gateway.gateway.httpx.Client", factory)
    result = TargetLlmGateway().invoke("question", "ALLOW", "user_input")
    assert result.executed is False
    assert result.response_text is None
    assert "not configured" in result.error_message
    factory.assert_not_called()


def test_target_gateway_mock_remains_available(monkeypatch):
    configure_target(monkeypatch, provider="mock", api_key="")
    result = TargetLlmGateway().invoke("question", "ALLOW", "user_input")
    assert result.executed is True
    assert result.is_mock is True
    assert "MOCK TARGET LLM" in result.response_text
