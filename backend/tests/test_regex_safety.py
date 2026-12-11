from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings
from app.core.regex_safety import RegexExecutionTimeout, bounded_search, compile_bounded_regex
from app.services.detection.rule_detector import RuleBasedDetector


def test_configurable_regex_length_is_bounded(monkeypatch):
    monkeypatch.setattr(settings, "MAX_USER_REGEX_LENGTH", 8)
    with pytest.raises(ValueError, match="exceeds"):
        compile_bounded_regex("a" * 9)


def test_catastrophic_regex_match_times_out(monkeypatch):
    monkeypatch.setattr(settings, "REGEX_MATCH_TIMEOUT_SECONDS", 0.001)
    pattern = compile_bounded_regex(r"(a|aa)+$")
    with pytest.raises(RegexExecutionTimeout):
        bounded_search(pattern, "a" * 50000 + "!")


def test_rule_detector_returns_unknown_when_match_times_out(monkeypatch):
    monkeypatch.setattr(settings, "REGEX_MATCH_TIMEOUT_SECONDS", 0.001)
    detector = RuleBasedDetector()
    detector._rules = [{
        "id": "slow", "name": "slow", "category": "DIRECT_INJECTION",
        "severity": "high", "weight": 0.9,
        "_compiled": compile_bounded_regex(r"(a|aa)+$"),
    }]

    result = detector.detect("a" * 50000 + "!")

    assert result.status == "error"
    assert result.is_malicious is None
    assert "time limit" in result.explanation
