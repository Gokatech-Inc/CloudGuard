import pytest
from app.services.scanner_service import _compute_posture_score, FINDING_TEMPLATES


def test_posture_score_perfect():
    score = _compute_posture_score(0, 0, 0, 0)
    assert score == 100.0


def test_posture_score_degrades_with_critical():
    score = _compute_posture_score(3, 0, 0, 0)
    assert score < 100.0
    assert score >= 0.0


def test_posture_score_never_negative():
    score = _compute_posture_score(10, 10, 10, 10)
    assert score == 0.0


def test_finding_templates_have_required_fields():
    for t in FINDING_TEMPLATES:
        assert "service" in t
        assert "severity" in t
        assert "rule_id" in t
        assert t["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
