import json

import pytest

from cspscan.cli import write_reports
from cspscan.models import Finding, Severity
from cspscan.report import to_html, to_json
from cspscan.scoring import counts, grade, score


def make(sev, check_id="X-1", resource="res", title="t"):
    return Finding(check_id, sev, resource, title, "detail", "fix it")


def test_score_starts_at_100_and_subtracts_by_severity():
    assert score([]) == 100
    assert score([make(Severity.CRITICAL)]) == 80
    assert score([make(Severity.HIGH), make(Severity.MEDIUM), make(Severity.LOW)]) == 85


def test_score_never_goes_below_zero():
    assert score([make(Severity.CRITICAL)] * 10) == 0


@pytest.mark.parametrize(
    "value,expected", [(100, "A"), (90, "A"), (85, "B"), (70, "C"), (50, "D"), (49, "F")]
)
def test_grade_boundaries(value, expected):
    assert grade(value) == expected


def test_counts_includes_all_severities():
    result = counts([make(Severity.HIGH), make(Severity.HIGH), make(Severity.LOW)])
    assert result == {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 1}


def test_severity_parse():
    assert Severity.parse("High") == Severity.HIGH
    with pytest.raises(ValueError):
        Severity.parse("urgent")


def test_json_report_structure():
    data = json.loads(to_json([make(Severity.HIGH)], {"region": "us-east-1"}))
    assert data["summary"]["score"] == 90
    assert data["summary"]["total_findings"] == 1
    assert data["summary"]["meta"]["region"] == "us-east-1"
    assert data["findings"][0]["severity"] == "HIGH"


def test_html_report_escapes_untrusted_values():
    evil = make(Severity.HIGH, resource="s3://<script>alert(1)</script>", title="<img src=x onerror=1>")
    page = to_html([evil])
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "<img src=x" not in page


def test_html_report_with_no_findings():
    assert "No findings" in to_html([])


def test_write_reports_creates_files(tmp_path):
    written = write_reports([make(Severity.LOW)], "both", str(tmp_path / "out"), {})
    names = sorted(p.name for p in written)
    assert names == ["report.html", "report.json"]
    assert all(p.exists() for p in written)
    assert write_reports([], "none", str(tmp_path / "x"), {}) == []
