"""JSON report structure and schema validation."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from cryptoinventory.models import RiskLevel
from cryptoinventory.reporting import build_report, render_json
from cryptoinventory.scanner import Scanner


@pytest.fixture(scope="module")
def schema() -> dict[str, Any]:
    text = resources.files("cryptoinventory").joinpath("schema/report.schema.json").read_text("utf-8")
    loaded: dict[str, Any] = json.loads(text)
    jsonschema.Draft202012Validator.check_schema(loaded)
    return loaded


@pytest.fixture(scope="module")
def report() -> dict[str, Any]:
    result = Scanner().scan(Path(__file__).parent / "fixtures" / "sample_repo")
    loaded: dict[str, Any] = json.loads(render_json(result))
    return loaded


def _validate(instance: dict[str, Any], schema: dict[str, Any]) -> None:
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    validator.validate(instance)


def test_report_matches_schema(report: dict[str, Any], schema: dict[str, Any]) -> None:
    _validate(report, schema)


def test_empty_scan_matches_schema(tmp_path: Path, schema: dict[str, Any]) -> None:
    _validate(build_report(Scanner().scan(tmp_path)), schema)


def test_schema_rejects_missing_fields(report: dict[str, Any], schema: dict[str, Any]) -> None:
    broken = json.loads(json.dumps(report))
    del broken["findings"][0]["remediation"]
    with pytest.raises(jsonschema.ValidationError):
        _validate(broken, schema)


def test_schema_rejects_compliance_claim(report: dict[str, Any], schema: dict[str, Any]) -> None:
    broken = json.loads(json.dumps(report))
    broken["metadata"]["standard"]["compliant"] = True
    with pytest.raises(jsonschema.ValidationError):
        _validate(broken, schema)


def test_schema_rejects_absolute_paths(report: dict[str, Any], schema: dict[str, Any]) -> None:
    broken = json.loads(json.dumps(report))
    broken["findings"][0]["location"]["file"] = "/home/user/project/app.py"
    with pytest.raises(jsonschema.ValidationError):
        _validate(broken, schema)


def test_report_contains_required_sections(report: dict[str, Any]) -> None:
    assert report["metadata"]["tool"]["name"] == "CryptoInventory"
    assert report["metadata"]["tool"]["version"]
    assert report["metadata"]["timestamp"].endswith("Z")
    assert report["metadata"]["project"]["name"] == "sample_repo"
    assert report["metadata"]["standard"]["compliant"] is False
    assert report["metadata"]["standard"]["deviations"]
    assert "bomFormat" not in report  # we do not pretend to be CycloneDX
    assert any(c["type"] == "cryptographic-asset" for c in report["components"])
    assert any(c["type"] == "library" for c in report["components"])
    assert report["summary"]["totalFindings"] == len(report["findings"])


def test_finding_asset_refs_point_to_components(report: dict[str, Any]) -> None:
    refs = {c["bom-ref"] for c in report["components"]}
    assert all(f["assetRef"] in refs for f in report["findings"])


def test_min_risk_filters_findings_and_summary() -> None:
    result = Scanner().scan(Path(__file__).parent / "fixtures" / "sample_repo")
    filtered = build_report(result, RiskLevel.HIGH)
    assert filtered["findings"]
    assert all(f["risk"] in {"high", "critical"} for f in filtered["findings"])
    assert filtered["summary"]["byRisk"]["medium"] == 0
    assert filtered["metadata"]["scan"]["minimumReportedRisk"] == "high"
