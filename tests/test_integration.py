"""End-to-end tests: scanner on the sample repository, CLI and report outputs."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cryptoinventory.cli import main
from cryptoinventory.reporting import render_html, render_terminal
from cryptoinventory.scanner import Scanner, ScanTargetError

from .conftest import SAMPLE_REPO

FIXTURE_SECRET = "Sup3rS3cretKey!!"
FIXTURE_SALT = "static-salt-value"

EXPECTED = {
    ("app/auth.py", 14, "CI-HASH-002"),
    ("app/auth.py", 18, "CI-RNG-001"),
    ("app/auth.py", 23, "CI-KDF-010"),
    ("app/auth.py", 27, "CI-KDF-001"),
    ("app/auth.py", 27, "CI-KDF-003"),
    ("app/auth.py", 27, "CI-KDF-005"),
    ("app/crypto_utils.py", 13, "CI-CIPH-010"),
    ("app/crypto_utils.py", 13, "CI-KEY-001"),
    ("app/crypto_utils.py", 18, "CI-CIPH-001"),
    ("app/crypto_utils.py", 22, "CI-CIPH-002"),
    ("app/crypto_utils.py", 26, "CI-ASYM-001"),
    ("app/crypto_utils.py", 30, "CI-ECC-001"),
    ("app/crypto_utils.py", 34, "CI-ASYM-003"),
    ("app/crypto_utils.py", 38, "CI-MAC-001"),
    ("app/checksums.py", 7, "CI-HASH-001"),
    ("app/checksums.py", 11, "CI-HASH-013"),
}


@pytest.fixture(scope="module")
def result():  # type: ignore[no-untyped-def]
    return Scanner().scan(SAMPLE_REPO)


def test_sample_repo_findings_are_exactly_as_expected(result) -> None:  # type: ignore[no-untyped-def]
    actual = {(f.file, f.line, f.rule_id) for f in result.findings}
    assert actual == EXPECTED


def test_secure_module_has_no_findings(result) -> None:  # type: ignore[no-untyped-def]
    assert not [f for f in result.findings if f.file == "app/secure.py"]
    assert any(u.file == "app/secure.py" for u in result.usages)  # but it is inventoried


def test_simulation_random_is_ignored(result) -> None:  # type: ignore[no-untyped-def]
    assert not [u for u in result.usages if u.file == "app/simulation.py"]
    assert result.ignored_random_calls == 3


def test_excluded_directories_are_not_scanned(result) -> None:  # type: ignore[no-untyped-def]
    files = {u.file for u in result.usages} | {i.file for i in result.imports}
    assert not any(f.startswith((".venv/", "node_modules/", "vendor_env/", "__pycache__/")) for f in files)
    assert result.files_scanned == 7


def test_syntax_error_is_reported_and_fallback_used(result) -> None:  # type: ignore[no-untyped-def]
    assert [(e.file, e.kind) for e in result.errors] == [("legacy/broken_syntax.py", "syntax-error")]
    fallback = [i for i in result.imports if i.file == "legacy/broken_syntax.py"]
    assert {i.module for i in fallback} == {"Crypto.Cipher.DES", "hashlib"}


def test_assets_are_aggregated(result) -> None:  # type: ignore[no-untyped-def]
    by_name = {(a.name, a.primitive): a for a in result.assets}
    rsa = by_name[("RSA", "pke")]
    assert rsa.quantum_vulnerable
    assert rsa.parameters["key_size"] == [1024, 3072]
    assert by_name[("AES", "ae")].parameters["mode"] == ["GCM"]
    assert not by_name[("SHA-256", "hash")].quantum_vulnerable
    assert {lib.name for lib in result.libraries} >= {"hashlib", "cryptography", "pycryptodome", "bcrypt"}


def test_no_secrets_or_absolute_paths_in_any_report(result) -> None:  # type: ignore[no-untyped-def]
    from cryptoinventory.reporting import render_json

    outputs = [render_json(result), render_html(result), render_terminal(result)]
    root = str(SAMPLE_REPO.resolve())
    for text in outputs:
        assert FIXTURE_SECRET not in text
        assert FIXTURE_SALT not in text
        assert root not in text


def test_html_escapes_untrusted_content(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "x<svg onload=alert(1)>.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    html = render_html(Scanner().scan(project))
    assert "<svg" not in html
    assert "&lt;svg onload=alert(1)&gt;" in html
    assert "default-src 'none'" in html


def test_terminal_strips_control_characters(tmp_path: Path) -> None:
    (tmp_path / "evil\x1b[31m.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    assert "\x1b" not in render_terminal(Scanner().scan(tmp_path))


def test_single_file_target() -> None:
    result = Scanner().scan(SAMPLE_REPO / "app" / "crypto_utils.py")
    assert result.files_scanned == 1
    assert {f.file for f in result.findings} == {"crypto_utils.py"}


def test_missing_target_raises() -> None:
    with pytest.raises(ScanTargetError):
        Scanner().scan(SAMPLE_REPO / "does-not-exist")


# ----------------------------------------------------------------------------- CLI


def test_cli_terminal_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(SAMPLE_REPO), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Risk summary" in out
    assert "CI-CIPH-010" in out


def test_cli_json_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(SAMPLE_REPO), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["totalFindings"] == len(EXPECTED)


def test_cli_html_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(SAMPLE_REPO), "--format", "html"]) == 0
    assert capsys.readouterr().out.startswith("<!DOCTYPE html>")


def test_cli_output_directory_writes_both_reports(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "results"
    assert main(["scan", str(SAMPLE_REPO), "--output", f"{out}/"]) == 0
    assert (out / "cryptoinventory-report.json").is_file()
    assert (out / "cryptoinventory-report.html").is_file()
    assert "Report written" in capsys.readouterr().out


def test_cli_output_directory_with_single_format(tmp_path: Path) -> None:
    assert main(["scan", str(SAMPLE_REPO), "--format", "json", "--output", str(tmp_path), "-q"]) == 0
    assert [p.name for p in tmp_path.iterdir()] == ["cryptoinventory-report.json"]


def test_cli_output_file_infers_format(tmp_path: Path) -> None:
    target = tmp_path / "out" / "report.html"
    assert main(["scan", str(SAMPLE_REPO), "--output", str(target), "-q"]) == 0
    assert target.read_text().startswith("<!DOCTYPE html>")


def test_cli_conflicting_format_and_output_is_an_error(tmp_path: Path) -> None:
    assert (
        main(["scan", str(SAMPLE_REPO), "--format", "json", "--output", str(tmp_path / "r.html"), "-q"]) == 2
    )


def test_cli_fail_on_threshold() -> None:
    assert main(["scan", str(SAMPLE_REPO), "--fail-on", "high", "-q"]) == 1
    assert main(["scan", str(SAMPLE_REPO / "app" / "secure.py"), "--fail-on", "low", "-q"]) == 0


def test_cli_min_risk_filters_output(capsys: pytest.CaptureFixture[str]) -> None:
    main(["scan", str(SAMPLE_REPO), "--format", "json", "--min-risk", "medium"])
    report = json.loads(capsys.readouterr().out)
    assert {f["risk"] for f in report["findings"]} <= {"critical", "high", "medium"}


def test_cli_exclude_pattern(capsys: pytest.CaptureFixture[str]) -> None:
    main(["scan", str(SAMPLE_REPO), "--format", "json", "--exclude", "app/crypto_utils.py"])
    report = json.loads(capsys.readouterr().out)
    assert not any(f["location"]["file"] == "app/crypto_utils.py" for f in report["findings"])


def test_cli_no_snippets(capsys: pytest.CaptureFixture[str]) -> None:
    main(["scan", str(SAMPLE_REPO), "--format", "json", "--no-snippets"])
    report = json.loads(capsys.readouterr().out)
    assert all(f["snippet"] is None for f in report["findings"])


def test_cli_config_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "ci.toml"
    config.write_text('[rules.CI-CIPH-002]\nenabled = false\n\n[rules.CI-CIPH-001]\nrisk = "critical"\n')
    main(["scan", str(SAMPLE_REPO), "--format", "json", "--config", str(config)])
    report = json.loads(capsys.readouterr().out)
    ids = {f["ruleId"]: f["risk"] for f in report["findings"]}
    assert "CI-CIPH-002" not in ids
    assert ids["CI-CIPH-001"] == "critical"


def test_cli_invalid_config_and_target(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("[scan]\nunknown_key = 1\n")
    assert main(["scan", str(SAMPLE_REPO), "--config", str(bad), "-q"]) == 2
    assert main(["scan", str(tmp_path / "missing"), "-q"]) == 2


def test_cli_rules_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    assert "CI-RNG-001" in capsys.readouterr().out


def test_python_dash_m_entry_point() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "cryptoinventory", "scan", str(SAMPLE_REPO), "--format", "json", "-q"],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout)["reportFormat"] == "cryptoinventory-cbom"
