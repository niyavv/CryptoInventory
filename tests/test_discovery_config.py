"""File discovery, configuration loading and snippet redaction."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from cryptoinventory.config import ConfigError, ScanConfig, load_config, parse_config
from cryptoinventory.discovery import discover_files
from cryptoinventory.models import RiskLevel
from cryptoinventory.redaction import redact_line
from cryptoinventory.scanner import Scanner


def _tree(root: Path, files: dict[str, str]) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)


def _relative(root: Path, config: ScanConfig | None = None) -> list[str]:
    return [f.relative for f in discover_files(root, config or ScanConfig()).files]


def test_default_excludes(tmp_path: Path) -> None:
    _tree(
        tmp_path,
        {
            "a.py": "",
            "pkg/b.py": "",
            "README.md": "",
            ".git/hooks/c.py": "",
            "venv/lib/d.py": "",
            "node_modules/x/e.py": "",
            "src/__pycache__/f.py": "",
            "thing.egg-info/g.py": "",
        },
    )
    assert _relative(tmp_path) == ["a.py", "pkg/b.py"]


def test_virtualenv_detected_by_marker(tmp_path: Path) -> None:
    _tree(tmp_path, {"myenv/pyvenv.cfg": "home = /usr", "myenv/lib/x.py": "", "app.py": ""})
    assert _relative(tmp_path) == ["app.py"]


def test_include_and_exclude_patterns(tmp_path: Path) -> None:
    _tree(tmp_path, {"a.py": "", "b.pyw": "", "tests/test_a.py": "", "gen/out_pb2.py": ""})
    config = ScanConfig(include=("*.py", "*.pyw"), exclude=("tests/*", "*_pb2.py"))
    assert _relative(tmp_path, config) == ["a.py", "b.pyw"]


def test_exclude_dirs_glob(tmp_path: Path) -> None:
    _tree(tmp_path, {"legacy_v1/a.py": "", "legacy_v2/b.py": "", "core/c.py": ""})
    config = ScanConfig(exclude_dirs=("legacy_*",))
    assert _relative(tmp_path, config) == ["core/c.py"]


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlinks_are_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    project = tmp_path / "project"
    _tree(outside, {"secret.py": "import hashlib\nhashlib.md5()\n"})
    _tree(project, {"app.py": ""})
    try:
        (project / "linked_dir").symlink_to(outside, target_is_directory=True)
        (project / "linked.py").symlink_to(outside / "secret.py")
    except OSError:
        pytest.skip("cannot create symlinks here")
    result = discover_files(project, ScanConfig())
    assert [f.relative for f in result.files] == ["app.py"]
    assert {s.file for s in result.skipped} == {"linked_dir", "linked.py"}


def test_oversized_files_are_skipped(tmp_path: Path) -> None:
    _tree(tmp_path, {"big.py": "#" * 5000, "small.py": "x = 1\n"})
    result = discover_files(tmp_path, ScanConfig(max_file_size_bytes=1000))
    assert [f.relative for f in result.files] == ["small.py"]
    assert [(s.file, s.reason) for s in result.skipped] == [("big.py", "too-large")]


def test_pep263_encoding_and_bom(tmp_path: Path) -> None:
    (tmp_path / "latin.py").write_bytes(
        b"# -*- coding: latin-1 -*-\nimport hashlib\nname = '\xe9'\nhashlib.sha1(b'')\n"
    )
    (tmp_path / "bom.py").write_bytes(b"\xef\xbb\xbfimport hashlib\nhashlib.md5(b'')\n")
    result = Scanner().scan(tmp_path)
    assert result.errors == []
    assert {u.algorithm for u in result.usages} == {"SHA-1", "MD5"}


def test_undecodable_file_is_reported(tmp_path: Path) -> None:
    (tmp_path / "bad.py").write_bytes(b"import hashlib\nx = '\xff\xfe'\n")
    result = Scanner().scan(tmp_path)
    assert [(e.file, e.kind) for e in result.errors] == [("bad.py", "decode-error")]
    assert [i.module for i in result.imports] == ["hashlib"]


def test_load_full_config(tmp_path: Path) -> None:
    path = tmp_path / "cfg.toml"
    path.write_text(
        """
[scan]
include = ["*.py"]
exclude = ["tests/*"]
exclude_dirs = ["third_party"]
max_file_size_kb = 64
include_snippets = false

[thresholds]
min_rsa_key_bits = 3072
min_pbkdf2_iterations = 1000000

[context]
extra_sensitive_keywords = ["PIN"]
extra_non_security_keywords = ["thumbnail"]

[rules.CI-HASH-004]
risk = "high"

[rules.CI-CIPH-004]
enabled = false
"""
    )
    config = load_config(path)
    assert config.exclude == ("tests/*",)
    assert "third_party" in config.exclude_dirs and ".git" in config.exclude_dirs
    assert config.max_file_size_bytes == 64 * 1024
    assert config.include_snippets is False
    assert config.thresholds.min_rsa_key_bits == 3072
    assert config.thresholds.min_bcrypt_rounds == 10
    assert config.extra_sensitive_keywords == ("pin",)
    assert config.rule_overrides["CI-HASH-004"].risk is RiskLevel.HIGH
    assert config.rule_overrides["CI-CIPH-004"].enabled is False


def test_extra_keywords_affect_classification(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import random\npin = random.randint(0, 9999)\n")
    assert Scanner().scan(tmp_path).findings == []
    config = parse_config({"context": {"extra_sensitive_keywords": ["pin"]}})
    assert [f.rule_id for f in Scanner(config).scan(tmp_path).findings] == ["CI-RNG-001"]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"nope": {}}, "unknown key"),
        ({"scan": {"include": "*.py"}}, "list of non-empty strings"),
        ({"scan": {"max_file_size_kb": -1}}, "positive integer"),
        ({"thresholds": {"min_rsa_bits": 1}}, "unknown key"),
        ({"thresholds": {"min_rsa_key_bits": "2048"}}, "non-negative integer"),
        ({"rules": {"CI-HASH-004": {"risk": "severe"}}}, "invalid risk level"),
        ({"rules": {"CI-HASH-004": {"enabled": "no"}}}, "boolean"),
    ],
)
def test_invalid_config_is_rejected(data: dict[str, object], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_config(data)


def test_invalid_toml(tmp_path: Path) -> None:
    path = tmp_path / "x.toml"
    path.write_text("[scan\n")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(path)


def test_scanner_rejects_unknown_rule_override() -> None:
    with pytest.raises(ConfigError):
        Scanner(parse_config({"rules": {"CI-FAKE-001": {"enabled": False}}}))


@pytest.mark.parametrize(
    ("line", "must_not_contain", "must_contain"),
    [
        ('key = b"hunter2hunter2!!"', "hunter2", "<redacted len=16>"),
        ("x = AES.new(k, mode)  # password: hunter2", "hunter2", "AES.new"),
        ('h = hashlib.new("sha256")', None, '"sha256"'),
        ('c = ECC.generate(curve="P-256")', None, '"P-256"'),
        ('pem = "-----BEGIN PRIVATE KEY-----"', "BEGIN", "possible key material"),
        ("token = ZXhhbXBsZVNlY3JldFRva2VuVmFsdWUxMjM0", "ZXhhbXBs", "<redacted>"),
        ("blob = deadbeefdeadbeefdeadbeefdeadbeef", "deadbeef", "<redacted>"),
        ('s = """starts a multi-line secret', "secret", "<redacted>"),
        (r"x = 'it\'s a secret'", "secret", "<redacted"),
        ("n = generate_private_key_with_long_name(x)", None, "generate_private_key_with_long_name"),
    ],
)
def test_redaction(line: str, must_not_contain: str | None, must_contain: str) -> None:
    redacted = redact_line(line)
    if must_not_contain:
        assert must_not_contain not in redacted
    assert must_contain in redacted
