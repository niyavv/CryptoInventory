"""AST parsing, import resolution and context extraction."""

from __future__ import annotations

from cryptoinventory.analyzer import analyze_source, regex_fallback
from cryptoinventory.models import Confidence, DetectionMethod

from .conftest import analyze, usages


def test_import_alias_is_resolved() -> None:
    found = usages(
        """
        import hashlib as h
        h.sha256(b"data")
        """
    )
    assert [(u.algorithm, u.api) for u in found] == [("SHA-256", "hashlib.sha256")]


def test_from_import_with_alias_is_resolved() -> None:
    found = usages(
        """
        from hashlib import sha512 as digest
        digest(b"data")
        """
    )
    assert [u.algorithm for u in found] == ["SHA-512"]


def test_dotted_module_import_is_resolved() -> None:
    found = usages(
        """
        import cryptography.hazmat.primitives.hashes
        cryptography.hazmat.primitives.hashes.SHA384()
        """
    )
    assert [u.algorithm for u in found] == ["SHA-384"]


def test_star_import_resolves_with_reduced_confidence() -> None:
    found = usages(
        """
        from hashlib import *
        md5(b"x")
        """
    )
    assert len(found) == 1
    assert found[0].algorithm == "MD5"
    assert found[0].confidence is Confidence.MEDIUM


def test_cryptodome_namespace_is_normalised() -> None:
    found = usages(
        """
        from Cryptodome.Cipher import AES
        AES.new(key, AES.MODE_GCM)
        """
    )
    assert len(found) == 1
    assert found[0].algorithm == "AES"
    assert found[0].library == "pycryptodomex"
    assert found[0].params["mode"] == "GCM"


def test_line_and_column_are_reported() -> None:
    found = usages("import hashlib\n\n\nx = hashlib.sha1(b'')\n")
    assert (found[0].line, found[0].column) == (4, 4)


def test_reference_detection_for_function_objects() -> None:
    found = usages(
        """
        import hashlib
        HASHERS = {"legacy": hashlib.md5}
        """
    )
    assert [(u.algorithm, u.method) for u in found] == [("MD5", DetectionMethod.AST_REFERENCE)]
    assert found[0].confidence is Confidence.MEDIUM


def test_digest_passed_to_hmac_is_folded_into_hmac_usage() -> None:
    found = usages(
        """
        import hashlib, hmac
        hmac.new(key, msg, hashlib.sha1)
        """
    )
    assert [u.algorithm for u in found] == ["HMAC"]
    assert found[0].params["digest"] == "SHA-1"


def test_nested_cipher_construction_is_one_usage() -> None:
    found = usages(
        """
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        Cipher(algorithms.AES(key), modes.CBC(iv))
        """
    )
    assert len(found) == 1
    assert found[0].algorithm == "AES"
    assert found[0].params == {"mode": "CBC"}


def test_constant_folding_of_parameters() -> None:
    found = usages(
        """
        from argon2 import PasswordHasher
        PasswordHasher(time_cost=3, memory_cost=64 * 1024)
        """
    )
    assert found[0].params == {"time_cost": 3, "memory_cost_kib": 65536}


def test_context_from_assignment_target_and_function() -> None:
    found = usages(
        """
        import random
        def make_session():
            session_id = random.getrandbits(64)
        """
    )
    assert len(found) == 1
    evidence = found[0].context.evidence
    assert "assignment target 'session_id'" in evidence
    assert "enclosing function 'make_session'" in evidence
    assert found[0].context.confidence is Confidence.HIGH


def test_context_from_keyword_argument_and_dict_key() -> None:
    found = usages(
        """
        import random
        user = User(api_token=random.random())
        payload = {"csrf": random.randint(0, 10**6)}
        """
    )
    assert len(found) == 2
    assert any("keyword argument 'api_token'" in u.context.evidence for u in found)
    assert any("dict key 'csrf'" in u.context.evidence for u in found)


def test_syntax_error_does_not_raise_and_falls_back_to_regex() -> None:
    result = analyze_source("from Crypto.Cipher import DES\nprint 'py2'\n", "old.py")
    assert result.error is not None
    assert result.error.kind == "syntax-error"
    assert "line 2" in result.error.message
    assert result.usages == []
    assert [(r.algorithm, r.method) for r in result.imports] == [("DES", DetectionMethod.REGEX_FALLBACK)]
    assert all(r.confidence is Confidence.LOW for r in result.imports)


def test_syntax_error_message_does_not_echo_source_text() -> None:
    result = analyze_source('KEY = "TopSecretValue123" +\n', "bad.py")
    assert result.error is not None
    assert "TopSecretValue123" not in result.error.message


def test_null_bytes_are_handled() -> None:
    result = analyze_source("import hashlib\x00\n", "nul.py")
    assert result.error is not None
    assert result.usages == []


def test_deeply_nested_expression_is_handled() -> None:
    source = "x = " + "(" * 5000 + "1" + ")" * 5000 + "\n"
    result = analyze_source(source, "deep.py")
    assert result.error is not None  # reported, not raised


def test_regex_fallback_parses_multiple_import_forms() -> None:
    records = regex_fallback(
        "import os, hashlib as h\nfrom Crypto.Hash import MD5, SHA256\nfrom cryptography.fernet import *\n",
        "x.py",
    )
    modules = {r.module for r in records}
    assert {"hashlib", "Crypto.Hash.MD5", "Crypto.Hash.SHA256", "cryptography.fernet"} <= modules
    assert "os" not in modules


def test_imports_are_recorded_with_algorithms() -> None:
    result = analyze(
        """
        import hashlib
        from Crypto.PublicKey import RSA
        from cryptography.hazmat.primitives.asymmetric import ec
        import os
        """
    )
    by_module = {r.module: r for r in result.imports}
    assert set(by_module) == {
        "hashlib",
        "Crypto.PublicKey.RSA",
        "cryptography.hazmat.primitives.asymmetric.ec",
    }
    assert by_module["hashlib"].algorithm is None
    assert by_module["Crypto.PublicKey.RSA"].algorithm == "RSA"
    assert by_module["cryptography.hazmat.primitives.asymmetric.ec"].algorithm == "ECC"


def test_relative_imports_are_ignored() -> None:
    found = analyze(
        """
        from .crypto import md5
        md5(b"x")
        """
    )
    assert found.usages == []
    assert found.imports == []


def test_scanned_code_is_never_executed(tmp_path) -> None:
    marker = tmp_path / "executed"
    source = f"import pathlib\npathlib.Path({str(marker)!r}).write_text('x')\nimport hashlib\nhashlib.md5()\n"
    result = analyze_source(source, "payload.py")
    assert [u.algorithm for u in result.usages] == ["MD5"]
    assert not marker.exists()


def test_snippets_are_redacted() -> None:
    found = usages(
        """
        from Crypto.Cipher import AES
        AES.new(b"VerySecretKey123", AES.MODE_GCM)
        """
    )
    assert found[0].snippet is not None
    assert "VerySecretKey123" not in found[0].snippet
    assert "<redacted len=16>" in found[0].snippet


def test_snippets_can_be_disabled() -> None:
    result = analyze_source("import hashlib\nhashlib.md5()\n", "x.py", include_snippets=False)
    assert result.usages[0].snippet is None
