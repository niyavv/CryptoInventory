# CryptoInventory

**Cryptographic asset discovery and inventory for Python codebases.**

CryptoInventory statically analyses Python source code, finds where cryptographic algorithms and libraries are used, grades the risk of each usage *in context*, and produces a Cryptographic Bill of Materials (CBOM)–inspired JSON report alongside terminal and HTML views.

It is meant for security reviews, crypto-agility and post-quantum migration planning, and CI gating. It is a **prototype**: it finds where to look, and does not prove that code can be exploited (see [Limitations](#limitations)).

```console
$ python -m cryptoinventory scan ./my-service --fail-on high
```

---

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Example scan output](#example-scan-output)
- [Sample report](#sample-report)
- [Risk rules](#risk-rules)
- [Configuration](#configuration)
- [Report format and standards alignment](#report-format-and-standards-alignment)
- [Limitations](#limitations)
- [Security considerations](#security-considerations)
- [Development](#development)
- [Future improvements](#future-improvements)
- [License](#license)

---

## Features

- **AST-first detection.** Python's `ast` module is the primary engine. Import aliases are resolved (`import hashlib as h`, `from Crypto.Cipher import AES`, star imports), so `h.md5()` and `AES.new()` map to fully qualified APIs. Bare references such as `hmac.new(k, m, hashlib.md5)` and mode constants such as `AES.MODE_ECB` are also detected.
- **Broad API coverage:** `hashlib`, `hmac`, `secrets`, `random`, `os.urandom`, [`cryptography`](https://cryptography.io) (hazmat, Fernet, AEAD, KDFs, including the `decrepit` namespace), PyCryptodome / PyCryptodomex, `bcrypt`, `argon2-cffi`, `rsa`, `ecdsa`. Imports of PyNaCl, passlib, PyJWT, python-jose, pyOpenSSL and `ssl` are inventoried as libraries.
- **Required algorithm families:** MD5, SHA-1, SHA-256/384/512 (plus SHA-3, BLAKE2), RSA, ECC (ECDSA, ECDH, Ed25519, X25519), AES (all modes, AEAD, Fernet), DES/3DES, HMAC, PBKDF2, Argon2, bcrypt, the `secrets` module, and `random` when it is used in a security-sensitive context.
- **Parameter extraction from literals:** key sizes, public exponents, curves, cipher modes, PBKDF2 iterations and PRF, bcrypt rounds, Argon2 cost, token lengths, and library defaults that matter (PyCryptodome `PBKDF2` defaults to 1000 × HMAC-SHA1, `HMAC.new` defaults to MD5, python-ecdsa defaults to P-192). Small constant expressions such as `64 * 1024` are folded safely.
- **Context-aware risk engine.** Findings are graded by intent, not just presence:
  - `hashlib.md5(body, usedforsecurity=False)` → **info**
  - `etag = hashlib.md5(body)` → **low** (apparently non-security)
  - `digest = hashlib.md5(data)` → **medium** (purpose unknown)
  - `hashlib.md5(password)` → **high**
  - `random.randint(1, 6)` in `roll_dice()` → not reported; `reset_token = random.choice(...)` → **high**
- **Configurable rules:** 30 declarative rules with CWE mappings and references. Each rule can be disabled or re-graded, and thresholds can be tuned, from a TOML file.
- **Three report formats:** coloured terminal output, CBOM-inspired JSON (with a shipped JSON Schema), and a self-contained static HTML page.
- **Built to scan untrusted code:** code is parsed and never executed, symlinks are not followed, file sizes are capped, secrets are redacted from snippets, and the HTML page has no scripts and a strict CSP.
- **CI-friendly:** `--fail-on` exit codes, deterministic finding IDs for baselines, and zero runtime dependencies (standard library only).

## Architecture

```mermaid
flowchart LR
    CLI["cli.py<br/>argparse, exit codes"] --> CFG["config.py<br/>TOML + validation"]
    CLI --> SCN["scanner.py<br/>orchestration"]
    CFG --> SCN
    SCN --> DSC["discovery.py<br/>safe file walk<br/>(no symlinks, venv pruning,<br/>globs, size cap)"]
    DSC -->|"bytes → PEP 263 decode"| ANA

    subgraph ANA["analyzer.py (never executes code)"]
        direction TB
        P["ast.parse"] --> IMP["import alias table"]
        IMP --> VIS["NodeVisitor:<br/>calls & references"]
        VIS --> CTX["context.py<br/>identifier classifier"]
        P -. "SyntaxError" .-> RX["regex fallback<br/>(imports only, low confidence)"]
    end

    CAT["catalog.py<br/>API specs + parameter extractors"] --> VIS
    VIS --> RED["redaction.py<br/>snippet sanitising"]
    ANA -->|"Usage / ImportRecord"| RISK["risk.py<br/>rule engine"]
    ANA --> INV["inventory.py<br/>assets + libraries"]
    CFG --> RISK
    RISK -->|Finding| REP
    INV -->|"CryptoAsset / LibraryComponent"| REP

    subgraph REP["reporting/"]
        T["terminal.py"]
        J["json_report.py<br/>+ schema/report.schema.json"]
        H["html_report.py"]
    end
```

| Module | Responsibility |
|---|---|
| `models.py` | Typed dataclasses and enums (`Usage`, `Finding`, `CryptoAsset`, `RiskLevel`, ...) shared by all layers. |
| `discovery.py` | Walks the target without following symlinks, prunes excluded and virtual-env directories (by name **and** by `pyvenv.cfg`), applies include/exclude globs and the size limit. |
| `catalog.py` | Single source of truth for recognised APIs: qualified name → algorithm, primitive, library and an *extractor* that reads literal arguments. Adding an API is a one-line `_register(...)`. |
| `analyzer.py` | Parses one file, builds the alias table, visits calls and references, folds nested arguments (e.g. `hashes.SHA256()` inside `PBKDF2HMAC`) into the parent usage, and gathers context. Falls back to an import-only regex scan for unparsable files. |
| `context.py` | Splits identifiers (`reset_tokenValue` → `reset`, `token`, `value`) and classifies them as strong-sensitive, weak-sensitive or non-security. |
| `risk.py` | Declarative `RiskRule`s evaluated per usage. Mutually exclusive rules share a `group` (first match wins). Supports overrides and thresholds. |
| `inventory.py` | Aggregates usages and imports into deduplicated assets (with parameter sets and quantum-vulnerability flags) and library components. |
| `reporting/` | Terminal, JSON and HTML renderers. All renderers treat scanned content as untrusted. |

## Installation

Requires **Python 3.11+**. There are no runtime dependencies.

```bash
git clone https://github.com/<you>/cryptoinventory.git
cd cryptoinventory
python -m venv .venv && source .venv/bin/activate
pip install -e .            # runtime only
pip install -e ".[dev]"     # + pytest, jsonschema, ruff, mypy
```

This installs a `cryptoinventory` console script. `python -m cryptoinventory` works as well.

## Usage

```bash
# Terminal report (default)
python -m cryptoinventory scan ./target

# JSON or HTML to stdout
python -m cryptoinventory scan ./target --format json > report.json
python -m cryptoinventory scan ./target --format html > report.html

# Write JSON + HTML into a directory (and print a summary)
python -m cryptoinventory scan ./target --output results/

# Write one file; the format is inferred from the extension
python -m cryptoinventory scan ./target --output results/cbom.json

# Only medium and above; fail the build on high or critical findings
python -m cryptoinventory scan ./target --min-risk medium --fail-on high

# Narrow the scan
python -m cryptoinventory scan ./target --exclude "tests/*" --exclude-dir third_party

# Use a configuration file; omit snippets entirely
python -m cryptoinventory scan ./target --config cryptoinventory.toml --no-snippets

# List the built-in rules
python -m cryptoinventory rules
```

| Option | Description |
|---|---|
| `--format {terminal,json,html,all}` | Output format. `all` requires `--output DIR`. |
| `--output PATH` | Directory (writes `cryptoinventory-report.json` / `.html`) or a `.json`/`.html` file. |
| `--config FILE` | TOML configuration (see below). Never auto-discovered. |
| `--include / --exclude GLOB` | Extra include/exclude patterns, matched on the relative path and the file name. |
| `--exclude-dir NAME` | Additional directory names or globs to skip. |
| `--min-risk LEVEL` | Lowest risk shown in reports (`info` by default). |
| `--fail-on LEVEL` | Exit code `1` if any finding is at or above `LEVEL`. |
| `--no-snippets` | Leave code snippets out of the reports entirely. |
| `-v / -q`, `--no-color` | Verbosity and colour control (`NO_COLOR` is honoured). |

**Exit codes:** `0` success · `1` findings at or above `--fail-on` · `2` usage, configuration or I/O error.

## Example scan output

Real output from scanning the bundled fixture repository (`tests/fixtures/sample_repo`), filtered to medium and above:

```text
$ python -m cryptoinventory scan tests/fixtures/sample_repo --min-risk medium
WARNING cryptoinventory.scanner: legacy/broken_syntax.py: syntax-error (line 4: Missing parentheses in call to 'print'. Did you mean print(...)?)
CryptoInventory 0.1.0 - scan of 'sample_repo'
Files scanned: 7   skipped: 0   errors: 1   duration: 0.01s
Risk summary: CRITICAL 0  HIGH 8  MEDIUM 4  LOW 0  INFO 0

Findings (12)
[HIGH    ] CI-HASH-002  MD5 used in a security-sensitive context
           app/auth.py:14  (ast-call, confidence: high, deprecated-algorithm)
           | return hashlib.md5(password.encode()).hexdigest()
           -> For passwords use Argon2id, scrypt or bcrypt. For integrity or signatures use SHA-256 or stronger; for keyed integrity use HMAC-SHA-256.
[HIGH    ] CI-RNG-001  Non-cryptographic PRNG used in a security context
           app/auth.py:18  (ast-call, confidence: high, insecure-randomness)
           | reset_token = "".join(random.choice(ALPHABET) for _ in range(32))
           -> Use the secrets module (secrets.token_urlsafe, secrets.token_bytes, secrets.choice) or random.SystemRandom for security-sensitive values.
[HIGH    ] CI-KDF-001  PBKDF2 iteration count far too low
           app/auth.py:27  (ast-call, confidence: high, weak-configuration)
           | return PBKDF2(passphrase, b"<redacted len=17>", 32)
           -> Use at least 600,000 iterations for PBKDF2-HMAC-SHA256 (OWASP 2023), or migrate to Argon2id.
[HIGH    ] CI-CIPH-010  ECB block cipher mode
           app/crypto_utils.py:13  (ast-call, confidence: high, weak-configuration)
           | cipher = AES.new(b"<redacted len=16>", AES.MODE_ECB)
           -> Use an authenticated mode such as AES-GCM (cryptography's AESGCM) or ChaCha20-Poly1305 with a unique nonce per message.
[HIGH    ] CI-KEY-001  Hard-coded cryptographic key
           app/crypto_utils.py:13  (ast-call, confidence: high, hardcoded-secret)
           | cipher = AES.new(b"<redacted len=16>", AES.MODE_ECB)
           -> Load keys from a secrets manager, KMS/HSM or environment-specific configuration; rotate the exposed key and purge it from version control history.
...
Cryptographic assets (17)
  AES                          ae              3 occurrence(s)
                               key_bits=256, mode=GCM
  AES                          block-cipher    2 occurrence(s)
                               key_bits=128, mode=ECB
  ...
  ECC                          unknown         4 occurrence(s)  [quantum-vulnerable]
                               curve=P-192/P-256, curve_bits=192/256
  ...
  RSA                          pke             5 occurrence(s)  [quantum-vulnerable]
                               key_size=1024/3072, padding=PKCS1v15, public_exponent=65537, purpose=encryption
  ...
Libraries: argon2-cffi, bcrypt, cryptography, hashlib, hmac, os, pycryptodome, random, secrets
Ignored 3 'random' call(s) with no security context.
```

In the same fixture, `app/secure.py` (AES-GCM, Argon2 defaults, `secrets`, RSA-3072, P-256, PBKDF2 at 600k, HMAC-SHA256, `random.SystemRandom`) is fully inventoried and produces **zero findings**. The `random` calls in `app/simulation.py` (dice, a shuffle key, retry jitter) are counted but not reported.

## Sample report

Complete reports produced from the fixture repository are committed in [`examples/`](examples/):

- [`examples/cryptoinventory-report.json`](examples/cryptoinventory-report.json)
- [`examples/cryptoinventory-report.html`](examples/cryptoinventory-report.html) (open it in a browser)

An abbreviated JSON excerpt:

```json
{
  "reportFormat": "cryptoinventory-cbom",
  "reportFormatVersion": "1.0",
  "serialNumber": "urn:uuid:…",
  "metadata": {
    "timestamp": "2026-12-03T06:52:30.123456Z",
    "tool": { "name": "CryptoInventory", "version": "0.1.0" },
    "project": { "name": "sample_repo", "bom-ref": "project" },
    "scan": { "filesScanned": 7, "filesSkipped": 0, "filesWithErrors": 1, "…": "…" },
    "standard": {
      "inspiredBy": "CycloneDX 1.6 Cryptography Bill of Materials (CBOM)",
      "compliant": false,
      "deviations": ["Not a CycloneDX document: …", "…"]
    }
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto:pke:rsa",
      "name": "RSA",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "pke",
          "parameters": { "key_size": [1024, 3072], "padding": ["PKCS1v15"], "public_exponent": [65537] },
          "quantumVulnerable": true
        }
      },
      "libraries": ["cryptography"],
      "evidence": { "occurrences": [ { "location": "app/crypto_utils.py", "line": 26, "column": 11,
        "detectionMethod": "ast-call", "api": "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        "confidence": "high" } ] }
    },
    { "type": "library", "bom-ref": "library:hashlib", "name": "hashlib", "modules": ["hashlib"], "evidence": { "…": "…" } }
  ],
  "findings": [
    {
      "id": "6ea8d5867ef05e9f",
      "ruleId": "CI-KEY-001",
      "title": "Hard-coded cryptographic key",
      "algorithm": "AES",
      "library": "pycryptodome",
      "api": "Crypto.Cipher.AES.new",
      "location": { "file": "app/crypto_utils.py", "line": 13, "column": 13 },
      "detectionMethod": "ast-call",
      "risk": "high",
      "category": "hardcoded-secret",
      "confidence": "high",
      "explanation": "A key for AES is supplied as a literal in source code. … The key value is not included in this report.",
      "remediation": "Load keys from a secrets manager, KMS/HSM or environment-specific configuration; rotate the exposed key …",
      "cwe": ["CWE-321", "CWE-798"],
      "references": [],
      "assetRef": "crypto:block-cipher:aes",
      "contextEvidence": [],
      "snippet": "cipher = AES.new(b\"<redacted len=16>\", AES.MODE_ECB)"
    }
  ],
  "summary": {
    "totalFindings": 16,
    "byRisk": { "critical": 0, "high": 8, "medium": 4, "low": 3, "info": 1 },
    "byCategory": { "deprecated-algorithm": 4, "weak-configuration": 8, "context-dependent": 2,
                    "insecure-randomness": 1, "hardcoded-secret": 1 },
    "highestRisk": "high",
    "totalAssets": 17,
    "totalLibraries": 9,
    "quantumVulnerableAssets": 2
  },
  "errors": [ { "file": "legacy/broken_syntax.py", "kind": "syntax-error", "message": "line 4: Missing parentheses …" } ],
  "skipped": []
}
```

The full structure is defined in [`src/cryptoinventory/schema/report.schema.json`](src/cryptoinventory/schema/report.schema.json) (JSON Schema 2020-12), and the test suite validates reports against it.

### Finding fields

Every finding carries: algorithm, library, API, file, line and column, **detection method** (`ast-call`, `ast-reference`, `ast-import`, `regex-fallback`), **risk** (`critical`…`info`), **category**, **confidence**, explanation, remediation, CWE IDs, references, the related asset, the context evidence used, and an optional redacted snippet.

**Categories** separate the kinds of problems:

| Category | Meaning | Example |
|---|---|---|
| `deprecated-algorithm` | The algorithm itself is deprecated or broken for security use | DES, MD5 for passwords |
| `weak-configuration` | A sound algorithm with weak parameters | RSA-1024, ECB mode, PBKDF2 with 1,000 iterations |
| `context-dependent` | Risk depends on purpose, which can't be fully determined statically | MD5 for an ETag, HMAC-SHA1, PKCS#1 v1.5 of unknown purpose |
| `insecure-randomness` | Non-cryptographic PRNG in a security context | `random.choice` for a reset token |
| `hardcoded-secret` | Key material written as a literal | `AES.new(b"...")` |

**Confidence** shows how sure the scanner is about the finding as stated. It is `high` for a directly resolved API call. It drops to `medium` for star-import resolution, bare references, or context inferred only from enclosing function or class names, and to `low` for regex fallback.

## Risk rules

`python -m cryptoinventory rules` prints the full list. Summary:

| ID | Default | Rule |
|---|---|---|
| CI-HASH-001 / 011 | info | MD5 / SHA-1 with `usedforsecurity=False` |
| CI-HASH-002 / 012 | high | MD5 / SHA-1 with strong security identifiers (password, secret, credential, OTP, CSRF, …) |
| CI-HASH-003 / 013 | low | MD5 / SHA-1 with non-security identifiers (checksum, etag, cache, …) |
| CI-HASH-004 / 014 | medium | MD5 / SHA-1, purpose undetermined |
| CI-HASH-020 | medium | Fast SHA-2/SHA-3/BLAKE2 used for password storage |
| CI-HASH-030 | low | Hash algorithm chosen at runtime (`hashlib.new(var)`) |
| CI-CIPH-001 | high | DES |
| CI-CIPH-002 | medium | 3DES |
| CI-CIPH-003 | high | RC4 / RC2 |
| CI-CIPH-004 | low | Blowfish / CAST5 / IDEA (64-bit blocks) |
| CI-CIPH-010 | high | ECB mode (any cipher) |
| CI-KEY-001 | high | Hard-coded key literal |
| CI-KDF-001 / 002 | high / medium | PBKDF2 iterations < 10,000 / < 600,000 |
| CI-KDF-003 | low | PBKDF2 with HMAC-MD5/SHA-1 PRF |
| CI-KDF-005 | medium | Hard-coded salt |
| CI-KDF-010 | medium | bcrypt cost < 10 |
| CI-KDF-020 | medium | Argon2 memory < 19 MiB or time cost < 2 |
| CI-ASYM-001 | high | RSA/DSA/DH key < 2048 bits |
| CI-ASYM-002 | medium | RSA public exponent < 65537 |
| CI-ASYM-003 / 004 | medium / low | PKCS#1 v1.5 for encryption / purpose unknown |
| CI-ECC-001 | high | Curve below 224 bits (e.g. P-192, python-ecdsa's default) |
| CI-MAC-001 | low | HMAC with MD5/SHA-1 (incl. PyCryptodome's MD5 default) |
| CI-RNG-001 | high | `random` in a security context |
| CI-RNG-010 | low | `secrets` token shorter than 16 bytes |

Defaults follow NIST SP 800-131A Rev. 2, NIST SP 800-57, and the OWASP Password Storage Cheat Sheet. These are policy choices, so tune them to your organisation's standard.

## Configuration

Configuration is read **only** from a file you pass with `--config`. See [`examples/cryptoinventory.toml`](examples/cryptoinventory.toml):

```toml
[scan]
include = ["*.py"]
exclude = ["tests/fixtures/*", "*_pb2.py"]
exclude_dirs = ["third_party"]        # added to the built-in defaults
use_default_excludes = true           # .git, venv, node_modules, __pycache__, build, dist, ...
max_file_size_kb = 2048
include_snippets = true

[thresholds]
min_rsa_key_bits = 2048               # also applies to DSA and DH
min_ec_curve_bits = 224
min_pbkdf2_iterations = 600000
pbkdf2_high_risk_iterations = 10000
min_bcrypt_rounds = 10
min_argon2_memory_kib = 19456
min_argon2_time_cost = 2
min_token_bytes = 16

[context]
extra_sensitive_keywords = ["pin", "voucher"]
extra_non_security_keywords = ["thumbnail"]

[rules.CI-HASH-004]
risk = "high"                         # re-grade a rule

[rules.CI-CIPH-004]
enabled = false                       # disable a rule
```

Unknown keys, unknown rule IDs and wrongly typed values are rejected with exit code `2`, so a typo can't quietly switch off a check.

## Report format and standards alignment

The JSON report borrows its vocabulary from the [CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/): `components`, `bom-ref`, `cryptoProperties.assetType`, `algorithmProperties.primitive` (values follow the CycloneDX primitive enumeration), and `evidence.occurrences`. **It is not a CycloneDX document and does not claim compliance.** Every report states `"compliant": false` and lists its deviations:

1. `bomFormat`/`specVersion` are intentionally absent, and the report is not validated against the CycloneDX schema.
2. `findings` has no CBOM equivalent. CycloneDX would model them as `vulnerabilities`, which have a different structure.
3. Algorithm parameters use a free-form `parameters` map rather than the typed CycloneDX fields (`parameterSetIdentifier`, `curve`, `mode`, `padding`, …).
4. `quantumVulnerable` is a boolean simplification. `nistQuantumSecurityLevel` and `classicalSecurityLevel` are not computed.
5. Only algorithms and libraries are inventoried. Certificates, keys, protocols and related crypto material are not discovered.
6. EC key generation whose purpose can't be determined uses the primitive `unknown`.
7. Locations are relative paths, and no purl/version/dependency information is resolved.

A CycloneDX exporter is listed under [Future improvements](#future-improvements).

## Limitations

These limits are part of the design and are worth understanding before relying on results:

- **Static, intra-file, flow-insensitive analysis.** Aliases are resolved per file without data flow. A wrapper function defined in another module (`from .crypto import weak_hash`) isn't followed. A local variable that shadows an imported module can confuse resolution. Values passed through variables (`size = 1024; RSA.generate(size)`) are not tracked, so such parameters are reported as unknown rather than guessed.
- **Context is a heuristic.** Security intent is inferred from identifier names. Badly named code produces false negatives (`x = random.random()` used as a token), and unusual names can produce false positives. Every context-based finding lists the identifiers it relied on.
- **Dynamic code is invisible:** `getattr(hashlib, name)`, `importlib.import_module`, `eval`, decorators that swap implementations, and C extensions.
- **Not covered:** TLS/`ssl` configuration, X.509 certificate parsing, JWT algorithm choices (`alg=none`, HS256 vs RS256), PyNaCl and passlib APIs (imports only), `numpy.random`, key or certificate files on disk, and non-Python files.
- **No secret scanning.** Hard-coded keys are flagged only when passed directly as literals to recognised cryptographic APIs. Use a dedicated secret scanner (gitleaks, trufflehog, detect-secrets) for broader coverage.
- **Unparsable files** (Python 2, syntax errors) get only a regex scan of `import` statements, marked `regex-fallback` with low confidence.
- **Severity is policy.** Thresholds reflect common guidance (NIST, OWASP), not universal truth. A finding shows that something needs a review, not that it can be exploited.
- **`Crypto.*` ambiguity.** The `Crypto` namespace is used by both PyCryptodome and the unmaintained PyCrypto. The tool reports it as `pycryptodome` and can't tell the two apart.

## Security considerations

CryptoInventory is designed to run against **untrusted repositories**:

- **No code execution.** Files are only read and passed to `ast.parse`, which builds a syntax tree without running anything. The scanned project's modules are never imported (a test checks this). Integer arguments are evaluated by a small bounded constant folder, never by `eval`.
- **Filesystem safety.** Symlinks to files and directories are never followed, so a repository can't make the scanner read outside the scan root or loop forever. Files over the size limit are skipped, and reads are capped again at open time.
- **Resource safety.** Pathological inputs (deep nesting, null bytes, undecodable bytes) are caught and reported as per-file errors. They never abort the scan.
- **No network access.** The tool makes no network calls and uploads nothing. Reports are written only where you ask.
- **Secret hygiene in reports.**
  - Literal arguments are never copied into parameters. Only scalar facts (key size, iteration count, mode) or booleans such as `hardcoded_key` are recorded.
  - Snippets are redacted: string and bytes literals become `<redacted len=N>` unless they are a known algorithm, curve or mode name. Lines with PEM or private-key markers are dropped, long high-entropy tokens are masked, and comments are stripped. `--no-snippets` removes snippets entirely.
  - Syntax-error messages never include the offending source line.
  - Reports contain paths relative to the scan root, not absolute paths (the schema enforces this).
- **Output hardening.** The HTML report escapes every value, contains no JavaScript, loads no external resources, and sets a restrictive Content-Security-Policy. Terminal output strips control characters, so file names can't inject escape sequences.
- **Configuration trust boundary.** Configuration is never auto-loaded from the scanned repository; otherwise a hostile repository could disable rules or exclude its own files. Unknown keys and rule IDs are rejected.
- **No home-grown cryptography.** The tool implements no cryptographic algorithms. It uses `hashlib.sha256` only to derive stable finding IDs.

Reports still reveal *where* weak cryptography lives in a codebase, so treat them as sensitive security documents.

## Development

```bash
pip install -e ".[dev]"
pytest                                  # full test suite
pytest --cov=cryptoinventory            # with coverage
ruff check . && ruff format --check .   # lint and format
mypy                                    # strict type checking
```

Test layout:

| File | Covers |
|---|---|
| `tests/test_analyzer.py` | AST parsing, alias/star-import resolution, reference detection, nested-call folding, context extraction, syntax/null-byte/deep-nesting handling, no-execution guarantee, snippet redaction |
| `tests/test_detection_rules.py` | Detection of every required algorithm across libraries, plus parameter extraction |
| `tests/test_false_positives.py` | Code that must not be flagged (dice games, sort keys, shadowed names, strings and comments, strong configurations, …) |
| `tests/test_risk.py` | Every rule's classification, rule-group exclusivity, overrides, thresholds, finding fields, deterministic IDs |
| `tests/test_json_schema.py` | JSON Schema validation, plus negative tests (missing fields, compliance claim, absolute paths) |
| `tests/test_integration.py` | Exact expected findings for `tests/fixtures/sample_repo`, exclusions, no secret leakage across all formats, HTML/terminal escaping, CLI behaviour and exit codes, `python -m` entry point |
| `tests/test_discovery_config.py` | Include/exclude globs, venv detection, symlinks, size limits, encodings, config validation, redaction cases |

CI (`.github/workflows/ci.yml`) runs lint, type checks and the test suite on Python 3.11, 3.12 and 3.13. It then scans the fixture repository and uploads the reports as a build artifact.

### Adding a detection

1. Register the API in `catalog.py`: `_register(ApiSpec("pkg.module.func", "ALG", "primitive", "library", extractor))`.
2. If it has parameters, write an extractor that uses `CallSite.int_arg`/`str_arg`/`key_params`. Never copy string or bytes values.
3. Add a `RiskRule` in `risk.py` if needed.
4. Add a detection test, a false-positive test and a risk test.

## Future improvements

- CycloneDX 1.6 CBOM export (`--format cyclonedx`) mapping parameters to typed fields and findings to `vulnerabilities`.
- SARIF output for GitHub code scanning.
- Inter-procedural and cross-module analysis (wrapper functions, constant propagation for key sizes and iterations).
- Coverage of TLS contexts (`ssl.SSLContext` protocol and cipher settings), JWT libraries, PyNaCl and passlib APIs.
- Certificate and key-file discovery (PEM/DER on disk) with key sizes and expiry.
- A baseline and suppression file keyed by finding ID, plus inline `# cryptoinventory: ignore[CI-XXX]` comments.
- Post-quantum readiness scoring and a migration report (RSA/ECC → ML-KEM/ML-DSA).
- Dependency resolution (requirements, lock files) to attach library versions and known CVEs.
- Parallel scanning for very large monorepos.

## License

Released under the [MIT License](LICENSE).
