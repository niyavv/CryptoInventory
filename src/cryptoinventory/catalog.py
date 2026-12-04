"""Catalogue of cryptographic APIs recognised by the AST analyzer.

Every entry maps a *fully-qualified* API name (after import-alias resolution) to
an :class:`ApiSpec` describing the algorithm, its primitive type, the library it
belongs to and an optional *extractor* that reads literal arguments (key sizes,
modes, iteration counts, ...) from the call site.

Extractors only ever record scalar, non-secret facts. Raw string or bytes
arguments are never copied: when a key or salt is a literal, the extractor sets
a boolean flag (``hardcoded_key`` / ``hardcoded_salt``) and, at most, its length.

Primitive names follow the CycloneDX 1.6 ``cryptoProperties.algorithmProperties.primitive``
vocabulary where possible (``hash``, ``block-cipher``, ``stream-cipher``, ``ae``,
``mac``, ``kdf``, ``pke``, ``signature``, ``key-agree``, ``drbg``, ``other``, ``unknown``).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptoinventory.models import ParamValue

ResolveFn = Callable[[ast.AST], "str | None"]
ParentFn = Callable[[ast.AST], "ast.AST | None"]

_MAX_FOLDED_INT = 2**64


def normalize_qualname(qualname: str) -> str:
    """Map equivalent namespaces onto one canonical name used for lookups.

    * ``Cryptodome.*`` (pycryptodomex) is treated like ``Crypto.*`` (pycryptodome);
    * ``cryptography.hazmat.decrepit.*`` (where legacy ciphers moved in
      cryptography 43+) is treated like ``cryptography.hazmat.primitives.*``.
    """
    if qualname == "Cryptodome" or qualname.startswith("Cryptodome."):
        return "Crypto" + qualname[len("Cryptodome") :]
    decrepit = "cryptography.hazmat.decrepit."
    if qualname.startswith(decrepit):
        return "cryptography.hazmat.primitives." + qualname[len(decrepit) :]
    return qualname


def fold_int(node: ast.AST | None) -> int | None:
    """Evaluate a small integer constant expression without executing code.

    Supports literals, unary minus and ``+ - * // ** <<`` between foldable
    operands (e.g. ``19 * 1024`` or ``2 ** 14``). Results are bounded so that a
    hostile file cannot make the scanner allocate huge integers.
    """
    if node is None:
        return None
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        operand = fold_int(node.operand)
        return -operand if operand is not None else None
    if isinstance(node, ast.BinOp):
        left, right = fold_int(node.left), fold_int(node.right)
        if left is None or right is None:
            return None
        value: int
        if isinstance(node.op, ast.Add):
            value = left + right
        elif isinstance(node.op, ast.Sub):
            value = left - right
        elif isinstance(node.op, ast.Mult):
            value = left * right
        elif isinstance(node.op, ast.FloorDiv) and right != 0:
            value = left // right
        elif isinstance(node.op, ast.Pow) and 0 <= right <= 64 and abs(left) <= 2**16:
            value = left**right
        elif isinstance(node.op, ast.LShift) and 0 <= right <= 64:
            value = left << right
        else:
            return None
        return value if abs(value) <= _MAX_FOLDED_INT else None
    return None


def literal_secret_length(node: ast.AST | None) -> int | None:
    """Return the byte length of a literal key/salt expression, else ``None``.

    Recognises ``b"..."``, ``"..."``, ``"...".encode()`` and ``bytes.fromhex("...")``.
    The literal's *value* is never returned.
    """
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes | str):
        if isinstance(node.value, str):
            return len(node.value.encode("utf-8", errors="replace")) or None
        return len(node.value) or None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        target = node.func.value
        if node.func.attr == "encode" and isinstance(target, ast.Constant) and isinstance(target.value, str):
            return len(target.value.encode("utf-8", errors="replace")) or None
        if (
            node.func.attr == "fromhex"
            and isinstance(target, ast.Name)
            and target.id == "bytes"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            return len(node.args[0].value.replace(" ", "")) // 2 or None
    return None


_RANDOM_BYTES_APIS = {"os.urandom", "secrets.token_bytes", "Crypto.Random.get_random_bytes"}


@dataclass
class Extraction:
    """Values returned by an extractor for one call site."""

    algorithm: str | None = None
    primitive: str | None = None
    params: dict[str, ParamValue] = field(default_factory=dict)


class CallSite:
    """Read-only helper giving extractors convenient access to call arguments."""

    def __init__(self, node: ast.Call, resolve: ResolveFn, parent_of: ParentFn) -> None:
        self.node = node
        self._resolve = resolve
        self._parent_of = parent_of
        #: Nodes whose meaning was folded into this call (e.g. ``hashes.SHA256()`` passed
        #: to ``PBKDF2HMAC``). The analyzer will not report them separately.
        self.consumed: list[ast.AST] = []

    def child(self, node: ast.Call) -> CallSite:
        """Return a :class:`CallSite` for a nested call, sharing consumption tracking."""
        site = CallSite(node, self._resolve, self._parent_of)
        site.consumed = self.consumed
        return site

    def arg(self, position: int | None, *names: str) -> ast.expr | None:
        """Return the argument passed by keyword ``names`` or at ``position``."""
        for keyword in self.node.keywords:
            if keyword.arg is not None and keyword.arg in names:
                return keyword.value
        if position is not None:
            for index, value in enumerate(self.node.args):
                if isinstance(value, ast.Starred):
                    return None
                if index == position:
                    return value
        return None

    def int_arg(self, position: int | None, *names: str) -> int | None:
        """Return an integer argument if it is a foldable constant."""
        return fold_int(self.arg(position, *names))

    def str_arg(self, position: int | None, *names: str) -> str | None:
        """Return a string-literal argument."""
        node = self.arg(position, *names)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    def bool_arg(self, position: int | None, *names: str) -> bool | None:
        """Return a boolean-literal argument."""
        node = self.arg(position, *names)
        if isinstance(node, ast.Constant) and isinstance(node.value, bool):
            return node.value
        return None

    def qualname_of(self, node: ast.AST | None) -> str | None:
        """Resolve a name/attribute (or the callee of a call) to a canonical qualified name."""
        if node is None:
            return None
        target = node.func if isinstance(node, ast.Call) else node
        qualname = self._resolve(target)
        return normalize_qualname(qualname) if qualname else None

    def consume(self, node: ast.AST) -> None:
        """Mark ``node`` as folded into this call site."""
        self.consumed.append(node)

    def enclosing_method_name(self) -> str | None:
        """If this call is an argument to ``obj.method(...)``, return ``method``."""
        parent = self._parent_of(self.node)
        if isinstance(parent, ast.keyword):
            parent = self._parent_of(parent)
        if isinstance(parent, ast.Call) and isinstance(parent.func, ast.Attribute):
            return parent.func.attr
        return None

    def key_params(self, node: ast.AST | None, params: dict[str, ParamValue]) -> None:
        """Record whether a key argument is a literal, and its size when knowable."""
        length = literal_secret_length(node)
        if length is not None:
            params["hardcoded_key"] = True
            params["key_bits"] = length * 8
            return
        if isinstance(node, ast.Call) and self.qualname_of(node) in _RANDOM_BYTES_APIS:
            size = fold_int(node.args[0]) if node.args else None
            if size is not None and 0 < size <= 1024:
                params["key_bits"] = size * 8

    def salt_params(self, node: ast.AST | None, params: dict[str, ParamValue]) -> None:
        """Record whether a salt argument is a literal."""
        if literal_secret_length(node) is not None:
            params["hardcoded_salt"] = True


Extractor = Callable[[CallSite], Extraction]


@dataclass(frozen=True)
class ApiSpec:
    """Description of one recognised API."""

    qualname: str
    algorithm: str
    primitive: str
    library: str
    extractor: Extractor | None = None
    #: Report bare references (``hmac.new(k, m, hashlib.md5)``-style) too.
    allow_reference: bool = False
    #: Parameters attached to reference usages (e.g. ``{"mode": "ECB"}``).
    reference_params: tuple[tuple[str, ParamValue], ...] = ()
    #: Only keep the usage when identifiers suggest a security purpose (``random``).
    security_context_required: bool = False


SPECS: dict[str, ApiSpec] = {}


def _register(spec: ApiSpec) -> None:
    SPECS[spec.qualname] = spec


# --------------------------------------------------------------------------- hashes

_HASH_COMPACT: dict[str, str] = {
    "md4": "MD4",
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha512224": "SHA-512/224",
    "sha512256": "SHA-512/256",
    "sha3224": "SHA3-224",
    "sha3256": "SHA3-256",
    "sha3384": "SHA3-384",
    "sha3512": "SHA3-512",
    "shake128": "SHAKE128",
    "shake256": "SHAKE256",
    "blake2b": "BLAKE2b",
    "blake2s": "BLAKE2s",
    "ripemd160": "RIPEMD-160",
    "sm3": "SM3",
}


def _compact(name: str) -> str:
    return re.sub(r"[\s\-_/]", "", name.lower())


def normalize_hash_name(name: str) -> str | None:
    """Map a hash name such as ``"sha-256"`` or ``"SHA3_256"`` to its canonical name."""
    return _HASH_COMPACT.get(_compact(name))


#: Qualified names (callables, classes or modules) that denote a hash algorithm.
HASH_QUALNAMES: dict[str, str] = {}

_HASHLIB_ATTRS = [
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3_224",
    "sha3_256",
    "sha3_384",
    "sha3_512",
    "blake2b",
    "blake2s",
    "shake_128",
    "shake_256",
]
_CRYPTOGRAPHY_HASHES = [
    "MD5",
    "SHA1",
    "SHA224",
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA512_224",
    "SHA512_256",
    "SHA3_224",
    "SHA3_256",
    "SHA3_384",
    "SHA3_512",
    "SHAKE128",
    "SHAKE256",
    "BLAKE2b",
    "BLAKE2s",
    "SM3",
]
_PYCRYPTODOME_HASHES = [
    "MD4",
    "MD5",
    "SHA1",
    "SHA224",
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA3_224",
    "SHA3_256",
    "SHA3_384",
    "SHA3_512",
    "BLAKE2b",
    "BLAKE2s",
    "RIPEMD160",
    "SHAKE128",
    "SHAKE256",
]

for _attr in _HASHLIB_ATTRS:
    HASH_QUALNAMES[f"hashlib.{_attr}"] = _HASH_COMPACT[_compact(_attr)]
for _attr in _CRYPTOGRAPHY_HASHES:
    HASH_QUALNAMES[f"cryptography.hazmat.primitives.hashes.{_attr}"] = _HASH_COMPACT[_compact(_attr)]
for _attr in _PYCRYPTODOME_HASHES:
    HASH_QUALNAMES[f"Crypto.Hash.{_attr}"] = _HASH_COMPACT[_compact(_attr)]
    HASH_QUALNAMES[f"Crypto.Hash.{_attr}.new"] = _HASH_COMPACT[_compact(_attr)]
HASH_QUALNAMES["Crypto.Hash.SHA"] = "SHA-1"  # legacy PyCrypto alias
HASH_QUALNAMES["Crypto.Hash.SHA.new"] = "SHA-1"


def digest_from(site: CallSite, node: ast.AST | None) -> str | None:
    """Resolve a digest argument (``"sha256"``, ``hashlib.sha256``, ``hashes.SHA256()`` ...)."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return normalize_hash_name(node.value) or "UNKNOWN"
    qualname = site.qualname_of(node)
    if qualname in HASH_QUALNAMES:
        site.consume(node)
        return HASH_QUALNAMES[qualname]
    return None


def _hash_call(site: CallSite) -> Extraction:
    extraction = Extraction()
    used = site.bool_arg(None, "usedforsecurity")
    if used is not None:
        extraction.params["usedforsecurity"] = used
    return extraction


def _hashlib_new(site: CallSite) -> Extraction:
    extraction = _hash_call(site)
    name = site.str_arg(0, "name")
    if name is None:
        extraction.algorithm = "UNKNOWN"
        extraction.params["dynamic_algorithm"] = True
    else:
        extraction.algorithm = normalize_hash_name(name) or "UNKNOWN"
    return extraction


def _hashlib_file_digest(site: CallSite) -> Extraction:
    extraction = Extraction()
    node = site.arg(1, "digest")
    algorithm = digest_from(site, node)
    if algorithm:
        extraction.algorithm = algorithm
    else:
        extraction.algorithm = "UNKNOWN"
        extraction.params["dynamic_algorithm"] = True
    return extraction


for _qual, _alg in list(HASH_QUALNAMES.items()):
    _library = _qual.split(".")[0]
    _is_module = _library == "Crypto" and not _qual.endswith(".new")
    if _is_module:
        continue  # PyCryptodome hash *modules* are handled via imports / digest args
    _register(
        ApiSpec(
            _qual,
            _alg,
            "hash",
            {"Crypto": "pycryptodome"}.get(_library, _library),
            _hash_call if _library == "hashlib" else None,
            allow_reference=True,
        )
    )
_register(ApiSpec("hashlib.new", "UNKNOWN", "hash", "hashlib", _hashlib_new))
_register(ApiSpec("hashlib.file_digest", "UNKNOWN", "hash", "hashlib", _hashlib_file_digest))

# --------------------------------------------------------------------------- ciphers

_CG = "cryptography.hazmat.primitives"

CRYPTOGRAPHY_CIPHERS: dict[str, tuple[str, str]] = {
    f"{_CG}.ciphers.algorithms.AES": ("AES", "block-cipher"),
    f"{_CG}.ciphers.algorithms.AES128": ("AES", "block-cipher"),
    f"{_CG}.ciphers.algorithms.AES256": ("AES", "block-cipher"),
    f"{_CG}.ciphers.algorithms.TripleDES": ("3DES", "block-cipher"),
    f"{_CG}.ciphers.algorithms.Camellia": ("Camellia", "block-cipher"),
    f"{_CG}.ciphers.algorithms.ChaCha20": ("ChaCha20", "stream-cipher"),
    f"{_CG}.ciphers.algorithms.ARC4": ("RC4", "stream-cipher"),
    f"{_CG}.ciphers.algorithms.Blowfish": ("Blowfish", "block-cipher"),
    f"{_CG}.ciphers.algorithms.CAST5": ("CAST5", "block-cipher"),
    f"{_CG}.ciphers.algorithms.IDEA": ("IDEA", "block-cipher"),
    f"{_CG}.ciphers.algorithms.SEED": ("SEED", "block-cipher"),
    f"{_CG}.ciphers.algorithms.SM4": ("SM4", "block-cipher"),
}

CRYPTOGRAPHY_MODES: dict[str, str] = {
    f"{_CG}.ciphers.modes.{mode}": mode for mode in ("ECB", "CBC", "CFB", "CFB8", "OFB", "CTR", "GCM", "XTS")
}

#: PyCryptodome integer mode constants (``AES.MODE_ECB == 1`` ...).
_PYCRYPTODOME_MODE_INTS = {
    1: "ECB",
    2: "CBC",
    3: "CFB",
    5: "OFB",
    6: "CTR",
    7: "OPENPGP",
    8: "CCM",
    9: "EAX",
    10: "SIV",
    11: "GCM",
    12: "OCB",
}


def _cryptography_algorithm(site: CallSite) -> Extraction:
    extraction = Extraction()
    site.key_params(site.arg(0, "key"), extraction.params)
    return extraction


def _cryptography_mode(site: CallSite) -> Extraction:
    mode = CRYPTOGRAPHY_MODES.get(site.qualname_of(site.node) or "", "UNKNOWN")
    return Extraction(algorithm=f"{mode} mode", params={"mode": mode})


def _cryptography_cipher(site: CallSite) -> Extraction:
    extraction = Extraction(algorithm="UNRESOLVED", primitive="block-cipher")
    algorithm_node = site.arg(0, "algorithm")
    qualname = site.qualname_of(algorithm_node)
    if algorithm_node is not None and qualname in CRYPTOGRAPHY_CIPHERS:
        extraction.algorithm, extraction.primitive = CRYPTOGRAPHY_CIPHERS[qualname]
        site.consume(algorithm_node)
        if isinstance(algorithm_node, ast.Call):
            child = site.child(algorithm_node)
            child.key_params(child.arg(0, "key"), extraction.params)
    mode_node = site.arg(1, "mode")
    mode_name = site.qualname_of(mode_node)
    if mode_node is not None and mode_name in CRYPTOGRAPHY_MODES:
        extraction.params["mode"] = CRYPTOGRAPHY_MODES[mode_name]
        site.consume(mode_node)
    return extraction


for _qual, (_alg, _prim) in CRYPTOGRAPHY_CIPHERS.items():
    _register(ApiSpec(_qual, _alg, _prim, "cryptography", _cryptography_algorithm))
for _qual, _mode in CRYPTOGRAPHY_MODES.items():
    _register(ApiSpec(_qual, f"{_mode} mode", "other", "cryptography", _cryptography_mode))
_register(
    ApiSpec(f"{_CG}.ciphers.Cipher", "UNRESOLVED", "block-cipher", "cryptography", _cryptography_cipher)
)


def _aead(mode: str) -> Extractor:
    def extract(site: CallSite) -> Extraction:
        extraction = Extraction(params={"mode": mode})
        site.key_params(site.arg(0, "key"), extraction.params)
        return extraction

    return extract


for _name, _mode in (
    ("AESGCM", "GCM"),
    ("AESCCM", "CCM"),
    ("AESSIV", "SIV"),
    ("AESOCB3", "OCB3"),
    ("AESGCMSIV", "GCM-SIV"),
):
    _register(ApiSpec(f"{_CG}.ciphers.aead.{_name}", "AES", "ae", "cryptography", _aead(_mode)))

    def _generate_key(site: CallSite, _mode: str = _mode) -> Extraction:
        extraction = Extraction(params={"mode": _mode})
        bits = site.int_arg(0, "bit_length")
        if bits is not None:
            extraction.params["key_bits"] = bits
        return extraction

    _register(ApiSpec(f"{_CG}.ciphers.aead.{_name}.generate_key", "AES", "ae", "cryptography", _generate_key))
_register(
    ApiSpec(
        f"{_CG}.ciphers.aead.ChaCha20Poly1305",
        "ChaCha20-Poly1305",
        "ae",
        "cryptography",
        _aead("AEAD"),
    )
)
_register(
    ApiSpec("cryptography.fernet.Fernet", "AES", "ae", "cryptography", _aead("CBC+HMAC-SHA256 (Fernet)"))
)


def _pycryptodome_mode(site: CallSite, node: ast.AST | None) -> str | None:
    if node is None:
        return None
    number = fold_int(node)
    if number is not None:
        return _PYCRYPTODOME_MODE_INTS.get(number)
    qualname = site.qualname_of(node)
    if qualname:
        leaf = qualname.rsplit(".", 1)[-1]
        if leaf.startswith("MODE_"):
            site.consume(node)
            return leaf[len("MODE_") :]
    return None


def _pycryptodome_cipher(site: CallSite) -> Extraction:
    extraction = Extraction()
    site.key_params(site.arg(0, "key"), extraction.params)
    mode = _pycryptodome_mode(site, site.arg(1, "mode"))
    if mode:
        extraction.params["mode"] = mode
    return extraction


for _module, _alg, _prim in (
    ("AES", "AES", "block-cipher"),
    ("DES", "DES", "block-cipher"),
    ("DES3", "3DES", "block-cipher"),
    ("Blowfish", "Blowfish", "block-cipher"),
    ("CAST", "CAST5", "block-cipher"),
    ("ARC2", "RC2", "block-cipher"),
    ("ARC4", "RC4", "stream-cipher"),
    ("ChaCha20", "ChaCha20", "stream-cipher"),
    ("Salsa20", "Salsa20", "stream-cipher"),
):
    _register(ApiSpec(f"Crypto.Cipher.{_module}.new", _alg, _prim, "pycryptodome", _pycryptodome_cipher))
    if _prim == "block-cipher":
        for _mode in ("ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "EAX", "CCM", "SIV", "OCB"):
            _register(
                ApiSpec(
                    f"Crypto.Cipher.{_module}.MODE_{_mode}",
                    f"{_mode} mode",
                    "other",
                    "pycryptodome",
                    allow_reference=True,
                    reference_params=(("mode", _mode),),
                )
            )
_register(
    ApiSpec(
        "Crypto.Cipher.ChaCha20_Poly1305.new",
        "ChaCha20-Poly1305",
        "ae",
        "pycryptodome",
        _pycryptodome_cipher,
    )
)

# --------------------------------------------------------------------------- asymmetric

QUANTUM_VULNERABLE = frozenset(
    {"RSA", "DSA", "DH", "ECC", "ECDSA", "ECDH", "Ed25519", "Ed448", "X25519", "X448"}
)


def _key_size(position: int, *names: str, exponent: tuple[int | None, str] | None = None) -> Extractor:
    def extract(site: CallSite) -> Extraction:
        extraction = Extraction()
        bits = site.int_arg(position, *names)
        if bits is not None:
            extraction.params["key_size"] = bits
        if exponent is not None:
            value = site.int_arg(exponent[0], exponent[1])
            if value is not None:
                extraction.params["public_exponent"] = value
        return extraction

    return extract


_ASYM = f"{_CG}.asymmetric"
_register(
    ApiSpec(
        f"{_ASYM}.rsa.generate_private_key",
        "RSA",
        "pke",
        "cryptography",
        _key_size(1, "key_size", exponent=(0, "public_exponent")),
    )
)
_register(
    ApiSpec(
        "Crypto.PublicKey.RSA.generate",
        "RSA",
        "pke",
        "pycryptodome",
        _key_size(0, "bits", exponent=(2, "e")),
    )
)
for _name in ("import_key", "importKey", "construct"):
    _register(ApiSpec(f"Crypto.PublicKey.RSA.{_name}", "RSA", "pke", "pycryptodome"))
_register(ApiSpec("rsa.newkeys", "RSA", "pke", "rsa", _key_size(0, "nbits", exponent=(None, "exponent"))))
_register(
    ApiSpec(f"{_ASYM}.dsa.generate_private_key", "DSA", "signature", "cryptography", _key_size(0, "key_size"))
)
_register(
    ApiSpec(f"{_ASYM}.dsa.generate_parameters", "DSA", "signature", "cryptography", _key_size(0, "key_size"))
)
_register(
    ApiSpec(f"{_ASYM}.dh.generate_parameters", "DH", "key-agree", "cryptography", _key_size(1, "key_size"))
)
_register(ApiSpec("Crypto.PublicKey.DSA.generate", "DSA", "signature", "pycryptodome", _key_size(0, "bits")))


def _padding(padding: str, purpose: str | None = None) -> Extractor:
    def extract(site: CallSite) -> Extraction:
        extraction = Extraction(params={"padding": padding})
        resolved_purpose = purpose
        if resolved_purpose is None:
            method = site.enclosing_method_name()
            if method in {"encrypt", "decrypt"}:
                resolved_purpose = "encryption"
            elif method in {"sign", "verify", "recover_data_from_signature"}:
                resolved_purpose = "signature"
            else:
                resolved_purpose = "unknown"
        extraction.params["purpose"] = resolved_purpose
        digest = digest_from(site, site.arg(1, "algorithm"))
        if digest:
            extraction.params["digest"] = digest
        return extraction

    return extract


_register(ApiSpec(f"{_ASYM}.padding.PKCS1v15", "RSA", "pke", "cryptography", _padding("PKCS1v15")))
_register(ApiSpec(f"{_ASYM}.padding.OAEP", "RSA", "pke", "cryptography", _padding("OAEP")))
_register(ApiSpec(f"{_ASYM}.padding.PSS", "RSA", "signature", "cryptography", _padding("PSS", "signature")))
_register(
    ApiSpec("Crypto.Cipher.PKCS1_v1_5.new", "RSA", "pke", "pycryptodome", _padding("PKCS1v15", "encryption"))
)
_register(
    ApiSpec("Crypto.Cipher.PKCS1_OAEP.new", "RSA", "pke", "pycryptodome", _padding("OAEP", "encryption"))
)
_register(
    ApiSpec(
        "Crypto.Signature.pkcs1_15.new", "RSA", "signature", "pycryptodome", _padding("PKCS1v15", "signature")
    )
)
_register(
    ApiSpec("Crypto.Signature.pss.new", "RSA", "signature", "pycryptodome", _padding("PSS", "signature"))
)

#: Elliptic curves: canonical name and approximate key size in bits.
_CURVE_BITS: dict[str, tuple[str, int]] = {
    "p192": ("P-192", 192),
    "secp192r1": ("P-192", 192),
    "prime192v1": ("P-192", 192),
    "nist192p": ("P-192", 192),
    "p224": ("P-224", 224),
    "secp224r1": ("P-224", 224),
    "nist224p": ("P-224", 224),
    "p256": ("P-256", 256),
    "secp256r1": ("P-256", 256),
    "prime256v1": ("P-256", 256),
    "nist256p": ("P-256", 256),
    "p384": ("P-384", 384),
    "secp384r1": ("P-384", 384),
    "nist384p": ("P-384", 384),
    "p521": ("P-521", 521),
    "secp521r1": ("P-521", 521),
    "nist521p": ("P-521", 521),
    "secp256k1": ("secp256k1", 256),
    "brainpoolp160r1": ("brainpoolP160r1", 160),
    "brainpoolp256r1": ("brainpoolP256r1", 256),
    "brainpoolp384r1": ("brainpoolP384r1", 384),
    "brainpoolp512r1": ("brainpoolP512r1", 512),
    "sect163k1": ("sect163k1", 163),
    "sect163r2": ("sect163r2", 163),
    "sect233k1": ("sect233k1", 233),
    "sect233r1": ("sect233r1", 233),
    "sect283k1": ("sect283k1", 283),
    "sect283r1": ("sect283r1", 283),
    "sect409k1": ("sect409k1", 409),
    "sect409r1": ("sect409r1", 409),
    "sect571k1": ("sect571k1", 571),
    "sect571r1": ("sect571r1", 571),
    "ed25519": ("Ed25519", 255),
    "curve25519": ("Curve25519", 255),
    "ed448": ("Ed448", 448),
}


def normalize_curve_name(name: str) -> tuple[str, int] | None:
    """Return ``(canonical_name, bits)`` for a curve name such as ``"P-256"``."""
    key = _compact(name)
    key = key.removeprefix("nist") if key.startswith("nistp") else key
    return _CURVE_BITS.get(key)


#: Qualified names of curve objects (classes or module constants).
CURVE_QUALNAMES: dict[str, tuple[str, int]] = {}
for _attr in [
    "SECP192R1",
    "SECP224R1",
    "SECP256R1",
    "SECP384R1",
    "SECP521R1",
    "SECP256K1",
    "BrainpoolP256R1",
    "BrainpoolP384R1",
    "BrainpoolP512R1",
    "SECT163K1",
    "SECT163R2",
    "SECT233K1",
    "SECT233R1",
    "SECT283K1",
    "SECT283R1",
    "SECT409K1",
    "SECT409R1",
    "SECT571K1",
    "SECT571R1",
]:
    _curve = normalize_curve_name(_attr)
    if _curve:
        CURVE_QUALNAMES[f"{_ASYM}.ec.{_attr}"] = _curve
for _attr in [
    "NIST192p",
    "NIST224p",
    "NIST256p",
    "NIST384p",
    "NIST521p",
    "SECP256k1",
    "BRAINPOOLP160r1",
    "BRAINPOOLP256r1",
]:
    _curve = normalize_curve_name(_attr)
    if _curve:
        CURVE_QUALNAMES[f"ecdsa.{_attr}"] = _curve
        CURVE_QUALNAMES[f"ecdsa.curves.{_attr}"] = _curve


def _curve_params(site: CallSite, node: ast.AST | None, params: dict[str, ParamValue]) -> bool:
    if node is None:
        return False
    curve: tuple[str, int] | None = None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        curve = normalize_curve_name(node.value) or ("UNKNOWN", 0)
    else:
        qualname = site.qualname_of(node)
        if qualname in CURVE_QUALNAMES:
            curve = CURVE_QUALNAMES[qualname]
            site.consume(node)
    if curve is None:
        return False
    params["curve"] = curve[0]
    if curve[1]:
        params["curve_bits"] = curve[1]
    return True


def _ec_generate(position: int | None, *names: str, default: str | None = None) -> Extractor:
    def extract(site: CallSite) -> Extraction:
        extraction = Extraction()
        found = _curve_params(site, site.arg(position, *names), extraction.params)
        if not found and default is not None and site.arg(position, *names) is None:
            canonical = normalize_curve_name(default)
            if canonical:
                extraction.params["curve"] = canonical[0]
                extraction.params["curve_bits"] = canonical[1]
                extraction.params["curve_default"] = True
        return extraction

    return extract


def _curve_object(site: CallSite) -> Extraction:
    extraction = Extraction()
    curve = CURVE_QUALNAMES.get(site.qualname_of(site.node) or "")
    if curve:
        extraction.params["curve"] = curve[0]
        extraction.params["curve_bits"] = curve[1]
    return extraction


def _digest_param(position: int, *names: str) -> Extractor:
    def extract(site: CallSite) -> Extraction:
        extraction = Extraction()
        digest = digest_from(site, site.arg(position, *names))
        if digest:
            extraction.params["digest"] = digest
        return extraction

    return extract


_register(
    ApiSpec(f"{_ASYM}.ec.generate_private_key", "ECC", "unknown", "cryptography", _ec_generate(0, "curve"))
)
_register(
    ApiSpec(f"{_ASYM}.ec.derive_private_key", "ECC", "unknown", "cryptography", _ec_generate(1, "curve"))
)
_register(ApiSpec(f"{_ASYM}.ec.ECDSA", "ECDSA", "signature", "cryptography", _digest_param(0, "algorithm")))
_register(ApiSpec(f"{_ASYM}.ec.ECDH", "ECDH", "key-agree", "cryptography"))
for _qual in CURVE_QUALNAMES:
    _library = "cryptography" if _qual.startswith("cryptography") else "ecdsa"
    _register(
        ApiSpec(
            _qual,
            "ECC",
            "unknown",
            _library,
            _curve_object,
            allow_reference=_library == "ecdsa",
            reference_params=(
                ("curve", CURVE_QUALNAMES[_qual][0]),
                ("curve_bits", CURVE_QUALNAMES[_qual][1]),
            ),
        )
    )
for _module, _cls, _alg, _prim in (
    ("ed25519", "Ed25519PrivateKey", "Ed25519", "signature"),
    ("ed448", "Ed448PrivateKey", "Ed448", "signature"),
    ("x25519", "X25519PrivateKey", "X25519", "key-agree"),
    ("x448", "X448PrivateKey", "X448", "key-agree"),
):
    _register(ApiSpec(f"{_ASYM}.{_module}.{_cls}.generate", _alg, _prim, "cryptography"))
_register(
    ApiSpec("Crypto.PublicKey.ECC.generate", "ECC", "unknown", "pycryptodome", _ec_generate(None, "curve"))
)
_register(
    ApiSpec(
        "ecdsa.SigningKey.generate",
        "ECDSA",
        "signature",
        "ecdsa",
        _ec_generate(None, "curve", default="NIST192p"),
    )
)

# --------------------------------------------------------------------------- MACs


def _hmac(key_pos: int, digest_pos: int, *digest_names: str, default: str | None = None) -> Extractor:
    def extract(site: CallSite) -> Extraction:
        extraction = Extraction()
        site.key_params(site.arg(key_pos, "key"), extraction.params)
        node = site.arg(digest_pos, *digest_names)
        digest = digest_from(site, node)
        if digest:
            extraction.params["digest"] = digest
        elif node is None and default is not None:
            extraction.params["digest"] = default
            extraction.params["digest_default"] = True
        return extraction

    return extract


_register(ApiSpec("hmac.new", "HMAC", "mac", "hmac", _hmac(0, 2, "digestmod")))
_register(ApiSpec("hmac.HMAC", "HMAC", "mac", "hmac", _hmac(0, 2, "digestmod")))
_register(ApiSpec("hmac.digest", "HMAC", "mac", "hmac", _hmac(0, 2, "digest")))
_register(ApiSpec(f"{_CG}.hmac.HMAC", "HMAC", "mac", "cryptography", _hmac(0, 1, "algorithm")))
_register(
    ApiSpec("Crypto.Hash.HMAC.new", "HMAC", "mac", "pycryptodome", _hmac(0, 2, "digestmod", default="MD5"))
)

# --------------------------------------------------------------------------- KDFs / password hashing


def _pbkdf2(
    digest_pos: int | None,
    digest_names: tuple[str, ...],
    salt_pos: int,
    salt_name: str,
    iter_pos: int,
    iter_name: str,
    default_iterations: int | None = None,
    default_digest: str | None = None,
) -> Extractor:
    def extract(site: CallSite) -> Extraction:
        extraction = Extraction()
        params = extraction.params
        digest_node = site.arg(digest_pos, *digest_names)
        digest = digest_from(site, digest_node)
        if digest:
            params["digest"] = digest
        elif digest_node is None and default_digest and site.arg(None, "prf") is None:
            params["digest"] = default_digest
            params["digest_default"] = True
        iterations_node = site.arg(iter_pos, iter_name)
        iterations = fold_int(iterations_node)
        if iterations is not None:
            params["iterations"] = iterations
            params["iterations_source"] = "explicit"
        elif iterations_node is None and default_iterations is not None:
            params["iterations"] = default_iterations
            params["iterations_source"] = "library default"
        site.salt_params(site.arg(salt_pos, salt_name), params)
        return extraction

    return extract


_register(
    ApiSpec(
        "hashlib.pbkdf2_hmac",
        "PBKDF2",
        "kdf",
        "hashlib",
        _pbkdf2(0, ("hash_name",), 2, "salt", 3, "iterations"),
    )
)
_register(
    ApiSpec(
        f"{_CG}.kdf.pbkdf2.PBKDF2HMAC",
        "PBKDF2",
        "kdf",
        "cryptography",
        _pbkdf2(0, ("algorithm",), 2, "salt", 3, "iterations"),
    )
)
_register(
    ApiSpec(
        "Crypto.Protocol.KDF.PBKDF2",
        "PBKDF2",
        "kdf",
        "pycryptodome",
        _pbkdf2(
            None,
            ("hmac_hash_module",),
            1,
            "salt",
            3,
            "count",
            default_iterations=1000,
            default_digest="SHA-1",
        ),
    )
)


def _scrypt(salt_pos: int | None, n_pos: int | None, n_name: str) -> Extractor:
    def extract(site: CallSite) -> Extraction:
        extraction = Extraction()
        n_value = site.int_arg(n_pos, n_name)
        if n_value is not None:
            extraction.params["cost_n"] = n_value
        site.salt_params(site.arg(salt_pos, "salt"), extraction.params)
        return extraction

    return extract


_register(ApiSpec("hashlib.scrypt", "scrypt", "kdf", "hashlib", _scrypt(None, None, "n")))
_register(ApiSpec(f"{_CG}.kdf.scrypt.Scrypt", "scrypt", "kdf", "cryptography", _scrypt(0, 2, "n")))
_register(ApiSpec("Crypto.Protocol.KDF.scrypt", "scrypt", "kdf", "pycryptodome", _scrypt(1, 3, "N")))


def _argon2(
    time_pos: int | None,
    time_names: tuple[str, ...],
    memory_pos: int | None,
    salt_pos: int | None = None,
) -> Extractor:
    def extract(site: CallSite) -> Extraction:
        extraction = Extraction()
        time_cost = site.int_arg(time_pos, *time_names)
        memory_cost = site.int_arg(memory_pos, "memory_cost")
        if time_cost is not None:
            extraction.params["time_cost"] = time_cost
        if memory_cost is not None:
            extraction.params["memory_cost_kib"] = memory_cost
        if salt_pos is not None or site.arg(None, "salt") is not None:
            site.salt_params(site.arg(salt_pos, "salt"), extraction.params)
        return extraction

    return extract


_register(ApiSpec("argon2.PasswordHasher", "Argon2", "kdf", "argon2-cffi", _argon2(0, ("time_cost",), 1)))
_register(
    ApiSpec("argon2.low_level.hash_secret", "Argon2", "kdf", "argon2-cffi", _argon2(2, ("time_cost",), 3, 1))
)
_register(
    ApiSpec(
        "argon2.low_level.hash_secret_raw", "Argon2", "kdf", "argon2-cffi", _argon2(2, ("time_cost",), 3, 1)
    )
)
for _variant in ("Argon2id", "Argon2i", "Argon2d"):
    _register(
        ApiSpec(
            f"{_CG}.kdf.argon2.{_variant}",
            "Argon2",
            "kdf",
            "cryptography",
            _argon2(None, ("iterations",), None),
        )
    )


def _bcrypt_rounds(site: CallSite, node: ast.AST | None, params: dict[str, ParamValue]) -> None:
    if isinstance(node, ast.Call) and site.qualname_of(node) == "bcrypt.gensalt":
        site.consume(node)
        child = site.child(node)
        rounds = child.int_arg(0, "rounds")
        params["rounds"] = rounds if rounds is not None else 12
        if rounds is None and child.arg(0, "rounds") is None:
            params["rounds_source"] = "library default"


def _bcrypt_hashpw(site: CallSite) -> Extraction:
    extraction = Extraction()
    salt = site.arg(1, "salt")
    _bcrypt_rounds(site, salt, extraction.params)
    return extraction


def _bcrypt_gensalt(site: CallSite) -> Extraction:
    extraction = Extraction()
    node = site.arg(0, "rounds")
    rounds = fold_int(node)
    if rounds is not None:
        extraction.params["rounds"] = rounds
    elif node is None:
        extraction.params["rounds"] = 12
        extraction.params["rounds_source"] = "library default"
    return extraction


def _bcrypt_kdf(site: CallSite) -> Extraction:
    extraction = Extraction()
    rounds = site.int_arg(3, "rounds")
    if rounds is not None:
        extraction.params["rounds"] = rounds
    site.salt_params(site.arg(1, "salt"), extraction.params)
    return extraction


_register(ApiSpec("bcrypt.hashpw", "Bcrypt", "kdf", "bcrypt", _bcrypt_hashpw))
_register(ApiSpec("bcrypt.gensalt", "Bcrypt", "kdf", "bcrypt", _bcrypt_gensalt))
_register(ApiSpec("bcrypt.checkpw", "Bcrypt", "kdf", "bcrypt"))
_register(ApiSpec("bcrypt.kdf", "bcrypt-pbkdf", "kdf", "bcrypt", _bcrypt_kdf))

# --------------------------------------------------------------------------- randomness


def _token(site: CallSite) -> Extraction:
    extraction = Extraction()
    node = site.arg(0, "nbytes")
    size = fold_int(node)
    if size is not None:
        extraction.params["nbytes"] = size
    elif node is None or (isinstance(node, ast.Constant) and node.value is None):
        extraction.params["nbytes"] = 32
        extraction.params["nbytes_source"] = "library default"
    return extraction


for _name in ("token_bytes", "token_hex", "token_urlsafe"):
    _register(ApiSpec(f"secrets.{_name}", "secrets", "drbg", "secrets", _token))
for _name in ("choice", "randbelow", "randbits", "SystemRandom"):
    _register(ApiSpec(f"secrets.{_name}", "secrets", "drbg", "secrets"))
_register(ApiSpec("os.urandom", "os.urandom", "drbg", "os"))
_register(ApiSpec("random.SystemRandom", "random.SystemRandom", "drbg", "random"))
_register(ApiSpec("Crypto.Random.get_random_bytes", "Crypto.Random", "drbg", "pycryptodome"))

RANDOM_FUNCTIONS = [
    "random",
    "randint",
    "randrange",
    "choice",
    "choices",
    "sample",
    "shuffle",
    "getrandbits",
    "randbytes",
    "uniform",
    "seed",
    "Random",
]
for _name in RANDOM_FUNCTIONS:
    _register(
        ApiSpec(
            f"random.{_name}",
            "random (Mersenne Twister)",
            "other",
            "random",
            security_context_required=True,
        )
    )

# --------------------------------------------------------------------------- imports

#: Top-level module -> library name, for inventorying imports.
IMPORT_LIBRARIES: dict[str, str] = {
    "hashlib": "hashlib",
    "hmac": "hmac",
    "secrets": "secrets",
    "cryptography": "cryptography",
    "Crypto": "pycryptodome",
    "Cryptodome": "pycryptodomex",
    "bcrypt": "bcrypt",
    "argon2": "argon2-cffi",
    "nacl": "PyNaCl",
    "passlib": "passlib",
    "rsa": "rsa",
    "ecdsa": "ecdsa",
    "jwt": "PyJWT",
    "jose": "python-jose",
    "OpenSSL": "pyOpenSSL",
    "ssl": "ssl",
    "Crypto.Random": "pycryptodome",
}

#: Module (or imported name) -> (algorithm, primitive) for import-level inventory.
IMPORT_ALGORITHMS: dict[str, tuple[str, str]] = {
    "hmac": ("HMAC", "mac"),
    "secrets": ("secrets", "drbg"),
    "bcrypt": ("Bcrypt", "kdf"),
    "argon2": ("Argon2", "kdf"),
    "Crypto.Cipher.AES": ("AES", "block-cipher"),
    "Crypto.Cipher.DES": ("DES", "block-cipher"),
    "Crypto.Cipher.DES3": ("3DES", "block-cipher"),
    "Crypto.Cipher.ARC4": ("RC4", "stream-cipher"),
    "Crypto.Cipher.Blowfish": ("Blowfish", "block-cipher"),
    "Crypto.Cipher.ChaCha20": ("ChaCha20", "stream-cipher"),
    "Crypto.Hash.HMAC": ("HMAC", "mac"),
    "Crypto.PublicKey.RSA": ("RSA", "pke"),
    "Crypto.PublicKey.ECC": ("ECC", "unknown"),
    "Crypto.PublicKey.DSA": ("DSA", "signature"),
    f"{_ASYM}.rsa": ("RSA", "pke"),
    f"{_ASYM}.ec": ("ECC", "unknown"),
    f"{_ASYM}.dsa": ("DSA", "signature"),
    f"{_ASYM}.dh": ("DH", "key-agree"),
    f"{_ASYM}.ed25519": ("Ed25519", "signature"),
    f"{_ASYM}.x25519": ("X25519", "key-agree"),
    f"{_CG}.kdf.pbkdf2": ("PBKDF2", "kdf"),
    f"{_CG}.kdf.argon2": ("Argon2", "kdf"),
    f"{_CG}.kdf.scrypt": ("scrypt", "kdf"),
    "cryptography.fernet": ("AES", "ae"),
}
for _attr in _PYCRYPTODOME_HASHES:
    IMPORT_ALGORITHMS[f"Crypto.Hash.{_attr}"] = (_HASH_COMPACT[_compact(_attr)], "hash")


def import_library(module: str) -> str | None:
    """Return the library name for an imported module, if it is cryptographic."""
    top = module.split(".")[0]
    return IMPORT_LIBRARIES.get(top)


def import_algorithm(module: str) -> tuple[str, str] | None:
    """Return ``(algorithm, primitive)`` implied by importing ``module``, if any."""
    canonical = normalize_qualname(module)
    spec = SPECS.get(canonical)
    if (
        spec is not None
        and not spec.security_context_required
        and spec.algorithm
        not in {
            "UNKNOWN",
            "UNRESOLVED",
        }
    ):
        return spec.algorithm, spec.primitive
    parts = canonical.split(".")
    for end in range(len(parts), 0, -1):
        found = IMPORT_ALGORITHMS.get(".".join(parts[:end]))
        if found:
            return found
    return None


#: Top-level modules whose import can lead to a catalogued API.
RELEVANT_TOP_LEVEL_MODULES = frozenset(q.split(".")[0] for q in SPECS) | {"Cryptodome"}

#: Every qualified name the resolver may legitimately produce from a star import.
KNOWN_QUALNAMES = frozenset(SPECS) | frozenset(HASH_QUALNAMES) | frozenset(CURVE_QUALNAMES)

#: Short literal strings that are safe to keep in redacted snippets.
SAFE_LITERALS = frozenset(
    {_compact(name) for name in _HASH_COMPACT}
    | {_compact(name) for name in _HASH_COMPACT.values()}
    | set(_CURVE_BITS)
    | {_compact(mode) for mode in _PYCRYPTODOME_MODE_INTS.values()}
    | {"utf8", "ascii", "latin1", "hex", "big", "little", "fips1863", "deterministicrfc6979"}
)
