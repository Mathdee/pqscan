"""Behaviour that distinguishes a syntax-tree scanner from a regex one."""
from pathlib import Path

from pqscan.scanner import scan_file, scan_path


def scan(tmp_path, name, code):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(code)
    return scan_file(p, name)


def test_comment_docstring_and_names_are_not_findings(tmp_path):
    code = '''"""rsa.generate_private_key(65537, 2048) is documented here."""
from cryptography.hazmat.primitives.asymmetric import rsa
# rsa.generate_private_key(65537, 2048)
rsa_docs = "see rsa.generate_private_key"
def generate_rsa_key_pair_doc(): return "RSA"
'''
    assert scan(tmp_path, "a.py", code) == []


def test_import_alias_resolved(tmp_path):
    code = "from cryptography.hazmat.primitives.asymmetric import rsa as _r\n_r.generate_private_key(65537, 3072)\n"
    (f,) = scan(tmp_path, "a.py", code)
    assert f.algorithm == "RSA" and f.parameter == "3072"


def test_full_module_import_and_dotted_call(tmp_path):
    code = "import cryptography.hazmat.primitives.asymmetric.rsa as m\nm.generate_private_key(65537, 2048)\n"
    assert len(scan(tmp_path, "a.py", code)) == 1


def test_unrelated_local_named_rsa_not_flagged(tmp_path):
    assert scan(tmp_path, "a.py", "rsa = make()\nrsa.generate_private_key(1, 2)\n") == []


def test_module_constant_resolved_for_jwt(tmp_path):
    code = "import jwt\nALG = 'RS256'\njwt.encode({}, k, algorithm=ALG)\n"
    assert scan(tmp_path, "a.py", code)[0].algorithm == "RSA (JWT)"


def test_dead_code_is_low(tmp_path):
    code = "from cryptography.hazmat.primitives.asymmetric import ec\nif False:\n    ec.ECDH()\n"
    (f,) = scan(tmp_path, "a.py", code)
    assert f.context == "dead" and f.severity == "low"


def test_ignore_comment_suppresses(tmp_path):
    code = "from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDH()  # pqscan: ignore\n"
    assert scan(tmp_path, "a.py", code) == []


def test_js_destructured_alias_and_multiline(tmp_path):
    code = ("const { generateKeyPairSync: gk } = require('crypto');\n"
            "const kp = gk('rsa', {\n  modulusLength: 4096,\n});\n")
    (f,) = scan(tmp_path, "a.js", code)
    assert (f.line, f.end_line, f.parameter) == (2, 4, "4096")


def test_js_template_string_and_comment_ignored(tmp_path):
    code = "const crypto = require('crypto');\n// crypto.generateKeyPairSync('rsa')\nconst s = `crypto.generateKeyPairSync('rsa')`;\n"
    assert scan(tmp_path, "a.js", code) == []


def test_js_unresolved_keypair_type_is_low_confidence(tmp_path):
    code = "const crypto = require('crypto');\nfunction gen(t) { return crypto.generateKeyPairSync(t, {}); }\n"
    (f,) = scan(tmp_path, "a.js", code)
    assert f.confidence == "low" and f.algorithm == "UNKNOWN-ASYMMETRIC"


def test_jsx_tsx_parse(tmp_path):
    code = "import jwt from 'jsonwebtoken';\nexport const A = () => <div>{jwt.sign({}, k, { algorithm: 'ES256' })}</div>;\n"
    assert len(scan(tmp_path, "a.tsx", code)) == 1


def test_ranking_and_context(tmp_path):
    py = "from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding\n"
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src/kex.py").write_text(py + "ec.ECDH()\n")
    (tmp_path / "src/sig.py").write_text(py + "ec.ECDSA(h)\n")
    (tmp_path / "tests/test_x.py").write_text(py + "padding.OAEP(mgf=1, algorithm=2, label=None)\n")
    got = scan_path(tmp_path)
    assert [f.usage for f in got] == ["key_exchange", "signature", "encryption"]
    assert [f.severity for f in got] == ["high", "medium", "low"]
    assert got[-1].context == "test"
    assert all(f.context == "production" for f in scan_path(tmp_path, include_context=False))


def test_symlink_escaping_root_is_skipped(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.py").write_text("from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDH()\n")
    root = tmp_path / "root"
    root.mkdir()
    Path(root / "link.py").symlink_to(outside / "x.py")
    Path(root / "linkdir").symlink_to(outside, target_is_directory=True)
    assert scan_path(root) == []


def test_stable_ids_and_line_independent_fingerprint(tmp_path):
    code = "from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDH()\n"
    a = scan(tmp_path, "a.py", code)[0]
    b = scan(tmp_path, "a.py", code)[0]
    c = scan(tmp_path, "a.py", "\n\n" + code)[0]
    assert a.id == b.id and a.id != c.id and a.fingerprint == c.fingerprint


def test_pqscanignore_and_exclude(tmp_path):
    code = "from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDH()\n"
    for d in ("src", "bench/corpus", "gen"):
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "a.py").write_text(code)
    assert len(scan_path(tmp_path)) == 3
    (tmp_path / ".pqscanignore").write_text("# generated and benchmark code\nbench/\n")
    assert sorted(f.path for f in scan_path(tmp_path)) == ["gen/a.py", "src/a.py"]
    assert [f.path for f in scan_path(tmp_path, exclude=["gen"])] == ["src/a.py"]
