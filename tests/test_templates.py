"""The migration templates are only labeled verified=True because these tests run them against the real libraries.

Python templates need liboqs-python (pip install liboqs-python; it builds liboqs on first import).
JavaScript templates need node and npm, and install pinned @noble packages into a temp directory.
"""
import importlib.util
import shutil
import subprocess
import sys
import textwrap
from importlib import resources
from pathlib import Path

import pytest

from pqscan.fixes import propose_fix
from pqscan.scanner import scan_file

TPL = Path(str(resources.files("pqscan").joinpath("templates")))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, TPL / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def oqs():
    return pytest.importorskip("oqs")


def test_python_hybrid_kex_roundtrip(oqs):
    m = _load("hybrid_kex")
    r = m.Responder()
    x_pub, ct, key_a = m.initiate(r.x_public, r.kem_public)
    key_b = r.finish(x_pub, ct)
    assert key_a == key_b and len(key_a) == 32
    r2 = m.Responder()  # a different responder derives a different key
    assert r2.finish(x_pub, ct) != key_a


def test_python_kem_pke_roundtrip_and_tamper(oqs):
    m = _load("kem_pke")
    kem, pub = m.new_recipient()
    blob = m.seal(pub, b"attack at dawn", aad=b"hdr")
    assert m.open_sealed(kem, blob, aad=b"hdr") == b"attack at dawn"
    from cryptography.exceptions import InvalidTag
    with pytest.raises(InvalidTag):
        m.open_sealed(kem, blob[:-1] + bytes([blob[-1] ^ 1]), aad=b"hdr")


def test_python_mldsa_sign_verify(oqs):
    m = _load("mldsa_sig")
    signer, pub = m.keygen()
    sig = m.sign(signer, b"msg")
    assert m.verify(pub, b"msg", sig) and not m.verify(pub, b"other", sig)


NODE = shutil.which("node") and shutil.which("npm")
JS_TEST = textwrap.dedent("""
    import assert from 'node:assert/strict';
    import * as kex from './hybrid_kex.mjs';
    import * as pke from './kem_pke.mjs';
    import * as sig from './mldsa_sig.mjs';
    const r = kex.responderKeys();
    const i = kex.initiate(r.x.publicKey, r.kem.publicKey);
    assert.deepEqual(Buffer.from(kex.finish(r, i.xPublic, i.cipherText)), Buffer.from(i.key));
    const rec = pke.newRecipient();
    const blob = pke.seal(rec.publicKey, Buffer.from('attack at dawn'), Buffer.from('hdr'));
    assert.equal(pke.openSealed(rec.secretKey, blob, Buffer.from('hdr')).toString(), 'attack at dawn');
    blob[blob.length - 1] ^= 1;
    assert.throws(() => pke.openSealed(rec.secretKey, blob, Buffer.from('hdr')));
    const k = sig.keygen(); const m = new TextEncoder().encode('msg');
    const s = sig.sign(m, k.secretKey);
    assert.ok(sig.verify(s, m, k.publicKey));
    assert.ok(!sig.verify(s, new TextEncoder().encode('other'), k.publicKey));
    console.log('js templates ok');
""")


@pytest.mark.skipif(not NODE, reason="node/npm not available")
def test_javascript_templates_roundtrip(tmp_path):
    for n in ("hybrid_kex.mjs", "kem_pke.mjs", "mldsa_sig.mjs"):
        shutil.copy(TPL / n, tmp_path / n)
    (tmp_path / "check.mjs").write_text(JS_TEST)
    (tmp_path / "package.json").write_text('{"type":"module","private":true}')
    inst = subprocess.run(["npm", "install", "--no-audit", "--no-fund", "--silent", "@noble/post-quantum@0.8.0",
                           "@noble/curves@2.5.0", "@noble/hashes@2.5.0"], cwd=tmp_path, capture_output=True, text=True)
    if inst.returncode:
        pytest.skip("npm install failed (offline?): " + inst.stderr[-200:])
    run = subprocess.run(["node", "check.mjs"], cwd=tmp_path, capture_output=True, text=True)
    assert run.returncode == 0 and "js templates ok" in run.stdout, run.stderr


def _finding(tmp_path, name, code):
    p = tmp_path / name
    p.write_text(code)
    return scan_file(p, name)[0]


def test_propose_fix_picks_language_and_labels_honestly(tmp_path):
    py = _finding(tmp_path, "a.py", "from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDH()\n")
    js = _finding(tmp_path, "a.js", "const crypto = require('crypto');\ncrypto.createECDH('secp256k1');\n")
    jwt = _finding(tmp_path, "b.py", "import jwt\njwt.encode({}, k, algorithm='RS256')\n")
    cfg = _finding(tmp_path, "nginx.conf", "ssl_ecdh_curve prime256v1;\n")
    fpy, fjs, fjwt, fcfg = (propose_fix(x) for x in (py, js, jwt, cfg))
    assert fpy["template_language"] == "python" and "oqs" in fpy["template"] and fpy["verified"]
    assert fjs["template_language"] == "javascript" and "ml_kem768" in fjs["template"] and fjs["verified"]
    assert fjwt["template"] is None and not fjwt["verified"] and "no finalized" in fjwt["summary"].lower()
    assert "X25519MLKEM768" in fcfg["template"] and not fcfg["verified"]
    assert all(f["diff"].startswith("--- ") for f in (fpy, fjs, fjwt, fcfg))


def test_python_template_files_parse():
    for p in TPL.glob("*.py"):
        compile(p.read_text(), str(p), "exec")  # syntax check even when oqs is unavailable
    assert sys.version_info >= (3, 10)
