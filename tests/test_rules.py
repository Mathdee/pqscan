"""One passing (should flag) and one failing (should not flag) case per rule, plus a coverage guard."""
import pytest

from pqscan.engine import load_rules
from pqscan.scanner import scan_file

A = "from cryptography.hazmat.primitives.asymmetric import "
CASES = {
    "PY-CRYPTOGRAPHY-RSA-KEYGEN": ("a.py", A + "rsa\nk = rsa.generate_private_key(65537, 2048)\n",
                                   A + "rsa\n# rsa.generate_private_key(65537, 2048)\nrsa_docs = 'rsa.generate_private_key()'\n"),
    "PY-CRYPTOGRAPHY-RSA-OAEP": ("a.py", A + "padding\np = padding.OAEP(mgf=1, algorithm=2, label=None)\n",
                                 A + "padding\np = padding.MGF1(h)\n"),
    "PY-CRYPTOGRAPHY-RSA-PSS": ("a.py", A + "padding\np = padding.PSS(mgf=1, salt_length=2)\n", "PSS = 1\np = PSS(1)\n"),
    "PY-CRYPTOGRAPHY-RSA-PKCS1V15": ("a.py", A + "padding\np = padding.PKCS1v15()\n", "p = PKCS1v15()\n"),
    "PY-CRYPTOGRAPHY-EC-KEYGEN": ("a.py", A + "ec\nk = ec.generate_private_key(ec.SECP256R1())\n",
                                  "class ec:\n    pass\nk = ec.generate_private_key(1)\n"),
    "PY-CRYPTOGRAPHY-ECDSA": ("a.py", A + "ec\ns = ec.ECDSA(h)\n", "ECDSA_ENABLED = False\n"),
    "PY-CRYPTOGRAPHY-ECDH": ("a.py", A + "ec\ns = k.exchange(ec.ECDH(), peer)\n", "# ec.ECDH()\n"),
    "PY-CRYPTOGRAPHY-DH": ("a.py", A + "dh\np = dh.generate_parameters(generator=2, key_size=2048)\n", "dh = 1\n"),
    "PY-CRYPTOGRAPHY-DSA": ("a.py", A + "dsa\nk = dsa.generate_private_key(key_size=2048)\n", "dsa = 'dsa.generate_private_key(1)'\n"),
    "PY-CRYPTOGRAPHY-X25519": ("a.py", "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nk = X25519PrivateKey.generate()\n",
                               "class X25519PrivateKey: pass\nk = X25519PrivateKey.generate()\n"),
    "PY-CRYPTOGRAPHY-EDDSA": ("a.py", "from cryptography.hazmat.primitives.asymmetric import ed25519\nk = ed25519.Ed25519PrivateKey.generate()\n",
                              "k = ed25519.Ed25519PrivateKey.generate()\n"),
    "PY-PYCRYPTODOME-RSA-KEYGEN": ("a.py", "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n", "RSA = 1\nk = RSA.generate(2048)\n"),
    "PY-PYCRYPTODOME-ECC-KEYGEN": ("a.py", "from Cryptodome.PublicKey import ECC\nk = ECC.generate(curve='P-256')\n", "# ECC.generate()\n"),
    "PY-PYCRYPTODOME-RSA-OAEP": ("a.py", "from Crypto.Cipher import PKCS1_OAEP\nc = PKCS1_OAEP.new(key)\n", "c = PKCS1_OAEP.new(key)\n"),
    "PY-PYCRYPTODOME-RSA-SIG": ("a.py", "from Crypto.Signature import pkcs1_15\ns = pkcs1_15.new(key)\n", "s = pkcs1_15.new(key)\n"),
    "PY-PYCRYPTODOME-DSS": ("a.py", "from Crypto.Signature import DSS\ns = DSS.new(key, 'fips-186-3')\n", "s = DSS.new(key)\n"),
    "PY-PYCRYPTODOME-ECDH": ("a.py", "from Crypto.Protocol import DH\nk = DH.key_agreement(static_priv=a, static_pub=b, kdf=f)\n", "k = DH.key_agreement()\n"),
    "PY-RSA-LIB-KEYGEN": ("a.py", "import rsa\npub, priv = rsa.newkeys(2048)\n", "pub, priv = rsa.newkeys(2048)\n"),
    "PY-RSA-LIB-ENCRYPT": ("a.py", "import rsa\nc = rsa.encrypt(b'x', pub)\n", "c = rsa.encrypt(b'x', pub)\n"),
    "PY-RSA-LIB-SIGN": ("a.py", "import rsa\ns = rsa.sign(b'x', priv, 'SHA-256')\n", "s = rsa.sign(b'x', priv, 'SHA-256')\n"),
    "PY-ECDSA-LIB-KEYGEN": ("a.py", "import ecdsa\nk = ecdsa.SigningKey.generate(curve=ecdsa.NIST256p)\n", "k = ecdsa.SigningKey.generate()\n"),
    "PY-JWT-ENCODE": ("a.py", "import jwt\nt = jwt.encode({}, key, algorithm='RS256')\n", "import jwt\nt = jwt.encode({}, key, algorithm='HS256')\n"),
    "PY-JWT-DECODE": ("a.py", "import jwt\nd = jwt.decode(t, key, algorithms=['ES256', 'RS256'])\n", "import jwt\nd = jwt.decode(t, key, algorithms=['HS256'])\n"),
    "PY-CRYPTOGRAPHY-SIGN-OUTER": ("a.py", "from cryptography.hazmat.primitives import hashes\nsig = key.sign(data, hashes.SHA256())\n",
                                   "from cryptography.hazmat.primitives import hashes\nd = hashes.Hash(hashes.SHA256())\n"),
    "PY-PARAMIKO-RSAKEY": ("a.py", "import paramiko\nk = paramiko.RSAKey.generate(2048)\n", "k = RSAKey.generate(2048)\n"),
    "PY-PARAMIKO-ECDSAKEY": ("a.py", "import paramiko\nk = paramiko.ECDSAKey.generate()\n", "import paramiko\nk = paramiko.ECDSAKey.from_private_key_file('f')\n"),
    "PY-PARAMIKO-DSSKEY": ("a.py", "import paramiko\nk = paramiko.DSSKey.generate(1024)\n", "import paramiko\nk = paramiko.DSSKey(filename='f')\n"),
    "PY-PARAMIKO-ED25519KEY": ("a.py", "import paramiko\nk = paramiko.Ed25519Key.generate()\n", "import paramiko\nk = paramiko.Ed25519Key(filename='f')\n"),
    "PY-PARAMIKO-SIGN": ("a.py", "m = key.sign_ssh_data(blob, 'rsa-sha2-256')\n", "m = key.sign_data(blob)\n"),
    "PY-XMLSEC-DSIG": ("a.py", "import xmlsec\nctx = xmlsec.DSigCtx()\n", "ctx = DSigCtx()\n"),
    "PY-XMLSEC-RSA-SIG": ("a.py", "import xmlsec\nt = xmlsec.TransformRsaSha256\n", "t = xmlsec.TransformRsaSha256\n"),
    "PY-XMLSEC-RSA-ENC": ("a.py", "import xmlsec\nt = xmlsec.TransformRsaOaep\n", "import xmlsec\nt = xmlsec.TransformAes128Cbc\n"),
    "PY-JOSEPY-RSA": ("a.py", "import josepy as jose\nalg = jose.RS256\n", "import josepy as jose\nalg = jose.HS256\n"),
    "PY-JOSEPY-EC": ("a.py", "import josepy as jose\nalg = jose.ES256\n", "alg = jose.ES256\n"),
    "PY-DH-MODEXP": ("kex.py", "# Diffie-Hellman key exchange\ndef f(self):\n    return pow(self.g, self.x, self.p)\n", "def f(self):\n    return pow(self.base, self.exp, self.m)\n"),
    "PY-JOSEPY-JWS-SIGN": ("a.py", "import josepy as jose\nj = jose.JWS.sign(payload, key=k, alg=a)\n", "j = jose.JWS.sign(payload)\n"),
    "JS-JWS-SIGN": ("a.js", "const jws = require('jws');\njws.sign({ header: { alg: 'ES256' }, payload: p, privateKey: k });\n",
                    "const jws = require('jws');\njws.sign({ header: { alg: 'HS256' }, payload: p, secret: k });\n"),
    "JS-NODE-KEYPAIR": ("a.js", "const crypto = require('crypto');\ncrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
                        "const crypto = require('crypto');\ncrypto.generateKeyPairSync('ml-kem-768');\ncrypto.generateKeySync('aes', { length: 256 });\n"),
    "JS-NODE-ECDH": ("a.js", "import crypto from 'node:crypto';\ncrypto.createECDH('secp256k1');\n", "// crypto.createECDH('x')\n"),
    "JS-NODE-DH": ("a.js", "const { createDiffieHellman } = require('crypto');\ncreateDiffieHellman(2048);\n", "createDiffieHellman(2048);\n"),
    "JS-NODE-RSA-ENCRYPT": ("a.js", "const crypto = require('crypto');\ncrypto.publicEncrypt(k, b);\n", "const s = 'crypto.publicEncrypt(k, b)';\n"),
    "JS-NODE-RSA-LEGACY-SIG": ("a.js", "const crypto = require('crypto');\ncrypto.privateEncrypt(k, b);\n", "const s = 'crypto.privateEncrypt(k, b)';\n"),
    "JS-NODE-SIGN": ("a.js", "const crypto = require('crypto');\ncrypto.createSign('RSA-SHA256');\n", "const crypto = require('crypto');\ncrypto.createHash('sha256');\n"),
    "JS-NODE-SIGN-ONESHOT": ("a.js", "const crypto = require('crypto');\ncrypto.sign(null, data, key);\n", "const crypto = require('crypto');\ncrypto.randomBytes(8);\n"),
    "JS-JWT-SIGN": ("a.js", "const jwt = require('jsonwebtoken');\njwt.sign(p, k, { algorithm: 'RS256' });\n",
                    "const jwt = require('jsonwebtoken');\njwt.sign(p, k, { algorithm: 'HS256' });\n"),
    "JS-JOSE-KEYPAIR": ("a.ts", "import { generateKeyPair } from 'jose';\nawait generateKeyPair('ES256');\n", "import { generateKeyPair } from 'jose';\nawait generateKeyPair('HS256');\n"),
    "JS-JOSE-HEADER": ("a.ts", "new SignJWT({}).setProtectedHeader({ alg: 'RS256' });\n", "new SignJWT({}).setProtectedHeader({ alg: 'HS256' });\n"),
    "JS-WEBCRYPTO-GENERATEKEY": ("a.ts", "await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);\n",
                                 "await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);\n"),
    "JS-WEBCRYPTO-USE": ("a.ts", "const a = { name: 'Ed25519' } as const;\nawait crypto.subtle.sign(a, k, d);\n",
                         "await crypto.subtle.sign('HMAC', k, d);\n"),
    "JS-FORGE-KEYGEN": ("a.js", "const forge = require('node-forge');\nforge.pki.rsa.generateKeyPair({ bits: 2048 });\n", "forge.pki.rsa.generateKeyPair();\n"),
    "JS-NODE-RSA-LIB": ("a.js", "const NodeRSA = require('node-rsa');\nconst k = new NodeRSA({ b: 2048 });\n", "const k = new NodeRSA({ b: 2048 });\n"),
    "CFG-JWT-ALG": ("app.yaml", "jwt:\n  algorithm: RS256\n", "jwt:\n  algorithm: HS256\n"),
    "CFG-TLS-ECDH-CURVE": ("nginx.conf", "ssl_ecdh_curve prime256v1:secp384r1;\n", "ssl_ecdh_curve X25519MLKEM768:X25519;\n# ssl_ecdh_curve prime256v1;\n"),
    "CFG-TLS-GROUPS": ("tls.conf", "groups = x25519:secp256r1\n", "groups = X25519MLKEM768:x25519\n"),
}


def _scan(tmp_path, name, code):
    p = tmp_path / name
    p.write_text(code)
    return scan_file(p, name)


def test_every_rule_has_a_case():
    assert {r["id"] for r in load_rules()} == set(CASES), "add a pass/fail case for every rule"


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_rule_flags_positive_case(tmp_path, rule_id):
    name, pos, _ = CASES[rule_id]
    assert rule_id in {f.rule_id for f in _scan(tmp_path, name, pos)}


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_rule_ignores_negative_case(tmp_path, rule_id):
    name, _, neg = CASES[rule_id]
    assert rule_id not in {f.rule_id for f in _scan(tmp_path, name, neg)}


def test_config_jwt_rule_requires_a_real_key_value_position(tmp_path):
    prose = '{"snippet": "t = jwt.encode({}, k, algorithm=\'ES256\')"}\n# algorithm: RS256\nnote = "algorithm: RS256"\n'
    assert _scan(tmp_path, "out.json", prose) == []
    for ok in ['{"alg": "RS256"}\n', 'JWT_ALGORITHM=ES256\n', '- algorithm: PS256\n', 'signing_alg = "EdDSA"\n']:
        assert [f.rule_id for f in _scan(tmp_path, "x.toml" if "=" in ok else "x.yaml", ok)] == ["CFG-JWT-ALG"], ok


def test_padding_is_reported_on_the_sign_call(tmp_path):
    code = A + "padding\nsig = key.sign(\n    data,\n    padding.PKCS1v15(),\n    h,\n)\n"
    f = [x for x in _scan(tmp_path, "a.py", code) if x.rule_id == "PY-CRYPTOGRAPHY-RSA-PKCS1V15"]
    assert [x.line for x in f] == [2]  # the key.sign( line, not the padding line


def test_padding_outside_sign_stays_on_its_own_line(tmp_path):
    f = _scan(tmp_path, "a.py", A + "padding\nx = 1\np = padding.PKCS1v15()\n")
    assert [x.line for x in f] == [3]


def test_generic_signature_not_duplicated_when_specific_rule_hits(tmp_path):
    code = ("from cryptography.hazmat.primitives import hashes\n" + A + "padding\n"
            "sig = key.sign(d, padding.PKCS1v15(), hashes.SHA256())\n")
    rules = [x.rule_id for x in _scan(tmp_path, "a.py", code)]
    assert "PY-CRYPTOGRAPHY-RSA-PKCS1V15" in rules and "PY-CRYPTOGRAPHY-SIGN-OUTER" not in rules


def test_hash_outside_sign_or_verify_is_not_flagged(tmp_path):
    code = "from cryptography.hazmat.primitives import hashes\nh = foo(hashes.SHA256())\nm = hmac.HMAC(k, hashes.SHA256())\n"
    assert _scan(tmp_path, "a.py", code) == []


def test_pow_needs_dh_style_names_and_crypto_context(tmp_path):
    # ordinary modular arithmetic: wrong names
    assert _scan(tmp_path, "a.py", "import hashlib\nx = pow(base, exp, mod)\n") == []
    # right names but nothing crypto-like in the file
    assert _scan(tmp_path, "m.py", "def f(g, x, p):\n    return pow(g, x, p)\n") == []
    # DH-style names in a key-exchange file
    assert any(x.rule_id == "PY-DH-MODEXP" for x in _scan(tmp_path, "k.py", "import hashlib\nK = pow(self.f, self.x, self.P)\n"))
