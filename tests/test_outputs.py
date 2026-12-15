"""SARIF, CBOM (validated against the CycloneDX 1.6 JSON schema), CLI and baseline gating."""
import json
import os
import sys

import pytest

from pqscan import cli
from pqscan.cbom import to_cbom
from pqscan.sarif import to_sarif
from pqscan.scanner import scan_path

SRC = """import jwt
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
k = rsa.generate_private_key(65537, 2048)
e = padding.OAEP(mgf=1, algorithm=2, label=None)
x = ec.ECDH()
t = jwt.encode({}, k, algorithm='ES256')
"""


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app.py").write_text(SRC)
    return tmp_path


def _cbom_validator():
    jsonschema = pytest.importorskip("jsonschema")
    pytest.importorskip("referencing")
    cyclonedx = pytest.importorskip("cyclonedx")
    res = os.path.join(os.path.dirname(cyclonedx.__file__), "schema", "_res")

    def load(name):
        return json.load(open(os.path.join(res, name)))
    schema = load("bom-1.6.SNAPSHOT.schema.json")
    from referencing import Registry, Resource
    reg = Registry()
    for uri, name in [("spdx.schema.json", "spdx.SNAPSHOT.schema.json"),
                      ("jsf-0.82.schema.json", "jsf-0.82.SNAPSHOT.schema.json"),
                      ("cryptography-defs.schema.json", "cryptography-defs.SNAPSHOT.schema.json")]:
        reg = reg.with_resource(uri, Resource.from_contents(load(name)))
    return jsonschema.Draft7Validator(schema, registry=reg)


def test_cbom_validates_against_cyclonedx_1_6_schema(repo):
    cbom = to_cbom(scan_path(repo), target="demo")
    errors = sorted(_cbom_validator().iter_errors(cbom), key=str)
    assert not errors, [e.message for e in errors[:3]]
    assert cbom["specVersion"] == "1.6" and cbom["components"]
    assert all(c["type"] == "cryptographic-asset" for c in cbom["components"])


def test_cbom_schema_rejects_garbage():
    bad = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "nope"}]}
    assert list(_cbom_validator().iter_errors(bad))


def test_sarif_structure(repo):
    s = to_sarif(scan_path(repo))
    run = s["runs"][0]
    assert s["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "pqscan"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    for r in run["results"]:
        assert r["ruleId"] in rule_ids and r["level"] in ("error", "warning", "note")
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "app.py" and loc["region"]["startLine"] >= 1
        assert "pqscan/v1" in r["partialFingerprints"]


def test_cli_json_then_baseline_gating(repo, tmp_path, capsys):
    base = tmp_path / "base.json"
    assert cli.main(["scan", str(repo), "--format", "json", "-o", str(base)]) == 0
    assert cli.main(["scan", str(repo), "--baseline", str(base), "--fail-on", "low"]) == 0  # nothing new
    (repo / "new.py").write_text("from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDH()\n")
    assert cli.main(["scan", str(repo), "--baseline", str(base), "--fail-on", "high"]) == 1  # new high
    assert cli.main(["scan", str(repo), "--fail-on", "high"]) == 1  # no baseline: existing highs count


def test_cli_fail_on_threshold(repo):
    sig_only = repo / "sig"
    sig_only.mkdir()
    (sig_only / "s.py").write_text("from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDSA(h)\n")
    assert cli.main(["scan", str(sig_only), "--fail-on", "high"]) == 0
    assert cli.main(["scan", str(sig_only), "--fail-on", "medium"]) == 1


def test_cli_missing_path():
    assert cli.main(["scan", "/definitely/not/here"]) == 2


@pytest.mark.skipif(sys.platform == "win32", reason="posix paths")
def test_text_report_lists_ranked_findings(repo, capsys):
    cli.main(["scan", str(repo)])
    out = capsys.readouterr().out
    assert out.index("HIGH") < out.index("MEDIUM") and "findings:" in out
