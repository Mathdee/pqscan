"""The PR gate script, run against a real git history: only NEW findings may fail the build."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "scripts" / "pr_gate.sh"
ECDH = "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.ECDH()\n"
pytestmark = pytest.mark.skipif(not shutil.which("git") or not shutil.which("bash"), reason="needs git and bash")


def git(cwd, *a):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "t@example.com")
    git(tmp_path, "config", "user.name", "t")
    (tmp_path / "app.py").write_text("print('hello')\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def gate(repo, base, fail_on="high"):
    bindir = str(Path(sys.executable).parent)
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(repo), "PYTHONPATH": str(Path(__file__).parent.parent / "src")}
    cli = repo / "pqscan"
    cli.write_text(f"#!/bin/sh\nexec {sys.executable} -m pqscan.cli \"$@\"\n")
    cli.chmod(0o755)
    env["PATH"] = f"{repo}:{env['PATH']}"
    return subprocess.run(["bash", str(SCRIPT), ".", base, fail_on, "out.sarif"], cwd=repo, env=env,
                          capture_output=True, text=True)


def test_new_high_finding_fails_and_sarif_lists_everything(repo):
    base = git(repo, "rev-parse", "HEAD")
    (repo / "kex.py").write_text(ECDH)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "add ecdh")
    r = gate(repo, base)
    assert r.returncode == 1, r.stdout + r.stderr
    sarif = json.loads((repo / "out.sarif").read_text())
    assert len(sarif["runs"][0]["results"]) == 1


def test_existing_findings_do_not_fail_and_moving_code_is_not_new(repo):
    (repo / "kex.py").write_text(ECDH)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "ecdh already present")
    base = git(repo, "rev-parse", "HEAD")
    (repo / "kex.py").write_text("\n\n# moved down\n" + ECDH)   # same code, new line numbers
    (repo / "readme.txt").write_text("docs\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "unrelated change")
    assert gate(repo, base).returncode == 0


def test_severity_threshold_and_new_directory(repo):
    base = git(repo, "rev-parse", "HEAD")
    (repo / "sig.py").write_text("from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDSA(h)\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "ecdsa")
    assert gate(repo, base, "high").returncode == 0      # signature is medium
    assert gate(repo, base, "medium").returncode == 1


def test_bad_base_sha_falls_back_to_all_findings(repo):
    (repo / "kex.py").write_text(ECDH)
    r = gate(repo, "0000000000000000000000000000000000000000")
    assert r.returncode == 1 and "cannot check out" in r.stderr
