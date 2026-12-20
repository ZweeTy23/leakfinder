import json
import subprocess

import pytest

from leakfinder.cli import main
from leakfinder.scanner import scan_text, entropy, redact

# Obviously fake values, assembled at runtime so this file never matches a rule itself.
AWS = "AKIA" + "FAKEFAKEFAKEFAKE"
GH = "ghp_" + "x" * 36
JWT = "eyJ" + "fakeheader" + ".eyJ" + "fakepayload" + ".fakesignature"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
GENERIC = 'api_key = "' + "aB3$kL9#mQ2&zX7!pR5w" + '"'


@pytest.mark.parametrize("text,rule", [
    (f"key={AWS}", "aws-access-key"),
    (f"t={GH}", "github-token"),
    (PEM, "private-key"),
    (f"auth: {JWT}", "jwt"),
    (GENERIC, "generic-secret"),
])
def test_detects(text, rule):
    assert rule in {f.rule for f in scan_text(text)}


def test_low_entropy_generic_ignored():
    assert scan_text('password = "aaaaaaaaaaaaaaaaaaaa"') == []


def test_inline_ignore():
    assert scan_text(f"key={AWS}  # leakfinder:ignore") == []


def test_redaction():
    f = scan_text(f"key={AWS}")[0]
    assert AWS not in f.snippet and AWS[:4] in f.snippet
    assert redact("abc") == "***"


def test_entropy():
    assert entropy("aaaa") == 0 and entropy("abcd") == 2


def test_cli_exit_codes_and_formats(tmp_path, capsys):
    (tmp_path / "a.txt").write_text(f"key={AWS}\n")
    assert main(["scan", str(tmp_path)]) == 1
    assert AWS not in capsys.readouterr().out
    assert main(["scan", str(tmp_path), "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["count"] == 1 and data["findings"][0]["line"] == 1
    assert main(["scan", str(tmp_path), "--format", "sarif"]) == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"][0]["ruleId"] == "aws-access-key"
    assert main(["scan", str(tmp_path / "missing")]) == 2


def test_clean_and_ignore_file(tmp_path):
    (tmp_path / "ok.txt").write_text("nothing here\n")
    assert main(["scan", str(tmp_path)]) == 0
    (tmp_path / "bad.env").write_text(f"k={AWS}\n")
    assert main(["scan", str(tmp_path)]) == 1
    (tmp_path / ".leakignore").write_text("# comment\n*.env\n")
    assert main(["scan", str(tmp_path)]) == 0


def test_binary_skipped(tmp_path):
    (tmp_path / "b.bin").write_bytes(b"\0" + AWS.encode())
    assert main(["scan", str(tmp_path)]) == 0


def _git(repo, *a):
    subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True)


def test_staged_and_hook(tmp_path):
    _git(tmp_path, "init")
    assert main(["install-hook", str(tmp_path)]) == 0
    assert (tmp_path / ".git" / "hooks" / "pre-commit").exists()
    (tmp_path / "s.txt").write_text(f"k={AWS}\n")
    assert main(["scan", "--staged", str(tmp_path)]) == 0
    _git(tmp_path, "add", "s.txt")
    assert main(["scan", "--staged", str(tmp_path)]) == 1


def test_hook_not_git(tmp_path):
    assert main(["install-hook", str(tmp_path)]) == 2