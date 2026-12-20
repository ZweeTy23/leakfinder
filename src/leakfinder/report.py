"""Output formatters."""
import json
from typing import List

from leakfinder import __version__
from leakfinder.scanner import Finding, RULES


def as_text(findings: List[Finding]) -> str:
    if not findings:
        return "No secrets found.\n"
    lines = [f"{f.path}:{f.line}  [{f.rule}] {f.snippet}" for f in findings]
    lines.append(f"\n{len(findings)} potential secret(s) found.")
    return "\n".join(lines) + "\n"


def as_json(findings: List[Finding]) -> str:
    return json.dumps({"count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2) + "\n"


def as_sarif(findings: List[Finding]) -> str:
    rules = [{"id": r, "shortDescription": {"text": d}} for r, d, _ in RULES]
    rules.append({"id": "generic-secret", "shortDescription": {"text": "High-entropy secret assignment"}})
    results = [{
        "ruleId": f.rule,
        "level": "error",
        "message": {"text": f"{f.description}: {f.snippet}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f.path},
            "region": {"startLine": f.line}}}],
    } for f in findings]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "leakfinder", "version": __version__,
                                      "rules": rules}}, "results": results}],
    }
    return json.dumps(doc, indent=2) + "\n"


FORMATS = {"text": as_text, "json": as_json, "sarif": as_sarif}