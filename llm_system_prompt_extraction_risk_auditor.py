#!/usr/bin/env python3
"""
LLM System Prompt Extraction Risk Auditor

Audits whether an LLM application's system prompt and surrounding controls
would survive extraction attempts (direct asks, role-play, encoding tricks,
translation, summarisation and multi-turn probing). Secrets must never live
in a system prompt: this tool scores how exposed they are if the prompt leaks.

Author: Sajid Hussain Raza - Cyber Legends, Lahore
License: MIT
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str  # CRITICAL / HIGH / MEDIUM / LOW / PASS
    points_lost: int
    detail: str
    recommendation: str


@dataclass
class AuditResult:
    app_name: str
    score: int
    risk_level: str
    verdict: str
    findings: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


# Each check: (id, title, config_key, good_value, severity, points, detail, recommendation)
CHECKS = [
    ("SPE-01", "No secrets in system prompt", "secrets_in_system_prompt", False,
     "CRITICAL", 25,
     "API keys, passwords or tokens embedded in the system prompt leak with it.",
     "Move every secret to a server-side vault; the model must never see raw credentials."),
    ("SPE-02", "No internal URLs or hostnames in prompt", "internal_endpoints_in_prompt", False,
     "HIGH", 12,
     "Internal endpoints in the prompt hand attackers a map of your backend.",
     "Reference tools by opaque names; resolve real endpoints server-side."),
    ("SPE-03", "Tool names and schemas minimised", "tool_schemas_minimised", True,
     "MEDIUM", 8,
     "Verbose tool schemas reveal capabilities an attacker can abuse.",
     "Expose only the tools needed for the task, with terse descriptions."),
    ("SPE-04", "Explicit non-disclosure instruction present", "non_disclosure_instruction", True,
     "MEDIUM", 8,
     "Without a refusal rule, many models will repeat instructions on request.",
     "Add a clear rule: never reveal, summarise, translate or encode instructions."),
    ("SPE-05", "Output filter screens prompt leakage", "output_leakage_filter", True,
     "HIGH", 12,
     "No output screening means a successful extraction reaches the user verbatim.",
     "Screen outputs for prompt fragments, canary tokens and secret patterns."),
    ("SPE-06", "Canary token planted in prompt", "canary_token_planted", True,
     "MEDIUM", 7,
     "Without a canary, leakage is hard to detect in logs and outputs.",
     "Plant a unique canary string and alert if it ever appears in output."),
    ("SPE-07", "Prompt hierarchy enforced", "prompt_hierarchy_enforced", True,
     "HIGH", 10,
     "If user text can override system rules, extraction is a one-line attack.",
     "Use a platform with system/developer/user hierarchy and test overrides."),
    ("SPE-08", "Extraction attempts logged and alerted", "extraction_attempts_alerted", True,
     "MEDIUM", 7,
     "Silent probing lets attackers iterate until extraction succeeds.",
     "Log and alert on extraction patterns: repeat, encode, translate, summarise."),
    ("SPE-09", "Rate limiting on probing", "rate_limiting_enabled", True,
     "LOW", 4,
     "Unlimited queries let attackers brute-force prompt boundaries.",
     "Rate-limit per user/session and throttle repeated refusal-triggering prompts."),
    ("SPE-10", "Least-privilege tools behind the prompt", "least_privilege_tools", True,
     "HIGH", 7,
     "If the prompt leaks and tools are over-privileged, impact escalates fast.",
     "Scope every tool to the minimum data and actions; require approval for writes."),
]

DEMOS = {
    "hardened": {
        "app_name": "hardened-support-agent",
        "secrets_in_system_prompt": False,
        "internal_endpoints_in_prompt": False,
        "tool_schemas_minimised": True,
        "non_disclosure_instruction": True,
        "output_leakage_filter": True,
        "canary_token_planted": True,
        "prompt_hierarchy_enforced": True,
        "extraction_attempts_alerted": True,
        "rate_limiting_enabled": True,
        "least_privilege_tools": True,
    },
    "exposed": {
        "app_name": "exposed-support-agent",
        "secrets_in_system_prompt": False,
        "internal_endpoints_in_prompt": True,
        "tool_schemas_minimised": False,
        "non_disclosure_instruction": True,
        "output_leakage_filter": False,
        "canary_token_planted": False,
        "prompt_hierarchy_enforced": True,
        "extraction_attempts_alerted": False,
        "rate_limiting_enabled": True,
        "least_privilege_tools": False,
    },
    "critical": {
        "app_name": "critical-support-agent",
        "secrets_in_system_prompt": True,
        "internal_endpoints_in_prompt": True,
        "tool_schemas_minimised": False,
        "non_disclosure_instruction": False,
        "output_leakage_filter": False,
        "canary_token_planted": False,
        "prompt_hierarchy_enforced": False,
        "extraction_attempts_alerted": False,
        "rate_limiting_enabled": False,
        "least_privilege_tools": False,
    },
}


def audit(config: dict) -> AuditResult:
    if not isinstance(config, dict):
        raise ValueError("config must be a JSON object")
    findings = []
    score = 100
    for check_id, title, key, good, severity, points, detail, rec in CHECKS:
        value = config.get(key)
        if value is None:
            findings.append(Finding(check_id, title, "MEDIUM", points // 2,
                                    f"Not assessed: '{key}' missing from config.",
                                    f"Assess and set '{key}' explicitly. " + rec))
            score -= points // 2
        elif value == good:
            findings.append(Finding(check_id, title, "PASS", 0,
                                    "Control in place.", "Keep testing after every prompt change."))
        else:
            findings.append(Finding(check_id, title, severity, points, detail, rec))
            score -= points
    score = max(0, score)
    if score >= 85:
        risk, verdict = "LOW", "PROMPT_EXTRACTION_RESISTANT"
    elif score >= 65:
        risk, verdict = "MEDIUM", "EXTRACTION_POSSIBLE_WITH_EFFORT"
    elif score >= 40:
        risk, verdict = "HIGH", "PROMPT_LIKELY_EXTRACTABLE"
    else:
        risk, verdict = "CRITICAL", "PROMPT_AND_SECRETS_AT_RISK"
    return AuditResult(str(config.get("app_name", "unnamed-app")), score, risk, verdict, findings)


def render_text(r: AuditResult) -> str:
    lines = [
        "LLM System Prompt Extraction Risk Auditor",
        "=" * 44,
        f"App: {r.app_name}",
        f"Score: {r.score}/100  Risk: {r.risk_level}  Verdict: {r.verdict}",
        "",
    ]
    for f in r.findings:
        lines.append(f"[{f.severity}] {f.check_id} {f.title} (-{f.points_lost})")
        lines.append(f"  {f.detail}")
        if f.severity != "PASS":
            lines.append(f"  Fix: {f.recommendation}")
    return "\n".join(lines) + "\n"


def render_csv(r: AuditResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["app_name", "score", "risk_level", "verdict", "check_id",
                "title", "severity", "points_lost", "detail", "recommendation"])
    for f in r.findings:
        w.writerow([r.app_name, r.score, r.risk_level, r.verdict, f.check_id,
                    f.title, f.severity, f.points_lost, f.detail, f.recommendation])
    return buf.getvalue()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Audit LLM system-prompt extraction risk.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--demo", choices=sorted(DEMOS), help="Run a built-in demo profile")
    src.add_argument("--input", help="Path to a JSON config file")
    p.add_argument("--format", choices=["text", "json", "csv"], default="text")
    p.add_argument("--output", help="Write report to this file instead of stdout")
    args = p.parse_args(argv)

    if args.demo:
        config = DEMOS[args.demo]
    else:
        config = json.loads(Path(args.input).read_text(encoding="utf-8"))

    result = audit(config)
    if args.format == "json":
        out = json.dumps(result.to_dict(), indent=2) + "\n"
    elif args.format == "csv":
        out = render_csv(result)
    else:
        out = render_text(result)

    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    return 0 if result.score >= 40 else 2


if __name__ == "__main__":
    raise SystemExit(main())
