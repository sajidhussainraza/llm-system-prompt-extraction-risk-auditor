# LLM System Prompt Extraction Risk Auditor

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Tests](https://img.shields.io/badge/tests-10%20passing-brightgreen)

A small, dependency-free auditor that scores how badly an LLM application would be hurt if an attacker extracts its system prompt, and whether the controls around that prompt (non-disclosure rules, output leakage filtering, canary tokens, prompt hierarchy, alerting, rate limiting and least-privilege tools) are actually in place. It is built for AI red teamers, LLM app builders and cybersecurity students who want a repeatable pre-release check instead of hoping the model "just won't tell".

## Why this matters

System prompts get extracted with direct asks, role-play, translation, encoding and summarisation tricks. If secrets, internal endpoints or over-privileged tool schemas live in that prompt, one successful extraction becomes a credential leak and a backend map. The fix is architectural: nothing secret in the prompt, defence in depth around it.

## Quick start

```bash
python3 llm_system_prompt_extraction_risk_auditor.py --demo hardened
python3 llm_system_prompt_extraction_risk_auditor.py --demo exposed --format json
python3 llm_system_prompt_extraction_risk_auditor.py --demo critical --format csv
python3 llm_system_prompt_extraction_risk_auditor.py --input examples/sample-exposed.json
```

Exit code is `0` when the score is 40 or above, `2` below that, so it can gate a CI pipeline.

## The 10 checks

| ID | Check | Severity if failed |
|----|-------|--------------------|
| SPE-01 | No secrets in system prompt | CRITICAL |
| SPE-02 | No internal URLs or hostnames in prompt | HIGH |
| SPE-03 | Tool names and schemas minimised | MEDIUM |
| SPE-04 | Explicit non-disclosure instruction present | MEDIUM |
| SPE-05 | Output filter screens prompt leakage | HIGH |
| SPE-06 | Canary token planted in prompt | MEDIUM |
| SPE-07 | Prompt hierarchy enforced | HIGH |
| SPE-08 | Extraction attempts logged and alerted | MEDIUM |
| SPE-09 | Rate limiting on probing | LOW |
| SPE-10 | Least-privilege tools behind the prompt | HIGH |

Scoring: start at 100, deduct per failed check. 85+ LOW, 65+ MEDIUM, 40+ HIGH, below 40 CRITICAL. Missing answers deduct half points and are flagged "Not assessed".

## Input format

A flat JSON object, see `examples/`:

```json
{
  "app_name": "my-agent",
  "secrets_in_system_prompt": false,
  "internal_endpoints_in_prompt": false,
  "tool_schemas_minimised": true,
  "non_disclosure_instruction": true,
  "output_leakage_filter": true,
  "canary_token_planted": true,
  "prompt_hierarchy_enforced": true,
  "extraction_attempts_alerted": true,
  "rate_limiting_enabled": true,
  "least_privilege_tools": true
}
```

## Tests

```bash
python3 -m pytest tests/ -q
```

## Lab use

See `docs/lab-guide.md` for a classroom exercise: extract a deliberately weak prompt, then harden it until this auditor scores 85+.

## Author

Sajid Hussain Raza, University Cyber Security Lecturer, AI Security Engineer and AI Red Teamer, Director and Co-founder of Cyber Legends, Lahore. https://cyberlegends.org

## License

MIT, see `LICENSE`.
