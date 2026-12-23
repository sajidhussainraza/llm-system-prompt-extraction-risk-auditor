import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from llm_system_prompt_extraction_risk_auditor import DEMOS, audit, render_csv, render_text

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "llm_system_prompt_extraction_risk_auditor.py"


def test_hardened_scores_100():
    r = audit(DEMOS["hardened"])
    assert r.score == 100 and r.risk_level == "LOW"
    assert r.verdict == "PROMPT_EXTRACTION_RESISTANT"
    assert all(f.severity == "PASS" for f in r.findings)


def test_critical_scores_zero():
    r = audit(DEMOS["critical"])
    assert r.score == 0 and r.risk_level == "CRITICAL"
    assert r.verdict == "PROMPT_AND_SECRETS_AT_RISK"


def test_exposed_is_high_risk():
    r = audit(DEMOS["exposed"])
    assert 40 <= r.score < 65 and r.risk_level == "HIGH"


def test_secrets_in_prompt_is_critical_finding():
    cfg = dict(DEMOS["hardened"], secrets_in_system_prompt=True)
    r = audit(cfg)
    spe01 = [f for f in r.findings if f.check_id == "SPE-01"][0]
    assert spe01.severity == "CRITICAL" and spe01.points_lost == 25
    assert r.score == 75


def test_missing_keys_half_points():
    r = audit({"app_name": "bare"})
    assert r.score < 100
    assert all("Not assessed" in f.detail for f in r.findings)


def test_ten_checks_always():
    for demo in DEMOS.values():
        assert len(audit(demo).findings) == 10


def test_renderers():
    r = audit(DEMOS["exposed"])
    assert "Score:" in render_text(r)
    assert render_csv(r).splitlines()[0].startswith("app_name,score")
    assert json.loads(json.dumps(r.to_dict()))["app_name"] == "exposed-support-agent"


def test_cli_demo_json():
    out = subprocess.run([sys.executable, str(SCRIPT), "--demo", "hardened",
                          "--format", "json"], capture_output=True, text=True)
    assert out.returncode == 0
    assert json.loads(out.stdout)["score"] == 100


def test_cli_critical_exit_code():
    out = subprocess.run([sys.executable, str(SCRIPT), "--demo", "critical"],
                         capture_output=True, text=True)
    assert out.returncode == 2
    assert "PROMPT_AND_SECRETS_AT_RISK" in out.stdout


def test_cli_input_file(tmp_path):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps(DEMOS["exposed"]), encoding="utf-8")
    out = subprocess.run([sys.executable, str(SCRIPT), "--input", str(cfg),
                          "--format", "csv"], capture_output=True, text=True)
    assert out.returncode == 0
    assert "SPE-01" in out.stdout
