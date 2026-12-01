import os
import time

os.environ.setdefault("SCAN_ID", "test-scan")
os.environ.setdefault("secret_file_name", "x")
os.environ.setdefault("asm_api_host", "http://asm.local")
os.environ.setdefault("asm_api_key", "key")
os.environ.setdefault("CLIENT_ID", "client")
os.environ.setdefault("YAPSS_LOG_DIR", "/tmp/yapss-test-logs")

import pytest  # noqa: E402

import worker  # noqa: E402
from common import fingerprint, http_client, web_utils  # noqa: E402
from engine.runner import run_templates  # noqa: E402
from yapss import YAPSS  # noqa: E402

HTTP = {"timeout": 7, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "CUSTOM_HTTP_PROXY"}

CFG_PLUGIN = (
    "def run(asset, ports, config):\n"
    "    return {'issue_name': 'cfgprobe', 'issue_details': [{\n"
    "        'scan_id_seen': config.get('_scan_id'),\n"
    "        'timeout_seen': config.get('http', {}).get('timeout'),\n"
    "        'has_interactsh': 'interactsh' in config,\n"
    "    }]}\n"
)


class _FP(object):
    technologies = []
    recon_failed = False


# ---- C1: plugins must receive the runtime config (proxy/scan_id/interactsh) ----
def test_plugin_receives_runtime_config(tmp_path, monkeypatch):
    pdir = tmp_path / "plugins"
    (pdir / "cfgp").mkdir(parents=True)
    (pdir / "cfgp" / "main.py").write_text(CFG_PLUGIN)
    (pdir / "cfgp" / "config.yaml").write_text("assets: [ip_address]\nports: [80]\n")
    monkeypatch.setattr(fingerprint, "fingerprint", lambda *a, **k: _FP())
    cfg = {
        "plugins": {"plugins_dir": str(pdir), "enabled_plugins": ["cfgp"]},
        "engine": {"enabled": False},
        "http": HTTP,
        "interactsh": {"enabled": False, "server": ""},
        "egress_health": {"fail_ratio": 0.8, "min_requests": 5},
        "runner": {"per_check_timeout": 5, "global_budget": 30},
    }
    result = YAPSS(cfg).run_scan("1.2.3.4", "ip_address", [80], scan_id="SID")
    detail = result["findings"]["cfgp"]["issue_details"][0]
    assert detail["scan_id_seen"] == "SID"
    assert detail["timeout_seen"] == 7
    assert detail["has_interactsh"] is True


# ---- I1: engine run bounded by global deadline ----
def test_engine_respects_deadline(http_server, tmp_path):
    base, register = http_server
    port = int(base.rsplit(":", 1)[1])
    register("/x", 200, body="VULN")
    tdir = tmp_path / "t"
    tdir.mkdir()
    (tdir / "a.yaml").write_text(
        "id: d1\ninfo: {name: d1, severity: info, tags: [exposure]}\nports: [%d]\n"
        "requests:\n  - method: GET\n    path: ['{{BaseURL}}/x']\n"
        "    matchers:\n      - {type: word, words: ['VULN']}\n" % port
    )
    cfg = {"engine": {"enabled": True, "templates_dir": str(tdir), "tag_allowlist": ["exposure"]}, "http": HTTP}
    web_utils.clear_cache()
    session = http_client.get_session(cfg)
    acc = http_client.RequestAccounting()
    out = run_templates("127.0.0.1", [port], [], session, acc, "sid", cfg, deadline=time.time() - 1)
    assert out == []
    assert acc.total() == 0  # nothing probed past the deadline


# ---- I2: idempotency dedup key ----
def test_format_data_has_dedup_key():
    records = {"p": {"issue_name": "iss", "issue_details": [{"issue_result": "x", "port": "443"}]}}
    out = worker.format_data(records, "scan1", "host", False)
    assert out[0]["issue_data"][0]["dedup_key"] == "scan1:host:iss:443"


# ---- I3: degraded belongs inside issue_data, not as a top-level record field ----
def test_degraded_inside_issue_data_not_toplevel():
    records = {"p": {"issue_name": "iss", "issue_details": [{"issue_result": "x"}]}}
    out = worker.format_data(records, "s", "h", True)
    assert "degraded" not in out[0]
    assert out[0]["issue_data"][0]["scan_degraded"] is True


# ---- M2: env guard must raise (not a strippable assert) ----
def test_require_env_raises_runtime_error(monkeypatch):
    monkeypatch.delenv("asm_api_key", raising=False)
    with pytest.raises(RuntimeError):
        worker._require_env()
