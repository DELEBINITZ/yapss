import time

from common import fingerprint
from yapss import YAPSS

RETURN_P1 = ("def run(asset, ports, config):\n"
             "    return {'issue_name': '%s', 'issue_details': [{'issue_result': 'ok'}]}\n")
HUNG = ("import time\n"
        "def run(asset, ports, config):\n"
        "    time.sleep(5)\n"
        "    return {'issue_name': 'hung', 'issue_details': []}\n")


def _plugin(tmp_path, name, main_src, cfg):
    d = tmp_path / name
    d.mkdir()
    (d / "main.py").write_text(main_src)
    (d / "config.yaml").write_text(cfg)


def _config(tmp_path, enabled):
    return {
        "plugins": {"plugins_dir": str(tmp_path), "enabled_plugins": enabled},
        "engine": {"enabled": False},
        "fingerprint": {"enabled": True, "data": "data/fingerprints.json"},
        "http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "CUSTOM_HTTP_PROXY"},
        "egress_health": {"fail_ratio": 0.8, "min_requests": 5},
        "runner": {"per_check_timeout": 1, "global_budget": 30},
    }


class _FP(object):
    def __init__(self, technologies, recon_failed):
        self.technologies = technologies
        self.recon_failed = recon_failed


def test_drains_all_results(tmp_path, monkeypatch):
    for n in ("p1", "p2", "p3"):
        _plugin(tmp_path, n, RETURN_P1 % n, "assets: [ip_address]\nports: [80]\n")
    monkeypatch.setattr(fingerprint, "fingerprint", lambda *a, **k: _FP([], False))
    scanner = YAPSS(_config(tmp_path, ["p1", "p2", "p3"]))
    result = scanner.run_scan("1.2.3.4", "ip_address", [80])
    assert set(result["findings"].keys()) == {"p1", "p2", "p3"}
    assert result["degraded"] is False


def test_degraded_on_recon_failure(tmp_path, monkeypatch):
    _plugin(tmp_path, "p1", RETURN_P1 % "p1", "assets: [ip_address]\nports: [80]\n")
    monkeypatch.setattr(fingerprint, "fingerprint", lambda *a, **k: _FP([], True))
    scanner = YAPSS(_config(tmp_path, ["p1"]))
    result = scanner.run_scan("1.2.3.4", "ip_address", [80])
    assert result["degraded"] is True


def test_tech_gated_skipped_when_tech_absent(tmp_path, monkeypatch):
    _plugin(tmp_path, "pok", RETURN_P1 % "pok", "assets: [ip_address]\nports: [80]\n")
    _plugin(tmp_path, "pcitrix", RETURN_P1 % "pcitrix",
            "assets: [ip_address]\nports: [80]\ntechnologies: [citrix-netscaler]\n")
    monkeypatch.setattr(fingerprint, "fingerprint", lambda *a, **k: _FP([], False))
    scanner = YAPSS(_config(tmp_path, ["pok", "pcitrix"]))
    result = scanner.run_scan("1.2.3.4", "ip_address", [80])
    assert "pok" in result["findings"]
    assert "pcitrix" not in result["findings"]


def test_hung_plugin_terminated(tmp_path, monkeypatch):
    _plugin(tmp_path, "fast", RETURN_P1 % "fast", "assets: [ip_address]\nports: [80]\n")
    _plugin(tmp_path, "hung", HUNG, "assets: [ip_address]\nports: [80]\n")
    monkeypatch.setattr(fingerprint, "fingerprint", lambda *a, **k: _FP([], False))
    scanner = YAPSS(_config(tmp_path, ["fast", "hung"]))
    start = time.time()
    result = scanner.run_scan("1.2.3.4", "ip_address", [80])
    elapsed = time.time() - start
    assert result["findings"]["fast"]["issue_name"] == "fast"
    assert elapsed < 5  # the 5s-sleeping plugin was terminated, not waited on
