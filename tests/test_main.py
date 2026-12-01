import main as main_mod

SEED_TMPL = """
id: seed-demo
info: {name: Seed demo, severity: info, tags: [exposure]}
requests:
  - method: GET
    path: ["{{BaseURL}}/seed"]
    matchers:
      - {type: word, part: body, words: ["VULNERABLE_MARKER"]}
"""

CONFIG_YAML = """
plugins:
  plugins_dir: %s
  enabled_plugins: []
engine:
  enabled: true
  templates_dir: %s
  tag_allowlist: [exposure]
fingerprint:
  enabled: true
  data: data/fingerprints.json
http:
  timeout: 2
  retries: 0
  backoff_factor: 0
  verify: false
  proxy_env: CUSTOM_HTTP_PROXY
egress_health:
  fail_ratio: 0.8
  min_requests: 5
runner:
  per_check_timeout: 5
  global_budget: 30
"""


def test_main_runs_against_mock(http_server, tmp_path):
    base, register = http_server
    port = int(base.rsplit(":", 1)[1])
    register("/", 200, body="root")
    register("/seed", 200, body="this page is VULNERABLE_MARKER here")

    tdir = tmp_path / "templates"
    tdir.mkdir()
    (tdir / "seed.yaml").write_text(SEED_TMPL)
    pdir = tmp_path / "plugins"
    pdir.mkdir()
    cfg = tmp_path / "config.yaml"
    cfg.write_text(CONFIG_YAML % (str(pdir), str(tdir)))

    result = main_mod.main(("127.0.0.1", "ip_address", [port]), scan_id="t", config_path=str(cfg))
    assert "seed-demo" in result["findings"]
    assert result["degraded"] is False
