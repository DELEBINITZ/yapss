from common import http_client, web_utils
from engine.runner import run_templates

HTTP = {"http": {"timeout": 2, "retries": 0, "backoff_factor": 0, "verify": False, "proxy_env": "CUSTOM_HTTP_PROXY"}}

TMPL = ("id: %s\ninfo: {name: %s, severity: info, tags: [exposure]}\nports: [%d]\n"
        "requests:\n  - method: GET\n    path: ['{{BaseURL}}/%s']\n"
        "    matchers:\n      - {type: word, words: ['HIT']}\n")


def test_loads_from_seed_and_vendor_dirs(http_server, tmp_path):
    base, register = http_server
    port = int(base.rsplit(":", 1)[1])
    register("/seedpath", 200, body="HIT")
    register("/vendorpath", 200, body="HIT")

    seed = tmp_path / "seed"
    seed.mkdir()
    (seed / "a.yaml").write_text(TMPL % ("seed-one", "seed-one", port, "seedpath"))
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "b.yaml").write_text(TMPL % ("vendor-one", "vendor-one", port, "vendorpath"))

    cfg = dict(HTTP)
    cfg["engine"] = {"enabled": True, "templates_dir": str(seed),
                     "extra_templates_dirs": [str(vendor)], "tag_allowlist": ["exposure"]}
    web_utils.clear_cache()
    session = http_client.get_session(cfg)
    acc = http_client.RequestAccounting()
    ids = {f["issue_name"] for f in run_templates("127.0.0.1", [port], [], session, acc, "s", cfg)}
    assert "seed-one" in ids and "vendor-one" in ids


def test_seed_id_wins_over_vendor_duplicate(http_server, tmp_path):
    base, register = http_server
    port = int(base.rsplit(":", 1)[1])
    register("/seedpath", 200, body="HIT")
    seed = tmp_path / "seed"
    seed.mkdir()
    (seed / "a.yaml").write_text(TMPL % ("dup", "seed-dup", port, "seedpath"))
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "b.yaml").write_text(TMPL % ("dup", "vendor-dup", port, "seedpath"))
    cfg = dict(HTTP)
    cfg["engine"] = {"enabled": True, "templates_dir": str(seed),
                     "extra_templates_dirs": [str(vendor)], "tag_allowlist": ["exposure"]}
    web_utils.clear_cache()
    session = http_client.get_session(cfg)
    acc = http_client.RequestAccounting()
    findings = run_templates("127.0.0.1", [port], [], session, acc, "s2", cfg)
    dup = [f for f in findings if f["issue_name"] == "dup"]
    assert len(dup) == 1  # de-duplicated by id
