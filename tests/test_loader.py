import sys

try:
    import queue
except ImportError:  # pragma: no cover
    import Queue as queue

sys.path.insert(0, ".")
from loader import PluginsLoader


def _make_plugin(tmp_path, name, main_src, cfg_src):
    d = tmp_path / name
    d.mkdir()
    (d / "main.py").write_text(main_src)
    (d / "config.yaml").write_text(cfg_src)
    return str(d)


def test_plugin_crash_puts_error_record(tmp_path):
    d = _make_plugin(tmp_path, "boomplugin",
                     "def run(asset, ports, config):\n    raise ValueError('boom')\n",
                     "assets: [ip_address]\nports: [80]\n")
    plugin = PluginsLoader().load_plugin(d)
    q = queue.Queue()
    plugin.run("1.2.3.4", [80], q)  # must NOT raise
    item = q.get_nowait()
    assert "boomplugin" in item
    assert "error" in item["boomplugin"]
    assert "boom" in item["boomplugin"]["error"]


def test_skipped_recorded_on_bad_config(tmp_path):
    base = tmp_path / "base"
    base.mkdir()
    bad = base / "nope"
    bad.mkdir()
    (bad / "main.py").write_text("def run(a, p, c):\n    return {}\n")  # no config.yaml
    loader = PluginsLoader()
    loader.load_plugins(str(base), ["nope"])
    assert any(name == "nope" for name, _reason in loader.skipped)


def test_technologies_loaded(tmp_path):
    d = _make_plugin(tmp_path, "techplugin",
                     "def run(asset, ports, config):\n    return {}\n",
                     "assets: [domain]\nports: [443]\ntechnologies: [citrix-netscaler]\n")
    plugin = PluginsLoader().load_plugin(d)
    assert plugin.config.get("technologies") == ["citrix-netscaler"]
