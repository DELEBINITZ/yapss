import importlib.util
import os


def _load(name):
    path = os.path.join("plugins", name, "main.py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_assess_all_missing():
    mod = _load("dns_audit")
    kinds = {i["kind"] for i in mod.assess({"txt": [], "dmarc": [], "dnssec": False, "axfr": []})}
    assert {"missing-spf", "missing-dmarc", "missing-dnssec"} <= kinds


def test_assess_weak_dmarc():
    mod = _load("dns_audit")
    facts = {"txt": ["v=spf1 include:_spf.example.com ~all"],
             "dmarc": ["v=DMARC1; p=none"], "dnssec": True, "axfr": []}
    kinds = {i["kind"] for i in mod.assess(facts)}
    assert "weak-dmarc" in kinds
    assert "missing-spf" not in kinds and "missing-dmarc" not in kinds


def test_assess_zone_transfer():
    mod = _load("dns_audit")
    facts = {"txt": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=reject"],
             "dnssec": True, "axfr": ["ns1 A 1.2.3.4", "www A 1.2.3.5"]}
    assert any(i["kind"] == "zone-transfer" for i in mod.assess(facts))


def test_assess_clean():
    mod = _load("dns_audit")
    facts = {"txt": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=reject"],
             "dnssec": True, "axfr": []}
    assert mod.assess(facts) == []
