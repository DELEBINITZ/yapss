import os

os.environ.setdefault("SCAN_ID", "test-scan")
os.environ.setdefault("secret_file_name", "x")
os.environ.setdefault("asm_api_host", "http://asm.local")
os.environ.setdefault("asm_api_key", "key")
os.environ.setdefault("CLIENT_ID", "client")
os.environ.setdefault("YAPSS_LOG_DIR", "/tmp/yapss-test-logs")

import pytest  # noqa: E402

import worker  # noqa: E402


def test_normalize_ports_strings():
    assert worker.normalize_ports(["443", "80"]) == [443, 80]


def test_normalize_ports_rejects_junk():
    with pytest.raises(Exception):
        worker.normalize_ports(["443", "abc"])


def test_format_data_attaches_kev_epss():
    records = {"snow": {"issue_name": "servicenow_x",
                        "issue_details": [{"issue_result": "hit", "port": "443", "cve": "CVE-2021-44228"}]}}
    out = worker.format_data(records, "scan1", "1.2.3.4", False)
    assert out and out[0]["issue_name"] == "servicenow_x"
    assert out[0]["issue_data"][0]["kev"] is True
    assert isinstance(out[0]["issue_data"][0]["epss"], float)


def test_format_data_skips_error_records():
    records = {"boom": {"error": "crashed"}}
    assert worker.format_data(records, "s", "a", False) == []


def test_insert_reraises_on_failure(monkeypatch):
    monkeypatch.setattr(worker, "_INSERT_BACKOFF", 0)

    class FakeResp(object):
        ok = False
        status_code = 500
        text = "err"

    monkeypatch.setattr(worker.requests, "post", lambda *a, **k: FakeResp())
    with pytest.raises(Exception):
        worker.insert_in_issue_tracker_table("asset", [{"x": 1}])
