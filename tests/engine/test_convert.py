from engine.convert import convert_nuclei
from engine.template import parse_template

SUPPORTED = {
    "id": "CVE-2021-12345-demo",
    "info": {"name": "Demo", "severity": "high", "tags": ["cve", "wordpress"],
             "classification": {"cve-id": "CVE-2021-12345"}},
    "http": [{
        "method": "GET",
        "path": ["{{BaseURL}}/wp-login.php"],
        "matchers-condition": "and",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["WordPress"]},
        ],
    }],
}


def test_converts_supported_template():
    out = convert_nuclei(SUPPORTED, fingerprint_keys={"wordpress", "nginx"})
    assert out is not None
    # result must be a valid engine template
    t = parse_template(out)
    assert t.id == "CVE-2021-12345-demo"
    assert t.cve == "CVE-2021-12345"
    assert "cve" in t.tags
    assert t.fingerprint == {"technologies": ["wordpress"]}  # tag matched the fingerprint DB
    assert t.requests[0]["matchers"][0]["type"] == "status"


def test_rejects_code_protocol():
    doc = {"id": "x", "info": {"tags": ["cve"]}, "code": [{"engine": ["sh"]}]}
    assert convert_nuclei(doc) is None


def test_rejects_unsupported_matcher_type():
    doc = {"id": "x", "info": {"tags": ["cve"]},
           "http": [{"path": ["{{BaseURL}}/"], "matchers": [{"type": "binary", "binary": ["ffd8"]}]}]}
    assert convert_nuclei(doc) is None


def test_accepts_dsl_matcher():
    doc = {"id": "x", "info": {"tags": ["cve"]},
           "http": [{"path": ["{{BaseURL}}/"], "matchers": [{"type": "dsl", "dsl": ["status_code==200"]}]}]}
    out = convert_nuclei(doc)
    assert out is not None
    assert out["requests"][0]["matchers"][0]["type"] == "dsl"


def test_accepts_raw_request():
    doc = {"id": "x", "info": {"tags": ["cve"]},
           "http": [{"raw": ["GET / HTTP/1.1\nHost: {{Hostname}}"], "matchers": [{"type": "status", "status": [200]}]}]}
    out = convert_nuclei(doc)
    assert out is not None and out["requests"][0]["raw"]


def test_rejects_negative_matcher():
    doc = {"id": "x", "info": {"tags": ["cve"]},
           "http": [{"path": ["{{BaseURL}}/"],
                     "matchers": [{"type": "word", "words": ["err"], "negative": True}]}]}
    assert convert_nuclei(doc) is None


def test_rejects_intrusive_tags():
    doc = {"id": "x", "info": {"tags": ["fuzzing", "dast"]},
           "http": [{"path": ["{{BaseURL}}/"], "matchers": [{"type": "status", "status": [200]}]}]}
    assert convert_nuclei(doc) is None


def test_part_response_maps_to_all():
    doc = {"id": "x", "info": {"tags": ["exposure"]},
           "http": [{"path": ["{{BaseURL}}/"],
                     "matchers": [{"type": "word", "part": "response", "words": ["foo"]}]}]}
    out = convert_nuclei(doc)
    assert out["requests"][0]["matchers"][0]["part"] == "all"
