import pytest

from engine.template import TemplateError, applicable, load_templates, parse_template

VALID_YAML = """
id: demo
info:
  name: Demo
  severity: low
  tags: [exposure]
requests:
  - method: GET
    path: ["{{BaseURL}}/x"]
    matchers:
      - {type: status, status: [200]}
"""


def test_loads_valid_yaml(tmp_path):
    (tmp_path / "t.yaml").write_text(VALID_YAML)
    templates = load_templates(str(tmp_path))
    assert len(templates) == 1
    assert templates[0].id == "demo"


def test_rejects_code_protocol():
    with pytest.raises(TemplateError):
        parse_template({"id": "x", "info": {}, "code": [{"engine": ["sh"]}]})


def test_applicable_port_gate():
    t = parse_template({"id": "x", "info": {}, "ports": [443], "requests": []})
    assert applicable(t, [443, 80], []) is True
    assert applicable(t, [80], []) is False


def test_applicable_fingerprint_gate():
    t = parse_template({"id": "x", "info": {}, "fingerprint": {"technologies": ["citrix-netscaler"]}, "requests": []})
    assert applicable(t, [443], ["citrix-netscaler"]) is True
    assert applicable(t, [443], ["nginx"]) is False


def test_no_gate_applies_everywhere():
    t = parse_template({"id": "x", "info": {}, "requests": []})
    assert applicable(t, [1234], []) is True
