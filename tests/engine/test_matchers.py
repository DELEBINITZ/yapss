from common.web_utils import CachedResponse
from engine.matchers import evaluate


def resp(status=200, headers=None, body=""):
    return CachedResponse(status, headers or {}, body, "http://t/")


def test_status_match():
    assert evaluate([{"type": "status", "status": [200]}], "and", resp(200)) is True
    assert evaluate([{"type": "status", "status": [200]}], "and", resp(404)) is False


def test_word_and_all_present():
    m = [{"type": "word", "words": ["alpha", "beta"], "condition": "and"}]
    assert evaluate(m, "and", resp(body="alpha and beta")) is True
    assert evaluate(m, "and", resp(body="only alpha")) is False


def test_word_or():
    m = [{"type": "word", "words": ["x", "y"], "condition": "or"}]
    assert evaluate(m, "and", resp(body="has y here")) is True


def test_regex_body():
    m = [{"type": "regex", "regex": [r"v\d+"], "part": "body"}]
    assert evaluate(m, "and", resp(body="version v12")) is True
    assert evaluate(m, "and", resp(body="no version")) is False


def test_header_part():
    m = [{"type": "header", "key": "Server", "value": "nginx"}]
    assert evaluate(m, "and", resp(headers={"Server": "nginx/1.25"})) is True
    assert evaluate(m, "and", resp(headers={})) is False


def test_dsl_matcher():
    m = [{"type": "dsl", "dsl": ['contains(body, "ok")', "status_code == 200"], "condition": "and"}]
    assert evaluate(m, "and", resp(status=200, body="ok here")) is True
    assert evaluate(m, "and", resp(status=404, body="ok here")) is False


def test_top_condition_and_vs_or():
    m = [{"type": "status", "status": [200]}, {"type": "word", "words": ["x"]}]
    r = resp(status=200, body="nope")
    assert evaluate(m, "and", r) is False
    assert evaluate(m, "or", r) is True
