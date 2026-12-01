from engine.dsl import evaluate_dsl

CTX = {"body": "Hello ADMIN panel", "status_code": 200, "content_length": 17,
       "header": "Server: nginx", "all_headers": "Server: nginx"}


def test_contains_and_status():
    assert evaluate_dsl('contains(body, "ADMIN") && status_code == 200', CTX) is True
    assert evaluate_dsl('contains(body, "nope") && status_code == 200', CTX) is False


def test_or_and_not():
    assert evaluate_dsl('contains(body, "nope") || status_code == 200', CTX) is True
    assert evaluate_dsl('!contains(body, "nope")', CTX) is True


def test_len_and_compare():
    assert evaluate_dsl('len(body) > 5', CTX) is True
    assert evaluate_dsl('len(body) > 1000', CTX) is False


def test_to_lower_regex():
    assert evaluate_dsl('contains(to_lower(body), "admin")', CTX) is True
    assert evaluate_dsl('regex("ngin[xX]", header)', CTX) is True


def test_unsupported_returns_false_not_crash():
    assert evaluate_dsl('some_unknown_func(body)', CTX) is False
    assert evaluate_dsl('this is not valid ((', CTX) is False


def test_sandbox_blocks_dangerous():
    # no builtins / imports / attribute access allowed -> safe False, never executes
    assert evaluate_dsl('__import__("os").system("echo pwned")', CTX) is False
    assert evaluate_dsl('body.__class__', CTX) is False
    assert evaluate_dsl('open("/etc/passwd")', CTX) is False
