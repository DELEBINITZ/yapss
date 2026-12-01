from common import secrets


def _names(text):
    return {f["name"] for f in secrets.scan_text(text)}


def test_aws_akia_matches():
    assert "aws-access-key-id" in _names("key = AKIAIOSFODNN7EXAMPLE end")


def test_google_aiza_matches():
    assert "google-api-key" in _names("key=" + "AIza" + "0" * 35)


def test_slack_xoxb_matches():
    # obviously-fake fixture: matches our detector, not GitHub's real-token pattern
    assert "slack-token" in _names("token xoxb-SLACKEXAMPLETOKENPLACEHOLDER end")


def test_low_entropy_rejected():
    # structurally an AWS key but all-same body -> filtered by entropy
    assert "aws-access-key-id" not in _names("AKIAAAAAAAAAAAAAAAAA")


def test_no_global_lowercasing():
    # uppercase key embedded in mixed-case page must survive (the critical bug)
    page = "<html>Some Mixed Case Text AKIAIOSFODNN7EXAMPLE more text</html>"
    assert "aws-access-key-id" in _names(page)


def test_expanded_detectors():
    assert "gitlab-pat" in _names("token=glpat-ABCDEFGHIJ1234567890")
    assert "sendgrid-key" in _names("SG." + "A" * 22 + "." + "B" * 43)
    assert "slack-app-token" in _names("xapp-1-A01B2C3D4E5-1234567890123-abcdefabcdef0123456789")
    assert "jwt" in _names("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456")
    assert "digitalocean-token" in _names("dop_v1_" + "a" * 64)
