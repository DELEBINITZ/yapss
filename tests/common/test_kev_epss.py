from common import kev_epss


def setup_function(_):
    kev_epss.configure()  # reset to default vendored paths


def test_kev_hit():
    assert kev_epss.lookup("CVE-2021-44228")["kev"] is True


def test_epss_value():
    epss = kev_epss.lookup("CVE-2021-44228")["epss"]
    assert isinstance(epss, float)
    assert epss > 0.9


def test_severity_escalates_on_kev():
    assert kev_epss.severity("CVE-2021-44228", "high") == "critical"


def test_miss_is_safe():
    assert kev_epss.lookup("CVE-9999-00000") == {"kev": False, "epss": None}
    assert kev_epss.severity("CVE-9999-00000", "medium") == "medium"
