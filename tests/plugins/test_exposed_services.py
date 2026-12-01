import importlib.util
import os


def _load(name):
    path = os.path.join("plugins", name, "main.py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_redis_unauth():
    mod = _load("exposed_services")
    assert mod.classify("redis", b"+PONG\r\n")["kind"] == "unauth-redis"
    assert mod.classify("redis", b"-NOAUTH Authentication required.\r\n") is None  # auth on = not exposed


def test_memcached_exposed():
    mod = _load("exposed_services")
    assert mod.classify("memcached", b"STAT pid 123\r\nSTAT uptime 5\r\n")["kind"] == "exposed-memcached"
    assert mod.classify("memcached", b"ERROR\r\n") is None


def test_rsync_exposed():
    mod = _load("exposed_services")
    assert mod.classify("rsync", b"@RSYNCD: 31.0\n")["kind"] == "exposed-rsync"
    assert mod.classify("rsync", b"garbage") is None


def test_vnc_exposed():
    mod = _load("exposed_services")
    assert mod.classify("vnc", b"RFB 003.008\n")["kind"] == "exposed-vnc"
    assert mod.classify("vnc", b"HTTP/1.1 200") is None


def test_docker_api_exposed():
    mod = _load("exposed_services")
    assert mod.classify("docker", '{"ApiVersion":"1.41","Os":"linux"}')["kind"] == "exposed-docker-api"
    assert mod.classify("docker", "not docker") is None


def test_elasticsearch_exposed():
    mod = _load("exposed_services")
    body = '{"name":"es","cluster_name":"prod","version":{"lucene_version":"9.1.0"}}'
    assert mod.classify("elasticsearch", body)["kind"] == "exposed-elasticsearch"
    assert mod.classify("elasticsearch", "{}") is None


def test_snmp_public():
    mod = _load("exposed_services")
    assert mod.classify("snmp", b"\x30\x29\x02\x01\x00\x04\x06public")["kind"] == "snmp-public-community"
    assert mod.classify("snmp", b"") is None
