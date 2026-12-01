"""Exposed / unauthenticated infra service detection (non-web).

Detection-only, read-only probes:
  - redis (PING -> +PONG with no auth), memcached (stats), rsync banner,
    VNC RFB banner, Docker remote API (/version), Elasticsearch (/), and
    SNMP default "public" community (v1 GET).
No writes, no commands that change state. Each probe is a single benign
request; results are classified by the pure ``classify`` function.
"""
import logging
import socket

logger = logging.getLogger(__name__)
ISSUE = "exposed_service"

# port -> (service, transport, http_path)
_PORT_MAP = {
    6379: ("redis", "tcp", None),
    11211: ("memcached", "tcp", None),
    873: ("rsync", "tcp", None),
    5900: ("vnc", "tcp", None),
    5901: ("vnc", "tcp", None),
    2375: ("docker", "http", "/version"),
    2376: ("docker", "http", "/version"),
    9200: ("elasticsearch", "http", "/"),
    161: ("snmp", "udp", None),
}

_TCP_PAYLOAD = {
    "redis": b"PING\r\n",
    "memcached": b"stats\r\n",
    "rsync": b"",   # banner-first
    "vnc": b"",     # banner-first
}

# A minimal SNMPv1 GET for sysDescr.0 with community "public".
_SNMP_GET = bytes(bytearray([
    0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
    0xa0, 0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e,
    0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
]))

_SEVERITY = {
    "unauth-redis": "critical", "exposed-memcached": "high", "exposed-rsync": "medium",
    "exposed-vnc": "high", "exposed-docker-api": "critical",
    "exposed-elasticsearch": "high", "snmp-public-community": "medium",
}


def classify(service, data):
    """Map a probe response to a finding dict, or None. ``data`` is bytes
    (tcp/udp/snmp) or str (http)."""
    if service == "redis":
        if data and b"+PONG" in data:
            return {"kind": "unauth-redis", "detail": "Redis responded to PING without auth"}
        return None
    if service == "memcached":
        if data and b"STAT " in data:
            return {"kind": "exposed-memcached", "detail": "memcached stats readable"}
        return None
    if service == "rsync":
        if data and data.startswith(b"@RSYNCD:"):
            return {"kind": "exposed-rsync", "detail": data.split(b"\n")[0].decode("latin-1")}
        return None
    if service == "vnc":
        if data and data.startswith(b"RFB 00"):
            return {"kind": "exposed-vnc", "detail": data.strip().decode("latin-1")}
        return None
    if service == "docker":
        if data and ('"ApiVersion"' in data or '"Containers"' in data):
            return {"kind": "exposed-docker-api", "detail": "Docker remote API reachable unauthenticated"}
        return None
    if service == "elasticsearch":
        if data and '"cluster_name"' in data and '"lucene_version"' in data:
            return {"kind": "exposed-elasticsearch", "detail": "Elasticsearch cluster info readable"}
        return None
    if service == "snmp":
        if data:
            return {"kind": "snmp-public-community", "detail": "SNMP responded to community 'public'"}
        return None
    return None


def _tcp(host, port, payload, timeout=5):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if payload:
                sock.sendall(payload)
            return sock.recv(2048)
    except Exception:
        return b""


def _udp_snmp(host, port, timeout=4):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(_SNMP_GET, (host, port))
        data, _ = sock.recvfrom(2048)
        sock.close()
        return data
    except Exception:
        return b""


def _http(host, port, path, config, timeout=5):
    scheme = "https" if port in (2376,) else "http"
    try:
        from common import http_client
        session = http_client.get_session(config)
        acc = http_client.RequestAccounting()
        resp = http_client.request(session, "GET", "%s://%s:%s%s" % (scheme, host, port, path),
                                   acc, timeout=timeout)
        return resp.text if resp is not None else ""
    except Exception:
        return ""


def run(asset, ports, config):
    details = []
    for port in ports:
        entry = _PORT_MAP.get(port)
        if not entry:
            continue
        service, transport, path = entry
        if transport == "tcp":
            data = _tcp(asset, port, _TCP_PAYLOAD.get(service, b""))
        elif transport == "udp":
            data = _udp_snmp(asset, port)
        else:
            data = _http(asset, port, path, config)
        found = classify(service, data)
        if not found:
            continue
        details.append({
            "issue_result": "%s on port %s: %s" % (found["kind"], port, found["detail"]),
            "port": str(port),
            "confidence": "high",
            "severity": _SEVERITY.get(found["kind"], "medium"),
            "raw_data": {"service": service, "kind": found["kind"]},
        })
    return {"issue_name": ISSUE, "issue_details": details}


if __name__ == "__main__":
    print(run("127.0.0.1", [6379, 11211], {"http": {}}))
