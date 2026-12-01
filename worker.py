"""Celery entry point for the vulnerability_scanner queue.

Hardening over the original:
  - Required env vars are asserted at import (incl. ``CLIENT_ID``, ``asm_api_host``,
    ``asm_api_key``) — fail fast instead of POSTing to ``None`` or shipping a blank
    scanner id.
  - ``open_ports`` is normalized to ints (loud failure on junk) and a missing
    asset raises so a malformed message dead-letters.
  - ``insert_in_issue_tracker_table`` retries with backoff and RE-RAISES on
    exhaustion — findings can no longer vanish into a swallowed POST.
  - ``format_data`` attaches KEV/EPSS/severity, skips crash-error records, and
    flags a degraded scan.
Locally ``easmworkerlib`` is the stub; the real library replaces it at deploy.
"""
import logging
import os
import tempfile
import time
from datetime import datetime

import requests
import urllib3

from easmworkerlib.aws_secrets_utils import load_credentials_in_env
from easmworkerlib.celery_utils import get_celery_worker, get_worker_timeout
from easmworkerlib.log_handler import CriticalHandler

from common import kev_epss
from main import main

urllib3.disable_warnings()

REQUIRED_ENV = ["SCAN_ID", "secret_file_name", "asm_api_host", "asm_api_key", "CLIENT_ID"]


def _require_env():
    # Raise (not assert) so the guard survives `python -O`.
    missing = [k for k in REQUIRED_ENV if not os.environ.get(k)]
    if missing:
        raise RuntimeError("Missing required env vars: %s" % missing)


_require_env()

SCAN_ID = os.environ["SCAN_ID"]
secret_file_name = os.environ["secret_file_name"]
load_credentials_in_env(secret_file_name)

ASM_API_HOST = os.environ.get("asm_api_host")
ASM_API_KEY = os.environ.get("asm_api_key")

QUEUE_NAME = "vulnerability_scanner"
app, WORKER_NAME = get_celery_worker(SCAN_ID, QUEUE_NAME)
WORKER_SOFT_TIMEOUT = get_worker_timeout(QUEUE_NAME) - 60

logging.getLogger("kombu.connection").setLevel(logging.CRITICAL)
LOG_FORMAT = "%(asctime)s [%(levelname)s] %(filename)s:%(lineno)d [+] %(message)s"

_log_root = os.environ.get("YAPSS_LOG_DIR", "/mnt/workerlog")
FILENAME_PATH = os.path.join(_log_root, datetime.now().strftime("%Y-%m-%d"), SCAN_ID)
try:
    os.makedirs(FILENAME_PATH, exist_ok=True)
except OSError:
    FILENAME_PATH = tempfile.mkdtemp(prefix="yapss-log-")
FILENAME = os.path.join(FILENAME_PATH, "%s.log" % QUEUE_NAME)

logger = logging.getLogger()
if logger.hasHandlers():
    logger.handlers.clear()
logging.basicConfig(filename=FILENAME, format=LOG_FORMAT, filemode="a")
logger.addHandler(CriticalHandler())

CHUNKS = 100
_INSERT_BACKOFF = 0.5
_INSERT_RETRIES = 3

# Known finding-record fields passed through verbatim from a check's issue_detail.
_PASSTHROUGH = ("port", "issue_result", "url", "screenshot", "confidence",
                "additional_detail", "raw_data", "kev", "epss", "severity", "cve")


@app.task(
    name=WORKER_NAME,
    max_retries=3,
    autoretry_for=(requests.ConnectionError, requests.Timeout),
    soft_time_limit=WORKER_SOFT_TIMEOUT,
)
def start_insertation(**kwargs):
    logger.info("Worker started: %s", kwargs)
    scan_id = kwargs.get("scan_id")
    ports = normalize_ports(kwargs.get("open_ports", []))
    asset_type = kwargs.get("asset_type", "ip_address")
    if asset_type == "domain":
        asset = kwargs.get("domain_name")
    elif asset_type == "subdomain":
        asset = kwargs.get("sub_domain")
    else:
        asset = kwargs.get("ip_address")

    if not asset:
        raise ValueError("no asset resolved from kwargs: %s" % kwargs)

    result = main((asset, asset_type, ports), scan_id=scan_id)
    degraded = result.get("degraded", False)
    if degraded:
        logger.critical("SCAN DEGRADED for %s (scan %s) — probe/egress failure, "
                        "results are NOT a clean bill of health", asset, scan_id)

    data_to_push = format_data(result.get("findings", {}), scan_id, asset, degraded)
    for i in range(0, len(data_to_push), CHUNKS):
        insert_in_issue_tracker_table(asset, data_to_push[i:i + CHUNKS])


def normalize_ports(raw):
    """Coerce an incoming ports list to ints. Raises on non-numeric input."""
    return [int(p) for p in (raw or [])]


def insert_in_issue_tracker_table(asset_name, records):
    """POST records to the issue tracker, retrying then RE-RAISING on failure."""
    if not records:
        return
    url = "%s/api/v2/issue_tracker" % ASM_API_HOST
    headers = {"Authorization": ASM_API_KEY, "User-Agent": "Vulnerability Scanner, %s" % asset_name}
    last = None
    for attempt in range(_INSERT_RETRIES):
        try:
            resp = requests.post(url, json=records, headers=headers, verify=False, timeout=30)
            if resp.ok:
                return
            last = "status %s: %s" % (resp.status_code, getattr(resp, "text", ""))
            logger.critical("issue_tracker POST non-OK (attempt %d): %s", attempt + 1, last)
        except requests.RequestException as exc:
            last = repr(exc)
            logger.critical("issue_tracker POST error (attempt %d): %s", attempt + 1, last)
        if _INSERT_BACKOFF:
            time.sleep(_INSERT_BACKOFF * (attempt + 1))
    raise RuntimeError("issue_tracker insert failed after %d attempts: %s" % (_INSERT_RETRIES, last))


def _enrich(issue_data):
    cve = issue_data.get("cve")
    if not cve:
        return
    if "kev" not in issue_data or "epss" not in issue_data:
        info = kev_epss.lookup(cve)
        issue_data.setdefault("kev", info["kev"])
        issue_data.setdefault("epss", info["epss"])
    issue_data["severity"] = kev_epss.severity(cve, issue_data.get("severity", "info"))


def format_data(records, scan_id, asset, degraded=False):
    """Build issue_tracker records; skip crash-error entries; attach KEV/EPSS."""
    final = []
    for _scanner_name, issue in records.items():
        if not isinstance(issue, dict) or "issue_name" not in issue:
            continue  # crash/error record from a failed check — not a finding
        issue_name = issue["issue_name"]
        for detail in issue.get("issue_details", []):
            issue_data = {}
            for key in _PASSTHROUGH:
                if key in detail:
                    issue_data[key] = detail[key]
            _enrich(issue_data)

            # New fields live INSIDE issue_data (keeps the record shape compatible).
            issue_data["scan_degraded"] = degraded
            issue_data["dedup_key"] = "%s:%s:%s:%s" % (
                scan_id, asset, issue_name, issue_data.get("port", ""))

            record = dict(scan_id=scan_id, asset_name=asset, issue_name=issue_name,
                          issue_data=[issue_data])
            if "port" in issue_data and issue_data["port"] is not None:
                try:
                    record["port"] = int(issue_data["port"])
                except (TypeError, ValueError):
                    pass
            final.append(record)
    return final
