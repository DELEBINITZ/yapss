# Appendix: Configuration, File Map & Command Cheat-Sheet

Quick reference. For the *why*, see the chapters.

## `config.yaml` — every field

```yaml
plugins:
  plugins_dir: plugins            # where plugin folders live
  enabled_plugins: [...]          # only these plugin folders are loaded

engine:
  enabled: true                   # run the YAML template engine
  templates_dir: engine/templates # the committed seed templates
  extra_templates_dirs:           # additional dirs (the synced corpus)
    - engine/vendor_templates
  tag_allowlist:                  # only templates with one of these tags run
    [cve, kev, takeover, exposure, exposures, misconfig,
     misconfiguration, panel, exposed-panel, default-login, tech]

fingerprint:
  enabled: true
  data: data/fingerprints.json    # tech -> {headers/html/cookies} patterns

kev_epss:
  enabled: true
  kev: data/kev.json              # CISA KEV cve-id list
  epss: data/epss.csv             # FIRST EPSS scores (trimmed)

http:
  timeout: 10                     # per-request seconds
  retries: 2                      # urllib3 Retry count
  backoff_factor: 0.5
  verify: false                   # TLS verify off for scanning
  proxy_env: CUSTOM_HTTP_PROXY    # env var that holds the egress proxy
  cache_ttl: 900                  # page-cache TTL (seconds)
  max_per_host: 4                 # per-host concurrency ceiling

interactsh:
  enabled: false                  # OOB confirmation (off = no false positives, no OOB findings)
  token_env: INTERACTSH_TOKEN
  server: ""                      # your OAST server hostname

egress_health:
  fail_ratio: 0.8                 # if >=80% of requests fail (and...)
  min_requests: 5                 # ...at least 5 were made -> degraded

runner:
  per_check_timeout: 30           # seconds per plugin before terminate
  global_budget: 840              # total wall-clock seconds for the scan
```

## Required environment variables (production / `worker.py`)

Asserted at import — the worker refuses to start without them:
`SCAN_ID`, `secret_file_name`, `asm_api_host`, `asm_api_key`, `CLIENT_ID`.
Optional: `CUSTOM_HTTP_PROXY` (egress proxy), `INTERACTSH_TOKEN`,
`YAPSS_LOG_DIR` (log directory; falls back to a temp dir).

## Repository map

```
worker.py            Celery entry point: env asserts, port/asset validation,
                     reliable issue_tracker POST, format_data (+KEV/EPSS).
main.py              Config loader + local CLI harness.
yapss.py             Orchestrator: recon, eligibility, isolated run, degraded.
loader.py            Loads plugins; crash-isolates each; records skipped ones.
config.yaml          All configuration (above).

common/
  http_client.py     Session + retry + proxy + RequestAccounting.
  web_utils.py       TTL page cache (real status/headers) + get_scheme + build_headers.
  useragent.py       Modern User-Agent pool + proxy helper.
  fingerprint.py     Tech detection + recon_failed (DEGRADED) signal.
  kev_epss.py        KEV/EPSS lookups + severity escalation.
  secrets.py         Case-correct secret detection + entropy filter.
  interactsh.py      OOB/OAST client (disabled-mode aware).
  ratelimit.py       Per-host limiter + honeypot heuristic.

engine/
  template.py        Load/validate templates (protocol allowlist, C-loader, cache).
  matchers.py        status/word/regex/header/dsl evaluation.
  dsl.py             Safe, ast-whitelisted DSL evaluator (no eval).
  convert.py         Convert one nuclei template -> engine schema (or skip).
  ingest.py          Bulk convert a directory of nuclei templates.
  runner.py          Select + probe + match + emit; raw-request + {{BaseURL}}.
  templates/         22 committed seed templates (cve/exposure/misconfig/panel).
  vendor_templates/  ~9,793 converted nuclei templates (MIT; committed).

plugins/<name>/
  main.py            run(asset, ports, config) -> {issue_name, issue_details}.
  config.yaml        assets:, ports:, optional technologies:.
  (jenkins, log4j_cve_2021_44228, webpage_secrets, internal_ip_scanner,
   subdomain_takeover, tls_audit, dns_audit, service_banner, exposed_services)

data/
  fingerprints.json         ~75 technology fingerprints.
  kev.json                  CISA KEV cve-id list (~1,810).
  epss.csv                  FIRST EPSS scores (tracked CVEs).
  secret_signatures.yaml    ~30 secret detectors.
  user_agents.txt           Current UA pool.
  takeover_fingerprints.json can-i-take-over-xyz data.

scripts/
  refresh_feeds.py    Refresh KEV/EPSS/takeover snapshots.
  sync_templates.py   Clone + convert nuclei-templates into vendor_templates/.

easmworkerlib/        LOCAL STUB of the internal platform lib (replaced at deploy).
tests/                pytest suite + offline mock HTTP server (conftest.py).
THIRD_PARTY_LICENSES.md  Attribution for the converted nuclei templates (MIT).
```

## Command cheat-sheet

```bash
# install
pip install -r requirements-dev.txt

# run the whole test suite (offline, deterministic)
python3 -m pytest

# scan one asset locally (no queue) and print JSON findings
python3 main.py example.com domain 80,443
python3 main.py 127.0.0.1 ip_address 80,443,22,6379

# refresh threat-intel snapshots (KEV / EPSS / takeover)
python3 scripts/refresh_feeds.py all

# pull + convert the full nuclei template corpus into engine/vendor_templates/
python3 scripts/sync_templates.py

# count what you have
find engine/vendor_templates -name '*.yaml' | wc -l
grep -rl 'cve: CVE-2015' engine/vendor_templates   # browse CVEs by year
```

## The finding record (what `format_data` emits)

```json
{
  "scan_id": "...",
  "asset_name": "example.com",
  "issue_name": "servicenow-cve-2022-38463",
  "port": 443,
  "issue_data": [{
    "issue_result": "...", "url": "...", "confidence": "low",
    "cve": "CVE-2022-38463", "kev": false, "epss": 0.028,
    "severity": "medium", "scan_degraded": false,
    "dedup_key": "scan_id:asset:issue_name:port"
  }]
}
```
