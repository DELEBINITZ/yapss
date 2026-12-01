# yapss

A pluggable, **detection-only** vulnerability scanner framework. Coverage is
authored as data (YAML templates) and small Python plugins, not as one
hand-written module per CVE. Checks are fingerprint-gated, prioritized with
CISA KEV / FIRST EPSS, run crash-isolated with timeouts, and a scan that can't
probe is marked **degraded** — never reported as a clean bill of health.

> Detection-only by design: every check is a safe presence / version /
> fingerprint / benign-canary probe. No exploit payloads, no destructive
> actions, no DoS. See [SECURITY.md](SECURITY.md).

## Why

The input is one message per asset:

```json
{"ip_address": "127.0.0.1", "asset_type": "ip_address", "open_ports": [80, 443], "scan_id": "SCAN_ID"}
```

For each asset yapss fingerprints once, selects the checks that match the
asset type, open ports, and detected technologies, runs them, and emits
findings in a stable record shape.

## Architecture

```
message → worker → main → YAPSS.run_scan
                              ├─ recon: fingerprint the asset once  (common/fingerprint)
                              ├─ select: asset-type ∩ open-port ∩ technology
                              ├─ run (process-isolated, per-check + global timeout):
                              │     ├─ plugins  (plugins/*/main.py)        — stateful/OOB/crypto checks
                              │     └─ engine   (engine/templates/*.yaml)  — everything else, as content
                              └─ degraded if recon could not reach the asset (fail-loudly)
                       → format_data (+ KEV/EPSS/severity) → issue_tracker
```

- **`common/`** — HTTP client with retry/proxy/accounting, TTL page cache,
  fingerprinting, KEV/EPSS lookup, case-correct secret detection, hardened
  Interactsh/OAST client, per-host rate limiting.
- **`engine/`** — a pure-Python, nuclei-style template engine (YAML matchers).
  The `TemplateEngine` seam lets a real Go nuclei sidecar drop in later.
- **`plugins/`** — Python plugins for checks that need OOB correlation, DNS, or
  multi-step state (log4j, subdomain takeover, internal-IP leak, …).
- **`easmworkerlib/`** — a **local stub** of an internal library so the project
  runs standalone; the real library replaces it at deploy.

## Run it locally

```bash
pip install -r requirements-dev.txt
python3 main.py <asset> <asset_type> <port,port,...>
# e.g.
python3 main.py scanme.example.org domain 80,443
```

Output is the JSON scan result (`findings`, `degraded`, `skipped`, `technologies`).

## Test

```bash
python3 -m pytest
```

The suite runs fully offline against a local mock HTTP server.

## Coverage & extending

See [COVERAGE.md](COVERAGE.md). Adding a check is a content change: drop a YAML
template under `engine/templates/` (or a plugin for stateful checks) and it is
picked up automatically. Refresh threat-intel snapshots with
`python3 scripts/refresh_feeds.py all`.

**Broad coverage via sync.** The committed templates are a seed. For
state-of-the-art breadth, run:

```bash
python3 scripts/sync_templates.py
```

This pulls `projectdiscovery/nuclei-templates` (MIT) and converts the safe,
supported HTTP detection templates (~9,790 in a recent run; the engine supports
DSL + raw-request templates) into `engine/vendor_templates/`. Those converted
templates **are committed** to this repo (upstream is MIT; attribution in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)) and the engine runs them
alongside the seed. Re-running the sync refreshes them.

## Configuration

`config.yaml` controls enabled plugins, the engine tag allowlist,
fingerprint/KEV-EPSS data paths, HTTP timeouts/proxy, Interactsh, the
egress-health threshold, and per-check/global timeouts.
