# yapss coverage

What ships today, and how to extend it. Coverage is **content**, not code:
add a YAML template (or a plugin for stateful/OOB checks) and it is picked up
automatically.

Two layers:
1. **Committed seed** — a hand-authored corpus (every class from the original
   request + breadth), always present in this repo.
2. **Synced corpus (broad coverage)** — `scripts/sync_templates.py` pulls the
   `projectdiscovery/nuclei-templates` library and converts the safe, supported
   HTTP detection templates into the engine's schema, into a **git-ignored**
   directory (`engine/vendor_templates/`, wired via `engine.extra_templates_dirs`).
   A recent run converted **~9,790 templates** (skipping ~2,340 that use
   binary/size/xpath matchers, non-HTTP protocols, or negative matchers —
   reported, never hidden). The engine now supports **DSL matchers** (safe,
   ast-whitelisted — no `eval`) and **raw HTTP requests**, which is why the
   convertible share jumped. These converted templates **are committed** under
   `engine/vendor_templates/` (upstream is MIT; attribution in
   THIRD_PARTY_LICENSES.md). Refresh them anytime:
   ```bash
   python3 scripts/sync_templates.py        # clone upstream + re-convert
   ```
   This is the SOTA model: coverage is a refreshable data subscription, not
   thousands of hand-written modules. Per-scan runtime stays bounded by the
   global budget + fingerprint/port/tag gating; a dead target is still marked
   degraded, not clean.

## Detection model

- Every check is **detection-only** (presence / version / fingerprint / safe
  benign probe). No exploit payloads, no destructive actions, no DoS.
- CVE templates are **presence/context** detections, fingerprint-gated where a
  fingerprint exists; each finding is confidence-tagged (`low`/`medium`/`high`).
  Where public detection signal is thin the matcher is representative and the
  confidence is `low`.
- KEV/EPSS enrichment and severity escalation are attached automatically for
  any check that carries a `cve`.

## Listed classes (from the original request) — all covered

| Class | Covered by |
|---|---|
| exposed_api_docs | template `exposed-api-docs` |
| internal_ip_exposed / internal_ip_scanner | plugin `internal_ip_scanner` |
| misconfigured_git_repo_exposed | template `git-config-exposure` |
| open_directory_listing | template `open-directory-listing` |
| webpage_secrets | plugin `webpage_secrets` (shared `common/secrets`) |
| log4j_cve_2021_44228 | plugin `log4j_cve_2021_44228` (OOB-confirmed) |
| citrix_rce_cve_2023_3519 | template `citrix-cve-2023-3519` |
| servicenow_cve_2022_38463 / cve_2022_38463 | template `servicenow-cve-2022-38463` |
| jenkins / cve_2022_36883 | plugin `jenkins_cve_2022_36883` |
| jira_cve_2022_0540 | template `jira-cve-2022-0540` |
| confluence_cve_2022_26138 | template `confluence-cve-2022-26138` |
| manageengine_cve_2022_28219 | template `manageengine-cve-2022-28219` |
| juniper_rce_cve_2023_36845 | template `juniper-cve-2023-36845` |
| jweb_xss_cve_2022_22242 | template `juniper-jweb-xss-cve-2022-22242` |
| oracle_cve_2022_21500 | template `oracle-cve-2022-21500` |
| airflow_cve_2022_24288 | template `airflow-cve-2022-24288` |
| adobe_cve_2023_26360 | template `adobe-cve-2023-26360` |
| react2shell_2025 | template `nextjs-cve-2025-29927` (Next.js CVE-2025-29927) |
| forti_os_auth_bypass | template `fortios-auth-bypass-cve-2022-40684` |
| web_server_exposing_default_page | template `default-web-page` |

## Non-web detection plugins

Beyond HTTP, these detection-only plugins cover other surface:
- `tls_audit` — weak protocol/cipher, expired / expiring-soon / self-signed /
  hostname-mismatch certificates (stdlib `ssl`).
- `dns_audit` — missing SPF, missing/weak DMARC (`p=none`), missing DNSSEC, and
  open AXFR zone transfer (dnspython).
- `service_banner` — service + version disclosure on non-HTTP ports
  (SSH/FTP/SMTP/POP3/IMAP/MySQL/…), feeding version-based triage.
- `exposed_services` — unauthenticated / exposed infra: Redis (PING),
  Memcached (stats), rsync (banner), VNC (RFB), Docker remote API (/version),
  Elasticsearch (/), and SNMP default `public` community. Read-only probes.

## Seed corpus (breadth beyond the listed classes)

- **exposure**: `env-file-exposure`, `svn-config-exposure`, `phpinfo-exposure`,
  `spring-actuator-exposure`, `ds-store-exposure`, `exposed-api-docs`,
  `git-config-exposure`
- **misconfig**: `open-directory-listing`, `default-web-page`
- **panel**: `generic-admin-panel`
- **takeover**: data-driven via plugin `subdomain_takeover` over the vendored
  can-i-take-over-xyz `fingerprints.json` (CNAME/NXDOMAIN + body paths)
- **kev/cve**: the CVE templates above, several tagged `kev`

## Adding coverage

1. **A template** — drop a `.yaml` under `engine/templates/<group>/`:
   ```yaml
   id: my-check
   info: {name: My check, severity: high, tags: [cve], cve: CVE-2026-XXXX}
   fingerprint: {technologies: [nginx]}   # optional gate
   ports: [443]                           # optional gate
   requests:
     - method: GET
       path: ["{{BaseURL}}/path"]
       matchers-condition: and
       matchers:
         - {type: status, status: [200]}
         - {type: word, part: body, words: ["marker"], condition: or}
   ```
   `code`/`javascript`/`network` protocols are rejected (safety). Tags must be
   in the engine `tag_allowlist`.
2. **A plugin** — for OOB/stateful/crypto checks, add `plugins/<name>/{main.py,config.yaml}`
   (see the reference plugins) and enable it in `config.yaml`.
3. **Refresh intel** — `python3 scripts/refresh_feeds.py all` updates KEV/EPSS
   and takeover fingerprints.

## Known limits (no silent caps)

- CVE templates detect **presence/context**, not exploitability — treat `low`
  confidence findings as leads, not confirmations.
- `log4j` needs an OOB server configured (`interactsh.enabled`) to produce a
  finding; without one it reports nothing (no false positives).
- The corpus is a seed. The structural win is that growing it is a content PR.
- `common/ratelimit.py` (per-host limiter + honeypot heuristic) ships but is
  **not yet wired** into the client/engine — concurrency to one host is already
  bounded by process isolation + sequential engine, so impact is low; wiring it
  in is a follow-up.
- `CUSTOM_HTTP_PROXY` is not asserted at import: a missing proxy in a proxied
  environment makes recon fail, which marks the scan **degraded** rather than
  silently clean — so the fail-loudly guarantee still holds.
- Fingerprinting probes `/` once per asset; a technology whose only marker is on
  a sub-path may be missed, which fail-closes its tech-gated CVE templates
  (a deliberate "don't probe blind" tradeoff).
