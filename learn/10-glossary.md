# Glossary

Plain-language definitions of every term used in this book.

## Core scanning

- **Asset** — the thing being scanned: an IP address, a domain, or a subdomain.
- **Attack surface** — everything about an asset that an attacker could poke at:
  open ports, running software, exposed files, DNS/TLS config, leaked secrets.
- **Detection** — finding *evidence* that a vulnerability or exposure probably
  exists. yapss does only this.
- **Exploitation** — actually abusing a vulnerability (gaining access, running
  code, stealing data). yapss does **not** do this.
- **Finding** — one reported issue: an `issue_name`, where it was found (port,
  URL), a confidence, and enrichment (KEV/EPSS/severity).
- **False positive** — a finding that isn't really a problem. **False negative**
  — a real problem the scanner missed.
- **Confidence** — how sure the check is (`low`/`medium`/`high`). Presence-based
  CVE checks are often `low` — treat them as leads, not proof.
- **Degraded scan** — the scanner could not actually reach the asset (e.g. dead
  proxy); results are NOT a clean bill of health. The opposite of a silent
  "everything's fine."

## Vulnerability classes

- **CVE** (Common Vulnerabilities and Exposures) — a public ID for a specific
  known vulnerability, like `CVE-2021-44228`.
- **KEV** (Known Exploited Vulnerabilities) — CISA's list of CVEs *actually
  being exploited in the wild*. Being on it means "patch now."
- **EPSS** (Exploit Prediction Scoring System) — FIRST's 0–1 probability that a
  CVE will be exploited soon. Used to prioritize.
- **CVSS** — a 0–10 base severity score for a CVE (how bad, in theory). KEV/EPSS
  add "is it actually being used?" which is often more useful.
- **RCE** (Remote Code Execution) — attacker runs their own code on the server.
  The most severe class.
- **SQLi** (SQL Injection) — injecting database commands via unsanitized input.
- **XSS** (Cross-Site Scripting) — injecting JavaScript that runs in another
  user's browser.
- **LFI / Path Traversal** — reading files the app shouldn't expose
  (e.g. `../../etc/passwd`).
- **SSRF** (Server-Side Request Forgery) — making the server fetch a URL the
  attacker chooses (often to reach internal systems).
- **XXE** (XML External Entity) — abusing XML parsing to read files or do SSRF.
- **SSTI** (Server-Side Template Injection) — injecting into a server template
  engine, often leading to RCE.
- **Deserialization** — abusing how an app turns bytes back into objects.
- **Open redirect** — an app that will bounce a visitor to any URL, useful for
  phishing.
- **Subdomain takeover** — a DNS record points at a service (e.g. an expired
  cloud bucket) that an attacker can claim, hijacking the subdomain.
- **Auth bypass / default credentials** — reaching protected functions without
  valid login, or logging in with shipped defaults (admin/admin).

## Exposures & secrets

- **Exposure** — something sensitive left reachable: `.git`/`.env` files,
  directory listings, backups, Swagger/API docs, Spring Actuator, phpinfo.
- **Secret** — a credential in a place it shouldn't be: AWS keys, GitHub/GitLab
  tokens, Stripe keys, private keys, JWTs. Detected by `common/secrets.py`.
- **Entropy** — a measure of randomness; used to avoid flagging
  structurally-valid-but-fake strings as real secrets.

## How the scanner works

- **Fingerprinting** — identifying the software/technology running on an asset
  (nginx, WordPress, Citrix…) from its responses, so checks can be targeted.
- **Template** — a check written as YAML data (request + matchers). Thousands
  ship; adding one is a data change, not code.
- **Matcher** — the rule that decides if a response indicates the issue:
  `status`, `word`, `regex`, `header`, or `dsl`.
- **DSL** (Domain-Specific Language) — small expressions like
  `contains(body,"x") && status_code==200`. yapss evaluates them in a **safe**
  sandbox (no arbitrary code).
- **Plugin** — a check written in Python, for things templates can't express
  (state, crypto, non-HTTP, out-of-band).
- **Tag allowlist** — the categories of templates allowed to run
  (`cve`, `kev`, `exposure`, `panel`, …).
- **Gate** — a condition that must pass for a check to run (asset-type, open
  port, technology, tag, time budget).

## Out-of-band & infra

- **OOB / OAST** (Out-of-band Application Security Testing) — confirming a bug
  by making the target call *you* on a separate channel (DNS/HTTP). Used for
  blind bugs like Log4Shell. **Interactsh** is the server that catches those
  callbacks.
- **Correlation ID** — a unique token in an OOB callback URL that ties a received
  ping back to the exact check/asset that triggered it.
- **TLS/SSL** — the encryption behind HTTPS. `tls_audit` checks the certificate
  and protocol/cipher strength.
- **SPF / DMARC / DNSSEC** — DNS records that protect email spoofing (SPF,
  DMARC) and DNS integrity (DNSSEC). `dns_audit` checks them.
- **AXFR (zone transfer)** — a DNS feature that, if left open, dumps a domain's
  entire DNS zone to anyone.

## This codebase

- **Issue tracker** — the external API (`/api/v2/issue_tracker`) yapss POSTs
  findings to.
- **easmworkerlib** — the internal platform library; in this repo it's a
  **stub** so everything runs standalone. Replaced by the real one at deploy.
- **Celery / worker / queue** — how scan jobs are distributed to worker
  processes in production.
- **Harness** — `python3 main.py <asset> <type> <ports>`, the way to run a scan
  locally without any queue.
