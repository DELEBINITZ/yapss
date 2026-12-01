# Wrapping It in a SaaS: From Form Submission to Findings

So far you have met yapss as a *library*: you hand it one asset and some open
ports, it probes them once, and it hands back findings. This chapter is about the
other 90% of the product — the website, the queue, the ownership checks, and the
operational plumbing that turns "a Python scanner" into "a service real users can
sign up for." A quick vocabulary note before we start: **SaaS** ("software as a
service") just means software you run centrally and let people use over the web,
rather than something they install.

We will build a reference picture, then map every box in it onto code that is
actually in this repository, calling out what you still have to supply yourself.

## The shape of the system

Here is the whole flow a user triggers when they add an asset in your product:

```
[Browser form]
   user types: domain / IP / subdomain
        │
        ▼
[Ownership verification]   ← REQUIRED gate, you build this
   prove the user controls the asset (DNS TXT token or well-known file)
        │ verified
        ▼
[Enqueue]  one message per asset onto a job queue
        │
        ▼
[Worker]  worker.start_insertation → main.main → YAPSS.run_scan
   fingerprint once · select checks · run with timeouts · emit findings
        │
        ▼
[Store]   POST findings to your issue_tracker API  →  database
        │
        ▼
[Dashboard]  user reads results (degraded status first!)
```

The important mental model: **yapss is only the "Worker" box.** Everything above
it (form, ownership, queue) and the thing it POSTs to (the issue-tracker API) are
yours to build. yapss does not know or care that a website exists — it just reads
one message and emits records.

## Step 1: The form, and why ownership verification is non-negotiable

A **vulnerability** is a weakness an attacker could abuse — for example an
**RCE** (remote code execution: running their own commands on your server), an
**SSRF** (server-side request forgery: tricking a server into making requests on
the attacker's behalf), an **LFI** (local file inclusion: reading files off the
server), **SQLi** (SQL injection), or **XSS** (cross-site scripting). A
vulnerability *scanner* goes looking for the fingerprints of these. Even a
*detection-only* scanner like yapss — one that only looks, never exploits —
sends unsolicited traffic at whatever you point it at.

That is exactly why you cannot let a user type `google.com` and hit scan.
Scanning a system you do not own or have written permission to test is, in most
jurisdictions, illegal (in the US, the Computer Fraud and Abuse Act), and it is a
fast way to get your scanner's IP addresses blocklisted. **Ownership
verification is the gate that makes your product legitimate.** It belongs in your
website, *before* a message is ever enqueued.

Two standard ways to prove control of an asset — both are things only the real
owner can do:

- **DNS TXT token.** You generate a random token, show the user "add a TXT record
  `_yapss-verify.example.com` = `yapss-site-verification=ab12cd34`", then look it
  up. Only someone with access to the domain's DNS can create that record.
- **Well-known file.** For a web asset, ask the user to place a file at
  `https://example.com/.well-known/yapss-verify.txt` containing the token. Only
  someone who can deploy to that server can put it there.

For a raw IP you typically require reverse-DNS control or a signed agreement,
because IPs do not have a tidy TXT story. Store the verified `(user, asset)`
pairing and re-check it periodically so a user cannot verify an asset, let it
expire, and keep scanning a stranger's server that later took over the address.

### Try it yourself

Everything in this box is safe to run and uses only assets in your control.

```bash
# 1. Check a DNS TXT verification token the way your backend would:
dig +short TXT _yapss-verify.example.com
#   (point it at a domain you own and have added a TXT record to)

# 2. Check a well-known file token:
curl -fsS https://example.com/.well-known/yapss-verify.txt

# 3. Only AFTER one of those succeeds do you build the scan message.
#    Simulate the exact message your worker will receive, locally:
cd /Users/akshaytupe/Programs/research/cybersec/yapss
python3 main.py scanme.example.org domain 80,443
```

That last command is the local harness (`main.py`): it is the same `main()` the
worker calls, so it is the cheapest possible end-to-end test of "message in,
findings out" without any queue.

## Step 2: The input contract — what a scan message must contain

The worker's job starts in `worker.py`, in `start_insertation(**kwargs)`. Read
how it unpacks the message — this *is* your input contract:

```python
scan_id    = kwargs.get("scan_id")
ports      = normalize_ports(kwargs.get("open_ports", []))
asset_type = kwargs.get("asset_type", "ip_address")
if asset_type == "domain":
    asset = kwargs.get("domain_name")
elif asset_type == "subdomain":
    asset = kwargs.get("sub_domain")
else:
    asset = kwargs.get("ip_address")
```

So each enqueued message is a dict with: a `scan_id`, an `asset_type` (one of
`ip_address`, `domain`, `subdomain`), the matching asset field
(`ip_address` / `domain_name` / `sub_domain`), and `open_ports`. The worker is
strict on purpose: `normalize_ports` forces every port through `int(p)` so junk
like `"80x"` fails loudly, and if no asset field resolves it raises
`ValueError("no asset resolved ...")` so a malformed message dead-letters instead
of silently scanning nothing. That strictness is a feature — your website should
produce clean messages, and bad ones should be visible, not swallowed.

## Step 3: Where "the ports we configured" actually live

This trips up newcomers, so be precise: **yapss does not port-scan.** It never
discovers which ports are open. It only probes the ports your message hands it in
`open_ports`. That has two consequences for your SaaS:

1. You decide the port list. Either you run a port-scan step upstream (e.g. with
   a tool like nmap) and feed yapss the results, or — for a first version — you
   scan a fixed list you "configured," such as `[80, 443, 8080, 8443]`.
2. More ports in the message means more possible coverage, but only up to a
   point. Coverage is an **intersection**: a check runs only if the asset type,
   an open port, and (when a check is tech-gated) a detected technology all line
   up.

The scanner's own behaviour is tuned in `config.yaml`, not per-message. That file
sets which plugins are enabled (`plugins.enabled_plugins`), which engine template
tags are allowed (`engine.tag_allowlist`), HTTP behaviour
(`http.timeout: 10`, `http.max_per_host: 4`, `http.cache_ttl: 900`), and the two
time budgets we will meet shortly (`runner.per_check_timeout: 30`,
`runner.global_budget: 840`). A **fingerprint**, by the way, is yapss's one-time
guess at what software a service is running (Apache, Jenkins, nginx…); it happens
once per scan in `common/fingerprint.fingerprint()` and it *widens* coverage by
unlocking technology-gated checks.

## Step 4: The record shape you have to store

When a scan finishes, the worker turns raw findings into storage records in
`format_data()` and POSTs them. Reading `format_data` tells you exactly what
your `issue_tracker` endpoint and database must accept. Each record looks like:

```json
{
  "scan_id": "SCAN_ID",
  "asset_name": "scanme.example.org",
  "issue_name": "Apache Log4j RCE (CVE-2021-44228)",
  "port": 443,
  "issue_data": [{
    "port": 443,
    "issue_result": "...", "url": "https://...", "confidence": "high",
    "cve": "CVE-2021-44228",
    "kev": true, "epss": 0.94, "severity": "critical",
    "scan_degraded": false,
    "dedup_key": "SCAN_ID:scanme.example.org:Apache Log4j RCE (CVE-2021-44228):443"
  }]
}
```

A few things worth internalizing:

- The enrichment fields `kev`, `epss`, and `severity` are added by
  `_enrich()`, which calls `common/kev_epss.py`. **CVE** is "Common
  Vulnerabilities and Exposures," the global ID scheme for known bugs. **KEV**
  (CISA's *Known Exploited Vulnerabilities* catalog) is a true/false "is this
  actively being exploited in the wild." **EPSS** (FIRST's *Exploit Prediction
  Scoring System*) is a 0–1 probability of exploitation. `kev_epss.severity()`
  escalates any finding to `critical` when the CVE is in KEV *or* has EPSS ≥ 0.5
  — so your dashboard can sort by real-world risk, not just textbook severity.
- `dedup_key` is `scan_id:asset:issue_name:port`. Use it as a unique key so
  re-scans update rows instead of piling up duplicates.
- `scan_degraded` lives *inside* `issue_data`, on every record. Remember that —
  it is your most important signal and we come back to it.
- Crash records are dropped here: `format_data` skips anything without an
  `issue_name`, so a check that died in its own process never masquerades as a
  finding.

The POST itself (`insert_in_issue_tracker_table`) goes to
`{ASM_API_HOST}/api/v2/issue_tracker`, in chunks of 100, with
`Authorization: <asm_api_key>`, and it **retries three times then re-raises** on
failure. That re-raise matters: findings are not allowed to vanish into a
swallowed error. Your API should be idempotent (safe to receive the same chunk
twice) because a retry can re-deliver.

## Step 5: Replacing the `easmworkerlib` stub with real infrastructure

Open `easmworkerlib/__init__.py` and you will see it says, in plain words, "this
is NOT the real library." `easmworkerlib` is a **local stub** — just enough fake
infrastructure for yapss to run on your laptop and in tests. At deploy, the real
internal library drops in unchanged and the same import lines light up real
systems. Here is the swap, module by module:

| Stub file | What it fakes locally | What you wire up for real |
|---|---|---|
| `aws_secrets_utils.load_credentials_in_env` | no-op | load secrets (API keys) from a secrets manager into env vars |
| `celery_utils.get_celery_worker` | returns a fake app whose `.task` does nothing | a real **Celery** app bound to a broker (Redis/RabbitMQ) |
| `celery_utils.get_worker_timeout` | returns `900` | the production per-queue task budget |
| `scan_caching` | in-memory `dict` | a Redis-backed per-scan cache shared across workers |
| `log_handler.CriticalHandler` | sets `.escalated = True` | forwards CRITICAL logs to your health monitor / pager |
| `get_fr_scanner_http_header` | `{"X-FR-Scanner": md5(CLIENT_ID)}` | same header, so scanned targets can identify/allowlist you |

A few of these deserve a sentence more. A **queue** lets your website respond
instantly ("scan queued") while workers chew through jobs in the background;
**Celery** is a popular Python task queue, and `worker.py` is already written as a
Celery task (`@app.task(name=..., max_retries=3, autoretry_for=(ConnectionError,
Timeout), soft_time_limit=...)`). The scanner-identification header is quietly
attached to every outbound probe in `common/web_utils.build_headers()`, which is
good hygiene: a site owner who sees `X-FR-Scanner` in their logs can recognize
your traffic rather than panic.

Before any of this runs, `worker.py` asserts its environment is sane. At import
it calls `_require_env()`, which *raises* if any of `SCAN_ID`,
`secret_file_name`, `asm_api_host`, `asm_api_key`, or `CLIENT_ID` is missing — so
a misconfigured worker fails to start rather than POSTing findings to `None`.

### Try it yourself

```bash
cd /Users/akshaytupe/Programs/research/cybersec/yapss

# The scanner-id header is just an MD5 of CLIENT_ID — reproduce it:
CLIENT_ID=demo-tenant python3 -c \
  "import hashlib,os; print(hashlib.md5((os.environ.get('CLIENT_ID') or '').encode()).hexdigest())"

# Watch the env guard fire when a required var is missing
# (expect: RuntimeError: Missing required env vars: [...]):
python3 -c "import worker" ; echo "exit=$?"
```

## Step 6: The refresh job (threat-intel is built, not scanned)

Your KEV/EPSS enrichment and your template corpus are only as good as the
snapshots on disk. Crucially, **these are refreshed at build time, not at scan
time** — the scanner only ever *reads* the committed files, so a scan never
depends on reaching CISA or GitHub. Two scripts do the updating:

- `scripts/refresh_feeds.py` pulls the CISA KEV catalog into `data/kev.json`
  (~1,810 CVE ids), trims FIRST's EPSS scores into `data/epss.csv`, and snapshots
  subdomain-**takeover** fingerprints (a takeover is when a dangling DNS record
  points at an unclaimed service an attacker can grab).
- `scripts/sync_templates.py` clones `projectdiscovery/nuclei-templates` and
  converts the safe HTTP detection templates into `engine/vendor_templates/`.

Run these on a schedule (a nightly cron job / CI pipeline), commit the outputs,
and redeploy. That way the data ships *with* the scanner image and stays fast and
offline during scans.

```bash
# Refresh all the threat-intel snapshots (do this in CI, not per-scan):
python3 scripts/refresh_feeds.py all
```

## Step 7: Rate-limiting, abuse controls, and the 840-second budget

A multi-tenant scanner is one misstep away from becoming an accidental
denial-of-service tool, so several guards are already in the code:

- **Per-host concurrency.** `common/ratelimit.HostLimiter` caps simultaneous
  connections to one host (`http.max_per_host: 4` in config). Without it, N
  checks against one asset would mean N uncapped connections — a great way to
  trip lockouts or knock a small site over.
- **Honeypot detection.** `ratelimit.looks_like_honeypot()` flags a target that
  answers every path with an identical `200` — a tarpit designed to waste your
  scanner's time — so you can back off.
- **Two independent time budgets.** `runner.per_check_timeout` (30s) bounds a
  single check; `runner.global_budget` (840s) is the wall-clock ceiling for the
  whole scan, enforced inside `YAPSS` via a `deadline`. Separately, the Celery
  task carries `soft_time_limit = get_worker_timeout() - 60` — i.e. `900 - 60 =
  840` — so if the in-process deadline somehow slips, Celery still reclaims the
  worker. Two belts for one pair of trousers, on purpose.
- **Ownership + quotas (yours to add).** The in-code guards protect *targets*;
  you still need per-tenant scan quotas and the ownership gate from Step 1 to
  protect *the internet from your users*.

## Step 8: Scaling

Because the unit of work is "one message = one asset," scaling is mostly
horizontal: run more Celery workers consuming the `vulnerability_scanner` queue
and throughput rises roughly linearly. Each worker already isolates every check
in its **own OS process** (via `multiprocessing`), so one hung or crashing check
cannot take down the worker — it becomes an error record and the scan continues.
The Redis-backed `scan_caching` lets workers share state (and the
`http.cache_ttl: 900` page cache avoids re-fetching the same URL within a scan).
The natural knobs are: number of workers, `max_per_host` (politeness vs. speed),
and `global_budget` (coverage per scan vs. jobs per hour). Because the 840s
ceiling bounds every asset, cluster capacity is easy to reason about:
`jobs/hour ≈ workers × 3600 / avg_scan_seconds`.

## Go-live checklist

- [ ] **Ownership verification enforced** before any enqueue (DNS TXT or
      well-known file), with periodic re-checks.
- [ ] Per-tenant **scan quotas** and an abuse/report path.
- [ ] Real `easmworkerlib` in place: secrets manager, Celery broker, Redis cache,
      CRITICAL→pager handler.
- [ ] All five required env vars set in the worker (`SCAN_ID`, `secret_file_name`,
      `asm_api_host`, `asm_api_key`, `CLIENT_ID`).
- [ ] `issue_tracker` API is **idempotent** and keys on `dedup_key`.
- [ ] Threat-intel refresh (`refresh_feeds.py`) + template sync
      (`sync_templates.py`) running on a schedule and committed.
- [ ] Scanner source IPs documented so customers can allowlist `X-FR-Scanner`.
- [ ] Legal: terms that require users to only scan assets they own; logs that
      prove when/what was verified.

## What to monitor — the degraded signal, first

If you watch one thing, watch **`degraded`**. A scan is marked degraded when the
one recon probe could not reach the asset (`fp.recon_failed`) or when the
parent-side request failure ratio crosses the threshold
(`egress_health.fail_ratio: 0.8` over at least `min_requests: 5`). The whole
point of this flag is that a scan which *could not probe* must **never** be shown
to a user as a clean bill of health — "we found nothing" and "we couldn't look"
are completely different answers.

The worker surfaces this loudly: on a degraded scan it calls
`logger.critical("SCAN DEGRADED ...")`, which the real `CriticalHandler`
escalates to your health monitor, and it stamps `scan_degraded: true` into every
record's `issue_data`. So your monitoring has two hooks: alert on the CRITICAL
log (something is wrong with egress/proxy/target reachability right now), and in
the dashboard render a degraded scan as a visible "incomplete — re-run" banner,
not as a green check. After that, the usual suspects: queue depth and worker
lag, `issue_tracker` POST failures (the re-raise will crash tasks if your API is
down — intentional, but page on it), scan duration creeping toward 840s (you are
losing coverage to timeouts), and feed freshness (how old is `data/kev.json`).

Build those two things well — the ownership gate at the front and the degraded
signal at the back — and the rest of the SaaS is ordinary web plumbing around a
scanner that already knows how to behave.
