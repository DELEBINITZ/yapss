# The Big Picture: What a Vulnerability Scanner Does

Welcome. You want to build a website where a user pastes in a domain, an IP
address, or a subdomain, and gets back a list of security problems found on the
ports you've configured. The engine that does the actual finding is **yapss**,
the project in this repository. Before you wire a web front-end and a payment
page onto it, you need to understand what it actually does — and, just as
important, what it deliberately does *not* do.

This chapter is the map. Later chapters zoom into each piece. Here we stay at
altitude: what "scanning" means, why yapss only *detects* (never *attacks*),
what goes in, what comes out, and how all of that becomes the product in your
head.

## What "vulnerability scanning" means

A **vulnerability** is a weakness in a running system that an attacker could
abuse — an out-of-date web server with a known bug, a database left open with no
password, a secret key accidentally published on a web page, an expired TLS
certificate. A **vulnerability scanner** is a program that looks at a target
from the outside and reports which of these weaknesses it can observe.

The key word is *observe*. A scanner is a checklist that runs itself. For each
item on the list — "is there a `.git` folder exposed here?", "is this the
version of Jenkins with that known bug?", "is this Redis database answering
without a password?" — it sends one small, polite request and reads the answer.
If the answer matches a known bad pattern, it writes down a **finding**.

yapss describes its own checklist philosophy in its README:

> Coverage is authored as data (YAML templates) and small Python plugins, not as
> one hand-written module per CVE.

A **CVE** (Common Vulnerabilities and Exposures) is the industry's universal ID
for a specific publicly-known flaw — for example `CVE-2021-44228`, the famous
"Log4Shell" bug. When you see `CVE-` followed by a year and a number, that's a
single, catalogued vulnerability that everyone refers to by the same name.

## Detection vs. exploitation — and why yapss is detection-only

This is the single most important idea in the whole system, so slow down here.

There are two very different things you can do when you suspect a system is
vulnerable:

- **Detection** — gather evidence that the weakness is *present*. You knock on
  the door and note that it's unlocked.
- **Exploitation** — actually *use* the weakness to break in, steal data, run
  commands, or crash the service. You open the unlocked door and walk inside.

yapss does **only** detection. Every check is a safe presence / version /
fingerprint probe, or a benign "canary" used to confirm a bug class. `SECURITY.md`
states the rule plainly:

> yapss performs **detection**, not exploitation. [...] The repository contains
> **no** weaponized exploits, no destructive payloads, no denial-of-service
> behavior, and no detection-evasion tooling.

**Why this matters technically.** An exploit can corrupt data, knock a service
offline, or trip alarms — exactly the harm your *customer* hired you to help
them avoid. A detection probe reads a version banner or fetches a public path.
It's the difference between a smoke detector and an arsonist. Detection also
scales safely: you can run it against thousands of assets without worrying that
one of them falls over.

**Why this matters legally.** Scanning or attacking a system you don't own or
have permission to test can be illegal in many places. Detection keeps you on
much safer ground because you aren't causing harm — but it does **not** grant
permission by itself. `SECURITY.md` is blunt about this:

> Run yapss only against assets you own or are explicitly authorized to test.
> Scanning systems without permission may be illegal.

For your SaaS, this is a product requirement, not a footnote: before you scan a
user's submitted domain, you must verify they actually control it. (Domain
ownership checks, authorization checkboxes, and terms of service are a whole
topic you'll design around this.)

A few jargon terms you'll meet because yapss *detects* them (and that it never
*performs*):

- **RCE** (Remote Code Execution) — a bug that lets an attacker run their own
  commands on the target. The worst kind.
- **SSRF** (Server-Side Request Forgery) — tricking the server into making
  requests on the attacker's behalf.
- **LFI** (Local File Inclusion) — reading files off the server that should be
  private.
- **XSS** (Cross-Site Scripting) — injecting malicious script into a page other
  users will load.
- **SQLi** (SQL Injection) — feeding database commands through an input field.
- **Subdomain takeover** — a dangling DNS record pointing at a service that was
  deleted, which an attacker can re-register and control.

yapss detects *signs* that these classes may exist. It does not fire a working
exploit at any of them.

## What "attack surface" is

Your **attack surface** is the complete set of points where someone could try to
get in: every reachable IP, every domain and subdomain, and on each of those,
every open **port**. A port is a numbered door on a machine — port 443 is
usually HTTPS web traffic, 22 is SSH, 6379 is Redis, and so on. A service
listening on an open port is something the outside world can talk to, which
means it's something that can be attacked.

Here is a subtle but crucial design choice: **yapss does not scan for open ports
itself.** It is *told* which ports are open and only works with that list. You
can confirm this in `common/fingerprint.py`, where the probe loop walks exactly
the ports it was handed (falling back to 80 and 443 only if the list is empty):

```python
probe_ports = ports or [80, 443]
...
for port in probe_ports:
    url = "%s://%s:%s/" % (web_utils.get_scheme(port), asset, port)
```

So in your architecture, *something else* discovers open ports first (a port
scanner, an inventory system, your own configuration), and yapss receives that
list as input. That's what the task means by "the ports we have configured" —
you decide the port list; yapss checks what's running on them.

## The end-to-end story of one scan, in plain words

Here's what happens when one asset gets scanned. The flow lives in
`worker.py` → `main.py` → `yapss.py` (`YAPSS.run_scan`).

1. **A job arrives.** `worker.py`'s `start_insertation` receives one message
   describing one asset: its address, its type, its open ports, and a scan ID.
   It figures out the asset string (domain name, subdomain, or IP depending on
   `asset_type`) and calls `main()`.

2. **Recon: fingerprint once.** `run_scan` first calls
   `fingerprint.fingerprint()`. **Fingerprinting** means probing the asset to
   figure out *what technology is running* — nginx, WordPress, Citrix, and so
   on — by matching response headers, HTML, and cookies against a database of
   ~75 technologies (`common/data/fingerprints.json`). yapss probes the asset's
   `/` page **once per port** and reuses the result. This is both polite (one
   knock, not a thousand) and powerful: knowing the technology lets yapss skip
   checks that can't possibly apply.

3. **The safety flag.** If *every* probe fails with a network error, yapss sets
   `recon_failed = True`, which becomes a **degraded** scan. The comment in
   `fingerprint.py` captures the whole philosophy in one line:

   > "Couldn't look" is never "looked, found nothing".

   A degraded scan is never reported as a clean bill of health — a vital
   distinction when a customer is about to trust your green checkmark.

4. **Select the checks.** yapss picks which checks to run by intersecting three
   facts: the **asset type**, the **open ports**, and the **detected
   technologies**. You can see this in `YAPSS._eligible_plugins`: a check is
   skipped unless the asset type is in its `assets` list, at least one open port
   is in its `ports` list, and (if the check declares a technology gate) a
   matching technology was fingerprinted. The engine templates are filtered the
   same way, plus a tag allowlist.

5. **Run the checks — safely isolated.** Each plugin runs in its **own operating
   system process** (`YAPSS._run_plugins`), with a **per-check timeout**
   (default 30s) and a **global wall-clock budget** (default 840s) from
   `config.yaml`. If a check hangs, it's terminated, not awaited forever. If a
   check *crashes*, the crash is caught and recorded as an error entry rather
   than taking down the scan — `loader.py` guarantees "exactly one result (or
   error)" per plugin. Then the YAML-template engine runs the rest of the
   checks.

6. **Findings become records.** `run_scan` returns a result, and
   `worker.format_data` turns each finding into an issue record — attaching
   severity and threat-intelligence data (more below) — and POSTs the records to
   an issue-tracker API with retries.

That's one scan, start to finish. One asset in, a list of findings out.

## The exact input yapss consumes

yapss works on **one message per asset**. The README shows the shape:

```json
{"ip_address": "127.0.0.1", "asset_type": "ip_address", "open_ports": [80, 443], "scan_id": "SCAN_ID"}
```

Reading the real code in `worker.py`, the fields are:

- **`asset_type`** — one of `ip_address`, `domain`, or `subdomain`.
- **the address** — depending on the type, `ip_address`, `domain_name`, or
  `sub_domain`. If none resolves, the worker raises an error (a malformed
  message isn't silently dropped).
- **`open_ports`** — a list of port numbers, coerced to integers by
  `normalize_ports` (junk input fails loudly).
- **`scan_id`** — an identifier that ties all of this asset's findings together.

That maps directly onto your website's form: the user gives you a domain/IP/
subdomain (that's the address and type), and *you* supply the open-ports list
and a fresh `scan_id` per submission.

## The finding records yapss emits

Every check — whether a Python plugin or a YAML template — returns the same
shape: `{"issue_name": ..., "issue_details": [ ... ]}`. Here is the real return
from the `exposed_services` plugin (`plugins/exposed_services/main.py`), which
is a perfect example of a single detail record:

```python
details.append({
    "issue_result": "%s on port %s: %s" % (found["kind"], port, found["detail"]),
    "port": str(port),
    "confidence": "high",
    "severity": _SEVERITY.get(found["kind"], "medium"),
    "raw_data": {"service": service, "kind": found["kind"]},
})
```

`worker.format_data` then enriches and reshapes each detail into the record that
gets POSTed. The fields it carries through verbatim are listed in `worker.py` as
`_PASSTHROUGH`: `port`, `issue_result`, `url`, `screenshot`, `confidence`,
`additional_detail`, `raw_data`, `kev`, `epss`, `severity`, `cve`. On top of
those it adds:

- **`severity`** — how bad the finding is. For anything carrying a `cve`,
  `worker._enrich` escalates severity using threat intelligence:
  - **KEV** (CISA **Known Exploited Vulnerabilities**) — the US government's list
    of flaws *confirmed to be exploited in the wild* (~1,810 IDs in
    `common/data/kev.json`). If a CVE is on it, this isn't theoretical.
  - **EPSS** (FIRST's **Exploit Prediction Scoring System**) — a probability (0
    to 1) that a flaw will be exploited soon. yapss escalates a finding to
    **critical** when it's on KEV or its EPSS score is ≥ 0.5.
- **`scan_degraded`** — placed *inside* the record so a consumer knows whether
  this scan could actually see the target.
- **`dedup_key`** — `scan_id:asset:issue_name:port`, so the same finding isn't
  counted twice.

When you run yapss locally (next section), what you see printed is the
`run_scan` return value: `{findings, degraded, skipped, technologies}`.
`skipped` tells you which checks couldn't load, and `technologies` is what the
fingerprint step detected — both are honesty signals you'll want to surface in
your product.

### Try it yourself

You don't need a victim machine to see the whole pipeline work — the test suite
ships with an offline mock HTTP server, and the CLI prints a real scan result.

```bash
# from the repo root: /Users/akshaytupe/Programs/research/cybersec/yapss
pip install -r requirements-dev.txt

# 1) Run the full offline test suite (~122 tests, no network needed):
python3 -m pytest

# 2) Run one scan by hand and read the JSON result:
python3 main.py scanme.example.org domain 80,443

# Notice in the output:
#   "technologies": what fingerprinting detected
#   "degraded":     true if it couldn't reach the target at all
#   "skipped":      checks that failed to load
#   "findings":     the issues, keyed by check name
```

Try running the CLI against an address that doesn't answer and watch `degraded`
flip to `true` — that's the "couldn't look ≠ looked and found nothing" rule
doing its job.

## How this maps to your product — and honest expectations

Your website is, essentially, a friendly front door onto this exact pipeline:

1. A user submits a domain / IP / subdomain. You confirm they're allowed to
   scan it.
2. You attach the open-ports list you've configured and a fresh `scan_id`, and
   hand that message to yapss (via the worker).
3. yapss fingerprints, selects, runs, and returns findings enriched with
   KEV/EPSS and severity.
4. You display those findings — and you display `degraded` and `skipped`
   honestly, never as a clean result.

The most important expectation to set, for yourself and your users:

> **Coverage is a matching *slice*, not "everything."**

For any one asset, yapss runs only the checks that match its asset type, its
open ports, its detected technologies, and the allowed tags — all bounded by the
840-second budget. A check gated to Citrix never fires at a plain nginx box. A
check for port 443 never runs if 443 isn't in your port list. This is a feature:
it keeps scans fast, polite, and relevant. But it means a "no findings" result
means *"none of the applicable checks matched,"* not *"this asset is perfectly
secure."* (And note from `COVERAGE.md`: fingerprinting probes `/` only, so a
technology whose only marker lives on a sub-path can be missed — which quietly
disables its tech-gated checks.)

The flip side is the growth lever: **fingerprinting widens coverage.** The more
accurately you identify technologies, the more technology-gated templates unlock.
And the checklist itself grows as *data* — the repo ships 22 hand-authored seed
templates plus ~9,790 converted from the public nuclei-templates library (under
`engine/vendor_templates/`), so adding coverage is a content change, not a
rewrite.

With that picture in mind, the next chapters can safely go deep: how
fingerprinting actually matches technologies, how a YAML template becomes a
check, how KEV/EPSS enrichment works, and how to test all of it before you ever
point it at a real customer's systems.
