# Architecture & the Scan Lifecycle (the 5 gates)

This chapter walks one scan from the moment a job arrives to the moment a finding is saved. If you only read one chapter before building a product on top of yapss, read this one: it explains *why* a scan looks at only a small slice of all possible checks, and where in the code each decision is made.

A quick vocabulary note, because we'll use these words constantly:

- **Vulnerability**: a weakness an attacker could abuse (an outdated server, a leaked password, a misconfigured service).
- **CVE** (Common Vulnerabilities and Exposures): a public ID for one specific known vulnerability, like `CVE-2021-44228`. Think of it as a catalog number.
- **Fingerprinting**: figuring out *what software* is running on an asset (for example "this is Jenkins" or "this is Confluence") by looking at its HTTP responses.
- **Asset**: the thing being scanned — an IP address, a domain, or a subdomain.
- **Detection-only**: yapss *looks* for problems and reports them. It never exploits anything or changes the target. That is a deliberate safety choice baked into the code (we'll see it enforced in `engine/template.py`).

One more thing up front: **yapss does not scan ports itself.** Some other system decides which ports are open and hands that list to yapss. yapss only ever probes the ports it's told about. Keep that in mind — it shapes everything below.

## The data flow, end to end

Here is the whole journey of one asset. Each arrow is a real function call you can open in the repo.

```
Celery message (one asset)
        │
        ▼
worker.start_insertation(**kwargs)            # worker.py
   • picks the asset out of kwargs by asset_type
   • normalize_ports() -> list[int]
        │
        ▼
main.main((asset, asset_type, ports), scan_id) # main.py
   • read_config("config.yaml")
   • YAPSS(config)
        │
        ▼
YAPSS.run_scan(asset, asset_type, ports)       # yapss.py
   1. fingerprint.fingerprint(...)   -> technologies + recon_failed
   2. _eligible_plugins(...)         -> which plugins to run
   3. _run_plugins(...)              -> each in its own process
   4. run_templates(...)             -> engine checks (yaml templates)
   5. assemble {findings, degraded, skipped, technologies}
        │
        ▼
worker.format_data(findings, ...)              # worker.py
   • drops crash/error records
   • _enrich() attaches kev / epss / severity
   • adds scan_degraded + dedup_key INSIDE issue_data
        │
        ▼
worker.insert_in_issue_tracker_table(...)      # worker.py
   • POST {ASM_API_HOST}/api/v2/issue_tracker   (retry, then RE-RAISE)
```

Let's follow it in code.

### 1. The worker receives a job (`worker.py`)

The entry point is `start_insertation(**kwargs)`, a Celery task (Celery is a job-queue system: messages arrive, workers pick them up). The message is a plain dictionary. The worker chooses the asset field based on `asset_type`:

```python
asset_type = kwargs.get("asset_type", "ip_address")
if asset_type == "domain":
    asset = kwargs.get("domain_name")
elif asset_type == "subdomain":
    asset = kwargs.get("sub_domain")
else:
    asset = kwargs.get("ip_address")
```

Two small but important hardening details live here. `normalize_ports()` forces every port to an `int` and raises loudly on junk, and if no asset can be resolved the task raises `ValueError` so a malformed message "dead-letters" (fails visibly) instead of silently POSTing garbage. Then it calls `main(...)` and, when the result says `degraded`, logs a `critical` warning that the results are **not** a clean bill of health. Hold that thought — degraded scans are covered below.

### 2. `main.py` builds the scanner

`main.main(...)` is tiny on purpose. It reads `config.yaml`, constructs a `YAPSS` object with that config, unpacks `(asset, asset_type, ports)`, and calls `run_scan`. `main.py` is also the **local CLI harness** — the same `main()` runs whether a real Celery message triggered it or you ran it by hand from a terminal. That's what makes yapss easy to test before production (see the "Try it yourself" box).

### 3. `YAPSS.run_scan` — where the real work (and the gates) happen

Open `yapss.py`. `run_scan` does five things in order, and this is the heart of the chapter.

## The 5 selection gates

A "gate" is a filter. An asset could in principle be checked against thousands of tests, but running them all would be slow, noisy, and pointless (why run a Jenkins exploit check against a server that isn't Jenkins?). So yapss passes the full set of checks through a series of gates, and only checks that survive *every* gate actually run. **The coverage for any one asset is always a slice, never the whole catalog.**

### Gate 1 — Recon / fingerprint

```python
fp = fingerprint.fingerprint(asset, open_ports, session, accounting, scan_id, cfg)
technologies = fp.technologies
degraded = bool(fp.recon_failed)
```

This is the one network step that runs *before* any check is selected. In `common/fingerprint.py`, `fingerprint()` probes the asset **once** across its ports (defaulting to `[80, 443]` if none were given), fetches each page, and matches the response headers / HTML / cookies against a database of ~75 technologies in `data/fingerprints.json`. The `_matches()` helper checks header patterns, HTML patterns, and cookie patterns with regular expressions.

The output is a `FingerprintResult` with two fields:

- `technologies` — a sorted list like `["nginx", "jenkins"]`. This *widens* coverage later: it unlocks technology-gated checks (Gate 4).
- `recon_failed` — `True` when there was at least one probe attempt and **every** one failed with a network error. That single flag is the project's core safety signal. As the module docstring puts it: *"Couldn't look" is never "looked, found nothing".*

```python
recon_failed = attempts > 0 and successes == 0
```

Fingerprinting is not itself a pass/fail filter — it's the step that *produces the information* Gate 4 and the degraded flag depend on.

### Gate 2 — Asset-type

A plugin declares which asset kinds it applies to in its own `config.yaml`. In `YAPSS._eligible_plugins`:

```python
if asset_type not in plugin.config.get("assets", []):
    continue
```

Example: `plugins/dns_audit/config.yaml` lists `assets: [domain, subdomain]`. DNS questions make no sense for a bare IP, so `dns_audit` is skipped for an `ip_address` asset right here.

### Gate 3 — Open-port

Same function, next line:

```python
if not any(p in plugin.config.get("ports", []) for p in open_ports):
    continue
```

The plugin lists the ports it cares about; if none of them are in the open-port list the asset came with, the plugin is skipped. `plugins/service_banner/config.yaml` targets ports like `21, 22, 23, 25, 3306` — so against an asset whose only open ports are 80 and 443, it's skipped.

### Gate 4 — Technology

The optional one. If a plugin's `config.yaml` has a `technologies:` list, at least one of those must have been detected in Gate 1:

```python
techs = plugin.config.get("technologies")
if techs and not any(t in (technologies or []) for t in techs):
    continue
```

`plugins/jenkins_cve_2022_36883/config.yaml` declares `technologies: [jenkins]`. So the Jenkins CVE check runs **only if fingerprinting actually saw Jenkins.** A plugin with no `technologies:` key skips this gate entirely (it always applies, port and asset-type permitting).

### Gate 5 — Tag-allowlist (engine templates only)

Gates 2–4 select *plugins* (Python modules). yapss also has an **engine** that runs declarative YAML checks called **templates** (these come from the Nuclei format; yapss ships 22 hand-written seed templates plus thousands converted from the public nuclei-templates project). Templates get their own gating in `engine/runner.py` and `engine/template.py`:

- **Tag gate** (`run_templates`): every template is tagged (`cve`, `kev`, `exposure`, `panel`, …). Only tags listed in `config.yaml`'s `tag_allowlist` are allowed through:
  ```python
  if allowlist and not (set(template.tags) & allowlist):
      continue
  ```
- **Port + fingerprint gate** (`template.applicable`): the same idea as Gates 3 and 4, applied to templates:
  ```python
  def applicable(template, ports, technologies):
      if template.ports and not any(p in template.ports for p in ports):
          return False
      required = template.fingerprint.get("technologies") if template.fingerprint else None
      if required and not any(t in (technologies or []) for t in required):
          return False
      return True
  ```

So the Confluence template `engine/templates/cve/confluence-cve-2022-26138.yaml` (tags `cve`, `kev`; `fingerprint.technologies: [confluence]`; ports `80, 443, 8080, 8443`) runs only on an allowed tag, an open matching port, **and** only if fingerprinting detected Confluence.

A safety note worth seeing: `engine/template.py` *refuses to load* any template that uses `code`, `javascript`, or `network` protocols (`_FORBIDDEN = ("code", "javascript", "network")`). A multi-tenant scanner must never execute arbitrary code shipped inside a template — so yapss rejects those outright. Templates can only make HTTP requests.

### The sixth constraint: the global time budget

Not a "selection" gate, but it bounds everything. In `run_scan`:

```python
per_check = runner_cfg.get("per_check_timeout", 30)
deadline = time.time() + runner_cfg.get("global_budget", 840)
```

Every check that survives the gates still has to finish before the clock runs out. 840 seconds (14 minutes) is the whole-scan wall-clock budget; 30 seconds is the limit for any single check. Once the deadline passes, remaining plugins are recorded as `"skipped: global budget exhausted"` and the engine loop `break`s early. **Coverage is a slice bounded by time**, which matters a lot when you're sizing a SaaS: a huge open-port list on a slow target can hit the budget before every check runs.

## Running checks safely: isolation, timeouts, draining, and the degraded flag

Look at `YAPSS._run_plugins` and `loader.py`. Four mechanisms protect the scan from a single misbehaving check.

**Crash isolation.** Each plugin runs in its **own operating-system process** (via `multiprocessing`, using `fork`):

```python
proc = ctx.Process(target=plugin.run,
                   args=(asset, open_ports, result_queue, runtime_config))
proc.start()
```

If a plugin crashes, it can't take the scan down with it. In `loader.py`, `Plugin.run` wraps the call in `try/except` and **always puts exactly one item on the result queue** — either the real result or an error record:

```python
except Exception as exc:  # isolation: a crash becomes a recorded result
    result_queue.put({self.name: {"error": repr(exc),
                                   "traceback": traceback.format_exc()}})
```

A crash becomes data, not a silent gap.

**Per-check timeout.** Each started process is joined with a timeout, and if it's still alive it is killed:

```python
proc.join(timeout=timeout)
if proc.is_alive():
    proc.terminate()
    proc.join(5)
```

The `timeout` is `per_check` unless less time remains before the global `deadline`, so no single check can blow the whole budget.

**Draining results.** The queue is drained by polling until it's been idle for ~0.3s, deliberately **not** by `Queue.empty()` (which Python's own docs call unreliable):

```python
idle = 0
while idle < 3:          # ~0.3s of consecutive idle, not Queue.empty()
    try:
        findings.update(result_queue.get(timeout=0.1))
        idle = 0
    except _stdq.Empty:
        idle += 1
```

Then, as a guarantee, **every plugin that was started gets an entry** — if its result somehow never arrived, a placeholder error is recorded so nothing silently vanishes:

```python
for name, _proc in started:
    findings.setdefault(name, {"error": "no result (timeout/crash/lost)"})
```

(The system overview calls this "drain by count." Precisely, the code drains until idle and *then* backfills by the count of started processes — same guarantee, worth knowing the exact mechanism.)

**The degraded flag.** `run_scan` marks a scan `degraded` in **two** situations, which is broader than just "every probe failed":

1. `recon_failed` from fingerprinting (dead egress / proxy — nothing was reachable), and
2. the parent-side request failure ratio crossing a threshold:
   ```python
   if (accounting.total() >= eh.get("min_requests", 5)
           and accounting.fail_ratio() >= eh.get("fail_ratio", 0.8)):
       degraded = True
   ```

Either way, `format_data` stamps `scan_degraded` *inside* each finding's `issue_data`, and the worker logs a `critical`. A degraded scan with zero findings means "we couldn't look properly," which your product must never show to a user as "you're safe."

## A worked example: an IP with ports [80, 443]

Suppose a message arrives: `asset_type = ip_address`, `open_ports = [80, 443]`, and fingerprinting detected nothing special (no Jenkins, no Confluence). Walk every plugin through the gates (all declare `ports`/`assets` in their `config.yaml`):

| Plugin | Runs? | Why |
|---|---|---|
| `internal_ip_scanner` | **Runs** | ip_address allowed; 80 & 443 in its ports; no tech gate |
| `log4j_cve_2021_44228` | **Runs** | ip_address allowed; 80/443 match; no tech gate |
| `tls_audit` | **Runs** | ip_address allowed; 443 matches |
| `webpage_secrets` | **Runs** | ip_address allowed; 80/443 match |
| `jenkins_cve_2022_36883` | Skipped | **Gate 4**: needs technology `jenkins`, not detected |
| `dns_audit` | Skipped | **Gate 2**: assets are `[domain, subdomain]`, not ip |
| `subdomain_takeover` | Skipped | **Gate 2**: assets are `[domain, subdomain]` |
| `service_banner` | Skipped | **Gate 3**: needs ports 21/22/25/3306/…; none open |
| `exposed_services` | Skipped | **Gate 3**: needs ports 6379/9200/5900/…; none open |

Then the engine runs the allowed-tag templates whose `applicable()` passes on ports 80/443. The Confluence template is skipped because its `fingerprint.technologies: [confluence]` wasn't detected — exactly the Gate-4 logic again, applied to templates.

Now flip one thing: if fingerprinting *had* reported `jenkins`, the Jenkins plugin would move from "skipped" to "runs." **That is the whole point of fingerprinting — it widens coverage by unlocking technology-gated checks.**

### Try it yourself

Everything above runs offline from the repo root. yapss ships a local CLI (`main.py`) and a mock-HTTP test suite, so you can watch the gates work without touching a real target.

```bash
cd /Users/akshaytupe/Programs/research/cybersec/yapss

# Run one scan by hand: <asset> <asset_type> <ports csv>
# Prints the JSON {findings, degraded, skipped, technologies}
python3 main.py 127.0.0.1 ip_address 80,443

# Same asset, a port no http plugin targets — watch coverage shrink
python3 main.py 127.0.0.1 ip_address 3306

# A (sub)domain unlocks dns_audit and subdomain_takeover (Gate 2)
python3 main.py example.com domain 80,443

# Run the test suite (~122 tests) against the offline mock HTTP server
python3 -m pytest -q
```

Read the `skipped` list and the `technologies` list in the JSON output — they tell you, per scan, exactly which gate stopped each check and which fingerprints unlocked which checks. That feedback loop is the single best way to understand coverage before you go to production.

## What to carry into the next chapter

- A scan is: **fingerprint once → pass checks through the 5 gates → run survivors in isolated, time-bounded processes → enrich and POST findings.**
- Coverage per asset is intentionally a *slice*: asset-type ∩ open-port ∩ detected-tech ∩ allowed-tag, bounded by 840 seconds.
- Fingerprinting is the lever that widens that slice.
- `degraded` is the flag that keeps "couldn't look" from being mistaken for "clean." Your product must respect it.

Next we'll zoom into Gate 1 — how `common/fingerprint.py` actually decides "this is Jenkins" — because getting fingerprinting right is what unlocks real coverage.
