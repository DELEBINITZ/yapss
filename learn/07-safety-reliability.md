# Safety, Reliability, and Why "Green" Must Never Mean "Clean"

If you build a scanning service on top of yapss, this is the most important
chapter in the book. Not because the techniques here are the flashiest — they
are not — but because the failure they prevent is the one that quietly ruins a
security product: a scanner that says "all clear" when it actually never
looked.

This chapter walks through the safety and reliability machinery in yapss,
line by line, using only what the code actually does. By the end you will
understand the single rule the whole design is built around:

> A green result ("we found nothing") is only trustworthy if we are certain we
> actually looked. "Couldn't look" and "looked, found nothing" are different
> answers, and a scanner that confuses them is dangerous.

A quick vocabulary primer, since this chapter leans on it:

- **CVE** (Common Vulnerabilities and Exposures): a public, globally unique ID
  for one specific known flaw, e.g. `CVE-2021-44228` (Log4Shell).
- **KEV** (Known Exploited Vulnerabilities): CISA's list of CVEs that attackers
  are *actively* exploiting in the wild. Being on it means "fix this now."
- **EPSS** (Exploit Prediction Scoring System): a FIRST.org probability (0–1)
  that a CVE will be exploited soon.
- **Fingerprint**: detecting *what software* is running on an asset (e.g.
  "this is Jenkins") so we only run relevant checks.
- **Egress proxy**: the outbound gateway your scanner's traffic flows through to
  reach the internet. If it dies, your scanner can reach *nothing*.
- **OOB / OAST** (Out-Of-Band / Out-of-band Application Security Testing): a
  trick where a check asks the target to call *you* back on a separate channel,
  proving a bug exists without touching anything else.

## The incident this design exists to fix

Picture a scanner running inside a company's infrastructure. All of its
outbound traffic goes through one egress proxy. One day that proxy dies. Every
HTTP request the scanner makes now fails instantly.

The naive scanner keeps running. Each check tries to reach the target, the
request fails, the check finds nothing, and it reports... nothing. Zero
findings. Every scan comes back clean. The dashboard turns green. And it stays
green, for months, because nobody questions good news. The whole fleet of
assets is now completely unmonitored and *looks perfectly healthy*.

That is the real-world outage yapss is hardened against. The fix is a
philosophy — **fail loudly** — enforced in several places in the code. Let's
trace them.

## Fail loudly, part 1: count every request

The first piece is in `common/http_client.py`. Every outbound request in yapss
is supposed to go through one function, `request()`, and that function keeps a
tally using the `RequestAccounting` class:

```python
class RequestAccounting(object):
    """Counts successful vs. network-failed requests for one scan task."""
    def __init__(self):
        self.ok = 0
        self.net_fail = 0
    def total(self):
        return self.ok + self.net_fail
    def fail_ratio(self):
        total = self.total()
        if total == 0:
            return 0.0
        return self.net_fail / float(total)
```

Look at how `request()` uses it. On success it increments `accounting.ok` and
returns the `Response`. On a network error (`requests.RequestException`) it
increments `accounting.net_fail` and returns `None` — and, crucially, it
**never raises** for a network failure:

```python
    try:
        resp = session.request(method, url, **kwargs)
        accounting.ok += 1
        return resp
    except requests.RequestException:
        accounting.net_fail += 1
        return None
```

Why return `None` instead of crashing? Because an individual check failing to
reach a target is *normal* — ports close, hosts time out. We do not want one
dead endpoint to abort the whole scan. But we *do* want to notice if
*everything* is failing. `RequestAccounting` is how a dead egress proxy stops
being a silently swallowed failure and becomes a measurable signal: a
`fail_ratio()` near 1.0.

## Fail loudly, part 2: recon failure forces "degraded"

The scan's very first action is reconnaissance — one fingerprint probe of the
asset. This lives in `common/fingerprint.py`. It probes each port once and
counts:

```python
    recon_failed = attempts > 0 and successes == 0
```

In plain English: if we *tried* to probe (`attempts > 0`) but *every single
probe* failed to get a response (`successes == 0`), then `recon_failed` is
`True`. The module's own docstring says it best: *"'Couldn't look' is never
'looked, found nothing'."*

Back in the orchestrator, `yapss.py`'s `run_scan()` picks this up immediately:

```python
        fp = fingerprint.fingerprint(asset, open_ports, session, accounting, scan_id, cfg)
        technologies = fp.technologies
        degraded = bool(fp.recon_failed)
```

So a scan is marked `degraded` the moment recon can't reach the asset — before
any plugin even runs. There is a second, independent trigger too. After all
checks finish, `run_scan()` consults the request accounting against the
`egress_health` thresholds from `config.yaml` (`min_requests: 5`,
`fail_ratio: 0.8`):

```python
        eh = cfg.get("egress_health", {})
        if (accounting.total() >= eh.get("min_requests", 5)
                and accounting.fail_ratio() >= eh.get("fail_ratio", 0.8)):
            degraded = True
```

Meaning: if we made at least 5 requests and 80%+ of them failed at the network
level, the whole scan is degraded — even if recon happened to squeak through.
Two safety nets, same goal.

## Fail loudly, part 3: the CRITICAL log and the "not clean" banner

`degraded` would be useless if it were buried. In `worker.py`,
`start_insertation` makes sure it is shouted:

```python
        if degraded:
            logger.critical("SCAN DEGRADED for %s (scan %s) — probe/egress failure, "
                            "results are NOT a clean bill of health", asset, scan_id)
```

That is a `logger.critical` — the highest severity — wired to a
`CriticalHandler` (installed at the top of `worker.py`) whose job is to escalate
critical logs where a human will see them. The message spells out the exact
trap this chapter opened with: *results are NOT a clean bill of health.*

And the flag doesn't just live in a log. `format_data()` stamps it onto every
single finding record, inside the `issue_data` payload:

```python
            issue_data["scan_degraded"] = degraded
```

So when you build your SaaS UI, you have a per-asset boolean to drive a banner
like "⚠ This scan could not fully reach the target — do not treat an empty
result as safe." That is the contract: **green never silently means clean.**

## Fail loudly, part 4: results can't vanish into a swallowed POST

The last link is delivery. Findings are POSTed to an external issue tracker in
`worker.py`'s `insert_in_issue_tracker_table()`. A lazy implementation would
`try/except` the POST and move on — and now your findings evaporate if the
tracker hiccups. yapss does the opposite: it retries with growing backoff, and
if all attempts fail it **re-raises**:

```python
    for attempt in range(_INSERT_RETRIES):   # _INSERT_RETRIES = 3
        try:
            resp = requests.post(url, json=records, headers=headers, verify=False, timeout=30)
            if resp.ok:
                return
            ...
            logger.critical("issue_tracker POST non-OK (attempt %d): %s", attempt + 1, last)
        except requests.RequestException as exc:
            ...
            logger.critical("issue_tracker POST error (attempt %d): %s", attempt + 1, last)
        if _INSERT_BACKOFF:
            time.sleep(_INSERT_BACKOFF * (attempt + 1))
    raise RuntimeError("issue_tracker insert failed after %d attempts: %s" % (_INSERT_RETRIES, last))
```

Raising is the point. The Celery task (`@app.task(... max_retries=3,
autoretry_for=(requests.ConnectionError, requests.Timeout) ...)`) catches that
and retries the whole job rather than marking it done with lost data. The same
fail-fast spirit is why `worker.py` runs `_require_env()` at import and *raises*
if `SCAN_ID`, `asm_api_host`, `asm_api_key`, or `CLIENT_ID` are missing — better
a loud crash at startup than POSTing findings to `None`.

## Reliability: crash isolation and timeouts

A scanner runs many checks, some of them third-party-derived. One buggy check
must not take down the scan. yapss handles this in `yapss.py`'s `_run_plugins`
by running **each check in its own process** using a `fork` context:

```python
                proc = ctx.Process(target=plugin.run,
                                   args=(asset, open_ports, result_queue, runtime_config))
                proc.start()
                started.append((plugin.name, proc))
```

If a plugin segfaults, loops forever, or throws, it dies in its own process —
the parent is untouched. There are two layers of timeout:

- **Per-check timeout** (`per_check_timeout: 30` in config). Each process is
  joined with a bounded wait; if it's still alive, it's `terminate()`d:

  ```python
                proc.join(timeout=timeout)
                if proc.is_alive():
                    proc.terminate()
                    proc.join(5)
                    logger.warning("plugin %s exceeded timeout; terminated", name)
  ```

- **Global wall-clock budget** (`global_budget: 840` seconds). Computed once as
  `deadline = time.time() + ...`; before starting each plugin the loop checks
  `if time.time() >= deadline` and skips the rest, recording a skip entry.

Two more details make this trustworthy. First, results are drained from the
inter-process queue by *counting idle polls*, not by calling `Queue.empty()`
(which Python's own docs call unreliable):

```python
            idle = 0
            while idle < 3:  # drain until ~0.3s of consecutive idle, not Queue.empty()
                try:
                    findings.update(result_queue.get(timeout=0.1))
                    idle = 0
                except _stdq.Empty:
                    idle += 1
```

Second — and this ties back to "fail loudly" — every plugin that was *started*
is guaranteed an entry. If no result came back, it gets a recorded error:

```python
        for name, _proc in started:
            findings.setdefault(name, {"error": "no result (timeout/crash/lost)"})
```

A crashed or timed-out check becomes a visible error record, not a silent
absence. And `format_data()` knows the difference — it skips records with no
`issue_name` (that's what a crash/error record looks like) so a crash is never
miscounted as a finding.

## Being a polite guest: rate limiting and the honeypot heuristic

A multi-tenant scanner firing many checks at one host can look like an attack:
it can trip lockouts or hammer a target. `common/ratelimit.py` provides two
tools for this.

`HostLimiter` hands out a per-host semaphore (a counter that caps how many
things happen at once) so you never exceed `max_per_host` simultaneous
connections to a single host:

```python
class HostLimiter(object):
    def __init__(self, max_per_host):
        self.max_per_host = max(1, int(max_per_host))
        ...
    def slot(self, host):
        """Return a context manager that bounds concurrency for ``host``."""
```

`looks_like_honeypot` spots a *tarpit* — a defensive server that answers every
URL with the same `200 OK` to waste a scanner's time and generate false
positives:

```python
def looks_like_honeypot(responses, min_count=3):
    """True when >= ``min_count`` responses are all 200 with identical bodies."""
```

**One honest caveat about the current code.** These two functions are fully
implemented and unit-tested (`tests/common/test_ratelimit.py`), and there is a
config knob for them (`http.max_per_host: 4` in `config.yaml`). But in the
version of the tree I read, nothing in the live scan path (`yapss.py`,
`engine/runner.py`, `http_client.py`) imports `ratelimit` yet — so the limiter
and the honeypot check are ready-to-wire building blocks, not yet active in the
default flow. If per-host throttling matters for your SaaS, treat wiring
`HostLimiter.slot(host)` into the request path as a task you still need to do,
and verify it against a load test before you rely on it.

## Detection-only: what yapss will *not* do

Everything above keeps the scanner *honest*. The last pillar keeps it *safe to
point at a live production system*. Per `SECURITY.md`, yapss is
**detection-only by design**. Every check is one of:

- a presence / version / technology fingerprint,
- a read of a safely-reachable path (e.g. `/.git/config`, `/swagger-ui.html`),
- or a benign out-of-band canary used only to *confirm* a bug class (e.g. a
  JNDI callback for Log4Shell) where the callback host serves nothing.

The repo contains **no weaponized exploits, no destructive payloads, no
denial-of-service behavior, and no detection-evasion tooling.** This is why
classes of bugs are *detected, not exploited* — the scanner confirms a target
is vulnerable to things like **RCE** (Remote Code Execution), **SSRF**
(Server-Side Request Forgery), **LFI** (Local File Inclusion), **SQLi** (SQL
injection), **XSS** (Cross-Site Scripting), or a **subdomain takeover**
(claiming a dangling DNS record) without actually weaponizing them.

Credential checks matter here too: `SECURITY.md` states they are
**single-attempt and avoid lockout**, and default-credential *login* attempts
are **intentionally not performed**. A scanner that locks out your users or
knocks over your own service is worse than no scanner.

## Authorized and legal use — read this before you go live

This is not legal boilerplate; it's the line between a security product and a
crime. `SECURITY.md` is blunt:

> Run yapss only against assets you own or are explicitly authorized to test.
> Scanning systems without permission may be illegal. You are responsible for
> how you use it.

For a SaaS where users type in a domain/IP/subdomain, this has concrete design
consequences you must build in *before* launch:

- **Prove ownership.** Require users to verify control of an asset (DNS TXT
  record, a file at a known path, or registrar/ASN confirmation) before you
  will scan it. Never scan on an unverified claim.
- **Keep the consent record.** Store who authorized each scan, for which asset,
  and when. If you are ever asked, you need to show it.
- **Honor scope.** Scan only the ports you were configured for and the asset
  that was authorized — not its neighbors, not resolved third-party hosts.
- **Protect secrets.** Per `SECURITY.md`, tokens and keys are read from the
  environment at runtime, never committed. Keep it that way in your deployment.

### Try it yourself

All commands run from the repo root. These are safe because they target a dead
proxy or run offline tests — point real scans only at assets you own.

```bash
# 1) A normal local scan via the CLI harness in main.py.
#    Use a host you own; this shows the result shape incl. "degraded".
python3 main.py example.com domain 80,443

# 2) Simulate the egress-proxy outage. Point the proxy env var
#    (config.yaml: http.proxy_env = CUSTOM_HTTP_PROXY) at a dead port.
#    Every request net-fails -> recon_failed -> watch "degraded": true.
CUSTOM_HTTP_PROXY=http://127.0.0.1:1 python3 main.py example.com domain 80,443 | grep degraded

# 3) Prove the rate-limit + honeypot logic with the offline unit tests.
python3 -m pytest tests/common/test_ratelimit.py -v

# 4) Prove request accounting / fail-loud behavior offline.
python3 -m pytest tests/common/test_http_client.py -v
```

Run #2 and confirm the output contains `"degraded": true`. That one boolean is
the whole chapter in a nutshell: the scanner couldn't look, and it says so out
loud instead of pretending everything is fine.

## Takeaways

- **Green must never silently mean clean.** `recon_failed` and the
  `egress_health` ratio both flip a scan to `degraded`, a CRITICAL log fires,
  and `scan_degraded` rides along inside every finding record.
- **Every request is counted** (`RequestAccounting`), so a dead egress proxy is
  a measurable signal, not an invisible one.
- **Failures surface, never swallow.** Crashed checks become error records; a
  failed issue-tracker POST retries then re-raises.
- **Checks are isolated and bounded** by their own process, a per-check timeout,
  and an 840-second global budget.
- **yapss is detection-only** and must be pointed **only at assets you own or
  are authorized to test** — build ownership verification into your SaaS before
  it goes live.
