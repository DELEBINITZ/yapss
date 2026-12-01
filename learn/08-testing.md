# Testing It Before Production

You are about to put yapss behind a website where strangers type in a domain, an
IP, or a subdomain and trust the answer you give back. Before that happens you
need to *trust yapss yourself*. This chapter shows you how: run the automated
test suite, drive the scanner by hand against things you control, stand up
deliberately-broken targets to confirm it really finds problems, and prove that
when it *can't* look, it says so instead of lying.

yapss is **detection-only**: every check is a safe look (does this service
exist? what version? does this page leak a key?). Nothing here exploits a target
or changes it, so you can test aggressively without breaking anything.

## A quick glossary (so nothing below is a mystery)

- **CVE** — Common Vulnerabilities and Exposures: a public ID for one known
  flaw, e.g. `CVE-2021-44228`.
- **KEV** — CISA's *Known Exploited Vulnerabilities* list: CVEs attackers are
  actually using right now.
- **EPSS** — FIRST's *Exploit Prediction Scoring System*: a probability (0.0–1.0)
  that a CVE will be exploited.
- **Fingerprint** — figuring out *what software* is running (nginx, GitLab,
  WordPress…) from a page's headers, body, or cookies.
- **OOB / OAST** — Out-Of-Band / Out-of-band Application Security Testing: you
  make the target call *back* to a server you control to prove a bug exists.
- **SSRF / LFI / RCE / XSS / SQLi** — classic web bug families (Server-Side
  Request Forgery, Local File Inclusion, Remote Code Execution, Cross-Site
  Scripting, SQL Injection). yapss *detects* signs of these; it does not weaponize
  them.
- **Takeover** — a subdomain pointing (via DNS `CNAME`) at a service that is no
  longer claimed, so someone else can claim it and serve content as you.
- **True / false positive** — a finding that is real vs. one that is wrong.
- **Degraded** — yapss could not actually reach the target, so the result is "I
  couldn't look," *never* "it's clean."

## Layer 1: the automated test suite

The fastest confidence you can get is the suite the project already ships. It
runs **fully offline** and takes a few seconds.

```bash
pip install -r requirements-dev.txt
python3 -m pytest
```

You should see `122 passed`. The configuration lives in `pytest.ini`:
`testpaths = tests` (so it always discovers the `tests/` tree), `addopts = -q`
(quiet output), and a filter that silences a noisy OpenSSL warning.

### The offline mock HTTP server

How can a *web* scanner be tested without the web? Through the `http_server`
fixture in `tests/conftest.py`. It starts a real HTTP server on localhost on a
random free port and hands your test a `register(path, status, headers, body)`
helper to script exact responses:

```python
server = HTTPServer(("127.0.0.1", 0), Handler)   # port 0 = pick a free one
...
yield base, register                              # base = "http://127.0.0.1:<port>"
```

Any path you did not register returns `404 not found`. The handler answers
`do_GET`, `do_POST`, and `do_HEAD`. This matters: tests are **deterministic** (no
real internet, no flaky remote site) and **safe** (nothing leaves your machine).
`tests/test_http_server_fixture.py` is the one-liner proof that the fixture
serves what you register.

### What the suite already proves

Browse `tests/` and you will see the whole pipeline is covered:

- `tests/common/` — fingerprinting, the HTTP client, KEV/EPSS lookup, the
  case-correct secret detector, rate limiting.
- `tests/engine/` — template loading, matchers, the safe DSL evaluator, the raw
  nuclei conversion, and the large vendor corpus.
- `tests/plugins/` — the non-web probes (`tls_audit`, `dns_audit`,
  `service_banner`, `exposed_services`, and the reference web plugins).
- `tests/test_yapss.py` — the orchestrator's guarantees: every plugin's result
  is drained (`test_drains_all_results`), a dead recon marks the scan degraded
  (`test_degraded_on_recon_failure`), a tech-gated check is skipped when the tech
  is absent (`test_tech_gated_skipped_when_tech_absent`), and a hung plugin is
  *terminated*, not waited on forever (`test_hung_plugin_terminated`).
- `tests/test_end_to_end.py` — the real thing end to end: it seeds an AWS key
  (`AKIAIOSFODNN7EXAMPLE`) and a template marker into the mock server, runs
  `main.main(...)`, and asserts both a plugin finding and an engine-template
  finding come back — then that `worker.format_data` attaches `kev=True` and
  `severity="critical"` for `CVE-2021-44228`.

### Try it yourself

```bash
# the whole suite
python3 -m pytest

# just the end-to-end flow, verbose, so you can watch it fire
python3 -m pytest tests/test_end_to_end.py -v

# just the orchestrator safety tests
python3 -m pytest tests/test_yapss.py -v
```

If these pass, the *machinery* works. Next you make sure it works against real
targets.

## Layer 2: the local harness

`main.py` is both the production entry point and a command-line harness:

```bash
python3 main.py <asset> <asset_type> <port,port,...>
# e.g.
python3 main.py 127.0.0.1 ip_address 80,443
```

`asset_type` is one of `ip_address`, `domain`, or `subdomain`. The ports are the
**open ports you already know** — yapss does **not** port-scan; it only probes
the ports you give it (`main.py` parses them with
`[int(p) for p in args[2].split(",")]`). Under the hood this calls
`main((asset, asset_type, ports))` → `YAPSS.run_scan(...)` and prints the result
as JSON.

### Reading the JSON output

Every run returns the same four keys (see `YAPSS.run_scan` in `yapss.py`):

```json
{
  "findings": {},
  "degraded": true,
  "skipped": [],
  "technologies": []
}
```

- **`findings`** — a dict. Plugin results are keyed by the *plugin name*
  (`"webpage_secrets"`), engine results by the *template id*
  (`"git-config-exposure"`). Each value holds `issue_name` and a list of
  `issue_details`. (That exact output above is a *degraded* run against a closed
  port — see below.)
- **`degraded`** — `true` means "could not reach the target." Treat it as an
  error, not a clean result.
- **`skipped`** — plugins that failed to *load* (missing `config.yaml`, invalid
  config, import error), collected by `PluginsLoader` in `loader.py`. An empty
  list is what you want.
- **`technologies`** — what fingerprinting detected. This list is what *unlocks*
  tech-gated checks, so more here usually means wider coverage.

## A deliberately-vulnerable lab with Docker

You cannot trust a scanner you have only seen find *nothing*. Point it at targets
that are *known* to be broken and confirm it lights up.

### The one gotcha that trips everyone up

A check only runs if its port is in the list you pass **and** in the check's own
port gate. The web plugins (`plugins/webpage_secrets/config.yaml`,
`internal_ip_scanner`) and the `.git` template are gated to ports
**80, 443, 8080, 8443**. So when you run a container, **publish it to one of
those ports.** Also note the scheme map in `common/web_utils.py`: `get_scheme`
only treats **443, 8443, 9090** as HTTPS — everything else (including 8080) is
probed as plain `http`.

### Target A — a local nginx leaking a secret and a `.git` directory (most reliable)

This hits two real checks at once: `plugins/webpage_secrets` (which uses the
`aws-access-key-id` signature in `data/secret_signatures.yaml`) and the
`engine/templates/exposure/git-config-exposure.yaml` template, whose matcher is:

```yaml
path:
- '{{BaseURL}}/.git/config'
matchers:
- {type: status, status: [200]}
- {type: word, part: body, words: ['[core]', repositoryformatversion], condition: or}
```

### Try it yourself

```bash
# build a tiny web root with a leaked AWS key and an exposed .git/config
mkdir -p lab/site/.git
cat > lab/site/index.html <<'HTML'
<html><body>deploy key AKIAIOSFODNN7EXAMPLE lives here</body></html>
HTML
cat > lab/site/.git/config <<'CFG'
[core]
	repositoryformatversion = 0
	bare = false
CFG

# serve it on port 8080 (a gated, http port)
docker run --rm -d --name yapss-lab -p 8080:80 \
  -v "$PWD/lab/site:/usr/share/nginx/html:ro" nginx:alpine

# scan it
python3 main.py 127.0.0.1 ip_address 8080

# clean up
docker rm -f yapss-lab
```

In `findings` you should see a `webpage_secrets` entry whose detail reads
`Exposed secret in page source: aws-access-key-id` (note yapss masks the value —
only a 6-char prefix is echoed) and a `git-config-exposure` entry. If you see
both, the plugin path *and* the template engine path are working.

### Target B — a full vulnerable web app

```bash
# OWASP Juice Shop (modern JS app) on a gated port
docker run --rm -d --name juice -p 8080:3000 bkimminich/juice-shop
python3 main.py 127.0.0.1 ip_address 8080
docker rm -f juice

# DVWA (classic PHP app)
docker run --rm -d --name dvwa -p 8080:80 vulnerables/web-dvwa
python3 main.py 127.0.0.1 ip_address 8080
docker rm -f dvwa
```

These mostly exercise **fingerprinting** and the vendor template corpus. Expect
to see entries in `technologies` and possibly `internal_ip_scanner` findings if
the app echoes a private `10.x`/`192.168.x` address.

### Target C — a specific CVE with vulhub

[vulhub](https://github.com/vulhub/vulhub) ships one Docker stack per CVE. Stand
up the stack for a CVE whose template or plugin you want to exercise (for
example a Jenkins stack for `plugins/jenkins_cve_2022_36883`), publish it to a
gated port, and scan. Keep in mind the **Log4Shell** plugin
(`plugins/log4j_cve_2021_44228`) needs OOB confirmation: `config.yaml` ships
`interactsh.enabled: false`, so by design it returns **no finding** rather than a
guess. To test it you must stand up an Interactsh/OAST server and set
`INTERACTSH_TOKEN`.

## Judging true vs false positives

A **true positive** is a real issue; a **false positive** is yapss crying wolf.
For a SaaS, false positives erode trust fast, so learn to check.

yapss is already built to minimize them, and testing should confirm these
behaviors:

- **OOB-confirmed checks don't guess.** Log4Shell only reports on a real
  call-back; no server, no finding.
- **Secrets are entropy-filtered.** `common/secrets.py` computes Shannon entropy
  and drops structurally-valid but low-entropy junk (the `aws-access-key-id`
  signature carries `entropy_min: 3.0`), so `AKIA` followed by 16 identical
  characters is *not* reported as a live key.
- **Matching is case-correct.** The page text is never globally lowercased, so an
  uppercase-only key like `AKIA…` still matches.
- **Checks are fingerprint-gated.** A Citrix CVE check only fires when the Citrix
  fingerprint was detected (proven by `test_tech_gated_skipped_when_tech_absent`).

How to verify a finding by hand: each detail carries the `url`, `port`,
`confidence`, and a `raw_data` block (for templates, `raw_data.template` is the
template id). Re-request it yourself and read the response:

```bash
curl -sk http://127.0.0.1:8080/.git/config   # does it really return [core] ?
```

If the raw response matches the matcher, it's a true positive. A good habit:
build a small target where you *know* the right answer (like the nginx lab) and
confirm yapss reports exactly those issues and nothing more.

## Testing the degraded path

This is the most important safety test for a scanning product. "I couldn't
reach it" must never be shown to a customer as "you're clean."

`common/fingerprint.fingerprint()` sets `recon_failed = attempts > 0 and
successes == 0` — if *every* probe fails with a network error, the scan is
degraded. `YAPSS.run_scan` also flips `degraded` on when the parent-side request
failure ratio crosses the configured `egress_health` threshold. Point the
harness at a host/port that won't answer and watch it:

```bash
# nothing is listening on 127.0.0.1:9 — every probe fails
python3 main.py 127.0.0.1 ip_address 9
```

The result is exactly:

```json
{
  "findings": {},
  "degraded": true,
  "skipped": [],
  "technologies": []
}
```

`findings` is empty **and** `degraded` is `true` — the pair you must handle. In
production, `worker.start_insertation` logs this at CRITICAL ("results are NOT a
clean bill of health") and `worker.format_data` stamps `scan_degraded` inside
every `issue_data` record. Your SaaS UI should read that flag and show "scan
incomplete — retry," never a green check. Make this an automated test too:
`tests/test_yapss.py::test_degraded_on_recon_failure` already locks the behavior
in; mirror it for your own code that consumes the result.

## A budget and scale check

A scanner that is correct but never finishes is still useless. yapss bounds every
scan (`config.yaml`, `runner:`):

- `per_check_timeout: 30` — each plugin runs in its own process; a hung one is
  terminated (`YAPSS._run_plugins` calls `proc.terminate()`), proven by
  `test_hung_plugin_terminated`.
- `global_budget: 840` — a hard wall-clock ceiling. When it's hit, remaining
  plugins get a `"skipped: global budget exhausted"` record and
  `engine/runner.run_templates` stops starting new templates.
- `http.max_per_host: 4` and `cache_ttl: 900` keep you from hammering a target
  and re-fetching the same page.

One accuracy note: the project's notes describe draining plugin results "by
count," but the code in `YAPSS._run_plugins` actually drains the result queue by
**polling until it's been idle for ~0.3s** (the `while idle < 3` loop), *not* via
the unreliable `Queue.empty()`. Either way, every started plugin is guaranteed an
entry (its result, or a recorded error) — trust the code.

Because `scripts/sync_templates.py` can load ~9,790 converted vendor templates, a
slow or half-dead target can push a scan toward the 840s ceiling. Time a
representative scan before launch so you can size worker concurrency:

```bash
time python3 main.py <your-staging-host> domain 80,443
```

If that run approaches the budget, tune `per_check_timeout`, trim the
`tag_allowlist`, or raise `global_budget` deliberately — don't discover the
ceiling in production.

## Pre-production checklist

- [ ] `python3 -m pytest` is green (`122 passed`) in your deploy pipeline.
- [ ] The nginx secret + `.git` lab reports **both** `webpage_secrets` and
      `git-config-exposure`, and masks the secret value.
- [ ] You published lab containers to a **gated port** (80/443/8080/8443) and
      confirmed findings appear.
- [ ] A dead-host scan returns `degraded: true` with empty `findings`, and your
      UI/storage treats that as *not clean*.
- [ ] `skipped` is empty in a normal run (no plugin failed to load).
- [ ] You timed a realistic scan and it finishes inside `global_budget`.
- [ ] You confirmed a handful of findings by hand with `curl` (true-positive
      spot check) and understand each one's `url`/`port`/`raw_data`.
- [ ] You know which checks need extra setup to fire (Log4Shell needs an
      Interactsh server; `dns_audit` needs `dnspython`) so their silence doesn't
      look like "safe."
- [ ] The real `easmworkerlib` (not the local stub) and the `ASM_API_HOST`
      issue-tracker endpoint are wired and tested in staging.

Once every box is checked, you are not hoping yapss works — you have watched it
find real issues, refuse to guess, and fail loudly. That is the bar to clear
before anyone else's domain depends on it.
