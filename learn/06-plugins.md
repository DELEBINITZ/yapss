# Plugins: When Code Beats a Template (and the non-web surface)

In the last chapter we saw how most checks are written as **templates** — little
YAML files that say "send this request, and if the answer contains this text,
raise this finding." Templates are great for one shape of check: make an HTTP
request, look at the reply. But a lot of real security checks don't fit that
shape. Some need several steps that depend on each other. Some need to speak a
protocol that isn't HTTP at all. Some need real math. For those, yapss uses
**plugins**: ordinary Python code that yapss discovers, runs safely, and merges
into the same results stream as everything else.

This chapter walks through the plugin contract, how a crashing plugin is kept
from taking the whole scan down with it, every plugin that ships today, how
secret-detection and OOB confirmation actually work, and finally how to write
your own.

A quick vocabulary refresher, since plugins touch all of it:

- **CVE** (Common Vulnerabilities and Exposures) — a public ID for one specific
  known flaw, like `CVE-2021-44228`.
- **Fingerprint** — figuring out *what software* is running (e.g. "this is
  nginx", "this is Jenkins") before deciding what to probe.
- **OOB / OAST** — out-of-band / out-of-band application security testing.
  Explained in plain words below.
- **Takeover** — claiming a dangling DNS name that still points at a service
  nobody owns anymore.
- **SSRF** (server-side request forgery) — tricking a server into making
  requests on your behalf, often leaking internal addresses.

## The plugin contract

A plugin is a folder under `plugins/`. It needs exactly two files, which
`loader.py` checks for in `PluginsLoader._required_files_exist`:

- `config.yaml` — which asset types and ports this plugin applies to.
- `main.py` — a module with one function:

```python
def run(asset, ports, config):
    return {"issue_name": ISSUE, "issue_details": [ ... ]}
```

That's the whole contract. `asset` is the domain / subdomain / IP being scanned,
`ports` is the list of open ports relevant to this plugin, and `config` is a
merged settings dict. The function returns a dict with an `issue_name` and a
list of `issue_details` — each detail being one concrete thing the plugin found.

`config.yaml` must declare at least `assets` and `ports`, or the loader refuses
to load it and records the reason in `.skipped`
(`PluginsLoader._is_valid_config`). For example, `plugins/tls_audit/config.yaml`
says it applies to `domain`, `subdomain`, and `ip_address` on the TLS ports
(443, 8443, 993, …). It may also carry an optional `technologies:` list, so a
plugin only runs when fingerprinting detected that tech — the same
fingerprint-gating idea from Chapter 3.

### Why some checks can't be templates

Templates are declarative: request in, text match out. Plugins exist for the
checks that need real code:

- **Stateful / multi-step.** `tls_audit` opens *two* TLS connections and reasons
  across both. `dns_audit` asks for several DNS record types and sometimes
  chases a nameserver to attempt a zone transfer. A one-shot template can't do
  that.
- **OOB confirmation.** `log4j_cve_2021_44228` proves a bug by making the target
  call a server *you* control, then checking if the call arrived. No single
  request/response contains the answer.
- **Crypto & binary parsing.** Reading a TLS certificate, or hand-assembling an
  SNMP packet, means working with bytes and the `ssl` library — not string
  matching.
- **Non-HTTP protocols.** Redis, memcached, rsync, VNC, and SNMP don't speak
  HTTP. Plugins open raw sockets and speak their native handshake.
- **Computed logic.** Measuring the randomness ("entropy") of a candidate
  secret, or scanning headers *and* body with a regex, is code, not a matcher.

## Crash isolation: one bad plugin can't sink the scan

yapss is built on a "fail loudly, never silently" rule (Chapter 7). Plugins get
two layers of protection.

**Layer one is inside the process.** `loader.Plugin.run` wraps the call in a
try/except and *always* puts exactly one item on the results queue — either the
plugin's result, or an error record:

```python
try:
    ...
    result = self._plugin.run(asset, eligible_ports, call_config)
    result_queue.put({self.name: result})
except Exception as exc:  # isolation: a crash becomes a recorded result
    result_queue.put({self.name: {
        "error": repr(exc),
        "traceback": traceback.format_exc(),
    }})
```

So a plugin that throws an exception becomes a visible error finding, not a
silent gap. `loader.Plugin.run` also merges config here: it starts from the
runtime config (HTTP proxy settings, the Interactsh/OOB client, the real
`_scan_id`) and layers the plugin's own fields on top. Without that merge a
plugin would build a direct, unproxied connection and cache under a bogus scan
id — exactly the kind of silent failure this project removes.

**Layer two is the process itself.** In `yapss.py`, `_run_plugins` runs each
plugin in its *own* operating-system process (`ctx.Process(target=plugin.run,
…)`). That means even a hard crash, a hang, or a C-level segfault is contained.
Each process gets a per-check timeout, and the whole batch is bounded by a
global wall-clock budget — `global_budget`, default **840 seconds**. If a plugin
runs past the deadline it is `terminate()`d; if the budget is already gone, the
plugin is skipped with a recorded `"skipped: global budget exhausted"`. Results
are drained by counting idle polls rather than trusting `Queue.empty()` (which
lies under multiprocessing), and any plugin that never reported gets a
`"no result (timeout/crash/lost)"` placeholder. Nothing vanishes.

## A tour of the shipped plugins

### tls_audit — certificate and cipher hygiene

`plugins/tls_audit/main.py` opens a TLS connection with the standard-library
`ssl` module and reports weak or broken configuration. Its `_probe` does it in
two passes: first a *non-verifying* connection to read the negotiated protocol
and cipher, then a *verifying* connection (`ssl.create_default_context`) to
either capture *why* validation failed or read the certificate's expiry. The
pure function `assess()` turns those facts into findings: `weak-protocol` (SSLv2
through TLS 1.1), `weak-cipher` (RC4, 3DES, NULL, EXPORT, MD5, anonymous…),
`expired`, `self-signed`, `hostname-mismatch`, and `expiring-soon` (less than 30
days left, via `_days_to_expiry`). It never exploits anything — it just reads
what the server volunteers.

### dns_audit — email-auth and zone hygiene

`plugins/dns_audit/main.py` uses the `dnspython` library (and degrades to no
findings, logged, if it isn't installed). `collect()` gathers the TXT records,
the `_dmarc.` TXT records, whether a `DNSKEY` exists, and whether a zone
transfer is possible. `assess()` flags: `missing-spf` (no `v=spf1` record),
`missing-dmarc` or `weak-dmarc` (a `p=none` policy does nothing),
`missing-dnssec`, and `zone-transfer`. That last one — **AXFR**, an open DNS
zone transfer — is the serious one (reported with high confidence) because it
leaks every record in the zone. `_axfr` finds the nameservers, resolves them,
and asks each for the whole zone.

### service_banner — polite version detection

Many services announce themselves the moment you connect. `service_banner`
(`plugins/service_banner/main.py`) connects to ports like SSH (22), FTP (21),
SMTP (25), MySQL (3306) and does a single `sock.recv(1024)` — it reads the
greeting and *stops*. It never sends protocol commands, so it won't disturb the
service. `identify()` maps the banner to a service and version string (`SSH-…`,
FTP `220 …`, `+OK` for POP3, and so on). This is inventory, and it feeds
version-based CVE matching elsewhere.

### exposed_services — unauthenticated infrastructure

`plugins/exposed_services/main.py` is the non-web workhorse. Its `_PORT_MAP`
ties a port to a service and transport, and `classify()` decides whether the
response means "this is open to the world":

- **Redis** (6379): send `PING`, and a `+PONG` with no auth means
  `unauth-redis` (critical).
- **memcached** (11211): `stats` returns `STAT …` lines → `exposed-memcached`.
- **rsync** (873): an `@RSYNCD:` banner → `exposed-rsync`.
- **VNC** (5900/5901): an `RFB 00…` banner → `exposed-vnc`.
- **Docker remote API** (2375/2376): `/version` returns `"ApiVersion"` →
  `exposed-docker-api` (critical — that's remote control of the host).
- **Elasticsearch** (9200): `/` returns `"cluster_name"` and `"lucene_version"`
  → `exposed-elasticsearch`.
- **SNMP** (161, UDP): a hand-built SNMPv1 GET with the default community string
  `public` — if anything comes back, `snmp-public-community`.

Every probe is a single benign request. Nothing writes, deletes, or changes
state — this is detection, full stop.

### log4j_cve_2021_44228 — Log4Shell, confirmed out-of-band

This is the OOB example, so let's define **OOB / OAST** plainly. The scanner
often can't see inside the target. So instead it plants a payload that, *if the
bug is real*, makes the target reach out to a server the scanner controls. If
that callback arrives, the bug is confirmed — the proof came back on a different
channel (out of band) than the request went out on.

`plugins/log4j_cve_2021_44228/main.py` puts a harmless JNDI canary —
`${jndi:ldap://<callback>/a}` — into common logged headers (`User-Agent`,
`Referer`, `X-Forwarded-For`, …). The callback host is a unique id from the
Interactsh client. Then it polls: if the callback fired, it reports Log4Shell as
critical with high confidence. The canary URL hosts no second-stage payload — it
only proves the server tried to contact it. And crucially, **if no OOB server is
configured the client is disabled and the plugin returns no finding at all**
rather than guessing. That's a deliberate no-false-positives stance.

### subdomain_takeover — claiming dangling names

`plugins/subdomain_takeover/main.py` detects when a subdomain's **CNAME** (an
alias pointing at another host) points at a service that's no longer claimed —
meaning an attacker could register it and serve content from your name. It uses
the vendored `can-i-take-over-xyz` fingerprint list
(`data/takeover_fingerprints.json`) and has two paths: a dangling CNAME that
resolves to NXDOMAIN (the target name doesn't exist), and a CNAME whose
"unclaimed page" text fingerprint shows up in the HTTP body. `resolve_cname`
and `host_resolves` are module-level so tests can swap DNS out.

### internal_ip_scanner — private-address leaks

`plugins/internal_ip_scanner/main.py` fetches the page and runs an RFC1918 regex
(the `10.x`, `172.16–31.x`, `192.168.x` private ranges) over **both** the body
and the headers. Internal IPs leaking into responses show up in error pages,
debug output, redirects, and SSRF echoes — small clues about the internal
network. Reported at medium confidence.

### webpage_secrets — credentials left in the page

`plugins/webpage_secrets/main.py` fetches the page and runs it through the
shared `common.secrets` corpus. Importantly, it never echoes a full secret back
into a finding — it masks the match to a short prefix:

```python
masked = (hit["match"][:6] + "…") if len(hit["match"]) > 6 else "…"
```

## How secret detection and entropy work

`common/secrets.py` holds the real logic, driven by ~30 signatures in
`data/secret_signatures.yaml` (AWS keys, Google API keys, Slack tokens, Stripe
keys, private-key blocks, JWTs, and more). Two correctness rules matter:

1. **Case is preserved.** The page text is *never* globally lowercased. AWS keys
   start with uppercase `AKIA…` and Google keys with `AIza…`; lowercasing the
   page would destroy them. Each signature sets `case_sensitive` (default true).
2. **Entropy filtering.** A string can *look* like a key but be fake —
   `AKIA` followed by 16 identical characters matches the pattern but is
   obviously not a live credential. `_entropy()` computes Shannon entropy (a
   measure of randomness, in bits), and `scan_text` drops any match below the
   signature's `entropy_min`. Real keys are high-entropy; placeholders aren't.

So a signature like the AWS one pairs a regex with `entropy_min: 3.0`, and only
structurally-valid *and* random-looking matches survive.

## Try it yourself

Each plugin's `main.py` has a `__main__` block, so you can run one in isolation
without the whole scanner. From the repo root:

```bash
# TLS audit against a real site (read-only; opens a TLS connection)
python3 plugins/tls_audit/main.py

# Point the TLS plugin at your own host/port with a tiny one-liner:
python3 -c "from plugins.tls_audit.main import run; import json; \
print(json.dumps(run('badssl.com', [443], {}), indent=2, default=str))"

# See secret detection + entropy filtering in action, offline:
python3 -c "from common.secrets import scan_text; import json; \
# (the second arg below is literally 'AKIA' + sixteen 'A's — a structurally
# valid AWS key shape but all-identical, so the entropy filter rejects it)
low = 'AKIA' + ('A' * 16)
print(json.dumps(scan_text('key = AKIAIOSFODNN7EXAMPLE and ' + low), indent=2))"

# Run the whole scanner locally through the CLI harness:
python3 main.py example.com domain 443,80
```

The `scan_text` line shows the entropy filter: the realistic-looking key is
reported, the all-A one is filtered out.

## Write your own detection plugin

Say you want to flag any server exposing a `/.git/config` file. Here's the whole
plugin.

Create `plugins/git_exposed/config.yaml`:

```yaml
assets:
  - domain
  - subdomain
  - ip_address
ports:
  - 80
  - 443
```

Create `plugins/git_exposed/main.py`:

```python
from common import http_client, web_utils

ISSUE = "exposed_git_directory"

def run(asset, ports, config):
    details = []
    session = http_client.get_session(config)
    acc = http_client.RequestAccounting()
    scan_id = config.get("_scan_id", "local")
    for port in ports:
        url = "%s://%s:%s/.git/config" % (web_utils.get_scheme(port), asset, port)
        resp = web_utils.get_page_source(url, session, acc, scan_id)
        if resp and resp.status_code == 200 and "[core]" in resp.text:
            details.append({
                "issue_result": "Exposed .git/config at %s" % url,
                "port": str(port),
                "url": url,
                "confidence": "high",
            })
    return {"issue_name": ISSUE, "issue_details": details}

if __name__ == "__main__":
    print(run("127.0.0.1", [80], {"http": {}}))
```

Four things make this a good citizen, all mirrored from the shipped plugins:

1. It gets its HTTP session from `http_client.get_session(config)` — so it rides
   the configured egress proxy and accounting, never a bare connection.
2. It fetches through `web_utils.get_page_source(..., scan_id)` and uses
   `web_utils.get_scheme(port)` to pick http vs https — so it shares the scan's
   TTL cache and keys correctly.
3. It returns the `{issue_name, issue_details}` shape. The loader and runner do
   the rest.
4. Its `__main__` block lets you test it standalone before wiring it in.

Then enable it by adding `git_exposed` to `plugins.enabled_plugins` in
`config.yaml`. On the next scan of a web asset, the loader discovers it, the
runner gives it its own process and timeout, and its findings flow into the same
pipeline as every template and every other plugin — where they'll get severity,
KEV/EPSS enrichment, and a dedup key before being reported.

That's the power of the plugin system: when a check needs real code — state,
crypto, raw sockets, or out-of-band proof — you write a small, isolated,
testable `run()` function, and yapss treats it exactly like everything else.
