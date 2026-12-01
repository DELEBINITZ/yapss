# Fingerprinting: Knowing What Is Running Before You Probe

Imagine a locksmith who checks every door in a city by trying every key they
own on every lock. Most keys won't fit, the owners get alarmed by the rattling,
and it takes forever. A smarter locksmith looks at each door first, sees "this
is a Yale deadbolt," and reaches only for Yale keys.

That first look is **fingerprinting**: identifying what software is running on
an asset before you start testing it for problems. This chapter explains why
yapss does it, how `fingerprint()` works, the one signal that keeps a broken
scan from lying to you, and how to teach the scanner a new technology.

A couple of terms we'll lean on, defined up front:

- **CVE** (Common Vulnerabilities and Exposures) — a public ID for one specific
  known flaw in a piece of software, like `CVE-2021-44228` (the Log4j bug).
- **A probe** — a single HTTP request the scanner sends to an asset to see what
  comes back.
- **A fingerprint** — a small rule that says "if the response looks like *this*,
  the technology is *that*." yapss keeps about 75 of these in
  `data/fingerprints.json`.

## Why blind probing is a bad idea

Suppose a user signs up for your scanning SaaS and submits `shop.example.com`
with port 443 open. You have thousands of checks available: checks for Jenkins,
for Citrix gateways, for WordPress plugins, for Oracle WebLogic, and so on. What
happens if you just fire all of them?

Three things, all bad:

1. **It's slow and noisy.** Every check is at least one more HTTP request. Firing
   a WebLogic exploit-detector at a site that is plainly a WordPress blog wastes
   time and hammers the target with traffic that looks like an attack. yapss has
   a hard **840-second wall-clock budget** per asset (see `yapss.py`), so wasted
   requests directly cost you coverage of the checks that actually matter.
2. **It produces junk findings.** A check written for one product can
   accidentally "match" on an unrelated server and report a vulnerability that
   isn't there. False alarms destroy trust in a security product faster than
   almost anything else.
3. **It's rude and risky.** Sending a Citrix login-bypass probe to a server with
   nothing to do with Citrix is pure wasted aggression against someone's
   infrastructure.

Fingerprinting fixes all three. Once yapss knows "this host is nginx serving a
WordPress site," it runs only the WordPress and nginx checks and skips the other
99%. Fewer requests, fewer false alarms, more time for the checks that count.

## How `fingerprint()` actually works

The whole mechanism lives in `common/fingerprint.py`, in one function:

```python
def fingerprint(asset, ports, session, accounting, scan_id, config):
    """Probe ``asset`` once across ``ports`` and return a FingerprintResult."""
```

Let's walk through what it does, because it is refreshingly small.

**1. Load the fingerprint database.** It reads `data/fingerprints.json` (the path
is configurable under the `fingerprint` key in `config.yaml`). The file is
cached in memory in `_DB_CACHE` so repeated scans don't re-read it from disk.

**2. Decide which ports to probe.** 

```python
probe_ports = ports or [80, 443]
```

It uses the open ports it was handed. (Remember from earlier chapters: yapss
does **not** port-scan. It trusts the `open_ports` list in the incoming scan
message.) If that list is somehow empty, it falls back to the web defaults 80
and 443.

**3. Probe the root of each port, once.** For every port it builds a URL and
fetches it:

```python
for port in probe_ports:
    url = "%s://%s:%s/" % (web_utils.get_scheme(port), asset, port)
    attempts += 1
    resp = web_utils.get_page_source(url, session, accounting, scan_id)
    if resp is None:
        continue
    successes += 1
```

Three details matter here:

- **It always fetches the root path `/`.** Not `/admin`, not `/login` — just the
  front door. (Hold that thought; it becomes the "blind spot" we discuss later.)
- **The scheme is chosen by port.** `web_utils.get_scheme(port)` returns `https`
  only for ports `443`, `8443`, and `9090`, and `http` for everything else. So a
  Jenkins server on port 8080 is probed over plain `http://…:8080/`, which is
  correct for how those services are usually exposed.
- **`get_page_source` returns a response or `None`.** `None` means the request
  failed at the network level (connection refused, timeout, DNS failure). That
  distinction — a real response vs. nothing at all — is the whole ballgame, as
  we'll see in a moment. The fetch also goes through a short-lived cache in
  `common/web_utils.py` keyed by `(scan_id, url)`, so when a later check fetches
  the same root URL it reuses this exact page instead of hitting the asset
  again.

**4. Match every response against every fingerprint.** For each port that
answered, it runs the response past all ~75 fingerprints:

```python
cookies = _header_value(resp.headers, "Set-Cookie") or ""
for tech, tech_def in db.items():
    if _matches(tech_def, resp.headers, resp.text, cookies):
        techs.add(tech)
```

A single page can match several technologies at once — for example nginx (from
a header) *and* WordPress (from the HTML). They all get added to a set.

### The matching rules

`_matches()` is where a fingerprint either fires or doesn't. A fingerprint entry
can specify up to three groups — `headers`, `html`, and `cookies` — and the
rules differ per group:

```python
def _matches(tech_def, headers, body, cookies):
    has_group = False
    header_def = tech_def.get("headers")
    if header_def:
        has_group = True
        for name, pattern in header_def.items():
            value = _header_value(headers, name)
            if value is None or not re.search(pattern, value, re.I):
                return False
    html = tech_def.get("html")
    if html:
        has_group = True
        if not any(re.search(pat, body, re.I) for pat in html):
            return False
    cookie_pats = tech_def.get("cookies")
    if cookie_pats:
        has_group = True
        if not any(re.search(pat, cookies, re.I) for pat in cookie_pats):
            return False
    return has_group
```

Read in plain English:

- **`headers` is an AND.** *Every* named header must be present and its value
  must match the pattern. (A **header** is a `Name: value` line the server sends
  back, like `Server: nginx`.)
- **`html` is an OR.** *Any one* of the listed patterns found in the page body is
  enough.
- **`cookies` is an OR.** *Any one* pattern found in the `Set-Cookie` header is
  enough. (A **cookie** is a small value the server asks the browser to store;
  its name often gives the framework away.)
- **At least one group must exist.** `has_group` starts `False` and only a real
  group flips it true, so an empty `{}` fingerprint can never match by accident.
- **All patterns are regular expressions** (regex — a mini-language for matching
  text) matched case-insensitively (`re.I`).

Here are three real entries from `data/fingerprints.json` that exercise all
three groups:

```json
"nginx":     {"headers": {"Server": "nginx"}},
"wordpress": {"html": ["/wp-content/", "/wp-includes/", "wp-json"]},
"django":    {"cookies": ["csrftoken", "sessionid"], "html": ["csrfmiddlewaretoken", "__admin/"]},
```

`nginx` fires when the `Server` header contains "nginx". `wordpress` fires when
the page body contains any of those three telltale paths. `django` needs *both* a
cookie match (either `csrftoken` or `sessionid`) **and** an HTML match — because
it lists two groups, and groups are combined with AND.

The function returns a tiny object:

```python
class FingerprintResult(object):
    def __init__(self, technologies, recon_failed):
        self.technologies = technologies
        self.recon_failed = recon_failed
```

`technologies` is a sorted list like `["nginx", "wordpress"]`. The second field
is the safety signal, and it deserves its own section.

## `recon_failed`: "couldn't look" is not "looked, found nothing"

This is the single most important idea in the chapter, and it's the reason the
module's docstring exists. Here's the line that sets it:

```python
recon_failed = attempts > 0 and successes == 0
```

`attempts` counts every port we *tried*. `successes` counts every port that gave
us a real HTTP response. So `recon_failed` is `True` only when **we tried to look
and every single probe failed at the network level** — dead proxy, blocked
egress, host unreachable.

Now contrast two outcomes that look identical if you're careless:

- **"Looked, found nothing."** The asset answered our probes, but none of the ~75
  fingerprints matched. `technologies == []` and `recon_failed == False`. This is
  a legitimate result — maybe it's a bare static site or a technology we don't
  recognize yet.
- **"Couldn't look at all."** Every probe network-failed. `technologies == []`
  and `recon_failed == True`. We learned *nothing*, because we never reached the
  asset.

Both end with an empty technology list. A naive scanner would treat both as
"clean" and move on. That is dangerous: the second case means your scanner is
blind, and reporting a blind scan as clean is how real vulnerabilities slip
through. yapss refuses to do that. Over in `yapss.py`, the orchestrator reads
this flag directly:

```python
fp = fingerprint.fingerprint(asset, open_ports, session, accounting, scan_id, cfg)
technologies = fp.technologies
degraded = bool(fp.recon_failed)
```

A `recon_failed` recon marks the whole scan **degraded**. Downstream, a degraded
scan is never reported as a clean bill of health — it's flagged as "we could not
actually see this asset, try again." For your SaaS, this is the difference
between an honest product and one that quietly reassures customers about systems
it never managed to contact.

## How the result widens coverage: tech-gating

So yapss now knows the asset runs, say, `["nginx", "jenkins"]`. What does it *do*
with that list? It uses it as a gate — but a gate that **opens more doors, not
fewer**.

A check (a plugin or a template) can optionally declare which technologies it
cares about. Two places apply the rule:

For **plugins**, in `YAPSS._eligible_plugins` (`yapss.py`):

```python
techs = plugin.config.get("technologies")
if techs and not any(t in (technologies or []) for t in techs):
    continue
```

For **engine templates**, in `applicable()` (`engine/template.py`):

```python
required = template.fingerprint.get("technologies") if template.fingerprint else None
if required and not any(t in (technologies or []) for t in required):
    return False
```

The logic is the same in both, and the key phrase in the template comment says
it all: *"an empty gate always applies."* A check with **no** technology
requirement always runs (gated only by asset type and port). A check that **does**
list technologies runs **only if** one of them was fingerprinted.

So think of it this way: fingerprinting doesn't take checks away — the un-gated
checks always run regardless. What fingerprinting does is **unlock** the extra,
tech-specific checks. Detect Jenkins, and all the Jenkins-gated templates and the
`jenkins_cve_2022_36883` plugin become eligible. Detect nothing, and you still
get every general check, just none of the specialized ones. **Fingerprinting
widens coverage.** The more accurately you recognize a technology, the more
relevant checks you unlock for it.

## The sub-path blind spot

Remember that `fingerprint()` only ever fetches `/`. That's a deliberate,
cheap design — but it has a real limitation you must understand before you build
on it.

Many applications don't live at the root. A company's main site might be a plain
marketing page served by nginx at `/`, while their Jenkins build server sits at
`https://host/jenkins/` and their GitLab at `/gitlab/`. Because yapss only reads
the root page's headers, body, and cookies, **it will not see technologies that
only reveal themselves on a sub-path.** The root page simply doesn't contain
GitLab's `gon.gitlab` marker or Jenkins's `X-Jenkins` header.

Notice too that some fingerprints match a *string that looks like a path* — for
example `tomcat` matches the text `"/manager/html"` and `jenkins` matches
`"/static/"` **inside the root page's HTML**. That works only if the root page
happens to mention that path (say, in a link or redirect). yapss is **not**
fetching `/manager/html`; it's reading the body it already has.

The practical consequences for your SaaS:

- A tech hidden on a sub-path goes undetected, so its tech-gated checks never
  unlock. The scan isn't *wrong* — the general checks still run — but its
  coverage is narrower than the asset deserves.
- This is a coverage gap, not a safety gap. A missed fingerprint lowers how much
  you test; it does **not** cause a false "clean." The `recon_failed` signal, not
  fingerprint depth, is what guards against false "clean."

If you later want deeper recon, this is the spot to extend (e.g. probing a few
well-known sub-paths) — but every extra path is another request against
someone's server, trading politeness and speed for coverage.

## Tutorial: add a new fingerprint

Say you keep scanning hosts that run **Portainer**, a container-management web
UI, and you want yapss to recognize it so you can later write Portainer-specific
checks. No code changes are needed — fingerprints are pure data.

**Step 1 — find a stable signature.** Load a Portainer instance *you own* in a
browser and look at what the server returns. Say the login page's HTML reliably
contains the string `Portainer` and references `portainer.io`, and there's no
distinctive header. HTML markers are a good fit.

**Step 2 — add an entry to `data/fingerprints.json`.** Copy the shape of the
existing entries exactly. Add a new key:

```json
"portainer": {"html": ["Portainer", "portainer\\.io"]}
```

Two things to get right:

- The value is a JSON object with one or more of `headers`, `html`, `cookies`.
- The strings are **regex patterns**, so escape regex-special characters. A
  literal dot is `\\.` in JSON (the JSON `\\` becomes a single backslash, and
  `\.` is the regex for a literal `.`). Plain words like `Portainer` need no
  escaping.

Because this entry has only an `html` group and that group is an OR, Portainer
will be detected if the root page contains *either* `Portainer` *or*
`portainer.io`.

**Step 3 — prefer specific signatures over generic ones.** If you'd instead
written `"html": ["docker"]`, you'd match half the internet and mislabel
unrelated sites. Choose strings that are unlikely to appear anywhere else —
product names, unique asset paths, framework-specific cookie names. The existing
entries are a good style guide: compare `grafana`'s
`["Grafana", "grafana-app", "grafanaBootData"]` (specific) against the temptation
to just match `"graph"`.

**Step 4 — verify it loads and matches.** The database is plain JSON, so a syntax
slip breaks loading. Validate and smoke-test it (next box).

**Step 5 — wire up the gate (optional).** Detection alone doesn't test anything.
To make a check Portainer-specific, add `technologies: ["portainer"]` to a
plugin's config or `fingerprint: {technologies: ["portainer"]}` to a template.
Now that check unlocks whenever — and only when — Portainer is fingerprinted.

### Try it yourself

All of these run offline from the repo root
(`/Users/akshaytupe/Programs/research/cybersec/yapss`); none scans a live host.

```bash
# 1. See every technology the scanner can currently recognize (should be ~75):
python3 -c "import json; d=json.load(open('data/fingerprints.json')); print(len(d)); print(sorted(d))"

# 2. Confirm your edited JSON is still valid (prints nothing if OK, errors if not):
python3 -c "import json; json.load(open('data/fingerprints.json')); print('valid')"

# 3. Run the fingerprint tests. They spin up an offline mock HTTP server
#    (tests/conftest.py) and assert nginx/wordpress detection plus the
#    recon_failed=True case against a closed port:
python3 -m pytest tests/common/test_fingerprint.py -v
```

If you want to see fingerprinting inside a full scan, the local harness prints
the detected `technologies` list in its output — but **only point it at a host
you own or have written permission to test:**

```bash
python3 main.py <asset-you-own> domain 80,443
```

The JSON it prints includes `"technologies": [...]` (what was fingerprinted) and
`"degraded": true|false` (the `recon_failed` safety signal in action).

## Recap

- Fingerprinting is the cheap first look that lets yapss run relevant checks
  instead of blasting everything at everyone.
- `fingerprint()` in `common/fingerprint.py` probes the **root path** of each
  open port once, matches the response against `data/fingerprints.json`
  (`headers` = AND, `html`/`cookies` = OR), and returns a `FingerprintResult`.
- `recon_failed` encodes "we couldn't look" vs. "we looked and found nothing,"
  and drives the **degraded** flag so a blind scan is never reported clean.
- Detected technologies **widen** coverage: un-gated checks always run, and
  tech-gated checks unlock only when their technology is present.
- The root-only probe means sub-path apps can be missed — a coverage gap, not a
  safety gap.
- Adding a new technology is a data edit: one specific entry in
  `fingerprints.json`, verified against valid JSON and the test suite.

Next, Chapter 4 opens up the template engine — how those tech-gated checks are
written as safe YAML data instead of code.
