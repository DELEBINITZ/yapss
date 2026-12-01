# The Template Engine: Coverage as Data, Not Code

In [Chapter 3](03-fingerprinting.md) you saw how yapss figures out *what* is
running on an asset. This chapter is about the other half: the thousands of
individual checks that actually look for problems. The clever part is that
almost none of those checks are written as Python code. They are written as
**YAML data files** called *templates*, and a small, careful piece of code — the
*engine* — reads them and runs them.

Why does that matter to you, someone building a scanning service? Because it
means **you add new coverage by writing a text file, not by shipping code**. No
redeploy, no code review of logic that makes network requests, no risk of a
contributor sneaking a `subprocess.run()` into a "check." Coverage becomes data.
This chapter shows you exactly how that works, line by line, and ends with you
writing and running your own template.

A quick vocabulary note before we start. A **CVE** (Common Vulnerabilities and
Exposures) is a public ID for one specific known vulnerability, like
`CVE-2022-38463`. A **fingerprint** is yapss's guess about what software a
target is running (e.g. "this looks like ServiceNow"). We will meet a few more
terms along the way and define each as it appears.

## Anatomy of a YAML template

Here is a complete, real template from the repo
(`engine/templates/cve/servicenow-cve-2022-38463.yaml`). Read it top to bottom —
every field has a job:

```yaml
id: servicenow-cve-2022-38463
info:
  name: ServiceNow instance (CVE-2022-38463 context)
  severity: medium
  tags:
  - cve
  confidence: low
  cve: CVE-2022-38463
requests:
- method: GET
  path:
  - '{{BaseURL}}/login.do'
  matchers-condition: and
  matchers:
  - type: status
    status:
    - 200
  - type: word
    part: body
    words:
    - ServiceNow
    - Glide
    - glide
    condition: or
fingerprint:
  technologies:
  - servicenow
ports:
- 80
- 443
- 8080
- 8443
```

When yapss loads this file, `parse_template()` in `engine/template.py` turns it
into a `Template` object with five pieces (see the `Template.__init__`
constructor):

- **`id`** — a unique name for the check. It is required; `parse_template`
  raises `TemplateError` if it is missing. It is also what gets reported as the
  finding's `issue_name`, and it is how duplicate templates are de-duplicated
  (more on that later).
- **`info`** — a bag of metadata. The `Template` class exposes three handy
  properties over it: `tags` (defaults to `[]`), `cve` (the CVE id, or `None`),
  and `severity` (defaults to `"info"` when absent). `name` and `confidence`
  are read directly in the runner. The `tags` field is important: it is the key
  to the category allowlist we will see shortly.
- **`fingerprint`** — the *fingerprint gate*. Here it says
  `technologies: [servicenow]`. This template only runs if Chapter 3's
  fingerprinter actually detected ServiceNow on the asset. No ServiceNow, no
  check. An absent or empty `fingerprint` means "run regardless of technology."
- **`ports`** — the *ports gate*. This check only fires on ports 80, 443, 8080,
  or 8443. An absent or empty `ports` list means "any open port is fine."
- **`requests`** — the actual work: what HTTP requests to send and what to look
  for in the response. (If a template uses the key `http` instead of
  `requests`, `parse_template` accepts that too — that is the spelling the
  nuclei project uses.)

So a template is really **two gates plus a recipe**: *when* should I run
(fingerprint + ports), and *what* do I send and match.

## Matchers: how a template decides "found it"

Inside each request block, `matchers` is a list of tests applied to the HTTP
response. `engine/matchers.py` implements five `type`s. The function
`_match_one()` handles one matcher; `evaluate()` combines them all.

**`status`** — does the HTTP status code match? `status_code in matcher["status"]`.
In the ServiceNow example, `status: [200]` means "the page must return 200 OK."

**`word`** — does a plain substring appear in part of the response?

```yaml
- type: word
  part: body
  words: [ServiceNow, Glide, glide]
  condition: or
```

`part` picks what text to search: `body` (the default), `header` (all response
headers joined as `Name: value` lines), or `all` (headers + body). `condition`
controls the list: `or` (the default) means *any* word is enough, `and` means
*every* word must appear. Above, finding `ServiceNow` **or** `Glide` **or**
`glide` anywhere in the body is a match. (Substring search is case-sensitive,
which is why both `Glide` and `glide` are listed.)

**`regex`** — like `word`, but each entry is a regular expression searched with
`re.search`. Same `part` and `condition` rules. A real example from
`engine/templates/exposure/ds-store-exposure.yaml` looks for the magic bytes of
a leaked macOS `.DS_Store` file:

```yaml
- type: regex
  regex: [Bud1]
  part: body
```

One subtle, important detail: the matcher is wrapped so that a **bad regex never
crashes the scan**. Many templates come from the nuclei project and use Go/RE2
regex syntax that Python's `re` rejects; `_match_one` catches `re.error` and
treats that pattern as simply "no match." A broken check quietly contributes
nothing instead of taking the whole scan down.

**`header`** — check one specific response header by name:

```yaml
- type: header
  key: Server
  value: nginx
```

The `key` lookup is case-insensitive. If you give a `value`, it is treated as a
regex searched against the header's value; if you omit `value`, the matcher just
tests whether the header is *present* at all.

**`dsl`** — the most powerful type, covered in its own section below.

### Combining matchers: the two levels of and/or

There are **two** separate logic knobs, and mixing them up is a classic mistake:

1. The **inner `condition`** inside one `word`, `regex`, or `dsl` matcher
   combines the items *within that single matcher* (the list of words/patterns).
2. The **top-level `matchers-condition`** on the request combines the
   *different matchers with each other*. In `evaluate()`, `or` means any matcher
   passing is enough; anything else (the default is `and`) requires all of them.

In the ServiceNow template, `matchers-condition: and` means the response must
return **200** *and* contain one of the ServiceNow words. Both the status check
and the word check have to pass. That "and" is what keeps the finding
trustworthy: a 200 alone, or a stray "glide" on an unrelated page alone, is not
enough.

> **Watch the defaults.** `word` and `regex` default their inner `condition` to
> `or`, but the `dsl` matcher defaults *its* inner `condition` to `and` (see
> `_match_one` in `engine/matchers.py`). The top-level `matchers-condition`
> defaults to `and`. When in doubt, write the condition explicitly.

## The safe DSL-lite: power without danger

Sometimes a simple word or status check is not expressive enough. You might want
"status is 200 **and** the body is longer than 500 bytes **and** it contains
either `admin` or `root`." For that, templates can use a **DSL** (domain-specific
language) matcher — small expressions that look like this:

```yaml
- type: dsl
  dsl:
  - "status_code==200 && contains(body, 'admin')"
```

`engine/dsl.py` evaluates these against a context built in `matchers.py`'s
`_dsl_context()`, which exposes `body`, `status_code`, `content_length`,
`header`, and `all_headers`. You also get a set of helper functions:
`contains`, `contains_any`, `contains_all`, `startswith`, `endswith`,
`to_lower`/`tolower`, `to_upper`/`toupper`, `len`, `regex`, and `trim`.

Now, here is the part that should make you comfortable running *untrusted*
expressions (remember, most templates are vendored in bulk from an outside
project). Letting arbitrary text be evaluated as code is normally how you get
**RCE** — Remote Code Execution, where an attacker gets your server to run code
of their choosing. yapss defends against that in layers, in `evaluate_dsl()`:

1. **Translate, then parse to an AST.** `_translate()` rewrites nuclei's
   `&&`/`||`/`!` into Python `and`/`or`/`not`. Then `ast.parse(..., mode="eval")`
   turns the string into an *abstract syntax tree* (a structured representation
   of the expression) rather than running it.
2. **Whitelist every node.** `_validate()` walks the whole tree and raises if it
   sees *any* node type not in the `_ALLOWED` set. That set is deliberately tiny:
   comparisons, boolean/math operators, names, constants, lists — and function
   calls. There is **no attribute access** (so `x.__class__` is impossible), no
   imports, no subscripting, no assignments.
3. **Whitelist every call.** Any function call must be a bare name whose id is in
   the `_FUNCS` table. You cannot call `open`, `eval`, `exec`, or anything else.
4. **Strip the environment.** Evaluation runs with `{"__builtins__": {}}` plus
   only the helper functions and the response context. Even if something slipped
   through, there are no builtins to reach.
5. **Fail closed.** The whole thing is wrapped in `try/except Exception: return
   False`. Anything malformed, unsupported, or hostile evaluates to **`False`** —
   it can neither crash the scan nor match a finding by accident.

> **Accuracy note (code vs. the one-line summary).** You will sometimes see this
> described as "a safe DSL with no `eval`." Look closely: `engine/dsl.py` *does*
> call Python's `eval` on the last line —
> `bool(eval(compile(tree, "<dsl>", "eval"), namespace))`. The safety does not
> come from avoiding `eval`; it comes from the AST whitelist, the call
> whitelist, and the empty-builtins namespace that run *before* `eval` ever sees
> the tree. Trust the code: `eval` is used, but only on an expression that has
> been proven to contain nothing but whitelisted pieces.

A direct consequence: the vendored nuclei corpus uses DSL helpers yapss does
**not** implement, such as `mmh3` and `base64_py` (see
`engine/vendor_templates/squidex-panel.yaml`). Because those names are not in
`_FUNCS`, step 3 rejects them and the expression returns `False` — so some
vendored DSL checks are effectively inert today. That is fail-closed design
doing its job, but also a real coverage gap to keep in mind.

## Raw requests and `{{BaseURL}}` expansion per port

Most templates use the simple form: a `method`, a list of `path`s, and an
optional `body`. But some checks need precise control over the raw HTTP request
(custom headers, an odd request line). For those, a request block can carry a
`raw` list instead, holding the full request text. `engine/runner.py` handles
both in `_probes()`.

Either way, templates never hard-code a hostname. They write placeholders, and
the runner fills them in **per port** against the real target:

- `{{BaseURL}}` becomes `scheme://asset:port` — for example
  `https://example.com:443` or `http://example.com:8080`.
- In raw requests, `{{RootURL}}` is also mapped to the base, and `{{Hostname}}`
  and `{{Host}}` become `asset:port` (see `_parse_raw()`).

The scheme is decided by `web_utils.get_scheme(port)`: only ports **443, 8443,
and 9090** are treated as `https`; everything else is `http`. So if an asset has
open ports `[80, 443]`, the ServiceNow template above runs twice — once against
`http://asset:80/login.do` and once against `https://asset:443/login.do` —
because `{{BaseURL}}` expands differently for each eligible port. This is how one
template covers every relevant port the asset exposes without you writing the URL
yourself.

## How the runner selects, executes, and emits a finding

`run_templates()` in `engine/runner.py` is the conductor. Walking through it:

**Selection.** It gathers template directories from config
(`templates_dir` plus `extra_templates_dirs`), loads them, and de-duplicates by
`id` — and because it processes directories in order, *earlier directories win*,
so your committed seed templates override a vendored file with the same id. Then,
for each template, it applies three filters in order:

1. **The global budget.** If the scan's `deadline` (epoch seconds) has passed, it
   stops starting new templates. The default budget is `global_budget: 840`
   seconds in `config.yaml` — a hard wall-clock ceiling for the whole engine run.
2. **The tag allowlist.** If `tag_allowlist` is set, a template runs only if one
   of its `tags` is in the list. The shipped list in `config.yaml` is
   `[cve, kev, takeover, exposure, exposures, misconfig, misconfiguration, panel,
   exposed-panel, default-login, tech]`. (`kev` = CISA's *Known Exploited
   Vulnerabilities* catalog; `takeover` = subdomain takeover, where a dangling
   DNS record lets someone claim your subdomain.) A template whose only tag is,
   say, `osint` is skipped.
3. **`applicable()`** — the port gate **and** the fingerprint gate from
   `engine/template.py`, exactly as described in the anatomy section. An empty
   gate always passes.

Only templates that survive all three filters are run. This is why, as the book
keeps stressing, coverage for any one asset is a *slice*: asset type ∩ open ports
∩ detected tech ∩ allowed tag, bounded by the time budget.

**Execution.** `_run_template()` loops over the eligible ports, builds the
`base`/`host` for each, and for every request sends its probes via `_fetch()`.
`_fetch` is efficient: a plain `GET` with no extra headers reuses the TTL-cached
`web_utils.get_page_source`; anything else goes through `http_client.request`.
If the network call returns `None` (a failure), that probe is skipped. Otherwise
the response is handed to `evaluate(matchers, condition, resp)`.

**Emit.** On the first match for a port, `_run_template` appends one detail dict
and stops probing that port. Each detail carries the `issue_result` name, the
`port`, the matched `url`, the `confidence`, the `severity`, and crucially the
enrichment: if the template has a `cve`, `kev_epss.lookup()` adds the **KEV**
flag and the **EPSS** score (EPSS = FIRST's *Exploit Prediction Scoring System*,
a 0–1 probability that a vulnerability will be exploited), and
`kev_epss.severity()` escalates the severity to `critical` when it is on KEV or
EPSS is high. [Chapter 5](05-cve-and-feeds.md) covers that enrichment in depth.
Finally the whole template's details are wrapped as
`{"issue_name": template.id, "issue_details": [...]}` — the exact shape the
worker's `format_data` consumes. One more safety net: if a single template throws
an exception, the runner logs it and moves on; one bad template never aborts the
whole run.

## The protocol allowlist: why `code`, `javascript`, and `network` are rejected

Look again at `parse_template()`: before building the `Template`, it checks a
`_FORBIDDEN` tuple — `("code", "javascript", "network")` — and raises
`TemplateError` if any of those keys appears at the top level of the document.

This is the single most important safety rule in the engine, and it is worth
understanding *why*. The nuclei format that yapss borrows from supports protocols
beyond HTTP: a `code` block can execute a shell command or script, a
`javascript` block can run JS, and a `network` block can open raw TCP
connections. In a multi-tenant scanning SaaS, where templates can be vendored in
bulk from the internet, allowing any of those would mean **a template file could
run arbitrary code on your scanner**. By refusing those protocols at load time,
yapss guarantees that a template can do exactly one thing: send HTTP requests and
match on the responses. Combined with the fail-closed DSL, this is what lets you
treat "coverage" as untrusted data you can accept freely.

## Try it yourself: write and run your own template

Let's add a brand-new check and watch the engine pick it up. The target: a web
server leaking a `phpinfo()` page, which exposes configuration details.

### Try it yourself

```bash
cd /Users/akshaytupe/Programs/research/cybersec/yapss

# 1. Create a new template in the committed seed directory.
cat > engine/templates/exposure/my-phpinfo-check.yaml <<'YAML'
id: my-phpinfo-exposure
info:
  name: Exposed phpinfo() page
  severity: medium
  tags: [exposure]        # must be in config.yaml's tag_allowlist
  confidence: high
requests:
- method: GET
  path:
  - '{{BaseURL}}/phpinfo.php'
  - '{{BaseURL}}/info.php'
  matchers-condition: and
  matchers:
  - type: status
    status: [200]
  - type: word
    part: body
    words: ["PHP Version", "phpinfo()"]
    condition: or
ports: [80, 443, 8080, 8443]
YAML

# 2. Confirm the engine loads it without errors (invalid templates are skipped
#    with a warning, so "loaded" here means it validated).
python3 -c "from engine.template import load_templates; \
ts = load_templates('engine/templates', use_cache=False); \
print('loaded', len(ts), 'templates'); \
print('mine present:', any(t.id == 'my-phpinfo-exposure' for t in ts))"

# 3. Run a real scan against a domain you OWN or have permission to test.
#    Args: <asset> <asset_type> <comma-separated open ports>
python3 main.py example.com domain 80,443
```

A few things to notice while experimenting:

- **Break it on purpose.** Add a top-level `code:` key to the YAML and re-run
  step 2 — the template is skipped and `load_templates` logs
  `skipping invalid template ...: forbidden protocol 'code'`. That is the
  protocol allowlist in action.
- **Change the tag.** Set `tags: [osint]`. The file still *loads*, but with the
  shipped `tag_allowlist` it will never *run*, because `osint` is not allowed.
- **Feel the gates.** Add `fingerprint: {technologies: [wordpress]}`. Now your
  check only fires on assets fingerprinted as WordPress — a good way to see the
  fingerprint gate from Chapter 3 narrowing coverage.

For an isolated, offline unit test (no real network), the project's test suite
uses a mock HTTP server fixture in `tests/conftest.py`. Running the engine tests
is a safe way to exercise matchers without touching the internet:

```bash
python3 -m pytest tests/ -k "template or matcher or dsl" -v
```

## What to carry into the next chapter

- A template is **two gates (ports, fingerprint) plus a recipe (requests +
  matchers)**, all expressed as data.
- Five matcher types — `status`, `word`, `regex`, `header`, `dsl` — combine via
  an inner `condition` and a top-level `matchers-condition` (which defaults to
  `and`).
- The DSL is safe because of an **AST whitelist, a call whitelist, and empty
  builtins** — not because it avoids `eval`.
- `{{BaseURL}}` expands per eligible port, with `https` only for ports 443, 8443,
  and 9090.
- The runner selects by **budget → tag allowlist → port/fingerprint gate**, then
  emits one enriched finding dict per match; `code`, `javascript`, and `network`
  protocols are rejected at load time.

[Chapter 5](05-cve-and-feeds.md) picks up where the enrichment line in the runner
left off: how a detected CVE becomes a *prioritized* finding using the KEV and
EPSS feeds, and how the ~9,800-template nuclei corpus gets converted into this
schema in the first place.
