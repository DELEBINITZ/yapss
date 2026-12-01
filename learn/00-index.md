# Understanding yapss — A Beginner's Book

A guide to how this vulnerability scanner works, end to end, so you can build a
SaaS on top of it with confidence. Written for a developer who is **new to
security**. Read the chapters in order the first time.

## Before you start

- The scanner is **detection-only**: it finds and reports *signs* of problems,
  it does **not** exploit them. (Chapters 1 and 7 explain why that matters.)
- It only scans assets it is told about, on the ports it is given. It does not
  port-scan or break into anything.
- **Only scan assets you own or have explicit written permission to test.**
  Scanning systems without authorization is illegal in most places. Chapter 9
  shows how to enforce ownership before any scan runs.

## Reading order

1. **[The Big Picture](01-big-picture.md)** — what scanning is, detection vs
   exploitation, attack surface, and the journey of one scan.
2. **[Architecture & the Scan Lifecycle](02-architecture.md)** — the code path
   and the five gates that decide what runs.
3. **[Fingerprinting](03-fingerprinting.md)** — figuring out what software is
   running before probing it, and why that makes the scanner smarter.
4. **[The Template Engine](04-template-engine.md)** — how checks are written as
   YAML data instead of code; matchers and the safe DSL.
5. **[CVE Detection & KEV/EPSS](05-cve-and-feeds.md)** — how known
   vulnerabilities are detected and prioritized; the nuclei template corpus.
6. **[Plugins](06-plugins.md)** — code-based checks, including the non-web
   surface (TLS, DNS, exposed services).
7. **[Safety & Reliability](07-safety-reliability.md)** — fail-loudly design,
   crash isolation, and responsible use.
8. **[Testing Before Production](08-testing.md)** — the test suite, the local
   harness, and a lab for scanning deliberately-vulnerable targets.
9. **[Wrapping It in a SaaS](09-saas.md)** — from a user's form submission to a
   findings dashboard, including the ownership-verification gate.

Reference:
- **[Glossary](10-glossary.md)** — every term, defined plainly.
- **[Appendix: config & file map](11-appendix-reference.md)** — `config.yaml`
  fields, the repository layout, and a command cheat-sheet.

## The one-paragraph summary

A scan message arrives for one asset (`ip_address`, `domain`, or `subdomain`)
with a list of open ports. yapss fingerprints the asset once, then selects only
the checks that match the asset type, the open ports, the detected technology,
and an allowed category — and runs them within a time budget, each isolated so
one failure can't sink the rest. Checks come in two forms: **templates** (YAML
data, thousands of them, mostly converted from the open-source nuclei project)
and **plugins** (Python, for checks that need state, out-of-band confirmation,
or non-HTTP protocols). Findings are enriched with exploitation intelligence
(CISA KEV, FIRST EPSS) and written to an issue tracker. If the scanner could
not actually reach the asset, the scan is marked **degraded** — never silently
reported as "clean."
