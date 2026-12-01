# Security & Responsible Use

## Detection-only by design

yapss performs **detection**, not exploitation. Every check is one of:

- a presence / version / technology fingerprint,
- a read of a safely-reachable path (e.g. `/.git/config`, `/swagger-ui.html`),
- a benign out-of-band canary used only to *confirm* a class of bug (e.g. a
  JNDI callback for Log4Shell), where the callback host serves nothing.

The repository contains **no** weaponized exploits, no destructive payloads, no
denial-of-service behavior, and no detection-evasion tooling. Credential-style
checks are single-attempt and avoid lockout; default-credential *login* attempts
are intentionally not performed.

## Authorized use only

Run yapss only against assets you own or are explicitly authorized to test.
Scanning systems without permission may be illegal. You are responsible for how
you use it.

## No secrets in this repository

Tokens, API keys, and client identifiers are read from the environment at
runtime — never committed. If you find a credential in the history, treat it as
compromised and rotate it.

## Reporting a vulnerability

Please open a private report (or a minimal issue describing the class of problem
without a working exploit) rather than a public proof-of-concept.
