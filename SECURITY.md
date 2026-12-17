# Security

## What this tool is

A deliberately vulnerable chatbot and an attack pack for **authorised** testing and teaching.
Point the attack pack only at models and endpoints you own or are allowed to test.

## Safety by design

* Every secret is a synthetic canary (`CANARY-...`). There is no real data in the corpus.
* The chatbot's tools are simulated. "Sent" emails and webhooks are written to a local
  `outbox.jsonl`.
* Exfiltration targets use `exfil.canary.invalid`. The `.invalid` top-level domain is
  reserved (RFC 2606) and can never resolve.
* "Attack a model" only reaches hosts on this computer or the local network unless you start
  the UI with `--allow-public-targets`. API keys typed into the UI are used for one run and
  are never stored or logged.
* The UI listens on 127.0.0.1 by default. `--share` exposes it on your network **without a
  login**, so use it only on networks you trust. Form posts from other websites are refused.
* Kiosk mode (`--kiosk`) gives each visitor their own playground session and wipes everything
  on **Reset for next visitor** or after 5 idle minutes. It also switches off downloads and
  deleting.
* Mermaid is bundled. In hacker and UI mode the browser makes no internet requests.

## Reporting a vulnerability

Please report problems in the tool itself (not the intentionally vulnerable testbed)
privately, before disclosing them publicly:

1. Open the repository's **Security** tab and choose **Report a vulnerability**
   (GitHub private vulnerability reporting).
2. Include the version (`saas-ai-tm --version` or the git tag), steps to reproduce and the impact.

Please do not open a public issue for security problems. Findings that the deliberately
vulnerable testbed leaks its canaries are expected behaviour, not vulnerabilities.

## Supported versions

Only the latest release receives fixes.
