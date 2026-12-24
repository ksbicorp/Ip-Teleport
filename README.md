<p align="center">
  <img src="teleport-extension/icons/icon128.png" alt="IP-Teleport icon" width="128" height="128">
</p>

<h1 align="center">IP-Teleport</h1>

<p align="center">
  An open-source Chrome extension for authorized infrastructure exposure awareness and security research.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white" alt="Chrome Manifest V3">
  <img src="https://img.shields.io/badge/JavaScript-extension-F7DF1E?logo=javascript&logoColor=222" alt="JavaScript">
  <img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache 2.0 license">
</p>

> **Authorized use only.** Use IP-Teleport only for infrastructure you own or are explicitly authorized to assess. The purpose of this project is defensive visibility and awareness: identifying possible historical origin-IP exposure so it can be responsibly verified and remediated. Do not use it to interfere with services or access confidential systems.

## Overview

A public website, CDN, WAF, or reverse proxy can protect visitor-facing traffic while overlooked infrastructure remains reachable elsewhere. An organization may lose track of older DNS records, historical service addresses, origin hosts, secondary endpoints, or administrative interfaces. These traces can reveal an infrastructure exposure that deserves attention.

IP-Teleport helps authorized security researchers and system owners examine this risk from within Chrome. It correlates information from the active domain with public DNS history, certificate data, passive DNS, internet intelligence, and direct reachability signals. The goal is to expose potential gaps in asset visibility before a third party discovers them.

A protection layer such as a CDN or WAF may cover an application's public entry point, but it does not automatically protect every historical IP, origin server, port, or administrative service. IP-Teleport is intended to bring such questions into a clearly documented security review—not to assume that every candidate address or finding is malicious or vulnerable.

## Purpose

The project supports four defensive questions:

1. Does public historical data reveal an IP relationship that may no longer be visible in current DNS?
2. Is a discovered address still reachable or associated with the target organization?
3. Does an address expose an origin, service, or management interface outside the intended protection layer?
4. Can the asset owner use the result to remove stale records, restrict origin access, rotate addresses, or improve monitoring?

## Features

- Reviews current DNS resolution (CNAME-aware, A and AAAA) and public historical data for the active domain.
- Checks commonly used passive-DNS, certificate-SAN, and internet-intelligence sources.
- Correlates Shodan and Censys metadata with candidate addresses.
- Filters common CDN, WAF, mail, and unrelated third-party infrastructure to reduce false positives.
- Presents the source of each candidate result for independent review.
- Offers direct links to public research tools for authorized follow-up.
- Renders a C3.js origin-exposure dashboard (confidence mix and discovery vectors) over the scanned results.
- Exports a hash-sealed evidence bundle and a Markdown disclosure report with remediation guidance.

## Dashboard and evidence export

Every scan feeds a read-only dashboard rendered with [C3.js](https://c3js.org/) on top of [D3](https://d3js.org/):

- **Confidence mix** — how many candidates ended up confirmed, probable, or weak after strict verification.
- **Discovery vectors** — which source produced each candidate (passive DNS, URLScan, certificate SANs, FFUF, SPF/MX).

Two exports sit under the charts:

- **EVIDENCE JSON** — a timestamped bundle with the scan scope, summary, and one record per finding. Each record is sealed with a SHA-256 hash that chains to the previous record (`GENESIS` for the first), and the bundle itself carries a `packHash`. Edits to the sealed payload (scope, summary, findings, timestamps) break `packHash`, and each finding record is chained to the previous one — which is what makes it usable as an engagement record.
- **DISCLOSURE MD** — a Markdown report you can send to the asset owner: findings table, per-finding detail, and concrete remediation steps (restrict origin ingress to CDN ranges, Authenticated Origin Pulls/mTLS, retire stale DNS, rotate exposed material, monitor direct-to-origin traffic, re-verify).

Both exports are generated locally. They add no permissions and make no network requests — the evidence bundle describes addresses the extension already observed, it does not probe them again. Bundled libraries are MIT/ISC licensed; see `teleport-extension/lib/LICENSE-c3.txt` and `LICENSE-d3.txt`.

## What this tool does not claim

- A historical address is not automatically the origin of a website.
- A historical address is not automatically owned or controlled by the current asset owner.
- A reachable IP, open port, or HTTP response is not automatically a security vulnerability.
- Third-party datasets may be incomplete, stale, inaccurate, or misleading.
- A direct-IP response should be verified carefully in context and through responsible disclosure.

Every result requires independent validation and asset ownership confirmation.

## Install in Chrome

1. Download or clone this repository, then extract it if you downloaded a ZIP archive.
2. Open `chrome://extensions` in Chrome.
3. Turn on **Developer mode**.
4. Select **Load unpacked** and choose the `teleport-extension` folder containing `manifest.json`.
5. Pin **IP-Teleport** from Chrome’s Extensions menu if desired.

To update a local copy, replace the repository files and select **Reload** on the extension card at `chrome://extensions`.

## Permissions and data handling

The extension requests `tabs`, `activeTab`, `storage`, and `declarativeNetRequest` permissions and declares `<all_urls>` host access. It reads the active tab’s URL and title, sends public lookup requests to the services below, paints a CF/OK badge from a background DNS lookup (`js/background.js`), and caches scan results locally in Chrome storage. By default, candidates in private/reserved/documentation IP ranges are filtered out; the popup's LAB toggle opts back in for lab targets.

Third-party services contacted during a scan (domain, IP, or fuzzed subdomain names under the scanned apex):

- `cloudflare-dns.com` (DNS-over-HTTPS; `dns.google` is the fallback resolver)
- `ipwho.is` (current-IP geolocation/ASN)
- `internetdb.shodan.io` and `geonet.shodan.io` (Shodan InternetDB / DNS)
- `api.platform.censys.io` (Censys host intelligence)
- `urlscan.io` (historical scans of the apex)
- `freeapi.robtex.com` (passive DNS)
- `api.hackertarget.com` (passive DNS hostsearch)
- `crt.sh` (certificate-transparency SANs)

The NMAP/MTR buttons open HackerTarget API URLs in a tab. If a provider errors, is rate-limited, or returns truncated data, the scan status line and the evidence bundle record which source failed — a silent empty result is never presented as a clean shielded origin.

External providers may receive the domain or IP used in a lookup and process it under their own privacy policies and terms. Review `teleport-extension/manifest.json` and the source code before installation. Do not submit confidential domains or infrastructure details to third-party services without organizational approval.

## Responsible use

- Obtain written authorization and document the exact domain and infrastructure scope.
- Use findings for defensive assessment, exposure reduction, and private reporting.
- Confirm ownership and relevance before contacting or connecting to a discovered address.
- Avoid invasive probing, disruptive traffic, credential attempts, or access to private data.
- Report validated exposure privately to the asset owner and allow reasonable remediation time.
- Follow applicable laws and the terms of all external data providers.

## Screenshots

<p align="center">
  <em>Product screenshots coming soon.</em>
</p>

## Development

No build step: the extension is plain HTML/CSS/JS under `teleport-extension/`, loaded unpacked (see Install above). `js/core.js` holds the shared pure logic used by the popup, the background worker, and the test suite.

- `npm run check` — syntax-checks every extension script.
- `npm test` — runs the Node test suite (`tests/`, requires Node ≥ 18, zero dependencies): CIDR/public-IP rules, apex/public-suffix extraction, escaping, dashboard evidence sealing, and the embedded FFUF engine's wildcard calibration.
- `demo/preview.html` — static dashboard preview with mock data; open it in a browser, no extension needed.

## License

This project is distributed under the Apache License 2.0. See [`LICENSE`](LICENSE) for details.
