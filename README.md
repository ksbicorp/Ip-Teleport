<p align="center">
  <img src="teleport-extension/icons/icon128.png" alt="IP-Teleport icon" width="128" height="128">
</p>

<h1 align="center">IP-Teleport</h1>

<p align="center">
  An open-source Chrome extension for authorized review of historical origin-IP exposure.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white" alt="Chrome Manifest V3">
  <img src="https://img.shields.io/badge/JavaScript-extension-F7DF1E?logo=javascript&logoColor=222" alt="JavaScript">
  <img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache 2.0 license">
</p>

> **Authorized use only.** Use IP-Teleport only to assess domains and infrastructure that you own or are explicitly authorized to test. A historical IP address is not, by itself, proof of a vulnerability or authorization to connect to that address. Do not use findings to evade access controls, interfere with services, or access data.

## What it does

Web services sometimes move behind a reverse proxy, CDN, or WAF after having previously resolved directly to an origin server. Historical DNS records and other publicly available internet datasets can retain traces of earlier domain-to-IP relationships. If an origin remains reachable and is not configured to accept traffic only through the intended proxy, that exposure may increase risk.

IP-Teleport is a Chrome Manifest V3 extension designed to help authorized security teams review these potential exposure indicators for the domain in the active browser tab. It gathers candidate IP addresses from public DNS and internet-intelligence sources, compares available signals, and presents results for manual assessment. Depending on source availability, the extension may also make automated DNS lookups and direct reachability checks; only run it within an approved scope.

The extension is an auditing aid, not a guarantee of discovery or a vulnerability scanner with authoritative results. Public datasets can be incomplete, stale, or misleading. A candidate IP may belong to shared hosting, a mail provider, or unrelated infrastructure. Verify findings safely and independently, and coordinate remediation with the asset owner.

## Features

- Reviews historical and current public DNS-related signals associated with the active domain.
- Correlates candidate addresses with public internet-intelligence data and available service metadata.
- Filters some known proxy, CDN, and third-party service ranges to help reduce false positives.
- Displays candidate sources and signals so an authorized assessor can review them.
- Provides links to public research services for further investigation.

Coverage and results depend on the availability, accuracy, and terms of external data providers. IP-Teleport does not guarantee that an origin address will be found or that a result is correct.

## Install in Chrome

1. Download or clone this repository, then extract it if you downloaded a ZIP archive.
2. Open `chrome://extensions` in Chrome.
3. Turn on **Developer mode**.
4. Select **Load unpacked** and choose the `teleport-extension` folder (the folder containing `manifest.json`).
5. Pin **IP-Teleport** from Chrome’s Extensions menu if you want quick access.

To update a local copy, replace its files and select **Reload** on the extension card at `chrome://extensions`.

## Permissions and data handling

The extension requests the `tabs`, `activeTab`, and `storage` permissions and declares `<all_urls>` host access. It reads the active tab’s URL and title to identify the domain under review, makes requests to public DNS and internet-intelligence services, and stores scan results locally in Chrome storage for a short-lived cache. External services receive the queries needed to provide their data and may process them under their own privacy policies and terms.

Review `teleport-extension/manifest.json` and the source code before installation. Use a test profile or environment where appropriate, and do not submit confidential domains or data to third-party services unless your organization has approved that disclosure.

## Responsible use

- Obtain written authorization and define the domain and infrastructure scope before testing.
- Use the extension only for defensive assessment, approved research, or systems you own.
- Treat every result as an unverified lead; do not assume an IP belongs to the target without corroboration.
- Do not use results to bypass a proxy, WAF, authentication, or other security control.
- Avoid disruptive checks, and report potential exposure privately to the asset owner with enough detail to support remediation.
- Follow applicable laws and the terms of the external data providers you use.

## Screenshots

<p align="center">
  <em>Product screenshots coming soon.</em>
</p>

## License

This project is distributed under the Apache License 2.0. See [`LICENSE`](LICENSE) for details.
