/**
 * IP-Teleport // Origin Exposure Dashboard
 *
 * A C3.js (0.7.20) + D3 (5.16.0) visualization layer plus a tamper-evident
 * evidence chain for responsible disclosure.
 *
 * This module is strictly read-only. It renders data already produced by the
 * hunter engine, issues no network requests of its own, and never touches
 * traffic outside the tab the user explicitly scanned. Its only output is a
 * human-readable report and a hash-sealed JSON bundle meant to be handed to
 * the asset owner or attached to an authorized engagement record.
 */
(function () {
  'use strict';

  const TOOL_VERSION = '1.2.0';

  const CONFIDENCE_COLORS = {
    confirmed: '#00e676',
    probable: '#ffd54f',
    weak: '#ff5252'
  };

  const VECTOR_COLORS = ['#00e5ff', '#4dd0e1', '#7c9cff', '#b388ff', '#ffb300', '#78909c'];

  const state = {
    candidates: [],
    meta: {},
    charts: { confidence: null, vectors: null },
    lastPack: null
  };

  // ──────────────────────────────────────────────────────
  // Small helpers
  // ──────────────────────────────────────────────────────

  function clampScore(score) {
    const core = globalThis.TeleportCore;
    if (core && core.clampScore) return core.clampScore(score);
    return Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  }

  function classify(candidate) {
    const core = globalThis.TeleportCore;
    if (core && core.classifyCandidate) return core.classifyCandidate(candidate);
    const verification = candidate.verification || {};
    const score = clampScore(candidate.totalScore);
    if (verification.isConfirmedOrigin || score >= 70) return 'confirmed';
    if (score >= 40) return 'probable';
    return 'weak';
  }

  function vectorOf(source) {
    const s = String(source || '');
    if (/robtex|passive dns|pdns/i.test(s)) return 'PDNS';
    if (/urlscan/i.test(s)) return 'URLScan';
    if (/ssl certificate|\bsan\b|crt\.sh/i.test(s)) return 'SAN';
    if (/ffuf|subdomain/i.test(s)) return 'FFUF';
    if (/\bmx\b|\bspf\b/i.test(s)) return 'SPF/MX';
    if (/hackertarget|censys|shodan/i.test(s)) return 'Intel';
    return 'Other';
  }

  function pad(n) {
    return String(n).padStart(2, '0');
  }

  function isoLocal(ts) {
    const d = new Date(ts || Date.now());
    const offset = -d.getTimezoneOffset();
    const sign = offset >= 0 ? '+' : '-';
    const abs = Math.abs(offset);
    return (
      `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
      `T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}` +
      `${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`
    );
  }

  function stamp(ts) {
    const d = new Date(ts || Date.now());
    return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  }

  async function sha256Hex(text) {
    const bytes = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
  }

  function safeFilePart(value) {
    return String(value || 'target').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64);
  }

  function download(filename, text, mime) {
    const blob = new Blob([text], { type: `${mime};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  function setEvidenceLine(text) {
    const el = document.getElementById('dashEvidenceText');
    if (el) el.textContent = text;
  }

  // ──────────────────────────────────────────────────────
  // Charts
  // ──────────────────────────────────────────────────────

  function destroyCharts() {
    Object.keys(state.charts).forEach(key => {
      if (state.charts[key]) {
        try {
          state.charts[key].destroy();
        } catch {}
        state.charts[key] = null;
      }
    });
  }

  function buildConfidenceChart(candidates) {
    const host = document.getElementById('dashConfidenceChart');
    if (!host) return;

    const counts = { confirmed: 0, probable: 0, weak: 0 };
    candidates.forEach(c => {
      counts[classify(c)] += 1;
    });

    const total = candidates.length;

    if (total === 0) {
      host.innerHTML = '<div class="dash-empty">No verified candidate</div>';
      return;
    }

    host.innerHTML = '';
    state.charts.confidence = c3.generate({
      bindto: host,
      size: { height: 150 },
      padding: { top: 4, right: 4, bottom: 0, left: 4 },
      data: {
        columns: [
          ['Confirmed', counts.confirmed],
          ['Probable', counts.probable],
          ['Weak', counts.weak]
        ].filter(col => col[1] > 0),
        type: 'donut',
        colors: {
          Confirmed: CONFIDENCE_COLORS.confirmed,
          Probable: CONFIDENCE_COLORS.probable,
          Weak: CONFIDENCE_COLORS.weak
        },
        order: null
      },
      donut: {
        title: `${total} IP`,
        label: {
          format: function (value) {
            return value;
          }
        },
        width: 22
      },
      legend: { position: 'right', show: true },
      tooltip: { format: { value: v => `${v} candidate(s)` } },
      transition: { duration: 250 }
    });
  }

  function buildVectorChart(candidates) {
    const host = document.getElementById('dashVectorChart');
    if (!host) return;

    if (candidates.length === 0) {
      host.innerHTML = '<div class="dash-empty">No vector data</div>';
      return;
    }

    const tally = new Map();
    candidates.forEach(c => {
      // Count each distinct discovery vector once per candidate so merged
      // multi-source candidates contribute to every vector that found them.
      const sources = Array.isArray(c.sources) && c.sources.length ? c.sources : [c.source];
      const classes = Array.from(new Set(sources.map(src => vectorOf(src))));
      classes.forEach(key => {
        tally.set(key, (tally.get(key) || 0) + 1);
      });
    });

    const ordered = Array.from(tally.entries()).sort((a, b) => b[1] - a[1]);
    const columns = ordered.map(([label, count]) => [label, count]);
    const colorMap = {};
    ordered.forEach(([label], i) => {
      colorMap[label] = VECTOR_COLORS[i % VECTOR_COLORS.length];
    });

    host.innerHTML = '';
    state.charts.vectors = c3.generate({
      bindto: host,
      size: { height: 150 },
      padding: { top: 4, right: 10, bottom: 0, left: 40 },
      data: {
        columns: columns,
        type: 'bar',
        colors: colorMap
      },
      bar: { width: { ratio: 0.6 } },
      axis: {
        rotated: true,
        x: { type: 'category', tick: { multiline: false } },
        y: {
          tick: {
            count: 3,
            format: v => (Number.isInteger(v) ? v : '')
          },
          min: 0
        }
      },
      legend: { show: false },
      tooltip: { format: { value: v => `${v} finding(s)` } },
      transition: { duration: 250 }
    });
  }

  // ──────────────────────────────────────────────────────
  // Evidence chain
  // ──────────────────────────────────────────────────────

  function findingRecord(candidate, index) {
    const verification = candidate.verification || {};
    const confidence = classify(candidate);
    return {
      id: `TP-${String(index + 1).padStart(3, '0')}`,
      ip: String(candidate.ip || ''),
      confidence: confidence,
      score: clampScore(candidate.totalScore),
      vector: String(candidate.source || ''),
      vectorClass: vectorOf(candidate.source),
      sources: Array.isArray(candidate.sources) && candidate.sources.length ? candidate.sources.slice(0, 8) : [String(candidate.source || '')],
      httpStatus: String(verification.statusText || ''),
      server: String(verification.server || ''),
      openPorts: Array.isArray(verification.openPorts) ? verification.openPorts.slice(0, 32) : [],
      censysMatch: verification.censysMatch ? String(verification.censysMatch) : null,
      titleMatch: verification.titleMatch ? String(verification.titleMatch) : null,
      note: String(verification.note || ''),
      historicalDate: candidate.historicalDate || null
    };
  }

  function summarize(candidates) {
    const summary = { total: candidates.length, confirmed: 0, probable: 0, weak: 0, withOpenPorts: 0 };
    candidates.forEach(c => {
      summary[classify(c)] += 1;
      if ((c.verification || {}).openPorts && c.verification.openPorts.length) summary.withOpenPorts += 1;
    });
    return summary;
  }

  function packPayload(base) {
    return {
      tool: base.tool,
      toolVersion: base.toolVersion,
      generatedAt: base.generatedAt,
      scope: base.scope,
      summary: base.summary,
      findings: base.findings,
      handling: base.handling
    };
  }

  async function buildEvidencePack() {
    const meta = state.meta;
    const base = {
      tool: 'IP-Teleport // Origin Hunter',
      toolVersion: TOOL_VERSION,
      documentType: 'origin-exposure-evidence',
      generatedAt: isoLocal(Date.now()),
      scope: {
        apexDomain: meta.apex || '',
        observedPublicIp: meta.resolvedIp || '',
        activeTabTitle: meta.tabTitle || '',
        scanTimestamp: meta.scannedAt ? isoLocal(meta.scannedAt) : null,
        servedFromCache: !!meta.fromCache,
        sourceStatus: meta.sourceStatus || null
      },
      summary: summarize(state.candidates),
      findings: [],
      integrity: {
        algorithm: 'SHA-256',
        canonicalization: 'UTF-8 JSON.stringify over packPayload (tool, version, generatedAt, scope, summary, findings, handling); field order is fixed by the tool.',
        chain: []
      },
      handling: 'Authorized use only. This bundle contains infrastructure observations, not exploits. Verify ownership before acting on any address.'
    };

    const records = state.candidates.map(findingRecord);
    for (let i = 0; i < records.length; i += 1) {
      const record = records[i];
      const previous = base.integrity.chain.length
        ? base.integrity.chain[base.integrity.chain.length - 1].hash
        : 'GENESIS';
      const hash = await sha256Hex(`${previous}|${JSON.stringify(record)}`);
      record.recordHash = `sha256:${hash}`;
      base.integrity.chain.push({ id: record.id, ip: record.ip, previous, hash: `sha256:${hash}` });
      base.findings.push(record);
    }

    base.integrity.packHash = await sha256Hex(JSON.stringify(packPayload(base)));
    return base;
  }

  function mdCell(value) {
    const core = globalThis.TeleportCore;
    if (core && core.escapeMarkdownCell) return core.escapeMarkdownCell(value);
    return String(value == null ? '' : value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\s+/g, ' ').trim();
  }

  function mdText(value) {
    const core = globalThis.TeleportCore;
    if (core && core.escapeMarkdownText) return core.escapeMarkdownText(value);
    return String(value == null ? '' : value).replace(/\r\n|\r|\n/g, ' ').replace(/`/g, '\\`').trim();
  }

  function renderMarkdown(pack) {
    const lines = [];
    lines.push(`# Origin Exposure Report — ${pack.scope.apexDomain || 'unknown target'}`);
    lines.push('');
    lines.push(`- **Generated:** ${pack.generatedAt}`);
    lines.push(`- **Tool:** ${pack.tool} v${pack.toolVersion}`);
    lines.push(`- **Scope:** \`${pack.scope.apexDomain}\` (publicly resolved to \`${pack.scope.observedPublicIp || 'n/a'}\`)`);
    if (pack.scope.activeTabTitle) lines.push(`- **Page title observed:** ${mdText(pack.scope.activeTabTitle)}`);
    lines.push(`- **Findings:** ${pack.summary.total} verified (${pack.summary.confirmed} confirmed, ${pack.summary.probable} probable, ${pack.summary.weak} weak)`);
    lines.push(`- **Integrity:** \`${pack.integrity.packHash}\``);
    lines.push('');
    lines.push('## Why this matters');
    lines.push('');
    lines.push('A CDN, WAF, or reverse proxy protects the public entry point but does not automatically protect origin servers, historical addresses,');
    lines.push('administrative interfaces, or secondary services that remain reachable outside that layer. The candidates below are addresses that');
    lines.push('answered directly during an authorized check. A reachable address is not automatically a vulnerability, and historical data is not');
    lines.push('automatically current ownership.');
    lines.push('');

    lines.push('## Findings');
    lines.push('');
    if (pack.findings.length === 0) {
      lines.push('No candidate passed the strict verification filters during this scan. This is the expected outcome for a correctly shielded origin.');
    } else {
      lines.push('| ID | Address | Vector | Score | Observed response | Open ports |');
      lines.push('| --- | --- | --- | --- | --- | --- |');
      pack.findings.forEach(f => {
        const ports = f.openPorts.length ? f.openPorts.join(', ') : '—';
        lines.push(`| ${f.id} | \`${mdCell(f.ip)}\` | ${mdCell(f.vector)} | ${f.score} | ${mdCell(f.httpStatus || '—')}${f.titleMatch ? ' (title match)' : ''} | ${mdCell(ports)} |`);
      });
      lines.push('');
      lines.push('### Detail per finding');
      lines.push('');
      pack.findings.forEach(f => {
        lines.push(`**${f.id} — \`${f.ip}\`** (${f.confidence}, score ${f.score})`);
        lines.push('');
        lines.push(`- Vector: ${mdText(f.vector)}`);
        lines.push(`- Response: ${mdText(f.httpStatus || 'n/a')}${f.server ? ` — server/fingerprint: ${mdText(f.server)}` : ''}`);
        if (f.censysMatch) lines.push(`- Certificate/intel association: ${mdText(f.censysMatch)}`);
        if (f.note) lines.push(`- Analyst note: ${mdText(f.note)}`);
        if (f.historicalDate) lines.push(`- Historical timestamp: ${mdText(f.historicalDate)}`);
        lines.push(`- Record hash: \`${f.recordHash}\``);
        lines.push('');
      });
    }

    lines.push('## Recommended remediation');
    lines.push('');
    lines.push('1. **Restrict origin ingress.** Allow only the CDN/WAF published IP ranges on 80/443 at the origin firewall or security group.');
    lines.push('2. **Authenticate the proxy hop.** Enable Authenticated Origin Pulls (mTLS) so the origin rejects any request that did not come through the proxy.');
    lines.push('3. **Retire stale records.** Remove historical DNS entries, orphaned subdomains, and forgotten mail/SPF references that still resolve.');
    lines.push('4. **Rotate exposed material.** Rotate certificates and any credentials that may have been exposed on a directly reachable host.');
    lines.push('5. **Monitor direct-to-origin traffic.** Alert on requests that reach the origin without the proxy hop, and on scans of the historical addresses above.');
    lines.push('6. **Re-verify after change.** Re-run the check and confirm that every address above now refuses direct connections.');
    lines.push('');
    lines.push('## Handling');
    lines.push('');
    lines.push('Authorized use only. Share this report privately with the asset owner, keep the timestamped evidence chain intact, and allow a');
    lines.push('reasonable remediation window before any further disclosure.');
    lines.push('');
    return lines.join('\n');
  }

  // ──────────────────────────────────────────────────────
  // Public API
  // ──────────────────────────────────────────────────────

  function render(candidates, meta) {
    state.candidates = Array.isArray(candidates) ? candidates.slice() : [];
    state.meta = meta || {};
    state.lastPack = null;

    const scopeEl = document.getElementById('dashScope');
    if (scopeEl) {
      scopeEl.textContent = state.meta.apex ? `${state.meta.apex} · ${state.candidates.length} finding(s)` : '—';
    }

    if (typeof c3 === 'undefined') {
      setEvidenceLine('Chart library unavailable — evidence export still works.');
    } else {
      destroyCharts();
      try {
        buildConfidenceChart(state.candidates);
        buildVectorChart(state.candidates);
      } catch (err) {
        setEvidenceLine(`Chart render failed: ${err && err.message ? err.message : err}`);
      }
    }

    const summary = summarize(state.candidates);
    setEvidenceLine(
      state.candidates.length === 0
        ? `No verified candidate. ${state.meta.filteredCount || 0} address(es) filtered out. Evidence export will record the negative result.`
        : `${summary.total} finding(s): ${summary.confirmed} confirmed, ${summary.probable} probable, ${summary.weak} weak. ${summary.withOpenPorts} with open ports.`
    );
  }

  async function exportEvidence() {
    try {
      setEvidenceLine('Sealing evidence chain…');
      const pack = state.lastPack || (await buildEvidencePack());
      state.lastPack = pack;
      const name = `teleport-evidence-${safeFilePart(pack.scope.apexDomain)}-${stamp()}.json`;
      download(name, JSON.stringify(pack, null, 2), 'application/json');
      setEvidenceLine(`Evidence sealed · pack ${pack.integrity.packHash.slice(0, 23)}… · ${pack.findings.length} record(s)`);
      if (typeof showToast === 'function') showToast('Evidence pack downloaded (hash-sealed JSON)');
    } catch (err) {
      setEvidenceLine(`Evidence export failed: ${err && err.message ? err.message : err}`);
    }
  }

  async function exportReport() {
    try {
      setEvidenceLine('Building disclosure report…');
      const pack = state.lastPack || (await buildEvidencePack());
      state.lastPack = pack;
      const name = `teleport-disclosure-${safeFilePart(pack.scope.apexDomain)}-${stamp()}.md`;
      download(name, renderMarkdown(pack), 'text/markdown');
      setEvidenceLine(`Disclosure report ready · ${pack.findings.length} finding(s) documented`);
      if (typeof showToast === 'function') showToast('Disclosure report downloaded (Markdown)');
    } catch (err) {
      setEvidenceLine(`Report generation failed: ${err && err.message ? err.message : err}`);
    }
  }

  function bind() {
    const btnJson = document.getElementById('btnEvidenceJson');
    const btnMd = document.getElementById('btnDisclosureMd');
    if (btnJson) btnJson.addEventListener('click', exportEvidence);
    if (btnMd) btnMd.addEventListener('click', exportReport);
  }

  window.TeleportDashboard = {
    render,
    exportEvidence,
    exportReport,
    _internals: { classify, vectorOf, summarize, findingRecord, renderMarkdown, buildEvidencePack, packPayload, clampScore, mdCell, mdText }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bind);
  } else {
    bind();
  }
})();
