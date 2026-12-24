'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createHash } = require('node:crypto');

function loadDashboard() {
  const code = fs.readFileSync(path.join(__dirname, '..', 'teleport-extension', 'js', 'dashboard.js'), 'utf8');
  const sandbox = {
    console,
    setTimeout,
    clearTimeout,
    TextEncoder,
    Blob,
    URL,
    crypto: globalThis.crypto,
    document: {
      readyState: 'complete',
      addEventListener() {},
      getElementById() { return null; },
      createElement() { return { click() {}, remove() {}, style: {} }; },
      body: { appendChild() {} }
    }
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox);
  return sandbox.window.TeleportDashboard;
}

const dash = loadDashboard();
const { _internals } = dash;

function sampleCandidate(overrides = {}) {
  return {
    ip: '203.0.113.10',
    source: 'Robtex PDNS Archive (2019-04)',
    sources: ['Robtex PDNS Archive (2019-04)', 'FFUF Wordlist: origin.acme.com'],
    totalScore: 95,
    verification: {
      isConfirmedOrigin: true,
      statusText: 'HTTP 200 OK',
      server: 'nginx',
      openPorts: [80, 443],
      censysMatch: 'acme.com',
      titleMatch: 'Acme Corp',
      note: 'Confirmed'
    },
    historicalDate: '2019-04-01',
    ...overrides
  };
}

test('dashboard is exposed with test internals', () => {
  assert.equal(typeof dash.render, 'function');
  assert.ok(_internals, 'expected _internals for tests');
});

test('classify agrees with core thresholds', () => {
  assert.equal(_internals.classify({ totalScore: 175 }), 'confirmed');
  assert.equal(_internals.classify({ totalScore: 40 }), 'probable');
  assert.equal(_internals.classify({ totalScore: 10 }), 'weak');
});

test('vectorOf maps merged sources to their first matching vector', () => {
  assert.equal(_internals.vectorOf('Robtex PDNS Archive (2019-04)'), 'PDNS');
  assert.equal(_internals.vectorOf('SSL Certificate SAN: legacy.acme.com'), 'SAN');
  assert.equal(_internals.vectorOf('FFUF Wordlist: origin.acme.com'), 'FFUF');
  assert.equal(_internals.vectorOf('SPF Direct IP (ip4:1.2.3.4)'), 'SPF/MX');
});

test('findingRecord clamps score and preserves all discovery sources', () => {
  const rec = _internals.findingRecord(sampleCandidate({ totalScore: 175 }), 0);
  assert.equal(rec.score, 100);
  assert.deepEqual(rec.sources, ['Robtex PDNS Archive (2019-04)', 'FFUF Wordlist: origin.acme.com']);
  assert.equal(rec.vectorClass, 'PDNS');
});

test('packHash seals scope, summary and findings (tamper-evident)', async () => {
  dash.render([sampleCandidate()], {
    apex: 'acme.com',
    resolvedIp: '104.18.32.7',
    tabTitle: 'Acme',
    filteredCount: 2,
    fromCache: false,
    scannedAt: 1700000000000,
    sourceStatus: { URLScan: { status: 'error', detail: 'HTTP 429' } }
  });

  const pack = await _internals.buildEvidencePack();
  const recomputed = createHash('sha256').update(JSON.stringify(_internals.packPayload(pack))).digest('hex');
  assert.equal(pack.integrity.packHash, recomputed);
  assert.equal(pack.scope.sourceStatus.URLScan.status, 'error');

  const tampered = JSON.parse(JSON.stringify(pack));
  tampered.summary.confirmed += 1;
  const tamperedHash = createHash('sha256').update(JSON.stringify(_internals.packPayload(tampered))).digest('hex');
  assert.notEqual(tamperedHash, pack.integrity.packHash);
});

test('markdown rendering cannot break out of table cells or lines', async () => {
  const evil = sampleCandidate({
    source: 'FFUF | injection',
    sources: ['FFUF | injection'],
    verification: {
      statusText: 'HTTP 200 OK',
      server: 'nginx | evil',
      openPorts: [443],
      note: 'line one\n| injected row |',
      censysMatch: 'acme.com'
    }
  });
  dash.render([evil], { apex: 'acme.com', resolvedIp: '1.2.3.4', tabTitle: 'bad\n| title', scannedAt: 1700000000000 });
  const pack = await _internals.buildEvidencePack();
  const md = _internals.renderMarkdown(pack);

  assert.ok(md.includes('\\|'), 'pipe characters must be escaped');
  assert.ok(!md.split('\n').some(line => line.startsWith('| injected')), 'note must not inject a table row');
  assert.ok(!md.includes('bad\n| title'), 'tab title must be single-line in the report');
});
