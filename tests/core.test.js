'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const core = require('../teleport-extension/js/core.js');

test('isIpv4 validates octets, not just digits', () => {
  assert.equal(core.isIpv4('104.16.0.1'), true);
  assert.equal(core.isIpv4('999.1.1.1'), false);
  assert.equal(core.isIpv4('1.2.3'), false);
  assert.equal(core.isIpv4('1.2.3.4.5'), false);
  assert.equal(core.isIpv4('01.2.3.4'), false);
  assert.equal(core.isIpv4('::1'), false);
  assert.equal(core.isIpv4(null), false);
});

test('matchCidr handles prefix boundaries', () => {
  assert.equal(core.matchCidr('104.27.255.255', '104.24.0.0/14'), true);
  assert.equal(core.matchCidr('104.28.0.1', '104.24.0.0/14'), false);
  assert.equal(core.matchCidr('104.32.0.1', '104.24.0.0/14'), false);
  assert.equal(core.matchCidr('8.8.8.8', '0.0.0.0/0'), true);
  assert.equal(core.matchCidr('8.8.8.8', '8.8.8.8/32'), true);
  assert.equal(core.matchCidr('8.8.8.9', '8.8.8.8/32'), false);
  assert.equal(core.matchCidr('8.8.8.8', '8.8.8.0/33'), false);
  assert.equal(core.matchCidr('8.8.8.8', 'bogus'), false);
});

test('isPublicIpv4 rejects private/reserved/documentation ranges', () => {
  for (const ip of ['10.0.0.1', '172.16.0.5', '192.168.1.1', '127.0.0.1', '169.254.169.254', '100.64.0.1', '192.0.2.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '0.0.0.0']) {
    assert.equal(core.isPublicIpv4(ip), false, ip);
  }
  for (const ip of ['8.8.8.8', '104.16.0.1', '172.32.0.1', '100.128.0.1']) {
    assert.equal(core.isPublicIpv4(ip), true, ip);
  }
});

test('isCloudflareIp uses real CIDRs in both families', () => {
  assert.equal(core.isCloudflareIp('104.20.1.2'), true);
  assert.equal(core.isCloudflareIp('103.21.245.9'), true);
  assert.equal(core.isCloudflareIp('103.21.0.9'), false); // broad /16 prefix used to false-positive here
  assert.equal(core.isCloudflareIp('104.28.0.1'), false); // outside 104.24.0.0/14
  assert.equal(core.isCloudflareIp('2606:4700:4700::1111'), true);
  assert.equal(core.isCloudflareIp('2600:1901::1'), false);
});

test('extractApexDomain handles SLDs and shared-hosting suffixes', () => {
  const cases = new Map([
    ['www.example.com', 'example.com'],
    ['example.com', 'example.com'],
    ['a.b.example.co.uk', 'example.co.uk'],
    ['a.b.example.com.tr', 'example.com.tr'],
    ['www.example.com.br', 'example.com.br'],
    ['sub.example.github.io', 'example.github.io'],
    ['example.github.io', 'example.github.io'],
    ['github.io', 'github.io'],
    ['app.vercel.app', 'app.vercel.app'],
    ['foo.pages.dev', 'foo.pages.dev'],
    ['WWW.Example.COM.', 'example.com'],
    ['192.168.0.1', '192.168.0.1'],
    ['localhost', 'localhost']
  ]);
  for (const [host, expected] of cases) {
    assert.equal(core.extractApexDomain(host), expected, host);
  }
});

test('public-suffix and shared-hosting detection', () => {
  assert.equal(core.isPublicSuffixHost('github.io'), true);
  assert.equal(core.isPublicSuffixHost('example.github.io'), false);
  assert.equal(core.isPublicSuffixHost('co.uk'), true);
  assert.equal(core.isSharedHostingHost('user.vercel.app'), true);
  assert.equal(core.isSharedHostingHost('example.com'), false);
});

test('escapeHtml neutralizes markup', () => {
  assert.equal(core.escapeHtml('<img src=x onerror="1">'), '&lt;img src=x onerror=&quot;1&quot;&gt;');
  assert.equal(core.escapeHtml("a & b 'c'"), 'a &amp; b &#39;c&#39;');
  assert.equal(core.escapeHtml(null), '');
});

test('markdown escaping keeps cells single-line', () => {
  assert.equal(core.escapeMarkdownCell('a | b\nc'), 'a \\| b c');
  assert.equal(core.escapeMarkdownText('a `b`\nnext'), 'a \\`b\\` next');
});

test('clampScore bounds scores to 0..100', () => {
  assert.equal(core.clampScore(175), 100);
  assert.equal(core.clampScore(-5), 0);
  assert.equal(core.clampScore(45.6), 46);
  assert.equal(core.clampScore('junk'), 0);
});

test('classifyCandidate thresholds match the dashboard', () => {
  assert.equal(core.classifyCandidate({ totalScore: 175 }), 'confirmed');
  assert.equal(core.classifyCandidate({ totalScore: 40 }), 'probable');
  assert.equal(core.classifyCandidate({ totalScore: 39 }), 'weak');
  assert.equal(core.classifyCandidate({ totalScore: 0, verification: { isConfirmedOrigin: true } }), 'confirmed');
});
