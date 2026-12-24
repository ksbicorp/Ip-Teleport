'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function loadEngine() {
  const code = fs.readFileSync(path.join(__dirname, '..', 'teleport-extension', 'js', 'ffuf-engine.js'), 'utf8');
  const sandbox = { console, setTimeout, clearTimeout, Promise, Math, JSON };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox);
  return sandbox.window.embeddedFfuf;
}

test('wordlist size is the documented 255 entries', () => {
  const engine = loadEngine();
  assert.equal(engine.wordlist.length, 255);
  assert.equal(new Set(engine.wordlist).size, 255);
});

test('stable wildcard is detected from canary agreement', async () => {
  const engine = loadEngine();
  const result = await engine.calibrateWildcard('example.com', async () => [{ type: 1, data: '9.9.9.9' }]);
  assert.equal(result.hasWildcard, true);
  assert.deepEqual([...result.wildcardIps], ['9.9.9.9']);
});

test('rotating wildcard pools do not register as a stable wildcard', async () => {
  const engine = loadEngine();
  let call = 0;
  const pool = ['9.9.9.1', '9.9.9.2', '9.9.9.3', '9.9.9.4'];
  const result = await engine.calibrateWildcard('example.com', async () => [{ type: 1, data: pool[call++ % pool.length] }]);
  assert.equal(result.hasWildcard, false);
  assert.deepEqual([...result.wildcardIps], []);
});

test('runFuzz only surfaces non-wildcard, non-current hits', async () => {
  const engine = loadEngine();
  const fakeDoH = async (name) => {
    if (name.startsWith('ffuf-canary-')) return [{ type: 1, data: '9.9.9.9' }];
    if (name === 'origin.example.com') return [{ type: 1, data: '5.5.5.5' }];
    return [{ type: 1, data: '9.9.9.9' }];
  };
  const hits = await engine.runFuzz('example.com', fakeDoH, () => false, '1.1.1.1', null, null);
  assert.deepEqual([...hits.map(h => h.subdomain)], ['origin.example.com']);
  assert.equal(hits[0].ip, '5.5.5.5');
});
