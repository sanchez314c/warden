'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { correlate } = require('../lib/correlate');
const { parseKev } = require('../lib/normalize');

const kevItems = parseKev(require('./fixtures/kev.json'));
const fortios = kevItems.find((i) => i.product === 'FortiOS');
const windows = kevItems.find((i) => i.product === 'Microsoft Windows');
const ksmbd = kevItems.find((i) => i.productTokens.includes('ksmbd'));
const php = kevItems.find((i) => i.product === 'PHP');

function inventory(over = {}) {
  return {
    collectedAt: new Date().toISOString(), platform: 'linux', hostname: 'test',
    osName: 'Ubuntu', osVersion: '24.04', elevated: false,
    listeners: [], packages: [], modules: [], notes: [], ...over,
  };
}

test('product absent -> not-present', () => {
  const f = correlate([fortios], inventory());
  assert.strictEqual(f.length, 1);
  assert.strictEqual(f[0].disposition, 'not-present');
});

test('product present with only a loopback listener -> present-quiet', () => {
  const f = correlate([php], inventory({
    packages: [{ name: 'php8.3', version: '8.3.6', source: 'dpkg' }],
    listeners: [{ proto: 'tcp', port: 9000, bind: 'loopback', process: 'php-fpm8.3', pid: 99 }],
  }));
  assert.strictEqual(f[0].disposition, 'present-quiet');
  assert.strictEqual(f[0].confidence, 'medium'); // package + listener agree
});

test('product present with a LAN listener -> present-exposed', () => {
  const f = correlate([php], inventory({
    packages: [{ name: 'php8.3', version: '8.3.6', source: 'dpkg' }],
    listeners: [{ proto: 'tcp', port: 80, bind: 'lan', process: 'php-fpm8.3', pid: 99 }],
  }));
  assert.strictEqual(f[0].disposition, 'present-exposed');
  assert.match(f[0].why, /exposure hypothesis/);
  // forbidden breach-claims stay out; the honest negative "saw no intrusion" is required
  assert.doesNotMatch(f[0].why, /\binfiltrat|\bcompromised\b|you have been hacked|attacker is in/i);
  assert.match(f[0].why, /saw no intrusion/);
});

test('generic-token product must not match lookalike packages', () => {
  // tokenizer rejects 'server' outright -> no tokens -> no finding at all
  const { productTokens } = require('../lib/tokenizer');
  const toks = productTokens('Server', 'ACME Server');
  assert.ok(!toks.includes('server'));
  const fake = { ...php, product: 'Server', productTokens: toks };
  const g = correlate([fake], inventory({
    packages: [{ name: 'myserver', version: '1.0', source: 'dpkg' }],
  }));
  assert.strictEqual(g.length, 1);
  assert.strictEqual(g[0].disposition, 'not-present'); // tokenized but absent; never a match
  // and even a hand-supplied 'server' token never matches 'myserver'
  const hand = { ...php, productTokens: ['server'] };
  const f = correlate([hand], inventory({
    packages: [{ name: 'myserver', version: '1.0', source: 'dpkg' }],
  }));
  assert.strictEqual(f.length, 1);
  assert.strictEqual(f[0].disposition, 'not-present');
});

test('Windows OS KEV row -> version-unknown even when tcp/445 is listening', () => {
  const f = correlate([windows], inventory({
    listeners: [{ proto: 'tcp', port: 445, bind: 'lan', process: 'smbd', pid: 1 }],
    packages: [{ name: 'samba', version: '4.19', source: 'dpkg' }],
  }));
  assert.strictEqual(f[0].disposition, 'version-unknown');
  assert.match(f[0].why, /did not compare the installed build/);
});

test('ksmbd absent -> not-present AND the config caveat is in the string', () => {
  const f = correlate([ksmbd], inventory({ modules: [], listeners: [] }));
  assert.strictEqual(f[0].disposition, 'not-present');
  assert.match(f[0].why, /missing module is not proof/);
});

test('ksmbd listening on LAN -> present-exposed', () => {
  const f = correlate([ksmbd], inventory({
    modules: ['ksmbd'],
    listeners: [{ proto: 'tcp', port: 445, bind: 'lan', process: 'ksmbd', pid: 2 }],
  }));
  assert.strictEqual(f[0].disposition, 'present-exposed');
});

test('sort order: exposed before quiet before not-present', () => {
  const items = [fortios, php];
  const f = correlate(items, inventory({
    packages: [{ name: 'php8.3', version: '8.3.6', source: 'dpkg' }],
  }));
  assert.strictEqual(f[0].disposition, 'present-quiet');
  assert.strictEqual(f[1].disposition, 'not-present');
});

test('NVD item with CPE tokens folds against packages', () => {
  const { parseNvd } = require('../lib/normalize');
  const nvdItems = parseNvd(require('./fixtures/nvd.json'));
  const openssl = nvdItems.find((i) => i.productTokens.includes('openssl'));
  assert.ok(openssl);
  const f = correlate([openssl], inventory({
    packages: [{ name: 'openssl', version: '3.0.13', source: 'dpkg' }],
    listeners: [{ proto: 'tcp', port: 443, bind: 'lan', process: 'nginx', pid: 3 }],
  }));
  assert.strictEqual(f[0].disposition, 'present-quiet');
  // no-CPE NVD row must not produce a finding
  const noCpe = nvdItems.find((i) => i.productTokens.length === 0);
  assert.ok(noCpe);
  assert.strictEqual(correlate([noCpe], inventory()).length, 0);
});
