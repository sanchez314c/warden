'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { classify, overlayFromInterfaces, isV4Local } = require('../lib/sensitive');

test('RFC1918 + loopback are local, public is external', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '172.16.1.1', '172.31.9.9', '192.168.1.55', '169.254.1.1', '224.0.0.251', '255.255.255.255']) {
    assert.strictEqual(classify(ip), 'local', ip);
  }
  assert.strictEqual(classify('203.0.113.7'), 'external');
  assert.strictEqual(classify('8.8.8.8'), 'external');
});

test('CGNAT 100.64/10 is local only when an overlay interface exists', () => {
  assert.strictEqual(classify('100.100.1.1', { overlayActive: false }), 'external');
  assert.strictEqual(classify('100.100.1.1', { overlayActive: true }), 'local');
  assert.strictEqual(isV4Local('100.64.0.1', false), false);
  assert.strictEqual(isV4Local('100.127.255.1', true), true);
  assert.strictEqual(isV4Local('100.128.0.1', true), false); // outside CGNAT range
});

test('self IPs classify local; v6 loopback/link-local/ULA/multicast local', () => {
  assert.strictEqual(classify('192.168.1.200', { localIps: ['192.168.1.200'] }), 'local');
  assert.strictEqual(classify('::1'), 'local');
  assert.strictEqual(classify('fe80::1'), 'local');
  assert.strictEqual(classify('fd00::5'), 'local');
  assert.strictEqual(classify('ff02::1'), 'local');
  assert.strictEqual(classify('2606:4700::1111'), 'external');
  assert.strictEqual(classify('::ffff:203.0.113.7'), 'external');
});

test('overlay detection from interface names/addresses', () => {
  assert.strictEqual(overlayFromInterfaces({ tailscale0: [{ address: '100.124.194.110' }] }), true);
  assert.strictEqual(overlayFromInterfaces({ eth0: [{ address: '192.168.1.57' }] }), false);
});

test('malformed addresses never alert (treated local)', () => {
  assert.strictEqual(classify(''), 'local');
  assert.strictEqual(classify('not-an-ip'), 'local');
});
