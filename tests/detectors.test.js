'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { WireDetectors } = require('../lib/detectors');

function mkEvent(over = {}) {
  return {
    id: 'e' + Math.random().toString(36).slice(2),
    ts: new Date().toISOString(),
    proto: 'tcp', srcIp: '203.0.113.7', srcPort: 40000, dstIp: '192.168.1.200',
    dstPort: 445, state: 'attempt', process: null, direction: 'inbound',
    locality: 'external', source: 'conntrack', ...over,
  };
}

function setup(opts = {}) {
  let now = 1_000_000;
  const notified = [];
  const incremented = [];
  const d = new WireDetectors({
    now: () => now,
    onNewAlert: (a) => notified.push(a),
    onIncrement: (sig, count, ts) => incremented.push({ sig, count, ts }),
    ...opts,
  });
  return { d, notified, incremented, tick: (ms) => { now += ms; } };
}

test('sweep: 7 ports in 10 seconds does not alert', () => {
  const { d, notified, tick } = setup();
  for (let i = 0; i < 7; i++) {
    d.feed(mkEvent({ dstPort: 1000 + i }));
    tick(1200);
  }
  assert.strictEqual(notified.length, 0);
});

test('sweep: 8 distinct ports in 10 seconds -> exactly one alert', () => {
  const { d, notified, tick } = setup();
  for (let i = 0; i < 8; i++) {
    d.feed(mkEvent({ dstPort: 2000 + i }));
    tick(800);
  }
  assert.strictEqual(notified.length, 1);
  assert.strictEqual(notified[0].severity, 'alert');
  assert.strictEqual(notified[0].signature, 'sweep:203.0.113.7');
  assert.match(notified[0].detail, /consistent with a probe/);
});

test('sweep repeat inside 15 minutes increments count, no second Notification', () => {
  const { d, notified, incremented, tick } = setup();
  for (let i = 0; i < 8; i++) { d.feed(mkEvent({ dstPort: 3000 + i })); tick(500); }
  tick(5 * 60 * 1000); // 5 min later, still inside suppression
  for (let i = 0; i < 8; i++) { d.feed(mkEvent({ dstPort: 4000 + i })); tick(500); }
  assert.strictEqual(notified.length, 1);
  assert.strictEqual(incremented.length, 1);
  assert.strictEqual(incremented[0].count, 2);
  assert.strictEqual(incremented[0].sig, 'sweep:203.0.113.7');
});

test('LAN address sweeping does not alert', () => {
  const { d, notified, tick } = setup();
  for (let i = 0; i < 20; i++) {
    d.feed(mkEvent({ srcIp: '192.168.1.55', locality: 'local', dstPort: 5000 + i }));
    tick(400);
  }
  assert.strictEqual(notified.length, 0);
});

test('new external peer on a sensitive listener -> alert', () => {
  const { d, notified } = setup();
  d.setListeners([{ proto: 'tcp', port: 445, bind: 'lan', process: 'smbd', pid: 1 }], { createdAt: 'x', expectedListeners: [{ proto: 'tcp', port: 445, process: 'smbd', bind: 'lan' }], trustedPeers: [] });
  d.feed(mkEvent({ dstPort: 445, state: 'attempt' }));
  assert.strictEqual(notified.length, 1);
  assert.strictEqual(notified[0].signature, 'sensitive:203.0.113.7:445');
});

test('stranger hitting a CLOSED sensitive port is not the sensitive-peer detector', () => {
  const { d, notified } = setup();
  d.setListeners([], { createdAt: 'x', expectedListeners: [], trustedPeers: [] });
  d.feed(mkEvent({ dstPort: 3389, state: 'denied' }));
  assert.strictEqual(notified.length, 0); // no listener -> wire-table noise only
});

test('trusted peer on sensitive port does not alert', () => {
  const { d, notified } = setup();
  d.setListeners([{ proto: 'tcp', port: 22, bind: 'lan', process: 'sshd', pid: 1 }],
    { createdAt: 'x', expectedListeners: [{ proto: 'tcp', port: 22, process: 'sshd', bind: 'lan' }], trustedPeers: [] });
  d.setTrustedPeers(['203.0.113.7']);
  d.feed(mkEvent({ dstPort: 22 }));
  assert.strictEqual(notified.length, 0);
});

test('unexpected listener fires only after a baseline exists', () => {
  const { d, notified } = setup();
  d.setListeners([{ proto: 'tcp', port: 8443, bind: 'lan', process: 'nginx', pid: 1 }], null);
  assert.strictEqual(notified.length, 0); // no baseline yet
  d.setListeners([{ proto: 'tcp', port: 8443, bind: 'lan', process: 'nginx', pid: 1 }],
    { createdAt: 'x', expectedListeners: [{ proto: 'tcp', port: 80, process: 'nginx', bind: 'lan' }], trustedPeers: [] });
  assert.strictEqual(notified.length, 1);
  assert.strictEqual(notified[0].severity, 'watch');
  assert.strictEqual(notified[0].signature, 'listener:tcp:8443');
});

test('burst: 20 events in 30s -> watch, unless sweep already fired for that src', () => {
  const { d, notified, tick } = setup();
  for (let i = 0; i < 20; i++) { d.feed(mkEvent({ dstPort: 1 })); tick(500); }
  assert.strictEqual(notified.length, 1);
  assert.strictEqual(notified[0].signature, 'burst:203.0.113.7');

  const { d: d2, notified: n2, tick: t2 } = setup();
  for (let i = 0; i < 8; i++) { d2.feed(mkEvent({ dstPort: 6000 + i })); t2(800); } // sweep fires
  for (let i = 0; i < 30; i++) { d2.feed(mkEvent({ dstPort: 1 })); t2(500); }
  assert.strictEqual(n2.length, 1); // sweep only, burst suppressed
  assert.strictEqual(n2[0].signature, 'sweep:203.0.113.7');
});

test('outbound events are dropped from the alert path', () => {
  const { d, notified } = setup();
  d.feed(mkEvent({ direction: 'outbound' }));
  assert.strictEqual(notified.length, 0);
});

test('forbidden claims never appear in alert copy', () => {
  const { d, notified } = setup();
  for (let i = 0; i < 8; i++) d.feed(mkEvent({ dstPort: 7000 + i }));
  const text = JSON.stringify(notified);
  assert.doesNotMatch(text, /infiltrat|hacked|compromised|attacker is in/i);
});
