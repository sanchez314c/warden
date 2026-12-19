'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { Backoff } = require('../lib/backoff');

test('429-style failure doubles the delay, success resets it', () => {
  const b = new Backoff({ baseMs: 60_000, maxMs: 6 * 3600 * 1000 });
  assert.strictEqual(b.fail(), 60_000);          // first failure -> base
  assert.strictEqual(b.fail(), 120_000);         // doubled
  assert.strictEqual(b.fail(), 240_000);
  b.success();
  assert.strictEqual(b.currentDelayMs, 0);
  assert.strictEqual(b.fail(), 60_000);          // restart from base
});

test('delay caps at maxMs', () => {
  const b = new Backoff({ baseMs: 60_000, maxMs: 300_000 });
  for (let i = 0; i < 8; i++) b.fail();
  assert.strictEqual(b.currentDelayMs, 300_000);
});
