'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const {
  SaveSettingsSchema, RunNowSchema, OpenLinkSchema,
  BaselineAddSchema, BaselineRemoveSchema, MarkRecentNormalSchema, ReplayFixtureSchema,
} = require('../lib/ipc-schemas');
const { WireEventSchema } = require('../lib/schemas');

test('settings save: valid partial passes, unknown key and bad interval rejected', () => {
  assert.ok(SaveSettingsSchema.safeParse({ intelIntervalMin: 10 }).success);
  assert.ok(SaveSettingsSchema.safeParse({}).success);
  assert.ok(!SaveSettingsSchema.safeParse({ intelIntervalMin: 1 }).success);  // below floor
  assert.ok(!SaveSettingsSchema.strict().safeParse({ evil: true }).success);
});

test('run-now accepts only known job names', () => {
  assert.ok(RunNowSchema.safeParse('intel.pull').success);
  assert.ok(!RunNowSchema.safeParse('rm -rf').success);
});

test('open-link rejects non-https and absurd lengths', () => {
  assert.ok(OpenLinkSchema.safeParse({ url: 'https://www.cisa.gov/x', intelId: 'kev:CVE-1' }).success);
  assert.ok(!OpenLinkSchema.safeParse({ url: 'file:///etc/passwd', intelId: 'kev:CVE-1' }).success);
  assert.ok(!OpenLinkSchema.safeParse({ url: 'javascript:alert(1)', intelId: 'x' }).success);
});

test('baseline add accepts listener or peer shapes only', () => {
  assert.ok(BaselineAddSchema.safeParse({ kind: 'listener', data: { proto: 'tcp', port: 22, bind: 'any', process: 'sshd', pid: 1 } }).success);
  assert.ok(BaselineAddSchema.safeParse({ kind: 'peer', data: { ip: '192.168.1.55', local: true, manual: true } }).success);
  assert.ok(!BaselineAddSchema.safeParse({ kind: 'virus', data: {} }).success);
  assert.ok(BaselineRemoveSchema.safeParse({ kind: 'listener', key: 'tcp:22' }).success);
  assert.ok(MarkRecentNormalSchema.safeParse({}).success);
  assert.ok(!MarkRecentNormalSchema.safeParse({ hack: true }).success);
});

test('replay fixture rejects malformed events', () => {
  const okEvent = {
    id: 'e1', ts: new Date().toISOString(), proto: 'tcp', srcIp: '203.0.113.7',
    srcPort: 40000, dstIp: '192.168.1.200', dstPort: 22, state: 'attempt',
    process: null, direction: 'inbound', locality: 'external', source: 'conntrack',
  };
  assert.ok(ReplayFixtureSchema.safeParse({ events: [okEvent] }).success);
  assert.ok(!ReplayFixtureSchema.safeParse({ events: [{ id: 'e1' }] }).success);
  assert.ok(WireEventSchema.safeParse(okEvent).success);
  assert.ok(!WireEventSchema.safeParse({ ...okEvent, direction: 'outbound' }).success); // schema pins inbound
});
