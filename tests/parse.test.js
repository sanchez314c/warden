'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const {
  parseConntrackLine, parseUfwLine, parseSsEstablishedLine, parseSsListenLine,
  parseDpkgLine, parseLsmodLine, classifyBind,
} = require('../lib/parse');

test('conntrack NEW line parses src/dst/ports (live event format)', () => {
  const line = '[NEW] ipv4     2 tcp      6 120 src=203.0.113.7 dst=192.168.1.200 sport=53129 dport=22 [UNREPLIED] src=192.168.1.200 dst=203.0.113.7 sport=22 dport=53129';
  const e = parseConntrackLine(line);
  assert.ok(e);
  assert.strictEqual(e.proto, 'tcp');
  assert.strictEqual(e.srcIp, '203.0.113.7');
  assert.strictEqual(e.dstPort, 22);
  assert.strictEqual(e.state, 'attempt');
  const udp = parseConntrackLine('[NEW] ipv4     2 udp      17 30 src=192.168.1.200 dst=142.251.153.7 sport=57028 dport=443 [UNREPLIED]');
  assert.ok(udp);
  assert.strictEqual(udp.proto, 'udp');
  assert.strictEqual(parseConntrackLine('garbage'), null);
  assert.strictEqual(parseConntrackLine('[UPDATE] ipv4 2 tcp 6 60 src=1.2.3.4 dst=5.6.7.8 sport=1 dport=2'), null); // only NEW events
});

test('ufw BLOCK line parses SRC/DST/PROTO/SPT/DPT', () => {
  const line = 'Oct 24 17:00:01 h kernel: [123.45] [UFW BLOCK] IN=br0 OUT= MAC=xx SRC=203.0.113.9 DST=192.168.1.200 LEN=60 TOS=0x00 PREC=0x00 TTL=49 ID=1 PROTO=TCP SPT=53129 DPT=445 WINDOW=64240 RES=0x00 SYN URGP=0';
  const e = parseUfwLine(line);
  assert.ok(e);
  assert.strictEqual(e.srcIp, '203.0.113.9');
  assert.strictEqual(e.dstPort, 445);
  assert.strictEqual(e.state, 'denied');
  assert.strictEqual(parseUfwLine('[UFW AUDIT] SRC=1.2.3.4'), null);
  assert.strictEqual(parseUfwLine('[UFW BLOCK] no addresses'), null);
});

test('ss established line yields peer and process', () => {
  const line = 'ESTAB 0 0 192.168.1.200:22 203.0.113.7:53129 users:(("sshd",pid=1234,fd=3))';
  const e = parseSsEstablishedLine(line);
  assert.ok(e);
  assert.strictEqual(e.process, 'sshd');
  assert.strictEqual(e.srcIp, '203.0.113.7');
  assert.strictEqual(parseSsEstablishedLine('LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*'), null);
});

test('ss listen line classifies binds', () => {
  const l = parseSsListenLine('tcp', 'LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))');
  assert.strictEqual(l.bind, 'any');
  assert.strictEqual(l.process, 'sshd');
  assert.strictEqual(l.pid, 1);
  assert.strictEqual(parseSsListenLine('tcp', 'LISTEN 0 5 127.0.0.1:6379 0.0.0.0:*').bind, 'loopback');
  assert.strictEqual(parseSsListenLine('udp', 'UNCONN 0 0 0.0.0.0:7890 0.0.0.0:*'), null); // UNCONN is not LISTEN
  assert.strictEqual(classifyBind('192.168.1.200'), 'lan');
});

test('dpkg + lsmod line parsers', () => {
  const p = parseDpkgLine('openssl\t3.0.13-0ubuntu3');
  assert.deepStrictEqual(p, { name: 'openssl', version: '3.0.13-0ubuntu3', source: 'dpkg' });
  assert.strictEqual(parseDpkgLine('noseparator'), null);
  assert.strictEqual(parseLsmodLine('ksmbd          163840  2'), 'ksmbd');
  assert.strictEqual(parseLsmodLine('Module              Size'), null);
});
