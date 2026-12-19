'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { parseKev, parseNvd, parseRss, parseXPosts, extractJsonObject } = require('../lib/normalize');

test('KEV fixture parses to 4 items with tokens and ransomware flag', () => {
  const items = parseKev(require('./fixtures/kev.json'));
  assert.strictEqual(items.length, 4);
  const fortinet = items.find((i) => i.vendor === 'Fortinet');
  assert.ok(fortinet.productTokens.includes('fortios'));
  assert.strictEqual(fortinet.ransomwareKnown, true);
  assert.ok(items.every((i) => i.kind === 'kev' && i.id.startsWith('kev:CVE-')));
});

test('NVD CPE tokens extracted; no-CPE row has no tokens', () => {
  const items = parseNvd(require('./fixtures/nvd.json'));
  assert.strictEqual(items.length, 2);
  const withCpe = items.find((i) => i.id === 'nvd:CVE-2024-1001');
  assert.ok(withCpe.productTokens.includes('openssl'));
  const noCpe = items.find((i) => i.id === 'nvd:CVE-2024-1002');
  assert.strictEqual(noCpe.productTokens.length, 0);
});

test('RSS parses title/link/date and strips CDATA + tags', () => {
  const xml = `<?xml version="1.0"?><rss><channel>
    <item><title><![CDATA[Breach of <b>the day</b> &amp; more]]></title>
    <link>https://www.bleepingcomputer.com/news/some-post/</link>
    <pubDate>Fri, 24 Oct 2026 12:00:00 +0000</pubDate>
    <description>A short &quot;summary&quot;</description></item>
  </channel></rss>`;
  const items = parseRss(xml);
  assert.strictEqual(items.length, 1);
  assert.strictEqual(items[0].title, 'Breach of the day & more');
  assert.strictEqual(items[0].link, 'https://www.bleepingcomputer.com/news/some-post/');
  assert.strictEqual(items[0].desc, 'A short "summary"');
});

test('extractJsonObject finds the JSON block inside prose', () => {
  const obj = extractJsonObject('Here is what I found:\n{"posts":[{"title":"x"}]}\nDone.');
  assert.deepStrictEqual(obj, { posts: [{ title: 'x' }] });
  assert.strictEqual(extractJsonObject('no json here'), null);
  assert.strictEqual(extractJsonObject('broken {"a": [}'), null);
});

test('X post parser: accepts only x.com/twitter.com URLs, caps at 30, marks degraded', () => {
  const answer = JSON.stringify({
    posts: [
      { handle: '@researcher', title: 'New FortiOS 0day disclosed', url: 'https://x.com/researcher/status/123', published: '2026-10-24', summary: 'RCE chain' },
      { handle: '@evil', title: 'not a post', url: 'https://randomblog.example.net/post/1', published: '', summary: '' },
      { handle: '@b', title: '', url: 'https://x.com/b/status/124', published: '', summary: 'no title' },
    ],
  });
  const items = parseXPosts('prose before ' + answer + ' prose after', true);
  assert.strictEqual(items.length, 1);
  assert.strictEqual(items[0].kind, 'x-post');
  assert.strictEqual(items[0].degraded, true);
  assert.ok(items[0].productTokens.includes('fortios'));
  assert.strictEqual(items[0].vendor, 'researcher');
});
