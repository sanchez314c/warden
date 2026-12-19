'use strict';
// Feed normalizers: raw documents -> IntelItem[]. Pure, no network.
const { IntelItemSchema } = require('./schemas');
const { tokenize, productTokens } = require('./tokenizer');

function safeItem(item) {
  const r = IntelItemSchema.safeParse(item);
  return r.success ? r.data : null;
}

// CISA KEV catalog JSON -> items
function parseKev(json) {
  const vulns = (json && json.vulnerabilities) || [];
  const items = [];
  for (const v of vulns) {
    if (!v || !v.cveID) continue;
    const item = safeItem({
      id: 'kev:' + v.cveID,
      kind: 'kev',
      title: v.vulnerabilityName || v.cveID,
      vendor: v.vendorProject || '',
      product: v.product || '',
      summary: v.shortDescription || '',
      requiredAction: v.requiredAction || 'Apply the vendor mitigation or update described in the advisory.',
      published: v.dateAdded || '',
      sourceUrl: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
      ransomwareKnown: v.knownRansomwareCampaignUse === 'Known',
      productTokens: productTokens(v.product, v.vendorProject, v.vulnerabilityName),
    });
    if (item) items.push(item);
  }
  return items;
}

// NVD 2.0 JSON -> items. Product tokens come from CPEs only; CVEs with no CPE
// stay feed-only (no findings) rather than guessing from description text.
function parseNvd(json) {
  const vulns = (json && json.vulnerabilities) || [];
  const items = [];
  for (const entry of vulns) {
    const cve = entry.cve || {};
    const id = cve.id;
    if (!id) continue;
    const desc = (cve.descriptions || []).find((d) => d.lang === 'en');
    const cpe = new Set();
    const cpeVendor = new Set();
    const cpeProduct = new Set();
    const walk = (nodes) => {
      for (const node of nodes || []) {
        if (Array.isArray(node.cpeMatch)) {
          for (const m of node.cpeMatch) {
            if (m.criteria) {
              const parts = m.criteria.split(':');
              // cpe:2.3:a:vendor:product:version:...
              if (parts.length > 4 && parts[2] === 'a') {
                cpe.add(m.criteria);
                if (parts[3] && parts[3] !== '*') cpeVendor.add(parts[3]);
                if (parts[4] && parts[4] !== '*') cpeProduct.add(parts[4]);
              } else if (parts.length > 4 && (parts[2] === 'o' || parts[2] === 'h')) {
                if (parts[3] && parts[3] !== '*') cpeVendor.add(parts[3]);
                if (parts[4] && parts[4] !== '*') cpeProduct.add(parts[4]);
              }
            }
          }
        }
        walk(node.children);
        walk(node.nodes); // NVD 2.0: configurations[] wraps nodes[]
      }
    };
    walk(cve.configurations);
    const vendor = [...cpeVendor].slice(0, 3).join(', ');
    const product = [...cpeProduct].slice(0, 3).join(', ');
    const item = safeItem({
      id: 'nvd:' + id,
      kind: 'nvd',
      title: id + (product ? ' — ' + product : ''),
      vendor,
      product,
      summary: (desc && desc.value) || '',
      requiredAction: 'Compare your installed versions against the affected and fixed ranges in the advisory.',
      published: cve.lastModified || cve.published || '',
      sourceUrl: 'https://nvd.nist.gov/vuln/detail/' + id,
      ransomwareKnown: false,
      productTokens: [...cpeProduct, ...cpeVendor].map((t) => t.toLowerCase()).filter((t) => t.length > 2),
    });
    if (item) items.push(item);
  }
  return items;
}

function decodeEntities(s) {
  return String(s || '')
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'");
}

function stripTags(s) {
  return decodeEntities(String(s || '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
}

// Minimal RSS parser for the two fixed allowlisted feeds.
function parseRss(xml) {
  const items = [];
  const re = /<item>([\s\S]*?)<\/item>/g;
  let m;
  while ((m = re.exec(xml)) !== null) {
    const block = m[1];
    const title = stripTags((/<title>([\s\S]*?)<\/title>/.exec(block) || [])[1] || '');
    const link = stripTags((/<link>([\s\S]*?)<\/link>/.exec(block) || [])[1] || '');
    const pubDate = stripTags((/<pubDate>([\s\S]*?)<\/pubDate>/.exec(block) || [])[1] || '');
    const desc = stripTags((/<description>([\s\S]*?)<\/description>/.exec(block) || [])[1] || '');
    if (!title) continue;
    items.push({ title, link, pubDate, desc });
  }
  return items;
}

// Parse the JSON block out of an x_search answer (model may wrap with prose).
function extractJsonObject(text) {
  const s = String(text || '');
  const start = s.indexOf('{');
  if (start < 0) return null;
  let depth = 0;
  for (let i = start; i < s.length; i++) {
    const c = s[i];
    if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) {
        try { return JSON.parse(s.slice(start, i + 1)); } catch (_e) { return null; }
      }
    }
  }
  return null;
}

const X_HOSTS = new Set(['x.com', 'twitter.com', 'mobile.twitter.com', 't.co']);

// Grok x_search answer -> IntelItems (kind 'x-post'). No URL inside a post is
// ever fetched; the post URL itself is the only link we store.
function parseXPosts(outputText, degraded) {
  const obj = extractJsonObject(outputText);
  const raw = (obj && obj.posts) || [];
  if (!Array.isArray(raw)) return [];
  const items = [];
  for (const p of raw.slice(0, 30)) {
    if (!p || typeof p !== 'object') continue;
    const url = String(p.url || '').trim();
    let host = '';
    try { host = new URL(url).hostname.toLowerCase(); } catch (_e) { /* keep empty */ }
    if (!host || !X_HOSTS.has(host)) continue;
    const title = String(p.title || '').trim().slice(0, 160);
    const summary = String(p.summary || '').trim().slice(0, 600);
    if (!title) continue;
    const item = safeItem({
      id: 'xpost:' + url,
      kind: 'x-post',
      title,
      vendor: String(p.handle || '').replace(/^@/, ''),
      product: '',
      summary,
      requiredAction: '',
      published: String(p.published || ''),
      sourceUrl: url,
      ransomwareKnown: false,
      productTokens: tokenize(title),
      degraded: !!degraded,
    });
    if (item) items.push(item);
  }
  return items;
}

module.exports = { parseKev, parseNvd, parseRss, parseXPosts, extractJsonObject, stripTags };
