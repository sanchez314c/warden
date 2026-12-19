'use strict';
// Intel feeds: CISA KEV, NVD 2.0, xAI x_search posts, allowlisted RSS headlines.
// Fetch layer honors ETag/If-Modified-Since, 429+Retry-After, exponential
// backoff (lib/backoff). Failures keep the last snapshot; never a blank pane.
const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');
const { Backoff } = require('../lib/backoff');
const { parseKev, parseNvd, parseRss, parseXPosts } = require('../lib/normalize');

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const FEEDS = {
  bleepingcomputer: 'https://www.bleepingcomputer.com/feed/',
  thehackernews: 'https://feeds.feedburner.com/TheHackersNews',
};
const ALLOWED_LINK_HOSTS = new Set(['www.bleepingcomputer.com', 'bleepingcomputer.com', 'thehackernews.com', 'www.thehackernews.com', 'feeds.feedburner.com']);

function fetchUrl(url, { headers = {}, timeoutMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(url); } catch (e) { return reject(new Error('bad url: ' + url)); }
    if (!['https:', 'http:'].includes(u.protocol)) return reject(new Error('bad protocol: ' + u.protocol));
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request(u, {
      method: 'GET',
      headers: { 'User-Agent': 'Warden/0.1 (local defensive watch; no telemetry)', ...headers },
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size > 64 * 1024 * 1024) { req.destroy(); reject(new Error('response too large')); return; }
        chunks.push(c);
      });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', reject);
    });
    req.on('timeout', () => { req.destroy(new Error('timeout after ' + timeoutMs + 'ms')); });
    req.on('error', reject);
    req.end();
  });
}

class FeedManager {
  constructor({ userDataDir, xaiKeyPath, log = () => {} }) {
    this.dir = userDataDir;
    this.log = log;
    this.xaiKeyPath = xaiKeyPath;
    this.state = {}; // name -> {etag, lastModified, backoff:Backoff}
    for (const name of ['kev', 'nvd', 'xposts', 'headlines']) {
      this.state[name] = { etag: null, lastModified: null, backoff: new Backoff() };
    }
  }

  _condHeaders(name) {
    const s = this.state[name];
    const h = {};
    if (s.etag) h['If-None-Match'] = s.etag;
    if (s.lastModified) h['If-Modified-Since'] = s.lastModified;
    return h;
  }

  _onFetch(name, res) {
    const s = this.state[name];
    if (res.status === 304) { s.backoff.success(); return { notModified: true }; }
    if (res.status === 429 || res.status >= 500) {
      const retryAfter = parseInt(res.headers['retry-after'], 10);
      const delay = Number.isFinite(retryAfter) && retryAfter > 0
        ? Math.min(retryAfter * 1000, 6 * 3600 * 1000)
        : s.backoff.fail();
      return { retryable: true, delayMs: delay, status: res.status };
    }
    if (res.status !== 200) return { retryable: false, status: res.status };
    s.etag = res.headers.etag || null;
    s.lastModified = res.headers['last-modified'] || null;
    s.backoff.success();
    return { ok: true };
  }

  async pullKev() {
    const name = 'kev';
    const res = await fetchUrl(KEV_URL, { headers: this._condHeaders(name) });
    const verdict = this._onFetch(name, res);
    if (verdict.notModified) return { items: [], notModified: true };
    if (!verdict.ok) throw new Error('KEV HTTP ' + verdict.status + (verdict.retryable ? ' (retry in ' + Math.round(verdict.delayMs / 1000) + 's)' : ''));
    let doc;
    try { doc = JSON.parse(res.body); } catch (e) { throw new Error('KEV JSON parse failed: ' + e.message); }
    if (!doc || !Array.isArray(doc.vulnerabilities)) throw new Error('KEV document has no vulnerabilities array');
    try { fs.writeFileSync(path.join(this.dir, 'kev-last-good.json'), res.body); } catch (_e) { /* best effort */ }
    return { items: parseKev(doc), rawDoc: doc };
  }

  async pullNvd({ apiKey = '', hoursLookback = 24, matchCves = [] } = {}) {
    const name = 'nvd';
    // NVD 2.0: lastModStartDate/lastModEndDate in ISO8601, max 12h window without key.
    const end = new Date(Date.now() - 2 * 60 * 1000); // slight clock-skew guard
    const start = new Date(end.getTime() - hoursLookback * 3600 * 1000);
    const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, '+00:00');
    const params = new URLSearchParams({
      lastModStartDate: iso(start), lastModEndDate: iso(end), resultsPerPage: '200',
    });
    const headers = {};
    if (apiKey) headers.apiKey = apiKey;
    const res = await fetchUrl(NVD_URL + '?' + params.toString(), { headers, timeoutMs: 45000 });
    const verdict = this._onFetch(name, res);
    if (verdict.notModified) return { items: [], notModified: true };
    if (!verdict.ok) throw new Error('NVD HTTP ' + verdict.status + (verdict.retryable ? ' (retry in ' + Math.round(verdict.delayMs / 1000) + 's)' : ''));
    const doc = JSON.parse(res.body);
    return { items: parseNvd(doc) };
  }

  async pullXPosts({ enabled = true, query = 'breaking cybersecurity vulnerability exploit 0day disclosure news of the last 24 hours. Return ONLY a JSON object {"posts":[{"handle":"...","title":"...","url":"...","published":"YYYY-MM-DD","summary":"one sentence"}]} with up to 8 real X posts about concrete new vulnerability disclosures or actively-exploited CVEs. No prose, no markdown.' } = {}) {
    const name = 'xposts';
    if (!enabled) return { items: [] };
    let key = '';
    try { key = fs.readFileSync(this.xaiKeyPath, 'utf8').trim(); } catch (_e) { /* none */ }
    if (!key) throw new Error('no xAI API key stored (save it in Warden settings)');
    const today = new Date().toISOString().slice(0, 10);
    const payload = JSON.stringify({
      model: 'grok-4.5',
      input: [{ role: 'user', content: query }],
      tools: [{ type: 'x_search', from_date: today, to_date: today }],
      store: false,
      reasoning: { effort: 'low' },
    });
    const res = await new Promise((resolve, reject) => {
      const u = new URL('https://api.x.ai/v1/responses');
      const req = https.request(u, {
        method: 'POST',
        headers: {
          'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
        },
        timeout: 120000,
      }, (r) => {
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => resolve({ status: r.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
      });
      req.on('timeout', () => req.destroy(new Error('xAI timeout')));
      req.on('error', reject);
      req.write(payload);
      req.end();
    });
    const s = this.state[name];
    if (res.status === 429 || res.status >= 500) {
      const delay = s.backoff.fail();
      throw new Error('xAI HTTP ' + res.status + ' (retry in ' + Math.round(delay / 1000) + 's)');
    }
    s.backoff.success();
    if (res.status !== 200) throw new Error('xAI HTTP ' + res.status + ': ' + res.body.slice(0, 200));
    let doc;
    try { doc = JSON.parse(res.body); } catch (e) { throw new Error('xAI response parse failed: ' + e.message); }
    const status = doc.status || '';
    if (status !== 'completed') throw new Error('xAI response status: ' + status);
    // degraded = filters active but zero citations (answer from model knowledge, not the live index)
    let citations = 0;
    for (const o of doc.output || []) {
      for (const c of (o.content || [])) if ((c.annotations || []).length) citations += c.annotations.length;
    }
    const outputText = doc.output_text || (doc.output || []).filter((o) => o.type === 'message')
      .flatMap((o) => o.content || []).map((c) => c.text || '').join('\n');
    const degraded = citations === 0;
    return { items: parseXPosts(outputText, degraded), degraded, citations };
  }

  async pullHeadlines({ enabled = true } = {}) {
    const name = 'headlines';
    if (!enabled) return { items: [] };
    const { IntelItemSchema } = require('../lib/schemas');
    const { tokenize } = require('../lib/tokenizer');
    const out = [];
    for (const [feedName, url] of Object.entries(FEEDS)) {
      try {
        const res = await fetchUrl(url, { headers: this._condHeaders(name + ':' + feedName), timeoutMs: 20000 });
        if (res.status !== 200) { this.log('headlines ' + feedName + ' HTTP ' + res.status); continue; }
        const rows = parseRss(res.body);
        for (const r of rows.slice(0, 15)) {
          let host = '';
          try { host = new URL(r.link).hostname.toLowerCase(); } catch (_e) { continue; }
          if (!ALLOWED_LINK_HOSTS.has(host)) continue; // SSRF guard: never fetch arbitrary feed-body URLs
          const parsed = IntelItemSchema.safeParse({
            id: 'headline:' + r.link,
            kind: 'headline',
            title: r.title.slice(0, 160),
            vendor: feedName,
            product: '',
            summary: r.desc.slice(0, 600),
            requiredAction: '',
            published: r.pubDate,
            sourceUrl: r.link,
            ransomwareKnown: false,
            productTokens: tokenize(r.title),
          });
          if (parsed.success) out.push(parsed.data);
        }
      } catch (e) {
        this.log('headlines ' + feedName + ' failed: ' + e.message);
      }
    }
    return { items: out };
  }

  backoffDelay(name) {
    return this.state[name].backoff.currentDelayMs;
  }
}

module.exports = { FeedManager, fetchUrl, KEV_URL, NVD_URL };
