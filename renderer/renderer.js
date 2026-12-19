'use strict';
// Warden renderer: pure DOM, no frameworks, no Node. Talks only through
// window.warden (contextBridge). State arrives as snapshots pushed from main.
const $ = (id) => document.getElementById(id);

let lastSnap = null;
let viewFrozen = false;
let frozenEvents = [];
const seenRows = new Set();

function fmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts).slice(0, 19);
  return d.toLocaleTimeString([], { hour12: false });
}

function fmtCountdown(nextRun) {
  if (!nextRun) return '—';
  const ms = nextRun - Date.now();
  if (ms <= 0) return 'due';
  const m = Math.floor(ms / 60000);
  const s = Math.floor((ms % 60000) / 1000);
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}

function esc(s) {
  const div = document.createElement('div');
  div.textContent = String(s == null ? '' : s);
  return div.innerHTML;
}

function renderBaseline(snap) {
  // don't clobber the trust-input while the user is typing in it
  const peerInput = $('peer-ip');
  if (peerInput && document.activeElement === peerInput) return;
  const b = snap.baseline || { expectedListeners: [], trustedPeers: [] };
  const inv = snap.inventory || { listeners: [] };
  const exp = new Set((b.expectedListeners || []).map((l) => l.proto + ':' + l.port));
  const lh = [];
  for (const l of inv.listeners || []) {
    const key = l.proto + ':' + l.port;
    const expected = exp.has(key);
    lh.push(`<div>${expected ? '✓' : '·'} ${esc(key)} ${esc(l.bind)} ${esc(l.process || '')}` +
      (expected ? '' : ` <button class="ghost" data-proto="${esc(l.proto)}" data-port="${l.port}" data-proc="${esc(l.process || '')}" data-bind="${esc(l.bind)}" data-act="exp">expect</button>`) +
      `</div>`);
  }
  for (const l of b.expectedListeners || []) {
    if (!inv.listeners || !inv.listeners.some((x) => (x.proto + ':' + x.port) === (l.proto + ':' + l.port))) {
      lh.push(`<div>✓ ${esc(l.proto + ':' + l.port)} <span class="muted">(baseline only)</span> <button class="ghost" data-key="${esc(l.proto + ':' + l.port)}" data-act="unexp">forget</button></div>`);
    }
  }
  $('baseline-listeners').innerHTML = lh.join('') || '<div class="muted">no listeners seen yet.</div>';
  for (const btn of $('baseline-listeners').querySelectorAll('button')) {
    btn.addEventListener('click', () => {
      if (btn.dataset.act === 'exp') {
        window.warden.baselineAdd({ kind: 'listener', data: { proto: btn.dataset.proto, port: parseInt(btn.dataset.port, 10), bind: btn.dataset.bind, process: btn.dataset.proc || null, pid: null } });
      } else {
        window.warden.baselineRemove({ kind: 'listener', key: btn.dataset.key });
      }
    });
  }
  const ph = [];
  for (const p of b.trustedPeers || []) {
    ph.push(`<div>trusted ${esc(p.ip)}${p.local ? ' · local' : ' · external'} <button class="ghost" data-ip="${esc(p.ip)}" data-act="untrust">remove</button></div>`);
  }
  $('baseline-peers').innerHTML = (ph.join('') || '<div class="muted">no trusted peers.</div>') +
    `<div style="margin-top:6px"><input id="peer-ip" placeholder="trust an external address (explicit only)" style="background:var(--bg);border:1px solid var(--hairline);color:var(--text);padding:2px 6px;width:70%" />
     <button class="ghost" id="peer-add">trust</button></div>`;
  $('peer-add').addEventListener('click', () => {
    const v = $('peer-ip').value.trim();
    if (!v) return;
    window.warden.baselineAdd({ kind: 'peer', data: { ip: v, local: false, manual: true } });
    $('peer-ip').value = '';
  });
  for (const btn of $('baseline-peers').querySelectorAll('button[data-act=untrust]')) {
    btn.addEventListener('click', () => window.warden.baselineRemove({ kind: 'peer', key: btn.dataset.ip }));
  }
}

function render(snap) {
  lastSnap = snap;
  renderPosture(snap);
  renderWire(snap);
  renderFindings(snap);
  renderIntel(snap);
  renderAlerts(snap);
  renderBaseline(snap);
}

function renderPosture(snap) {
  const chip = $('armed-state');
  chip.textContent = snap.paused ? 'PAUSED' : 'ARMED';
  chip.className = 'chip' + (snap.paused ? ' paused' : ' armed');
  $('fidelity').textContent = snap.fidelity || '';
  $('clock-intel').innerHTML = 'intel ' + fmtCountdown(snap.jobs && snap.jobs['intel.pull'] && snap.jobs['intel.pull'].nextRun) +
    ` <span class="over">${snap.jobs && snap.jobs['intel.pull'] && snap.jobs['intel.pull'].lastSuccess ? 'ok ' + fmtTime(snap.jobs['intel.pull'].lastSuccess) : 'no pull yet'}</span>`;
  $('clock-inventory').innerHTML = 'inventory ' + fmtCountdown(snap.jobs && snap.jobs['host.inventory'] && snap.jobs['host.inventory'].nextRun) +
    ` <span class="over">${snap.inventory ? fmtTime(snap.inventory.collectedAt) : 'none'}</span>`;
  $('clock-x').innerHTML = 'x posts ' + (snap.settings && snap.settings.xPostsEnabled ? fmtCountdown(snap.jobs && snap.jobs['x.posts'] && snap.jobs['x.posts'].nextRun) : 'off');
  $('clock-headlines').innerHTML = 'headlines ' + (snap.settings && snap.settings.headlinesEnabled ? fmtCountdown(snap.jobs && snap.jobs['headlines'] && snap.jobs['headlines'].nextRun) : 'off');
  $('clock-storage').innerHTML = 'storage ' + esc(snap.storageMode || '?') + (snap.lastWriteError ? ' ⚠' : '');
  $('clock-alerts').textContent = 'alerts ' + (snap.openAlerts || 0);
  const errs = Object.entries(snap.jobs || {})
    .filter(([, j]) => j.lastError)
    .map(([n, j]) => n + ': ' + j.lastError);
  const invNotes = snap.inventory && snap.inventory.notes && snap.inventory.notes.length ? snap.inventory.notes : [];
  $('last-error').textContent = [...errs, ...invNotes].join('\n');
  $('btn-pause').textContent = snap.paused ? 'resume' : 'pause';
}

function renderWire(snap) {
  const tbody = $('wire-body');
  const fExt = $('f-external').checked;
  const fDen = $('f-denied').checked;
  const fSen = $('f-sensitive').checked;
  const SENSITIVE = new Set([22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017, 9200]);
  let events = snap.wireEvents || [];
  if (viewFrozen) events = frozenEvents;
  let rows = events.slice().reverse();
  if (fExt) rows = rows.filter((e) => e.locality === 'external');
  if (fDen) rows = rows.filter((e) => e.state === 'denied');
  if (fSen) rows = rows.filter((e) => SENSITIVE.has(e.dstPort));
  rows = rows.slice(0, 200);
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">no events match.</td></tr>';
    return;
  }
  const frag = document.createDocumentFragment();
  for (const e of rows) {
    const tr = document.createElement('tr');
    const isNew = !seenRows.has(e.id) && !viewFrozen;
    if (isNew) { tr.className = 'flash'; seenRows.add(e.id); if (seenRows.size > 4000) seenRows.clear(); }
    tr.innerHTML =
      `<td>${esc(fmtTime(e.ts))}</td>` +
      `<td class="${e.locality === 'external' ? 'ext' : 'loc'}">${esc(e.srcIp)}:${e.srcPort}</td>` +
      `<td>${esc(e.dstIp)}:${e.dstPort}</td>` +
      `<td class="${e.state}">${esc(e.state)}</td>` +
      `<td>${esc(e.process || '')}</td>` +
      `<td class="loc">${esc(e.source || '')}</td>`;
    frag.appendChild(tr);
  }
  tbody.innerHTML = '';
  tbody.appendChild(frag);
}

const DISPOSITION_LABEL = {
  'present-exposed': 'present · exposed',
  'version-unknown': 'version unknown',
  'present-quiet': 'present · quiet',
  'not-present': 'not present',
};
const CLASS_MAP = {
  'present-exposed': 'f-exposed', 'version-unknown': 'f-unknown',
  'present-quiet': 'f-quiet', 'not-present': 'f-quiet',
};

function renderFindings(snap) {
  const list = $('findings-list');
  const findings = snap.findings || [];
  if (!findings.length) { list.innerHTML = '<p class="muted">no findings yet.</p>'; return; }
  const items = snap.intelItems || [];
  const byId = new Map(items.map((i) => [i.id, i]));
  const counts = { 'not-present': 0 };
  const visible = [];
  for (const f of findings) {
    if (f.disposition === 'not-present') counts['not-present'] += 1;
    else visible.push(f);
  }
  let html = `<div class="count-line">${counts['not-present']} product(s) not on this host — hidden by default.</div>`;
  for (const f of visible.slice(0, 60)) {
    const item = byId.get(f.intelId) || { title: f.intelId };
    html += `<div class="finding ${CLASS_MAP[f.disposition]}">` +
      `<div class="finding-meta">${esc(DISPOSITION_LABEL[f.disposition] || f.disposition)} · confidence ${f.confidence} · ${esc(item.kind || '')}</div>` +
      `<div class="title">${esc(item.title || f.intelId)}</div>` +
      `<div class="why">${esc(f.why)}</div>` +
      `<div class="next">→ ${esc(f.nextStep)}</div>` +
      (item.sourceUrl ? `<a href="#" data-url="${esc(item.sourceUrl)}" data-intel="${esc(f.intelId)}" class="extlink">open advisory ↗</a>` : '') +
      '</div>';
  }
  list.innerHTML = html;
  for (const a of list.querySelectorAll('a.extlink')) {
    a.addEventListener('click', (e) => {
      e.preventDefault();
      window.warden.openLink(a.dataset.url, a.dataset.intel);
    });
  }
}

function renderIntel(snap) {
  const list = $('intel-list');
  const items = (snap.intelItems || []).slice().sort((a, b) => (a.id < b.id ? 1 : -1));
  const findingIds = new Set((snap.findings || []).filter((f) => f.disposition !== 'not-present').map((f) => f.intelId));
  if (!items.length) { list.innerHTML = '<p class="muted">waiting for first pull…</p>'; return; }
  const groups = { kev: [], nvd: [], 'x-post': [], headline: [] };
  for (const it of items) (groups[it.kind] = groups[it.kind] || []).push(it);
  let html = '';
  const order = ['kev', 'nvd', 'x-post', 'headline'];
  const titles = { kev: 'CISA KEV', nvd: 'NVD recent', 'x-post': 'X posts (Grok x_search)', headline: 'Headlines' };
  for (const kind of order) {
    const rows = groups[kind] || [];
    if (!rows.length) continue;
    html += `<h2 style="margin-top:8px">${titles[kind]} <span class="hint">${rows.length}</span></h2>`;
    for (const it of rows.slice(0, kind === 'kev' ? 40 : 12)) {
      const hit = findingIds.has(it.id);
      html += `<div class="intel-row"><span class="dot ${hit ? 'hit' : esc(it.kind)}" title="${hit ? 'finding on this host' : 'no host match'}"></span>` +
        `<span class="intel-title" data-url="${esc(it.sourceUrl)}" data-intel="${esc(it.id)}">${esc(it.title)}</span>` +
        `<div class="intel-meta">${esc(it.vendor)} ${esc(it.product)} ${it.published ? '· ' + esc(it.published.slice(0, 10)) : ''}${it.degraded ? ' · unverified (no citations)' : ''}${it.ransomwareKnown ? ' · ransomware-known' : ''}</div></div>`;
    }
    if (rows.length > (kind === 'kev' ? 40 : 12)) html += `<div class="intel-meta">… ${rows.length - (kind === 'kev' ? 40 : 12)} more</div>`;
  }
  list.innerHTML = html;
  for (const el of list.querySelectorAll('.intel-title')) {
    el.addEventListener('click', () => {
      window.warden.openLink(el.dataset.url, el.dataset.intel);
    });
  }
}

function renderAlerts(snap) {
  const list = $('alerts-list');
  const alerts = snap.alerts || [];
  if (!alerts.length) { list.innerHTML = '<p class="muted">no alerts.</p>'; return; }
  let html = '';
  for (const a of alerts.slice(0, 30)) {
    html += `<div class="alert-item a-${esc(a.severity)}">` +
      `<div class="alert-meta">${esc(fmtTime(a.ts))} · ${esc(a.severity)}${a.count > 1 ? ` · <span class="count">×${a.count}</span>` : ''}</div>` +
      `<div class="title">${esc(a.title)}</div><div class="why muted">${esc(a.detail)}</div></div>`;
  }
  list.innerHTML = html;
}

async function refresh() {
  const snap = await window.warden.getSnapshot();
  render(snap);
}

function bindControls() {
  $('f-external').addEventListener('change', () => lastSnap && render(lastSnap));
  $('f-denied').addEventListener('change', () => lastSnap && render(lastSnap));
  $('f-sensitive').addEventListener('change', () => lastSnap && render(lastSnap));
  $('pause-view').addEventListener('click', () => {
    viewFrozen = !viewFrozen;
    frozenEvents = viewFrozen && lastSnap ? lastSnap.wireEvents.slice() : [];
    $('pause-view').textContent = viewFrozen ? 'frozen (click to live)' : 'freeze view';
  });
  $('alerts-seen').addEventListener('click', () => window.warden.alertsSeen());
  $('btn-intel-now').addEventListener('click', () => window.warden.runNow('intel.pull'));
  $('btn-inv-now').addEventListener('click', () => window.warden.runNow('host.inventory'));
  $('btn-x-now').addEventListener('click', () => window.warden.runNow('x.posts'));
  $('btn-pause').addEventListener('click', () => {
    if (!lastSnap) return;
    window.warden.saveSettings({ paused: !lastSnap.paused });
  });
  $('btn-replay-sweep').addEventListener('click', async () => {
    // Synthetic sweep: one external documentation IP, 8 distinct ports, 10s window.
    const events = [];
    for (let i = 0; i < 8; i++) {
      events.push({
        id: 'replay:' + Date.now() + ':' + i,
        ts: new Date().toISOString(),
        proto: 'tcp',
        srcIp: '203.0.113.77',
        srcPort: 40000 + i,
        dstIp: (lastSnap && lastSnap.inventory && lastSnap.inventory.listeners.length) ? '192.168.1.200' : '127.0.0.1',
        dstPort: 9000 + i,
        state: 'attempt',
        process: null,
        direction: 'inbound',
        locality: 'external',
        source: 'conntrack',
      });
    }
    const r = await window.warden.replayFixture({ events });
    $('schedule-errors').textContent = r.ok
      ? 'Replay fed: 1 sweep alert expected (203.0.113.77, 8 ports).'
      : ('replay rejected: ' + r.error);
  });

  const save = () => {
    window.warden.saveSettings({
      intelIntervalMin: parseInt($('set-intel').value, 10) || undefined,
      inventoryIntervalMin: parseInt($('set-inv').value, 10) || undefined,
      xPostsEnabled: $('set-xposts').checked,
      headlinesEnabled: $('set-headlines').checked,
      notifyOnWatch: $('set-notify-watch').checked,
      redactHostname: $('set-redact').checked,
    });
  };
  for (const id of ['set-xposts', 'set-headlines', 'set-notify-watch', 'set-redact']) {
    $(id).addEventListener('change', save);
  }
  for (const id of ['set-intel', 'set-inv']) {
    $(id).addEventListener('change', save);
  }
  $('set-xaikey').addEventListener('change', async () => {
    const v = $('set-xaikey').value.trim();
    if (!v) return;
    const r = await window.warden.saveXaiKey(v);
    $('set-xaikey').value = '';
    $('schedule-errors').textContent = r.ok ? 'xAI key stored.' : ('key rejected: ' + r.error);
  });

  // region keys 1-6, slash focuses wire filter
  document.addEventListener('keydown', (e) => {
    if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;
    const map = { '1': 'posture', '2': 'wire', '3': 'findings', '4': 'intel', '5': 'alerts', '6': 'schedule' };
    if (map[e.key]) { const el = $(map[e.key]); if (el) el.focus(); }
    else if (e.key === '/') { e.preventDefault(); $('f-external').focus(); }
  });

  // seed settings fields on first snapshot
  let seeded = false;
  window.warden.onSnapshot((snap) => {
    render(snap);
    if (!seeded && snap.settings) {
      seeded = true;
      $('set-intel').value = snap.settings.intelIntervalMin;
      $('set-inv').value = snap.settings.inventoryIntervalMin;
      $('set-xposts').checked = !!snap.settings.xPostsEnabled;
      $('set-headlines').checked = !!snap.settings.headlinesEnabled;
      $('set-notify-watch').checked = !!snap.settings.notifyOnWatch;
      $('set-redact').checked = !!snap.settings.redactHostname;
    }
  });
  setInterval(refresh, 5000); // clock countdowns tick even without pushes
}

document.addEventListener('DOMContentLoaded', bindControls);
