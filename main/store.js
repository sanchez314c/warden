'use strict';
// Append-only JSONL storage + in-memory index. Deliberate spec-sanctioned
// fallback (better-sqlite3 native ABI vs Electron trap); the posture line says so.
const fs = require('fs');
const path = require('path');

const TABLE_LIMITS = {
  wire_events: 200_000,
  inventory_runs: 30,
  alerts: Infinity,
  intel_items: Infinity,
  findings: Infinity,
};

class Store {
  constructor(dir) {
    this.dir = dir;
    this.mem = {
      intel_items: new Map(),   // id -> item
      findings: new Map(),      // intelId -> finding
      wire_events: [],          // ring buffer of recent events
      alerts: [],               // newest first
      inventory: null,          // latest inventory snapshot
      kevRaw: null,             // last good KEV document
      baseline: { createdAt: null, expectedListeners: [], trustedPeers: [] },
      jobState: {},             // name -> {lastSuccess,lastError,nextRun,etag}
      settings: null,
    };
    this.files = {};
    for (const t of Object.keys(TABLE_LIMITS)) {
      this.files[t] = path.join(dir, t + '.jsonl');
    }
    fs.mkdirSync(dir, { recursive: true });
    this.storageMode = 'jsonl';
    this._load();
  }

  _append(table, obj) {
    try {
      fs.appendFileSync(this.files[table], JSON.stringify(obj) + '\n');
    } catch (e) {
      this.lastWriteError = String(e && e.message || e);
    }
  }

  _load() {
    // baseline + settings + job state live as single-line files
    try {
      const b = fs.readFileSync(path.join(this.dir, 'baseline.json'), 'utf8');
      this.mem.baseline = { ...this.mem.baseline, ...JSON.parse(b) };
    } catch (_e) { /* first run */ }
    try {
      const s = fs.readFileSync(path.join(this.dir, 'settings.json'), 'utf8');
      this.mem.settings = JSON.parse(s);
    } catch (_e) { /* defaults apply */ }
    try {
      const j = fs.readFileSync(path.join(this.dir, 'job_state.json'), 'utf8');
      this.mem.jobState = JSON.parse(j);
    } catch (_e) { /* fresh */ }
    // replay recent wire events (last 2000 lines) so restart keeps context
    try {
      const lines = fs.readFileSync(this.files.wire_events, 'utf8').trim().split('\n').filter(Boolean);
      for (const line of lines.slice(-2000)) {
        try { this.mem.wire_events.push(JSON.parse(line)); } catch (_e) { /* skip bad line */ }
      }
    } catch (_e) { /* no file yet */ }
    // last inventory
    try {
      const lines = fs.readFileSync(this.files.inventory_runs, 'utf8').trim().split('\n').filter(Boolean);
      if (lines.length) this.mem.inventory = JSON.parse(lines[lines.length - 1]);
    } catch (_e) { /* none yet */ }
  }

  saveBaseline(baseline) {
    this.mem.baseline = baseline;
    fs.writeFileSync(path.join(this.dir, 'baseline.json'), JSON.stringify(baseline));
  }

  saveSettings(settings) {
    this.mem.settings = settings;
    fs.writeFileSync(path.join(this.dir, 'settings.json'), JSON.stringify(settings));
  }

  saveJobState(state) {
    this.mem.jobState = state;
    fs.writeFileSync(path.join(this.dir, 'job_state.json'), JSON.stringify(state));
  }

  putIntelItems(items) {
    for (const it of items) this.mem.intel_items.set(it.id, it);
    // rewrite snapshot (bounded by feed sizes) instead of unbounded appends
    try {
      const tmp = this.files.intel_items + '.tmp';
      fs.writeFileSync(tmp, [...this.mem.intel_items.values()].map((i) => JSON.stringify(i)).join('\n') + '\n');
      fs.renameSync(tmp, this.files.intel_items);
    } catch (e) { this.lastWriteError = String(e && e.message || e); }
  }

  putFindings(findings) {
    this.mem.findings = new Map(findings.map((f) => [f.intelId, f]));
    try {
      const tmp = this.files.findings + '.tmp';
      fs.writeFileSync(tmp, findings.map((f) => JSON.stringify(f)).join('\n') + '\n');
      fs.renameSync(tmp, this.files.findings);
    } catch (e) { this.lastWriteError = String(e && e.message || e); }
  }

  putInventory(inv) {
    this.mem.inventory = inv;
    this._append('inventory_runs', inv);
    this._trimTable('inventory_runs');
  }

  putKevRaw(doc) {
    this.mem.kevRaw = doc;
    try { fs.writeFileSync(path.join(this.dir, 'kev-last-good.json'), JSON.stringify(doc)); } catch (_e) { /* best effort */ }
  }

  addWireEvent(event) {
    this.mem.wire_events.push(event);
    if (this.mem.wire_events.length > 4000) this.mem.wire_events.splice(0, this.mem.wire_events.length - 4000);
    this._append('wire_events', event);
    this._maybeTrimWire();
  }

  _maybeTrimWire() {
    // trim file at ~2x cap to bound rewrite cost
    if (this.mem.wire_events.length % 500 !== 0) return;
    try {
      const stat = fs.statSync(this.files.wire_events);
      if (stat.size < 60 * 1024 * 1024) return;
      const keep = this.mem.wire_events.slice(-TABLE_LIMITS.wire_events);
      const tmp = this.files.wire_events + '.tmp';
      fs.writeFileSync(tmp, keep.map((e) => JSON.stringify(e)).join('\n') + '\n');
      fs.renameSync(tmp, this.files.wire_events);
    } catch (_e) { /* next tick */ }
  }

  _trimTable(table) {
    const cap = TABLE_LIMITS[table];
    if (!Number.isFinite(cap)) return;
    try {
      const lines = fs.readFileSync(this.files[table], 'utf8').trim().split('\n').filter(Boolean);
      if (lines.length <= cap) return;
      const keep = lines.slice(-cap);
      const tmp = this.files[table] + '.tmp';
      fs.writeFileSync(tmp, keep.join('\n') + '\n');
      fs.renameSync(tmp, this.files[table]);
    } catch (_e) { /* skip */ }
  }

  addAlert(alert) {
    this.mem.alerts.unshift(alert);
    if (this.mem.alerts.length > 500) this.mem.alerts.length = 500;
    this._append('alerts', alert);
  }

  snapshot() {
    return {
      intelItems: [...this.mem.intel_items.values()],
      findings: [...this.mem.findings.values()],
      wireEvents: this.mem.wire_events,
      alerts: this.mem.alerts,
      inventory: this.mem.inventory,
      baseline: this.mem.baseline,
      jobState: this.mem.jobState,
      settings: this.mem.settings,
      storageMode: this.storageMode,
      lastWriteError: this.lastWriteError || null,
    };
  }
}

module.exports = { Store, TABLE_LIMITS };
