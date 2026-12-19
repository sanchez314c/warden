'use strict';
// Warden main process: scheduler, feeds, inventory, correlation, capture,
// storage, notifications. Node lives here only; the renderer is sandboxed DOM.
const { app, BrowserWindow, Tray, Menu, ipcMain, Notification, shell, nativeImage } = require('electron');
const path = require('path');
const fs = require('fs');
const { execFile } = require('child_process');

const { Store } = require('./store');
const { collect } = require('./inventory');
const { FeedManager } = require('./feeds');
const { WireCapture } = require('./wire');
const { WireDetectors } = require('../lib/detectors');
const { correlate } = require('../lib/correlate');
const { SettingsSchema } = require('../lib/schemas');
const {
  SaveSettingsSchema, RunNowSchema, OpenLinkSchema,
  BaselineAddSchema, BaselineRemoveSchema, MarkRecentNormalSchema, ReplayFixtureSchema,
} = require('../lib/ipc-schemas');

// No GPU on the target box; avoid GPU init stalls.
app.disableHardwareAcceleration();

const OPENABLE_HOSTS = new Set([
  'www.cisa.gov', 'cisa.gov', 'nvd.nist.gov', 'nvd.nist.gov.',
  'x.com', 'www.x.com', 'twitter.com', 'www.twitter.com', 't.co',
  'www.bleepingcomputer.com', 'bleepingcomputer.com',
  'thehackernews.com', 'www.thehackernews.com',
]);

const DEFAULT_SETTINGS = {
  intelIntervalMin: 30,
  inventoryIntervalMin: 15,
  xPostsEnabled: true,
  headlinesEnabled: false,
  notifyOnWatch: false,
  startAtLogin: false,
  redactHostname: true,
  nvdKeySet: false,
  geoLite2Path: '',
  paused: false,
};

let win = null;
let tray = null;
let store = null;
let feeds = null;
let wire = null;
let detectors = null;
let settings = { ...DEFAULT_SETTINGS };
const jobs = new Map(); // name -> {nextRun, inFlight, timer}
let paused = false;
let pushThrottle = null;
let lastPush = 0;
let openAlertCount = 0;

function dataDir() {
  if (process.env.WARDEN_DATA_DIR) return process.env.WARDEN_DATA_DIR;
  return app.getPath('userData');
}

function log(...args) {
  const line = new Date().toISOString() + ' ' + args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
  try { fs.appendFileSync(path.join(dataDir(), 'warden.log'), line + '\n'); } catch (_e) { /* best effort */ }
  console.log(line);
}

function xaiKeyPath() {
  return path.join(dataDir(), 'xai-api-key.txt');
}

function saveSettings() {
  store.saveSettings(settings);
}

function loadSettings() {
  const s = store.mem.settings;
  const parsed = SettingsSchema.safeParse(s || {});
  if (parsed.success) settings = { ...DEFAULT_SETTINGS, ...parsed.data };
  else settings = { ...DEFAULT_SETTINGS };
  paused = !!settings.paused;
}

// ---- Notifications ----

function notify(alert) {
  const body = alert.detail.slice(0, 300);
  try {
    if (Notification.isSupported()) {
      const n = new Notification({
        title: 'Warden: ' + alert.title,
        body,
        icon: path.join(__dirname, '..', 'assets', 'tray.png'),
        urgency: alert.severity === 'alert' ? 'critical' : 'normal',
      });
      n.on('click', () => {
        if (win) { win.show(); win.focus(); win.webContents.send('warden:focus-alert', alert.id); }
      });
      n.show();
      return;
    }
  } catch (e) {
    log('electron notification failed, falling back to notify-send:', e.message);
  }
  try {
    const expiry = alert.severity === 'alert' ? 0 : 10000;
    execFile('notify-send', ['-a', 'Warden', '-u', alert.severity === 'alert' ? 'critical' : 'normal',
      '-t', String(expiry), 'Warden: ' + alert.title, body], () => {});
  } catch (_e) { /* no fallback available */ }
}

function severityEnabled(sev) {
  if (sev === 'alert') return true; // always
  return settings.notifyOnWatch;    // watch: default off
}

// ---- Scheduling ----

function jitter(ms) {
  return Math.round(ms * (0.9 + Math.random() * 0.2));
}

function armJob(name, intervalMs) {
  const j = jobs.get(name) || { inFlight: false };
  j.nextRun = Date.now() + jitter(intervalMs);
  j.intervalMs = intervalMs;
  jobs.set(name, j);
  persistJobState();
}

function scheduleNext(name, delayMs) {
  const j = jobs.get(name) || {};
  if (j.timer) clearTimeout(j.timer);
  j.nextRun = Date.now() + delayMs;
  j.timer = setTimeout(async () => {
    if (!paused) await runJob(name);
    const jj = jobs.get(name);
    if (jj && jj.intervalMs) scheduleNext(name, jitter(jj.intervalMs));
  }, delayMs);
  jobs.set(name, j);
}

function stopJobTimers() {
  for (const j of jobs.values()) { if (j.timer) { clearTimeout(j.timer); j.timer = null; } }
}

function persistJobState() {
  const state = {};
  for (const [name, j] of jobs) state[name] = { nextRun: j.nextRun, lastSuccess: j.lastSuccess || null, lastError: j.lastError || null };
  store.saveJobState(state);
}

async function runJob(name) {
  const j = jobs.get(name);
  if (!j || j.inFlight) return;
  j.inFlight = true;
  try {
    if (name === 'intel.pull') await jobIntelPull();
    else if (name === 'host.inventory') await jobInventory();
    else if (name === 'x.posts') await jobXPosts();
    else if (name === 'headlines') await jobHeadlines();
    j.lastSuccess = Date.now();
    j.lastError = null;
  } catch (e) {
    j.lastError = new Date().toISOString() + ' ' + e.message;
    log('job', name, 'failed:', e.message);
  } finally {
    j.inFlight = false;
    armJob(name, j.intervalMs);
  }
}

async function jobIntelPull() {
  const intelItems = [];
  let kevError = null;
  let nvdError = null;
  try {
    const r = await feeds.pullKev();
    if (r.items) intelItems.push(...r.items);
  } catch (e) { kevError = e.message; }
  try {
    const r = await feeds.pullNvd({ apiKey: '', hoursLookback: 11 });
    if (r.items) intelItems.push(...r.items);
  } catch (e) { nvdError = e.message; }
  if (kevError && nvdError) throw new Error('KEV: ' + kevError + '; NVD: ' + nvdError);
  if (intelItems.length) store.putIntelItems(intelItems);
  runCorrelation();
}

async function jobXPosts() {
  if (!settings.xPostsEnabled) return;
  const r = await feeds.pullXPosts({ enabled: true });
  if (r.items.length) store.putIntelItems(r.items);
  runCorrelation();
}

async function jobHeadlines() {
  if (!settings.headlinesEnabled) return;
  const r = await feeds.pullHeadlines({ enabled: true });
  if (r.items.length) store.putIntelItems(r.items);
  runCorrelation();
}

async function jobInventory() {
  const inv = collect({ redactHostname: settings.redactHostname });
  if (!inv.listeners.length && !inv.packages.length && store.mem.inventory) {
    // all collectors failed: keep yesterday's snapshot, record the error
    inv.notes.push('Collectors returned nothing; previous inventory retained.');
    store.mem.inventory.notes = [...(store.mem.inventory.notes || []), 'Last full collection failed; showing earlier snapshot.'];
    return;
  }
  store.putInventory(inv);
  detectors.setListeners(inv.listeners, store.mem.baseline);
  runCorrelation();
}

function runCorrelation() {
  const intel = [...store.mem.intel_items.values()];
  const inv = store.mem.inventory;
  if (!inv) return;
  const findings = correlate(intel, inv, store.mem.baseline);
  store.putFindings(findings);
}

// ---- Wire plumbing ----

function onWireEvent(ev) {
  store.addWireEvent(ev);
  detectors.feed(ev);
  pushThrottled();
}

function onNewAlert(alert) {
  store.addAlert(alert);
  openAlertCount += 1;
  if (severityEnabled(alert.severity)) notify(alert);
  pushThrottled(true);
}

function onIncrement(signature, count, ts) {
  const existing = store.mem.alerts.find((a) => a.signature === signature);
  if (existing) { existing.count = count; existing.ts = ts; }
  pushThrottled(true);
}

function pushThrottled(immediate = false) {
  const now = Date.now();
  if (immediate || now - lastPush >= 250) {
    lastPush = now;
    if (pushThrottle) { clearTimeout(pushThrottle); pushThrottle = null; }
    if (win && !win.isDestroyed()) win.webContents.send('warden:snapshot', snapshot());
    return;
  }
  if (!pushThrottle) {
    pushThrottle = setTimeout(() => { pushThrottle = null; pushThrottled(true); }, 250 - (now - lastPush));
  }
}

function snapshot() {
  const snap = store.snapshot();
  snap.settings = settings;
  snap.paused = paused;
  snap.fidelity = wire ? wire.fidelity : 'capture not started';
  snap.elevated = wire ? wire.elevated : false;
  snap.openAlerts = openAlertCount;
  snap.jobs = Object.fromEntries([...jobs.entries()].map(([n, j]) => [n, {
    nextRun: j.nextRun || null, lastSuccess: j.lastSuccess || null,
    lastError: j.lastError || null, inFlight: j.inFlight,
  }]));
  snap.platform = process.platform;
  return snap;
}

// ---- Baseline ----

function markRecentNormal() {
  const inv = store.mem.inventory || { listeners: [] };
  const tenMinAgo = Date.now() - 10 * 60 * 1000;
  const peers = new Map();
  for (const ev of store.mem.wire_events) {
    const t = Date.parse(ev.ts);
    if (t < tenMinAgo) continue;
    if (ev.locality !== 'local') continue; // external never auto-trusted
    peers.set(ev.srcIp, { ip: ev.srcIp, local: true, manual: false });
  }
  const baseline = {
    createdAt: new Date().toISOString(),
    expectedListeners: inv.listeners.map((l) => ({ proto: l.proto, port: l.port, process: l.process, bind: l.bind })),
    trustedPeers: [...peers.values()],
  };
  store.saveBaseline(baseline);
  detectors.setListeners(inv.listeners, baseline);
  detectors.setTrustedPeers(baseline.trustedPeers.map((p) => p.ip));
  log('baseline marked:', baseline.expectedListeners.length, 'listeners,', baseline.trustedPeers.length, 'local peers');
}

function baselineAddListener(data) {
  const b = store.mem.baseline;
  const key = data.proto + ':' + data.port;
  b.expectedListeners = b.expectedListeners.filter((l) => (l.proto + ':' + l.port) !== key);
  b.expectedListeners.push({ proto: data.proto, port: data.port, process: data.process, bind: data.bind });
  if (!b.createdAt) b.createdAt = new Date().toISOString();
  store.saveBaseline(b);
  const inv = store.mem.inventory || { listeners: [] };
  detectors.setListeners(inv.listeners, b);
}

function baselineAddPeer(data) {
  const b = store.mem.baseline;
  b.trustedPeers = b.trustedPeers.filter((p) => p.ip !== data.ip);
  b.trustedPeers.push(data);
  if (!b.createdAt) b.createdAt = new Date().toISOString();
  store.saveBaseline(b);
  detectors.setTrustedPeers(b.trustedPeers.map((p) => p.ip));
}

// ---- Pause / resume ----

function setPaused(p) {
  paused = p;
  settings.paused = p;
  saveSettings();
  if (p) {
    stopJobTimers();
    if (wire) wire.stop();
    log('paused: timers and capture stopped');
  } else {
    armAllJobs(true);
    if (wire) wire.start();
    log('resumed');
  }
  pushThrottled(true);
}

const BOOT_STAGGER_MS = { 'intel.pull': 3000, 'host.inventory': 1000, 'x.posts': 45_000, 'headlines': 90_000 };

function armAllJobs(resumeWait) {
  const defs = {
    'intel.pull': settings.intelIntervalMin * 60 * 1000,
    'host.inventory': settings.inventoryIntervalMin * 60 * 1000,
    'x.posts': 30 * 60 * 1000,
    'headlines': 60 * 60 * 1000,
  };
  for (const [name, intervalMs] of Object.entries(defs)) {
    const j = jobs.get(name) || { inFlight: false };
    j.intervalMs = intervalMs;
    jobs.set(name, j);
    // resume: a full fresh interval, never an overdue burst
    scheduleNext(name, resumeWait ? jitter(intervalMs) : (BOOT_STAGGER_MS[name] || 10_000));
  }
  persistJobState();
}

// ---- IPC ----

function registerIpc() {
  ipcMain.handle('warden:get-snapshot', () => snapshot());
  ipcMain.handle('warden:run-now', (_e, raw) => {
    const parsed = RunNowSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: 'invalid job name' };
    runJob(parsed.data);
    return { ok: true };
  });
  ipcMain.handle('warden:save-settings', (_e, raw) => {
    const parsed = SaveSettingsSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: 'invalid settings payload' };
    const prev = { ...settings };
    settings = { ...settings, ...parsed.data };
    saveSettings();
    if (settings.intelIntervalMin !== prev.intelIntervalMin) armJob('intel.pull', settings.intelIntervalMin * 60 * 1000);
    if (settings.inventoryIntervalMin !== prev.inventoryIntervalMin) armJob('host.inventory', settings.inventoryIntervalMin * 60 * 1000);
    if (settings.paused !== prev.paused) setPaused(settings.paused);
    pushThrottled(true);
    return { ok: true };
  });
  ipcMain.handle('warden:open-link', async (_e, url, intelId) => {
    const parsed = OpenLinkSchema.safeParse({ url, intelId });
    if (!parsed.success) return { ok: false, error: 'invalid link request' };
    const item = store.mem.intel_items.get(parsed.data.intelId);
    if (!item || item.sourceUrl !== url) return { ok: false, error: 'url does not match the stored intel item' };
    let host = '';
    try { host = new URL(url).hostname.toLowerCase(); } catch (_er) { return { ok: false, error: 'bad url' }; }
    if (!OPENABLE_HOSTS.has(host)) return { ok: false, error: 'host not allowlisted' };
    await shell.openExternal(url);
    return { ok: true };
  });
  ipcMain.handle('warden:baseline-mark-normal', (_e, raw) => {
    if (!MarkRecentNormalSchema.safeParse(raw || {}).success) return { ok: false, error: 'bad payload' };
    markRecentNormal();
    pushThrottled(true);
    return { ok: true };
  });
  ipcMain.handle('warden:baseline-add', (_e, raw) => {
    const parsed = BaselineAddSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: 'bad baseline add' };
    if (parsed.data.kind === 'listener') baselineAddListener(parsed.data.data);
    else baselineAddPeer(parsed.data.data);
    pushThrottled(true);
    return { ok: true };
  });
  ipcMain.handle('warden:baseline-remove', (_e, raw) => {
    const parsed = BaselineRemoveSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: 'bad baseline remove' };
    const b = store.mem.baseline;
    if (parsed.data.kind === 'listener') {
      b.expectedListeners = b.expectedListeners.filter((l) => (l.proto + ':' + l.port) !== parsed.data.key);
    } else {
      b.trustedPeers = b.trustedPeers.filter((p) => p.ip !== parsed.data.key);
    }
    store.saveBaseline(b);
    const inv = store.mem.inventory || { listeners: [] };
    detectors.setListeners(inv.listeners, b);
    detectors.setTrustedPeers(b.trustedPeers.map((p) => p.ip));
    pushThrottled(true);
    return { ok: true };
  });
  ipcMain.handle('warden:alerts-seen', () => {
    openAlertCount = 0;
    for (const a of store.mem.alerts) a.seen = true;
    pushThrottled(true);
    return { ok: true };
  });
  ipcMain.handle('warden:save-xai-key', (_e, raw) => {
    if (typeof raw !== 'string' || raw.length < 20 || raw.length > 200 || !/^sk-[A-Za-z0-9]+$/.test(raw.trim())) {
      return { ok: false, error: 'not an xAI API key shape' };
    }
    try {
      fs.writeFileSync(xaiKeyPath(), raw.trim() + '\n', { mode: 0o600 });
      return { ok: true };
    } catch (e) { return { ok: false, error: e.message }; }
  });
  ipcMain.handle('warden:has-xai-key', () => {
    try { return { ok: true, present: fs.statSync(xaiKeyPath()).size > 0 }; } catch (_e) { return { ok: true, present: false }; }
  });
  ipcMain.handle('warden:replay-fixture', (_e, raw) => {
    const parsed = ReplayFixtureSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: 'bad fixture' };
    for (const ev of parsed.data.events) detectors.feed(ev);
    return { ok: true };
  });
}

// ---- Window & tray ----

function createWindow() {
  win = new BrowserWindow({
    width: 1280, height: 800, minWidth: 960, minHeight: 640,
    title: 'Warden',
    backgroundColor: '#11110f',
    icon: path.join(__dirname, '..', 'assets', 'tray.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
    show: false,
  });
  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  win.once('ready-to-show', () => win.show());
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.on('closed', () => { win = null; });
}

function createTray() {
  try {
    if (tray) { try { tray.destroy(); } catch (_e) { /* already gone */ } tray = null; }
    const img = nativeImage.createFromPath(path.join(__dirname, '..', 'assets', 'tray.png'));
    tray = new Tray(img);
    tray.setToolTip('Warden — local watch');
    tray.setContextMenu(Menu.buildFromTemplate([
      { label: 'Open dashboard', click: () => { if (win) { win.show(); win.focus(); } } },
      { label: paused ? 'Resume' : 'Pause', click: () => { setPaused(!paused); createTray(); } },
      { type: 'separator' },
      { label: 'Quit', click: () => app.quit() },
    ]));
  } catch (e) {
    log('tray unavailable:', e.message);
  }
}

// ---- Boot ----

app.whenReady().then(() => {
  const dir = dataDir();
  fs.mkdirSync(dir, { recursive: true });
  store = new Store(dir);
  loadSettings();

  feeds = new FeedManager({ userDataDir: dir, xaiKeyPath: xaiKeyPath(), log });
  settings.nvdKeySet = false;

  detectors = new WireDetectors({
    onNewAlert, onIncrement,
  });
  const base = store.mem.baseline;
  detectors.setTrustedPeers((base.trustedPeers || []).map((p) => p.ip));

  wire = new WireCapture({ onEvent: onWireEvent, log });

  registerIpc();
  createWindow();
  createTray();

  if (!paused) wire.start();

  // First runs: inventory + KEV immediately (nice first paint, cached after),
  // everything else staggered on its own clock.
  jobs.set('intel.pull', { inFlight: false });
  jobs.set('host.inventory', { inFlight: false });
  jobs.set('x.posts', { inFlight: false });
  jobs.set('headlines', { inFlight: false });
  armAllJobs(false);
  runJob('host.inventory');
  runJob('intel.pull');

  log('warden started; data dir', dir, '; elevated', wire.elevated);
});

app.on('window-all-closed', () => {
  // stay resident in the tray; the watch must not die when the window closes
});

app.on('before-quit', () => {
  if (wire) wire.stop();
  stopJobTimers();
});
