'use strict';
// Linux host inventory: read-only collectors via fixed argv, shell:false.
// Missing tools become notes, never crashes, never an empty inventory.
const { execFileSync } = require('child_process');
const fs = require('fs');
const { parseSsListenLine, parseDpkgLine, parseLsmodLine } = require('../lib/parse');
const { parseProcListeners, parseProcUdpListeners } = require('../lib/procsock');

function run(cmd, args, timeoutMs = 15000) {
  try {
    return { out: execFileSync(cmd, args, { timeout: timeoutMs, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }), error: null };
  } catch (e) {
    return { out: '', error: String(e && e.message || e) };
  }
}

function readOsRelease() {
  try {
    const txt = fs.readFileSync('/etc/os-release', 'utf8');
    const pretty = (/^PRETTY_NAME=(.*)$/m.exec(txt) || [])[1] || '';
    return pretty.replace(/^"|"$/g, '');
  } catch (_e) { return ''; }
}

function kernelVersion() {
  try { return fs.readFileSync('/proc/sys/kernel/osrelease', 'utf8').trim(); } catch (_e) { return ''; }
}

function hostname() {
  try { return fs.readFileSync('/etc/hostname', 'utf8').trim(); } catch (_e) { return 'unknown'; }
}

function collectLinux({ redactHostname = false } = {}) {
  const notes = [];
  const packages = [];
  let modules = [];
  // listeners: /proc/net/tcp{,6}+udp is privilege-independent (ss -p hides
  // process names for root-owned services). ss adds best-effort process names.
  const listeners = new Map(); // key: proto:port:bind
  const addListener = (l) => {
    if (!l) return;
    const key = l.proto + ':' + l.port + ':' + l.bind;
    const existing = listeners.get(key);
    if (existing && existing.process) return; // keep named entry
    listeners.set(key, { ...l, process: l.process || (existing && existing.process) || null });
  };
  const ss = run('ss', ['-Hlntup'], 20000);
  if (ss.error) {
    notes.push('ss failed: ' + ss.error);
  } else {
    for (const line of ss.out.split('\n')) {
      const netid = line.startsWith('udp') ? 'udp' : 'tcp';
      addListener(parseSsListenLine(netid, line));
    }
  }
  for (const file of ['/proc/net/tcp', '/proc/net/tcp6']) {
    try {
      for (const l of parseProcListeners(fs.readFileSync(file, 'utf8'), file.endsWith('6') ? 6 : 4)) addListener(l);
    } catch (e) { notes.push('read ' + file + ' failed: ' + e.message); }
  }
  try {
    for (const l of parseProcUdpListeners(fs.readFileSync('/proc/net/udp', 'utf8'))) addListener(l);
  } catch (e) { notes.push('read /proc/net/udp failed: ' + e.message); }
  const listenerList = [...listeners.values()].map(({ src, ...rest }) => { void src; return rest; });

  // packages: dpkg preferred, rpm fallback
  const dpkg = run('dpkg-query', ['-W', "-f=${Package}\t${Version}\n"], 30000);
  if (dpkg.error) {
    notes.push('dpkg-query failed: ' + dpkg.error);
    const rpm = run('rpm', ['-qa', '--qf', '%{NAME}\t%{VERSION}\n'], 30000);
    if (rpm.error) notes.push('rpm -qa failed: ' + rpm.error);
    else for (const line of rpm.out.split('\n')) { const p = parseDpkgLine(line); if (p) packages.push({ ...p, source: 'rpm' }); }
  } else {
    for (const line of dpkg.out.split('\n')) { const p = parseDpkgLine(line); if (p) packages.push(p); }
  }

  // kernel modules
  const lsmod = run('lsmod', [], 10000);
  if (lsmod.error) notes.push('lsmod failed: ' + lsmod.error);
  else modules = lsmod.out.split('\n').map(parseLsmodLine).filter(Boolean);

  const hn = hostname();
  return {
    collectedAt: new Date().toISOString(),
    platform: 'linux',
    hostname: redactHostname ? (hn.split('.')[0] || hn) : hn,
    osName: readOsRelease() || 'Linux',
    osVersion: kernelVersion(),
    elevated: typeof process !== 'undefined' && typeof process.getuid === 'function' ? process.getuid() === 0 : false,
    listeners: listenerList,
    packages,
    modules,
    notes,
  };
}

// Windows/macOS stubs behind the same interface (spec: implement host OS for
// real; others exist so tests can feed fixtures).
function collectUnsupported() {
  return {
    collectedAt: new Date().toISOString(), platform: process.platform, hostname: 'unsupported',
    osName: process.platform, osVersion: '', elevated: false,
    listeners: [], packages: [], modules: [],
    notes: ['No collector implemented for this platform yet.'],
  };
}

function collect(opts) {
  switch (process.platform) {
    case 'linux': return collectLinux(opts);
    case 'win32':
    case 'darwin':
    default: return collectUnsupported();
  }
}

module.exports = { collect, collectLinux, readOsRelease, kernelVersion };
