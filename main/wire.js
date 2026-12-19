'use strict';
// Real-time inbound wire capture: composite of the best sources the CURRENT
// privileges allow. conntrack NEW events (root) + ufw.log BLOCK lines (root via
// journalctl/_log) + ss established poll. Read-only: never flushes, replaces, or
// weakens firewall policy; adds NO rules of its own (ufw LOG rules already exist).
const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const { parseConntrackLine, parseUfwLine, parseSsEstablishedLine } = require('../lib/parse');
const { classify, overlayFromInterfaces } = require('../lib/sensitive');

const NETINTERFACES = '/sys/class/net';

function listInterfaces() {
  const out = {};
  let names = [];
  try { names = fs.readdirSync(NETINTERFACES); } catch (_e) { return out; }
  for (const name of names) {
    const addrs = [];
    // best-effort: read IPv4 from /proc/net/fib_trie is heavy; use os.networkInterfaces via lazy import
    try {
      const os = require('os');
      const ni = os.networkInterfaces()[name] || [];
      for (const a of ni) if (a.address) addrs.push(a);
    } catch (_e) { /* skip */ }
    out[name] = addrs;
  }
  return out;
}

class WireCapture {
  constructor({ onEvent, pollIntervalMs = 2000, log = () => {} }) {
    this.onEvent = onEvent;
    this.pollIntervalMs = pollIntervalMs;
    this.log = log;
    this.procs = [];
    this.timers = [];
    this.journalctlProc = null;
    this.localIps = [];
    this.overlayActive = false;
    this.ufwLogCursor = { path: null, inode: null, offset: 0 };
    this.seenConntrackKeys = new Map(); // dedupe key -> ts
    this.dedupeWindowMs = 30_000;
  }

  get elevated() {
    try { return typeof process.getuid === 'function' && process.getuid() === 0; } catch (_e) { return false; }
  }

  // One permanent sentence: exactly what the current capture can and cannot see.
  get fidelity() {
    const parts = [];
    if (this.conntrackActive()) parts.push('conntrack new-flow events');
    else if (this.elevated) parts.push('conntrack unavailable; log + poll only');
    if (this.ufwActive()) parts.push('ufw denied-block log');
    parts.push('2s established-socket poll');
    let sentence = 'Watching inbound at ' + parts.join(' + ') + '.';
    if (!this.conntrackActive()) {
      sentence += ' SYNs the kernel drops before a socket exists appear only if ufw logs them.';
    } else {
      sentence += ' All new inbound flows are visible.';
    }
    return sentence;
  }

  conntrackActive() { return !!this._conntrackProc; }
  ufwActive() { return !!this.journalctlProc; }

  _refreshLocality() {
    const ifaces = listInterfaces();
    this.overlayActive = overlayFromInterfaces(ifaces);
    const ips = [];
    for (const addrs of Object.values(ifaces)) {
      for (const a of addrs) if (a.address && !a.internal) ips.push(a.address);
    }
    this.localIps = ips;
  }

  _classifyAndEmit(raw) {
    // raw: {proto, srcIp, srcPort, dstIp, dstPort, state, process, source, ts}
    this._refreshLocality();
    // Strict inbound rule: destination must be one of OUR addresses and the
    // source must not be. Drops outbound flows (conntrack reports both
    // directions) and our own hairpin traffic.
    const dstOurs = this.localIps.includes(raw.dstIp);
    const srcOurs = this.localIps.includes(raw.srcIp);
    if (!dstOurs || srcOurs) return;
    const ev = {
      id: raw.source + ':' + raw.ts + ':' + raw.srcIp + ':' + raw.srcPort + ':' + raw.dstPort + ':' + raw.state,
      ts: new Date(raw.ts).toISOString(),
      proto: raw.proto,
      srcIp: raw.srcIp,
      srcPort: raw.srcPort,
      dstIp: raw.dstIp,
      dstPort: raw.dstPort,
      state: raw.state,
      process: raw.process || null,
      direction: 'inbound',
      locality: classify(raw.srcIp, { localIps: this.localIps, overlayActive: this.overlayActive }),
      source: raw.source,
    };
    try { this.onEvent(ev); } catch (e) { this.log('onEvent error: ' + e.message); }
  }

  _startConntrack() {
    // setcap cap_net_admin on the binary lets a non-root Warden read events;
    // attempt regardless of uid and let failure show honestly in fidelity.
    try { execFileSync('conntrack', ['--version'], { timeout: 5000 }); } catch (_e) {
      this.log('conntrack binary missing');
      return;
    }
    try {
      // no -p filter: conntrack takes -p once; parse() filters tcp/udp instead
      const p = spawn('conntrack', ['-E', '-e', 'NEW', '-o', 'extended'], { stdio: ['ignore', 'pipe', 'pipe'] });
      this._conntrackProc = p;
      let buf = '';
      p.stdout.on('data', (d) => {
        buf += d.toString();
        const lines = buf.split('\n');
        buf = lines.pop() || '';
        for (const line of lines) {
          const parsed = parseConntrackLine(line);
          if (parsed) this._classifyAndEmit({ ...parsed, ts: Date.now() });
        }
      });
      p.stderr.on('data', (d) => this.log('conntrack stderr: ' + d.toString().trim().slice(0, 200)));
      p.on('exit', (code) => {
        this._conntrackProc = null;
        if (code !== null && !this.stopping) this.log('conntrack exited with code ' + code);
      });
      this.log('conntrack event stream started');
    } catch (e) {
      this.log('conntrack spawn failed: ' + e.message);
    }
  }

  _startUfwLog() {
    // journalctl -kf greps kernel ufw BLOCK lines without touching files directly.
    try {
      execFileSync('journalctl', ['--version'], { timeout: 5000 });
    } catch (_e) { return; }
    try {
      const p = spawn('journalctl', ['-kf', '-n', '0', '-o', 'cat'], { stdio: ['ignore', 'pipe', 'pipe'] });
      this.journalctlProc = p;
      let buf = '';
      p.stdout.on('data', (d) => {
        buf += d.toString();
        const lines = buf.split('\n');
        buf = lines.pop() || '';
        for (const line of lines) {
          if (!line.includes('[UFW BLOCK]')) continue;
          const parsed = parseUfwLine(line);
          if (parsed) this._classifyAndEmit({ ...parsed, ts: Date.now() });
        }
      });
      p.stderr.on('data', () => { /* journalctl warnings */ });
      p.on('exit', (code) => {
        this.journalctlProc = null;
        if (code !== null && !this.stopping) this.log('journalctl exited with code ' + code);
      });
      this.log('ufw journal follow started');
    } catch (e) {
      this.log('journalctl spawn failed: ' + e.message);
    }
  }

  _pollEstablished() {
    try {
      const out = execFileSync('ss', ['-Hntp', 'state', 'established'], { timeout: 8000, encoding: 'utf8' });
      const now = Date.now();
      for (const line of out.split('\n')) {
        const parsed = parseSsEstablishedLine(line);
        if (!parsed) continue;
        // treat the REMOTE side as src; ss prints local first
        this._classifyAndEmit({
          proto: 'tcp',
          srcIp: parsed.srcIp, srcPort: parsed.srcPort,
          dstIp: parsed.dstIp, dstPort: parsed.dstPort,
          state: 'established', process: parsed.process, source: 'poll', ts: now,
        });
      }
    } catch (_e) { /* ss hiccup; next tick */ }
  }

  start() {
    this.stopping = false;
    this._startConntrack();
    this._startUfwLog();
    this._pollEstablished(); // immediate first pass
    const t = setInterval(() => this._pollEstablished(), this.pollIntervalMs);
    this.timers.push(t);
    this.log('wire capture started: ' + this.fidelity);
  }

  stop() {
    this.stopping = true;
    for (const p of [this._conntrackProc, this.journalctlProc]) {
      if (p && p.exitCode === null) { try { p.kill('SIGTERM'); } catch (_e) { /* dying */ } }
    }
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    this._conntrackProc = null;
    this.journalctlProc = null;
  }
}

module.exports = { WireCapture, listInterfaces };
