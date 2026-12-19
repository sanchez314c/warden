'use strict';
// Wire + inventory detectors. Pure state machine: time is injected, notifications
// are injected callbacks. Copy rule: "pattern consistent with a probe", "unexpected".
// Forbidden claims: infiltration, hacked, compromised, attacker-in. Never said.
const { isSensitivePort } = require('./sensitive');

const SUPPRESS_MS = 15 * 60 * 1000;
const SWEEP_PORTS = 8;
const SWEEP_WINDOW_MS = 10 * 1000;
const BURST_COUNT = 20;
const BURST_WINDOW_MS = 30 * 1000;

function defaultId() {
  return 'al_' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
}

class WireDetectors {
  constructor({
    now = () => Date.now(),
    idGen = defaultId,
    sensitivePorts = null,
    onNewAlert = () => {},
    onIncrement = () => {},
  } = {}) {
    this.now = now;
    this.idGen = idGen;
    this.sensitivePorts = sensitivePorts || new Set([22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017, 9200]);
    this.onNewAlert = onNewAlert;
    this.onIncrement = onIncrement;
    this.sweepBuckets = new Map();   // ip -> {ports:Set, start}
    this.burstBuckets = new Map();   // ip -> {count, start}
    this.suppressed = new Map();     // signature -> until
    this.alerts = new Map();         // signature -> alert (live)
    this.alertedListeners = new Set();
    this.trustedPeers = new Set();
    this.listeners = [];
    this.baselineExists = false;
    this.expectedListenerKeys = new Set();
  }

  setTrustedPeers(peers) {
    this.trustedPeers = new Set(peers);
  }

  setListeners(listeners, baseline) {
    this.listeners = listeners || [];
    this.baselineExists = !!(baseline && baseline.createdAt);
    this.expectedListenerKeys = new Set((baseline && baseline.expectedListeners || []).map((l) => l.proto + ':' + l.port));
    if (!this.baselineExists) return;
    const seen = new Set();
    for (const l of this.listeners) {
      const key = l.proto + ':' + l.port;
      seen.add(key);
      if (this.expectedListenerKeys.has(key)) continue;
      if (this.alertedListeners.has(key)) continue;
      this.alertedListeners.add(key);
      this.raise('watch', `Unexpected listener: ${l.proto}/${l.port}${l.process ? ' (' + l.process + ')' : ''}`,
        `A listener not in your baseline is now open (${l.bind}). Unexpected, not necessarily hostile.`,
        'listener:' + key);
    }
    for (const key of this.alertedListeners) {
      if (!seen.has(key)) this.alertedListeners.delete(key); // gone -> can alert again if it returns
    }
  }

  _suppressed(signature) {
    const until = this.suppressed.get(signature);
    return !!until && until > this.now();
  }

  raise(severity, title, detail, signature) {
    if (this._suppressed(signature)) {
      const existing = this.alerts.get(signature);
      if (existing) {
        existing.count += 1;
        existing.ts = new Date(this.now()).toISOString();
        this.onIncrement(signature, existing.count, existing.ts);
      }
      return;
    }
    const alert = {
      id: this.idGen(),
      ts: new Date(this.now()).toISOString(),
      severity, title, detail, signature, count: 1, seen: false,
    };
    this.alerts.set(signature, alert);
    this.suppressed.set(signature, this.now() + SUPPRESS_MS);
    this.onNewAlert(alert);
  }

  feed(event) {
    if (!event || event.direction !== 'inbound') return;
    const t = this.now();
    const ip = event.srcIp;
    const external = event.locality === 'external';

    if (external) {
      // 1. Sweep: >=8 distinct dstPorts within 10s.
      if (event.state === 'attempt' || event.state === 'denied') {
        let b = this.sweepBuckets.get(ip);
        if (!b || t - b.start > SWEEP_WINDOW_MS) {
          b = { ports: new Set(), start: t };
          this.sweepBuckets.set(ip, b);
        }
        b.ports.add(event.dstPort);
        if (b.ports.size >= SWEEP_PORTS) {
          this.sweepBuckets.delete(ip);
          this.raise('alert', 'Port sweep detected',
            `Pattern consistent with a probe: ${ip} touched ${b.ports.size} distinct ports within ${Math.round((t - b.start) / 1000)}s.`,
            'sweep:' + ip);
        }
      }

      // 2. New external peer on a sensitive listener.
      if (isSensitivePort(event.dstPort) && !this.trustedPeers.has(ip) &&
          (event.state === 'attempt' || event.state === 'established')) {
        const listening = this.listeners.some((l) => l.port === event.dstPort && l.proto === event.proto);
        if (listening) {
          this.raise('alert', `New external peer on sensitive port ${event.dstPort}/${event.proto}`,
            `Unexpected external peer ${ip}:${event.srcPort} reached a sensitive listener. Unexpected, not necessarily hostile.`,
            'sensitive:' + ip + ':' + event.dstPort);
        }
      }

      // 3. Burst: >=20 inbound events in 30s, unless sweep already fired for this src.
      if (!this._suppressed('sweep:' + ip)) {
        let b = this.burstBuckets.get(ip);
        if (!b || t - b.start > BURST_WINDOW_MS) {
          b = { count: 0, start: t };
          this.burstBuckets.set(ip, b);
        }
        b.count += 1;
        if (b.count >= BURST_COUNT) {
          this.burstBuckets.delete(ip);
          this.raise('watch', 'Inbound burst',
            `Pattern consistent with a probe: ${ip} sent ${b.count} inbound events within ${Math.round((t - b.start) / 1000)}s.`,
            'burst:' + ip);
        }
      }
    }
  }

  getAlerts() {
    return [...this.alerts.values()].sort((a, b) => (a.ts < b.ts ? 1 : -1));
  }
}

module.exports = { WireDetectors, SUPPRESS_MS, SWEEP_PORTS, SWEEP_WINDOW_MS, BURST_COUNT, BURST_WINDOW_MS };
