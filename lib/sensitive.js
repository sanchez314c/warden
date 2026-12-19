'use strict';
// Locality classification + sensitive-port helpers. Pure, testable.
const { SENSITIVE_PORTS } = require('./schemas');

// RFC1918 + loopback + link-local + multicast + CGNAT(only when an overlay iface exists)
function isV4Local(ip, overlayActive) {
  const cleaned = ip.startsWith('::ffff:') ? ip.slice(7) : ip; // v4-mapped v6
  const parts = cleaned.split('.').map((n) => parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true; // malformed -> treat local, never alert
  const [a, b] = parts;
  if (a === 127 || a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true; // link-local
  if (a === 100 && b >= 64 && b <= 127) return overlayActive; // CGNAT: local only when an overlay iface is up
  if (a === 224 || a === 255) return true; // multicast/broadcast
  return false;
}

function isV6Local(ip, overlayActive) {
  if (ip.includes('.')) return isV4Local(ip, overlayActive); // v4-mapped
  const n = ip.toLowerCase();
  if (n === '::1') return true;
  if (n.startsWith('fe80')) return true;
  if (n.startsWith('fc') || n.startsWith('fd')) return true;
  if (n.startsWith('ff')) return true; // multicast
  if (n.startsWith('64:ff9b')) return isV4Local(ip.split('64:ff9b:')[1] || '', overlayActive); // NAT64 embedded v4
  return false;
}

// True when the address is on this machine's own interfaces.
function isSelfIp(ip, localIps) {
  return localIps.some((l) => normalizeIp(l) === normalizeIp(ip));
}

function normalizeIp(ip) {
  if (ip.includes(':')) {
    // crude v6 normalization: lowercase, strip leading zeros per hextet
    return ip.toLowerCase().split(':').map((h) => h.replace(/^0+(?=[0-9a-f])/i, '') || '0').join(':');
  }
  return ip;
}

// Return 'local' | 'external' for an inbound peer address.
function classify(ip, { localIps = [], overlayActive = false } = {}) {
  if (!ip) return 'local';
  if (isSelfIp(ip, localIps)) return 'local';
  if (ip.includes(':')) return isV6Local(ip, overlayActive) ? 'local' : 'external';
  return isV4Local(ip, overlayActive) ? 'local' : 'external';
}

// True when any interface address sits in 100.64/10 (Tailscale-style overlay up).
function overlayFromInterfaces(ifaces) {
  for (const name of Object.keys(ifaces || {})) {
    const addrs = ifaces[name] || [];
    if (/tailscale|zerotier|wg|tun/.test(name.toLowerCase())) {
      for (const a of addrs) if (a.address && isV4Local(a.address, true) && a.address.startsWith('100.')) return true;
      for (const a of addrs) if (a.address && a.address.startsWith('100.')) return true;
    }
  }
  return false;
}

function isSensitivePort(port) {
  return SENSITIVE_PORTS.includes(port);
}

module.exports = { isV4Local, isV6Local, isSelfIp, normalizeIp, classify, overlayFromInterfaces, isSensitivePort };
