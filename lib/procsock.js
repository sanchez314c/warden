'use strict';
// /proc/net/tcp{,6} listeners parser: works regardless of viewer privileges
// (ss -p hides process names for processes you don't own, and on this box most
// services run as root). Format: sl local_address rem_address st ...
// local_address = AABBCCDD:port (little-endian hex on v4).
function hexToIp(hex) {
  // 4 hex pairs, reversed byte order (kernel stores 127.0.0.1 as 0100007F)
  const b = [];
  for (let i = 0; i < 8; i += 2) b.push(parseInt(hex.slice(i, i + 2), 16));
  return b.reverse().join('.');
}

function hexToIp6(hex) {
  const bytes = [];
  for (let i = 0; i < 32; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
  // /proc stores big-endian 4x u32 per document; each group of 4 bytes is one hextet-group
  const groups = [];
  for (let i = 0; i < 16; i += 4) {
    // each u32 is little-endian in the kernel's representation; /proc/net/tcp6
    // stores the address as 4 little-endian u32s. Reorder each group.
    const g = bytes.slice(i, i + 4);
    groups.push(g[3].toString(16).padStart(2, '0') + g[2].toString(16).padStart(2, '0') + ':' + g[1].toString(16).padStart(2, '0') + g[0].toString(16).padStart(2, '0'));
  }
  // naive compress
  let s = groups.join(':').toLowerCase();
  return s;
}

function classifyHexBind(addrHex) {
  if (addrHex === '00000000' || /^0+$/.test(addrHex)) return 'any';
  if (addrHex === '0100007F') return 'loopback';
  // v6 loopback stored as 32-hex: ...0001 at the end
  if (addrHex.length === 32 && /^0{31}1$/.test(addrHex)) return 'loopback';
  return 'lan';
}

function parseProcListeners(text, _family) {
  const listeners = [];
  const lines = text.split('\n');
  for (const line of lines.slice(1)) { // skip header
    const cols = line.trim().split(/\s+/);
    if (cols.length < 4) continue;
    const local = cols[1];
    const state = cols[3];
    if (state !== '0A') continue; // TCP_LISTEN
    const ci = local.lastIndexOf(':');
    if (ci < 0) continue;
    const addrHex = local.slice(0, ci);
    const port = parseInt(local.slice(ci + 1), 16);
    listeners.push({ proto: 'tcp', port, bind: classifyHexBind(addrHex), process: null, pid: null, src: 'proc' });
  }
  return listeners;
}

function parseProcUdpListeners(text) {
  const listeners = [];
  for (const line of text.split('\n').slice(1)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 4) continue;
    const local = cols[1];
    const ci = local.lastIndexOf(':');
    if (ci < 0) continue;
    const addrHex = local.slice(0, ci);
    const port = parseInt(local.slice(ci + 1), 16);
    // empty rem_address (00000000:0000) = unconnected listening socket
    listeners.push({ proto: 'udp', port, bind: classifyHexBind(addrHex), process: null, pid: null, src: 'proc' });
  }
  return listeners;
}

module.exports = { hexToIp, hexToIp6, parseProcListeners, parseProcUdpListeners };
