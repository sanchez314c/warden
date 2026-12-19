'use strict';
// Line parsers for wire/inventory sources. Pure functions, no I/O, no electron.
// Each returns null when the line is not a match.

// conntrack -E -o extended -e NEW, LIVE format:
//   [NEW] ipv4     2 udp      17 30 src=203.0.113.7 dst=192.168.1.200 sport=53129 dport=22 [UNREPLIED] ...
//   [NEW] ipv6     2 tcp      6 60 src=... dst=... sport=... dport=...
function parseConntrackLine(line) {
  const m = /^\[NEW\]\s+\S+\s+\d+\s+(tcp|udp)\s+\d+\s+\d+\s+src=([0-9a-fA-F:.]+)\s+dst=([0-9a-fA-F:.]+)\s+sport=(\d+)\s+dport=(\d+)/.exec(line.trim());
  if (!m) return null;
  return {
    proto: m[1] === 'tcp' ? 'tcp' : 'udp',
    srcIp: m[2],
    dstIp: m[3],
    srcPort: parseInt(m[4], 10),
    dstPort: parseInt(m[5], 10),
    state: 'attempt',
    process: null,
    source: 'conntrack',
  };
}

// ufw.log kernel line: parse each key=value field independently (a single lazy
// regex with optional groups under-captures).
function ufwField(line, name) {
  const m = new RegExp('\\b' + name + '=([0-9a-fA-F:.]+)').exec(line);
  return m ? m[1] : null;
}

function parseUfwLine(line) {
  if (!line || !line.includes('[UFW BLOCK]')) return null;
  const srcIp = ufwField(line, 'SRC');
  const dstIp = ufwField(line, 'DST');
  if (!srcIp || !dstIp) return null;
  const protoRaw = (ufwField(line, 'PROTO') || 'tcp').toLowerCase();
  if (protoRaw !== 'tcp' && protoRaw !== 'udp') return null;
  const spt = ufwField(line, 'SPT');
  const dpt = ufwField(line, 'DPT');
  return {
    proto: protoRaw,
    srcIp,
    dstIp,
    srcPort: spt ? parseInt(spt, 10) : 0,
    dstPort: dpt ? parseInt(dpt, 10) : 0,
    state: 'denied',
    process: null,
    source: 'ufwlog',
  };
}

// ss -Hntp state established, e.g.:
//   ESTAB 0 0 192.168.1.200:22 203.0.113.7:53129 users:(("sshd",pid=1234,fd=3))
function parseSsEstablishedLine(line) {
  const m = /^(\S+)\s+\d+\s+\d+\s+(\S+):(\d+|\*)\s+(\S+):(\d+)\s+users:\(\(\"([^\"]+)\"/.exec(line.trim());
  if (!m) return null;
  return {
    proto: 'tcp',
    dstIp: stripAddr(m[2]),
    dstPort: m[3] === '*' ? 0 : parseInt(m[3], 10),
    srcIp: stripAddr(m[4]),
    srcPort: parseInt(m[5], 10),
    state: 'established',
    process: m[6] || null,
    source: 'poll',
  };
}

// ss -lntup rows (netid passed separately), e.g.:
//   LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1234,fd=3))
function parseSsListenLine(netid, line) {
  const m = /^LISTEN\s+\d+\s+\d+\s+(\S+):(\d+)\s+\S+:\*(\s+users:\(\(\"([^\"]+)\",pid=(\d+))?/.exec(line.trim());
  if (!m) return null;
  const proto = netid.startsWith('udp') ? 'udp' : 'tcp';
  return {
    proto,
    port: parseInt(m[2], 10),
    bind: classifyBind(m[1]),
    process: m[4] || null,
    pid: m[5] ? parseInt(m[5], 10) : null,
  };
}

function classifyBind(addr) {
  const a = addr.toLowerCase();
  if (a === '0.0.0.0' || a === '*' || a === '::' || a === '[::]') return 'any';
  if (a === '127.0.0.1' || a === '::1' || a === '[::1]') return 'loopback';
  if (a.startsWith('127.')) return 'loopback';
  return 'lan';
}

function stripAddr(addr) {
  if (addr.startsWith('[') && addr.endsWith(']')) return addr.slice(1, -1);
  return addr;
}

// dpkg-query -W -f='${Package}\t${Version}\n' rows
function parseDpkgLine(line) {
  const idx = line.indexOf('\t');
  if (idx <= 0) return null;
  return { name: line.slice(0, idx).trim(), version: line.slice(idx + 1).trim(), source: 'dpkg' };
}

// lsmod row: "module          163840  2  dep_a,dep_b"
function parseLsmodLine(line) {
  const m = /^(\S+)\s+\d+/.exec(line.trim());
  return m ? m[1] : null;
}

module.exports = {
  parseConntrackLine, parseUfwLine, parseSsEstablishedLine,
  parseSsListenLine, parseDpkgLine, parseLsmodLine, classifyBind, stripAddr,
};
