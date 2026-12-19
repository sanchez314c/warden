'use strict';
// The fold: intel x inventory -> findings. Pure, deterministic, conservative.
const { nameMatchesAny } = require('./tokenizer');

const OS_VENDORS = new Set(['microsoft', 'apple', 'linux', 'kernel']);
const OS_PRODUCTS = /(^|\s)(windows)(\s|$)|macos|mac os|ios|ipados|linux kernel/i;

function isOsRow(item) {
  const vendor = (item.vendor || '').toLowerCase();
  const product = (item.product || '').toLowerCase();
  if (!product) return false;
  return OS_PRODUCTS.test(product) &&
    (OS_VENDORS.has(vendor) || product.includes('windows') || product.includes('macos'));
}

const RANK = { 'present-exposed': 0, 'version-unknown': 1, 'present-quiet': 2, 'not-present': 3 };

function finding(item, disposition, confidence, why, nextStep) {
  return { intelId: item.id, disposition, confidence, why, nextStep };
}

// correlate(intelItems, inventory, baseline) -> Finding[]
// baseline is accepted for future version comparison; v1 rules do not read it,
// but the signature stays stable.
function correlate(intelItems, inventory, _baseline) {
  const findings = [];
  const listeners = (inventory && inventory.listeners) || [];
  const packages = (inventory && inventory.packages) || [];
  const modules = new Set((inventory && inventory.modules) || []);

  for (const item of intelItems || []) {
    const tokens = item.productTokens || [];
    if (!tokens.length) continue; // feed-only item (no token -> no finding)

    // ksmbd special case first: a KEV row can name the component (ksmbd) while
    // its product is the kernel as a whole; the component verdict is sharper
    // than the OS-wide version-unknown and must win. A missing module is not
    // proof of kernel config.
    if (tokens.includes('ksmbd')) {
      const moduleLoaded = modules.has('ksmbd');
      const ksmbdListeners = listeners.filter((l) => l.process === 'ksmbd');
      const exposed = ksmbdListeners.some((l) => l.bind !== 'loopback');
      if (!moduleLoaded && ksmbdListeners.length === 0) {
        findings.push(finding(item, 'not-present', 'low',
          'No ksmbd module loaded and no listener named ksmbd. A missing module is not proof of the kernel configuration.',
          item.requiredAction || 'Open the vendor advisory and compare versions.'));
      } else if (exposed) {
        findings.push(finding(item, 'present-exposed', 'low',
          'ksmbd is listening on a non-loopback address. Socket evidence only: this is an exposure hypothesis, not a verdict.',
          item.requiredAction || 'Open the vendor advisory and compare versions.'));
      } else {
        findings.push(finding(item, 'present-quiet', 'low',
          'ksmbd module present or loopback-only listener observed; no LAN-exposed socket.',
          item.requiredAction || 'Open the vendor advisory and compare versions.'));
      }
      continue;
    }

    if (isOsRow(item)) {
      findings.push(finding(
        item, 'version-unknown', 'low',
        `Operating-system advisory (${item.product}). Warden did not compare the installed build against the advisory's fixed build; open the advisory and compare versions.`,
        item.requiredAction || 'Open the vendor advisory and compare versions.'
      ));
      continue;
    }

    const pkgMatches = packages.filter((p) => nameMatchesAny(p.name, tokens));
    const procMatches = listeners.filter((l) => l.process && nameMatchesAny(l.process, tokens));
    const exposed = procMatches.some((l) => l.bind !== 'loopback');

    if (exposed) {
      const l = procMatches.find((x) => x.bind !== 'loopback');
      findings.push(finding(item, 'present-exposed', pkgMatches.length ? 'medium' : 'low',
        `A non-loopback listener (${l.process} on ${l.port}/${l.proto}) maps to this product. This is an exposure hypothesis: Warden saw the socket, not the vulnerable configuration, and saw no intrusion.`,
        item.requiredAction || 'Open the vendor advisory and compare versions.'));
    } else if (pkgMatches.length > 0) {
      findings.push(finding(item, 'present-quiet', procMatches.length ? 'medium' : 'low',
        `Package present (${pkgMatches.slice(0, 4).map((p) => p.name).join(', ')}${pkgMatches.length > 4 ? ', ...' : ''}); no non-loopback listener mapped to this product.`,
        item.requiredAction || 'Open the vendor advisory and compare versions.'));
    } else if (procMatches.length > 0) {
      findings.push(finding(item, 'present-quiet', 'low',
        `Only loopback listener(s) (${procMatches.map((l) => l.process).join(', ')}) map to this product; no LAN-exposed socket observed.`,
        item.requiredAction || 'Open the vendor advisory and compare versions.'));
    } else {
      findings.push(finding(item, 'not-present', 'low',
        'No matching package or listener process found on this host.',
        item.requiredAction || 'Open the vendor advisory and compare versions.'));
    }
  }

  findings.sort((a, b) => RANK[a.disposition] - RANK[b.disposition]);
  return findings;
}

module.exports = { correlate, isOsRow, RANK };
