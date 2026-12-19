'use strict';
// Conservative product-token matching. Pure, testable.
// Rules: reject generic tokens outright; a package segment matches a token when
// equal, or when it starts with the token followed by a digit ("php" -> php8.3).
// "phpstorm" does not match "php". "openssh-client" matches "openssh".

const GENERIC_TOKENS = new Set([
  'server', 'online', 'agent', 'gateway', 'client', 'service', 'app', 'tool',
  'manager', 'software', 'system', 'suite', 'platform', 'library', 'framework',
  'runtime', 'package', 'core', 'engine', 'component', 'module', 'kit', 'cloud',
  'free', 'pro', 'version', 'update', 'security', 'edition', 'standard',
  'enterprise', 'advanced', 'express', 'basic', 'web', 'http', 'data', 'api',
]);

const MIN_TOKEN_LEN = 3;

function tokenize(text) {
  if (!text) return [];
  const raw = String(text).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const out = new Set();
  for (const t of raw) {
    if (t.length < MIN_TOKEN_LEN) continue;
    if (/^[0-9]+$/.test(t)) continue;
    if (GENERIC_TOKENS.has(t)) continue;
    out.add(t);
  }
  return [...out];
}

// Does a single package/process name match a single token?
function nameMatchesToken(name, token) {
  if (!name || !token) return false;
  const n = String(name).toLowerCase();
  const t = String(token).toLowerCase();
  if (n === t) return true;
  const segs = n.split(/[-_.+]/).filter(Boolean);
  for (const seg of segs) {
    if (seg === t) return true;
    if (seg.startsWith(t) && /^[0-9]/.test(seg.slice(t.length))) return true;
  }
  return false;
}

// Does a package/process name match ANY token from a list?
function nameMatchesAny(name, tokens) {
  return (tokens || []).some((t) => nameMatchesToken(name, t));
}

// Collect non-generic tokens from product+vendor strings.
function productTokens(...fields) {
  const s = new Set();
  for (const f of fields) for (const t of tokenize(f)) s.add(t);
  return [...s];
}

module.exports = { tokenize, nameMatchesToken, nameMatchesAny, productTokens, GENERIC_TOKENS };
