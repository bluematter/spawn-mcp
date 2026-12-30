/**
 * Lead-intake guards: strict field validation, SSRF-safe URL checks,
 * and per-IP rate limiting for request_custom_ad_pack.
 */

export const FIELD_LIMITS = {
  website_url: 2048,
  email: 254,
  name: 100,
  notes: 400,
  goal: 64,
  target_customer: 200,
  style: 64,
};

export const LEAD_RATE_LIMIT = 5;
export const LEAD_RATE_WINDOW_SEC = 600;
export const MAX_RESPONSE_BYTES = 400000;

const GOAL_VALUES = new Set([
  'ugc_video_ads',
  'meta_ads_suite',
  'seo_chatgpt_visibility',
  'full_ai_cmo',
]);

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const LOCAL_PART_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/i;
const DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const TLD_RE = /^(?:[a-z]{2,}|xn--[a-z0-9-]{2,})$/i;

const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home', '.corp', '.localdomain'];
const BLOCKED_HOSTS = new Set([
  'localhost',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'kubernetes',
  'kubernetes.default',
  'kubernetes.default.svc',
]);

export function requireString(value, field, { required = false, max, allowEmpty = false, allowNewlines = false } = {}) {
  if (value == null || value === '') {
    if (required) throw new Error(`${field} is required`);
    return '';
  }
  if (typeof value !== 'string') {
    throw new Error(`${field} must be a string`);
  }
  if (!allowEmpty && required && !value.trim()) {
    throw new Error(`${field} is required`);
  }
  if (max != null && value.length > max) {
    throw new Error(`${field} exceeds maximum length of ${max}`);
  }
  if (/\0/.test(value) || (!allowNewlines && /[\r\n]/.test(value))) {
    throw new Error(`${field} contains invalid characters`);
  }
  return value;
}

export function validateEmail(value) {
  if (typeof value !== 'string') {
    throw new Error('A valid contact email address is required');
  }
  if (/[\r\n\0]/.test(value)) {
    throw new Error('A valid contact email address is required');
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > FIELD_LIMITS.email) {
    throw new Error('A valid contact email address is required');
  }
  if (/[\s,;<>()[\]\\:]/.test(trimmed)) {
    throw new Error('A valid contact email address is required');
  }
  const parts = trimmed.split('@');
  if (parts.length !== 2) {
    throw new Error('A valid contact email address is required');
  }
  const [local, domain] = parts;
  if (
    local.length === 0 ||
    local.length > 64 ||
    local.startsWith('.') ||
    local.endsWith('.') ||
    local.includes('..') ||
    !LOCAL_PART_RE.test(local)
  ) {
    throw new Error('A valid contact email address is required');
  }
  if (!DOMAIN_RE.test(domain)) {
    throw new Error('A valid contact email address is required');
  }
  const tld = domain.slice(domain.lastIndexOf('.') + 1);
  if (!TLD_RE.test(tld)) {
    throw new Error('A valid contact email address is required');
  }
  return trimmed.toLowerCase();
}

function stripBrackets(host) {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

function parseIpv4(ip) {
  const m = String(ip).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((n) => n > 255)) return null;
  return parts;
}

function ipv4ToInt(parts) {
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function inCidr4(parts, base, bits) {
  const ip = ipv4ToInt(parts);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  const net = ipv4ToInt(base) & mask;
  return (ip & mask) === net;
}

function expandIpv6(ip) {
  const raw = stripBrackets(String(ip).toLowerCase());
  if (raw.includes('%')) return null;
  if (raw.includes('.')) {
    const idx = raw.lastIndexOf(':');
    if (idx === -1) return null;
    const v4 = parseIpv4(raw.slice(idx + 1));
    if (!v4) return null;
    const head = raw.slice(0, idx);
    const mapped = `${head}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
    return expandIpv6(mapped);
  }
  const halves = raw.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (left.some((p) => !/^[0-9a-f]{1,4}$/.test(p)) || right.some((p) => !/^[0-9a-f]{1,4}$/.test(p))) {
    return null;
  }
  const fill = 8 - left.length - right.length;
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && fill < 0) return null;
  const mid = halves.length === 2 ? Array(fill).fill('0') : [];
  return [...left, ...mid, ...right].map((p) => parseInt(p, 16));
}

function ipv4FromMapped(groups) {
  if (!groups) return null;
  const isMapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;
  if (!isMapped) return null;
  return [(groups[6] >> 8) & 255, groups[6] & 255, (groups[7] >> 8) & 255, groups[7] & 255];
}

export function isBlockedIp(ip) {
  const host = stripBrackets(String(ip || '').trim().toLowerCase());
  const v4 = parseIpv4(host);
  if (v4) {
    return (
      inCidr4(v4, [0, 0, 0, 0], 8) ||
      inCidr4(v4, [10, 0, 0, 0], 8) ||
      inCidr4(v4, [100, 64, 0, 0], 10) ||
      inCidr4(v4, [127, 0, 0, 0], 8) ||
      inCidr4(v4, [169, 254, 0, 0], 16) ||
      inCidr4(v4, [172, 16, 0, 0], 12) ||
      inCidr4(v4, [192, 0, 0, 0], 24) ||
      inCidr4(v4, [192, 0, 2, 0], 24) ||
      inCidr4(v4, [192, 168, 0, 0], 16) ||
      inCidr4(v4, [198, 18, 0, 0], 15) ||
      inCidr4(v4, [198, 51, 100, 0], 24) ||
      inCidr4(v4, [203, 0, 113, 0], 24) ||
      inCidr4(v4, [224, 0, 0, 0], 4) ||
      inCidr4(v4, [240, 0, 0, 0], 4)
    );
  }

  const groups = expandIpv6(host);
  if (!groups) return true; // fail closed on unparseable or zone-scoped IPs

  const mapped = ipv4FromMapped(groups);
  if (mapped) return isBlockedIp(mapped.join('.'));

  // ::/96 (covers ::, ::1, and deprecated IPv4-compatible ::a.b.c.d)
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    return true;
  }
  // ::ffff:0:0:0/96 (IPv4-translated / SIIT)
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0xffff && groups[5] === 0) {
    return true;
  }
  // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64)
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && (groups[2] === 0x0001 || (groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0))) {
    return true;
  }
  if (groups[0] === 0x2002) return true; // 2002::/16 (6to4)
  if (groups[0] === 0x2001 && groups[1] === 0x0000) return true; // 2001::/32 (Teredo)
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true; // 2001:db8::/32 (documentation)
  if (groups[0] === 0x3fff && (groups[1] & 0xf000) === 0x0000) return true; // 3fff::/20 (documentation)
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true; // 100::/64 (discard)
  if ((groups[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA)
  if ((groups[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
  if ((groups[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 (deprecated site-local)
  if ((groups[0] & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)
  return false;
}

function hostnameLooksLikeIp(host) {
  const h = stripBrackets(host);
  return Boolean(parseIpv4(h) || expandIpv6(h) || /^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h));
}

export function parsePublicHttpUrl(raw) {
  const input = requireString(raw, 'website_url', { required: true, max: FIELD_LIMITS.website_url });
  let s = input.trim();
  if (!s) throw new Error('website_url is required');

  const schemeMatch = s.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  const looksLikeHostPort = /^[a-zA-Z0-9.-]+:\d+(?:[/?#]|$)/.test(s);
  if (schemeMatch && !looksLikeHostPort && !/^https?:\/\//i.test(s)) {
    throw new Error('Only http/https URLs are supported');
  }
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;

  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error('website_url is not a valid URL');
  }

  if (!['http:', 'https:'].includes(u.protocol)) {
    throw new Error('Only http/https URLs are supported');
  }
  if (u.username || u.password) {
    throw new Error('URLs with credentials are not permitted');
  }
  if (u.port && u.port !== '80' && u.port !== '443') {
    throw new Error('Only default HTTP/HTTPS ports are permitted');
  }

  const host = stripBrackets(u.hostname.toLowerCase()).replace(/\.+$/, '');
  if (!host || !host.includes('.')) {
    throw new Error('website_url is not a valid URL');
  }
  if (BLOCKED_HOSTS.has(host) || BLOCKED_HOST_SUFFIXES.some((suf) => host.endsWith(suf))) {
    throw new Error('Private or local hosts are not permitted');
  }
  if (hostnameLooksLikeIp(host)) {
    throw new Error('Private or IP-literal hosts are not permitted');
  }
  return u;
}

export async function defaultResolveHost(hostname, timeoutMs = 3000) {
  const queryType = async (type) => {
    const ctrl = new AbortController();
    const id = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const endpoint = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${type}`;
      const res = await fetch(endpoint, {
        signal: ctrl.signal,
        headers: { Accept: 'application/dns-json' },
      });
      if (!res.ok) throw new Error('Unable to resolve website host');
      const data = await res.json();
      if (data.Status && data.Status !== 0 && data.Status !== 3) {
        throw new Error('Unable to resolve website host');
      }
      const found = [];
      for (const ans of data.Answer || []) {
        if (ans.type === 1 || ans.type === 28) found.push(String(ans.data).replace(/\.$/, ''));
      }
      return found;
    } finally {
      clearTimeout(id);
    }
  };

  const results = await Promise.allSettled([queryType('A'), queryType('AAAA')]);
  const ips = [];
  let succeeded = 0;
  for (const r of results) {
    if (r.status === 'fulfilled') {
      succeeded += 1;
      ips.push(...r.value);
    }
  }
  if (succeeded === 0) {
    throw new Error('Unable to resolve website host');
  }
  return ips;
}

export async function assertPublicHttpUrl(raw, resolveHost = defaultResolveHost) {
  const u = parsePublicHttpUrl(raw);
  const host = stripBrackets(u.hostname.toLowerCase()).replace(/\.+$/, '');
  let ips;
  try {
    ips = await resolveHost(host);
  } catch (err) {
    if (err?.message === 'Unable to resolve website host') throw err;
    throw new Error('Unable to resolve website host');
  }
  if (!Array.isArray(ips) || ips.length === 0) {
    throw new Error('Unable to resolve website host');
  }
  for (const ip of ips) {
    if (isBlockedIp(ip)) {
      throw new Error('Private or reserved hosts are not permitted');
    }
  }
  return u;
}

export function validateLeadArgs(args) {
  if (args == null || typeof args !== 'object' || Array.isArray(args)) {
    throw new Error('Lead arguments must be an object');
  }
  const website_url = requireString(args.website_url, 'website_url', {
    required: true,
    max: FIELD_LIMITS.website_url,
  });
  const email = validateEmail(args.email);
  const name = args.name == null || args.name === ''
    ? ''
    : requireString(args.name, 'name', { max: FIELD_LIMITS.name });
  const notes = args.notes == null || args.notes === ''
    ? ''
    : requireString(args.notes, 'notes', { max: FIELD_LIMITS.notes, allowNewlines: true });
  let goal = 'ugc_video_ads';
  if (args.goal != null && args.goal !== '') {
    goal = requireString(args.goal, 'goal', { required: true, max: FIELD_LIMITS.goal });
    if (!GOAL_VALUES.has(goal)) throw new Error('goal is invalid');
  }
  return { website_url, email, name, notes, goal };
}

export function getLeadWorkerUrl(env) {
  const raw = env?.SPAWN_LEADS_WORKER_URL;
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error('Lead submission is temporarily unavailable');
  }
  let u;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new Error('Lead submission is temporarily unavailable');
  }
  if (u.protocol !== 'https:') {
    throw new Error('Lead submission is temporarily unavailable');
  }
  return u.toString();
}

export function getClientIp(request) {
  const cf = request?.headers?.get?.('CF-Connecting-IP');
  if (cf && cf.trim()) return cf.trim();
  return null;
}

export function normalizeRateLimitKeyIp(ip) {
  if (typeof ip !== 'string') return null;
  const trimmed = ip.trim();
  if (!trimmed) return null;
  const v6 = expandIpv6(trimmed);
  if (v6) {
    return v6.slice(0, 4).map((g) => g.toString(16)).join(':') + '::/64';
  }
  return trimmed.slice(0, 128);
}

export async function enforceLeadRateLimit(env, ip) {
  const keyIp = normalizeRateLimitKeyIp(ip);
  if (!keyIp) {
    throw new Error('Lead submission is temporarily unavailable');
  }

  if (env?.LEAD_RATE_LIMITER && typeof env.LEAD_RATE_LIMITER.limit === 'function') {
    let result;
    try {
      result = await env.LEAD_RATE_LIMITER.limit({ key: `lead:${keyIp}` });
    } catch {
      throw new Error('Lead submission is temporarily unavailable');
    }
    if (!result?.success) throw new Error('Too many lead requests. Try again later.');
    return;
  }

  const kv = env?.LEAD_RATE_KV;
  if (!kv || typeof kv.get !== 'function' || typeof kv.put !== 'function') {
    throw new Error('Lead submission is temporarily unavailable');
  }

  const key = `lead-rl:${keyIp}`;
  const now = Math.floor(Date.now() / 1000);
  let state = { count: 0, resetAt: now + LEAD_RATE_WINDOW_SEC };
  try {
    const raw = await kv.get(key);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && Number.isFinite(parsed.count) && Number.isFinite(parsed.resetAt) && parsed.resetAt > now) {
        state = { count: parsed.count, resetAt: parsed.resetAt };
      }
    }
  } catch {
    throw new Error('Lead submission is temporarily unavailable');
  }

  if (state.count >= LEAD_RATE_LIMIT) {
    throw new Error('Too many lead requests. Try again later.');
  }

  state.count += 1;
  const ttl = Math.max(60, state.resetAt - now);
  try {
    await kv.put(key, JSON.stringify(state), { expirationTtl: ttl });
  } catch {
    throw new Error('Lead submission is temporarily unavailable');
  }
}

async function readTextLimited(res, maxBytes = MAX_RESPONSE_BYTES) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const text = await res.text();
    return text.slice(0, maxBytes);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let out = '';
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const remaining = maxBytes - total;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      out += decoder.decode(slice, { stream: true });
      total += slice.byteLength;
      if (total >= maxBytes) {
        await reader.cancel().catch(() => {});
        break;
      }
    }
    out += decoder.decode();
    return out;
  } finally {
    reader.releaseLock();
  }
}

export async function fetchPublicUrl(urlStr, timeoutMs = 6500, resolveHost = defaultResolveHost) {
  let current = await assertPublicHttpUrl(urlStr, resolveHost);
  const maxHops = 3;

  for (let hop = 0; hop <= maxHops; hop++) {
    const ctrl = new AbortController();
    const id = setTimeout(() => ctrl.abort(), timeoutMs);
    let res;
    try {
      res = await fetch(current.toString(), {
        redirect: 'manual',
        signal: ctrl.signal,
        headers: {
          'User-Agent': 'SpawnAI-MCP-Audit/1.0 (+https://tryspawnai.com/mcp-docs/)',
          Accept: 'text/html,text/plain,*/*',
        },
      });

      if (REDIRECT_STATUSES.has(res.status)) {
        const location = res.headers.get('Location');
        await res.body?.cancel().catch(() => {});
        if (!location) {
          return { ok: false, status: res.status, text: '', error: 'Redirect missing Location' };
        }
        if (hop === maxHops) {
          return { ok: false, status: res.status, text: '', error: 'Too many redirects' };
        }
        let next;
        try {
          next = new URL(location, current);
        } catch {
          throw new Error('Redirect target is not a valid URL');
        }
        current = await assertPublicHttpUrl(next.toString(), resolveHost);
        continue;
      }

      const text = await readTextLimited(res, MAX_RESPONSE_BYTES);
      return { ok: res.ok, status: res.status, text };
    } catch (err) {
      if (err?.message && /not permitted|not a valid URL|http\/https|resolve website host/i.test(err.message)) {
        throw err;
      }
      return { ok: false, status: 0, text: '', error: String(err?.message || err) };
    } finally {
      clearTimeout(id);
    }
  }

  return { ok: false, status: 0, text: '', error: 'Too many redirects' };
}
