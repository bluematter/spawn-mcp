import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  FIELD_LIMITS,
  LEAD_RATE_LIMIT,
  assertPublicHttpUrl,
  defaultResolveHost,
  enforceLeadRateLimit,
  fetchPublicUrl,
  getClientIp,
  getLeadWorkerUrl,
  isBlockedIp,
  normalizeRateLimitKeyIp,
  parsePublicHttpUrl,
  validateEmail,
  validateLeadArgs,
} from '../lib/lead-guard.js';

const PUBLIC_RESOLVE = async () => ['93.184.216.34'];

describe('validateEmail', () => {
  it('accepts normal addresses and trims surrounding ASCII spaces', () => {
    assert.equal(validateEmail('Founder@Example.com'), 'founder@example.com');
    assert.equal(validateEmail('  founder+ads@sub.example.co  '), 'founder+ads@sub.example.co');
  });

  it('rejects header injection, lists, objects, invalid dots, and numeric TLDs', () => {
    const bad = [
      'a@b.com Bcc: x@y.com',
      'a@b.com\nBcc: x@y.com',
      'a@b.com\r\nCc: x@y.com',
      'a@b.com\0x@y.com',
      'a@b.com, x@y.com',
      'a@b.com; x@y.com',
      'a@b.com,x@y.com',
      'a@127.0.0.1',
      '...@1.2',
      '.a@example.com',
      'a.@example.com',
      'a..b@example.com',
      `${'a'.repeat(65)}@example.com`,
      { toString: () => 'a@b.com' },
      ['a@b.com'],
      '',
      'not-an-email',
      'a@b',
    ];
    for (const value of bad) {
      assert.throws(() => validateEmail(value), /valid contact email/);
    }
  });
});

describe('validateLeadArgs', () => {
  it('rejects object fields instead of stringifying them', () => {
    assert.throws(
      () => validateLeadArgs({ website_url: 'https://example.com', email: 'a@example.com', notes: { x: 1 } }),
      /notes must be a string/
    );
    assert.throws(
      () => validateLeadArgs({ website_url: { href: 'https://example.com' }, email: 'a@example.com' }),
      /website_url must be a string/
    );
    assert.throws(
      () => validateLeadArgs({ website_url: 'https://example.com', email: { address: 'a@example.com' } }),
      /valid contact email/
    );
  });

  it('caps oversized notes and other fields', () => {
    assert.throws(
      () =>
        validateLeadArgs({
          website_url: 'https://example.com',
          email: 'a@example.com',
          notes: 'n'.repeat(FIELD_LIMITS.notes + 1),
        }),
      /notes exceeds maximum length/
    );
    assert.throws(
      () =>
        validateLeadArgs({
          website_url: 'https://example.com',
          email: `${'a'.repeat(250)}@x.com`,
        }),
      /valid contact email/
    );
  });

  it('accepts a well-formed lead payload', () => {
    const fields = validateLeadArgs({
      website_url: 'https://example.com',
      email: 'founder@example.com',
      name: 'Ada',
      goal: 'ugc_video_ads',
      notes: 'Need a 21s hook',
    });
    assert.equal(fields.email, 'founder@example.com');
    assert.equal(fields.notes, 'Need a 21s hook');
  });
});

describe('URL validation', () => {
  it('rejects javascript and other non-http schemes', () => {
    assert.throws(() => parsePublicHttpUrl('javascript:alert(1)'), /http\/https/);
    assert.throws(() => parsePublicHttpUrl('data:text/html,hi'), /http\/https/);
    assert.throws(() => parsePublicHttpUrl('file:///etc/passwd'), /http\/https/);
  });

  it('accepts schemeless URLs with surrounding spaces or default ports', () => {
    assert.equal(parsePublicHttpUrl('  example.com  ').hostname, 'example.com');
    assert.equal(parsePublicHttpUrl('example.com:443/pricing').hostname, 'example.com');
  });

  it('rejects IP literals, localhost, trailing dots, single-label hosts, and odd ports', () => {
    assert.throws(() => parsePublicHttpUrl('http://127.0.0.1/'), /IP-literal|Private/);
    assert.throws(() => parsePublicHttpUrl('http://2130706433/'), /IP-literal|Private/);
    assert.throws(() => parsePublicHttpUrl('http://localhost/'), /Private or local|not a valid URL/);
    assert.throws(() => parsePublicHttpUrl('http://localhost./'), /Private or local|not a valid URL/);
    assert.throws(() => parsePublicHttpUrl('http://metadata.google.internal./'), /Private or local/);
    assert.throws(() => parsePublicHttpUrl('http://redis/'), /not a valid URL/);
    assert.throws(() => parsePublicHttpUrl('https://example.com:8080/'), /ports/);
  });

  it('blocks reserved, loopback, private, IPv6 transition, and unparseable addresses', async () => {
    assert.equal(isBlockedIp('127.0.0.1'), true);
    assert.equal(isBlockedIp('192.0.2.1'), true);
    assert.equal(isBlockedIp('10.0.0.8'), true);
    assert.equal(isBlockedIp('169.254.169.254'), true);
    assert.equal(isBlockedIp('::1'), true);
    assert.equal(isBlockedIp('::ffff:127.0.0.1'), true);
    assert.equal(isBlockedIp('::ffff:0:7f00:1'), true);
    assert.equal(isBlockedIp('64:ff9b::a9fe:a9fe'), true);
    assert.equal(isBlockedIp('2002:7f00:1::'), true);
    assert.equal(isBlockedIp('2001::1'), true);
    assert.equal(isBlockedIp('fec0::1'), true);
    assert.equal(isBlockedIp('fe80::1%eth0'), true);
    assert.equal(isBlockedIp('not-an-ip'), true);
    assert.equal(isBlockedIp('93.184.216.34'), false);
    assert.equal(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946'), false);

    await assert.rejects(
      () => assertPublicHttpUrl('http://192.0.2.1.nip.io/', async () => ['192.0.2.1']),
      /Private or reserved/
    );
    await assert.rejects(
      () => assertPublicHttpUrl('https://sslip.io/', async () => ['127.0.0.1']),
      /Private or reserved/
    );
    const ok = await assertPublicHttpUrl('https://example.com', PUBLIC_RESOLVE);
    assert.equal(ok.hostname, 'example.com');
  });

  it('tolerates AAAA SERVFAIL when A record succeeds', async () => {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
      if (String(url).includes('type=AAAA')) {
        return new Response(JSON.stringify({ Status: 2 }), { status: 200 });
      }
      return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }), { status: 200 });
    };
    try {
      const ips = await defaultResolveHost('example.com');
      assert.deepEqual(ips, ['93.184.216.34']);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

describe('redirect handling and body capping', () => {
  it('re-checks each redirect hop and blocks a hop to a reserved host', async () => {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
      if (String(url).startsWith('https://example.com')) {
        return new Response(null, { status: 302, headers: { Location: 'http://192.0.2.1.nip.io/' } });
      }
      throw new Error(`unexpected fetch ${url}`);
    };
    try {
      await assert.rejects(
        () =>
          fetchPublicUrl('https://example.com', 1000, async (host) => {
            if (host === 'example.com') return ['93.184.216.34'];
            if (host === '192.0.2.1.nip.io') return ['192.0.2.1'];
            return [];
          }),
        /Private or reserved/
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('stops streaming body reads at MAX_RESPONSE_BYTES', async () => {
    const originalFetch = globalThis.fetch;
    let chunksSent = 0;
    globalThis.fetch = async () => {
      const stream = new ReadableStream({
        pull(controller) {
          chunksSent += 1;
          controller.enqueue(new Uint8Array(100000).fill(97));
        },
      });
      return new Response(stream, { status: 200 });
    };
    try {
      const res = await fetchPublicUrl('https://example.com', 2000, PUBLIC_RESOLVE);
      assert.equal(res.ok, true);
      assert.equal(res.text.length, 400000);
      assert.ok(chunksSent <= 6);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

describe('rate limiting and worker URL', () => {
  it('reads the worker URL from env and rejects a missing value', () => {
    assert.equal(
      getLeadWorkerUrl({ SPAWN_LEADS_WORKER_URL: 'https://spawn-leads.example.workers.dev/' }),
      'https://spawn-leads.example.workers.dev/'
    );
    assert.throws(() => getLeadWorkerUrl({}), /temporarily unavailable/);
  });

  it('uses CF-Connecting-IP only and normalizes IPv6 to /64', () => {
    const req = new Request('https://tryspawnai.com/mcp', {
      headers: { 'X-Forwarded-For': '1.2.3.4' },
    });
    assert.equal(getClientIp(req), null);
    assert.equal(normalizeRateLimitKeyIp('2001:db8:1:2::1'), '2001:db8:1:2::/64');
    assert.equal(normalizeRateLimitKeyIp('2001:db8:1:2::ffff'), '2001:db8:1:2::/64');
  });

  it('enforces a per-IP KV limit and handles KV write errors cleanly', async () => {
    const store = new Map();
    const env = {
      LEAD_RATE_KV: {
        async get(key) {
          return store.get(key) ?? null;
        },
        async put(key, value) {
          store.set(key, value);
        },
      },
    };
    for (let i = 0; i < LEAD_RATE_LIMIT; i++) {
      await enforceLeadRateLimit(env, `2001:db8:1:2::${i + 1}`);
    }
    await assert.rejects(() => enforceLeadRateLimit(env, '2001:db8:1:2::99'), /Too many lead requests/);
    await enforceLeadRateLimit(env, '203.0.113.11');

    const failingEnv = {
      LEAD_RATE_KV: {
        async get() { return null; },
        async put() { throw new Error('KV 429 too many writes to same key'); },
      },
    };
    await assert.rejects(() => enforceLeadRateLimit(failingEnv, '203.0.113.12'), /temporarily unavailable/);
  });

  it('fails closed when no Cloudflare rate-limit store or client IP is present', async () => {
    await assert.rejects(() => enforceLeadRateLimit({}, '203.0.113.10'), /temporarily unavailable/);
    await assert.rejects(() => enforceLeadRateLimit({ LEAD_RATE_KV: { get: async () => null, put: async () => {} } }, null), /temporarily unavailable/);
  });
});
