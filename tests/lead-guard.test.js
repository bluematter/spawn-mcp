import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  FIELD_LIMITS,
  LEAD_RATE_LIMIT,
  assertPublicHttpUrl,
  enforceLeadRateLimit,
  fetchPublicUrl,
  getLeadWorkerUrl,
  isBlockedIp,
  parsePublicHttpUrl,
  validateEmail,
  validateLeadArgs,
} from '../functions/_lib/lead-guard.js';

const PUBLIC_RESOLVE = async () => ['93.184.216.34'];

describe('validateEmail', () => {
  it('accepts a single normal address', () => {
    assert.equal(validateEmail('Founder@Example.com'), 'founder@example.com');
  });

  it('rejects header injection, lists, objects, and whitespace', () => {
    const bad = [
      'a@b.com Bcc: x@y.com',
      'a@b.com\nBcc: x@y.com',
      'a@b.com\r\nCc: x@y.com',
      'a@b.com, x@y.com',
      'a@b.com; x@y.com',
      'a@b.com,x@y.com',
      ' a@b.com',
      'a@b.com ',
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

  it('rejects IP literals, localhost, and odd ports', () => {
    assert.throws(() => parsePublicHttpUrl('http://127.0.0.1/'), /IP-literal|Private/);
    assert.throws(() => parsePublicHttpUrl('http://2130706433/'), /IP-literal|Private/);
    assert.throws(() => parsePublicHttpUrl('http://localhost/'), /Private or local/);
    assert.throws(() => parsePublicHttpUrl('https://example.com:8080/'), /ports/);
  });

  it('blocks reserved, loopback, and private resolved addresses', async () => {
    assert.equal(isBlockedIp('127.0.0.1'), true);
    assert.equal(isBlockedIp('192.0.2.1'), true);
    assert.equal(isBlockedIp('10.0.0.8'), true);
    assert.equal(isBlockedIp('169.254.169.254'), true);
    assert.equal(isBlockedIp('::1'), true);
    assert.equal(isBlockedIp('93.184.216.34'), false);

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
});

describe('redirect handling', () => {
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
});

describe('rate limiting and worker URL', () => {
  it('reads the worker URL from env and rejects a missing value', () => {
    assert.equal(
      getLeadWorkerUrl({ SPAWN_LEADS_WORKER_URL: 'https://spawn-leads.example.workers.dev/' }),
      'https://spawn-leads.example.workers.dev/'
    );
    assert.throws(() => getLeadWorkerUrl({}), /temporarily unavailable/);
  });

  it('enforces a per-IP KV limit', async () => {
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
      await enforceLeadRateLimit(env, '203.0.113.10');
    }
    await assert.rejects(() => enforceLeadRateLimit(env, '203.0.113.10'), /Too many lead requests/);
    await enforceLeadRateLimit(env, '203.0.113.11');
  });

  it('fails closed when no Cloudflare rate-limit store is bound', async () => {
    await assert.rejects(() => enforceLeadRateLimit({}, '203.0.113.10'), /temporarily unavailable/);
  });
});
