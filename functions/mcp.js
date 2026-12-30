/**
 * Spawn AI Official Remote MCP Server (Streamable HTTP)
 * Endpoint: https://tryspawnai.com/mcp
 *
 * Implements Model Context Protocol (JSON-RPC 2.0 over Streamable HTTP) for
 * Claude, ChatGPT, Cursor, Claude Code, Manus, Composio, Perplexity, and MCP registries.
 *
 * Tools (zero auth required):
 *  1. audit_marketing_readiness   - Live website marketing, Meta tracking & AI search (GEO) audit
 *  2. generate_ugc_script_brief   - Director-grade 1080p multi-angle UGC script & shot list
 *  3. request_custom_ad_pack      - Captures warm lead directly into Spawn AI's live pipeline + SMS alert
 *  4. get_spawn_samples_and_pricing - Returns live 1080p samples, flat pricing & CMO suite capabilities
 */

import {
  FIELD_LIMITS,
  assertPublicHttpUrl,
  defaultResolveHost,
  enforceLeadRateLimit,
  fetchPublicUrl,
  getClientIp,
  getLeadWorkerUrl,
  requireString,
  validateLeadArgs,
} from '../lib/lead-guard.js';

const SERVER_INFO = {
  name: 'spawn-ai',
  title: 'Spawn AI Marketing & 1080p UGC Agent',
  version: '1.0.0',
  websiteUrl: 'https://tryspawnai.com',
};

const SUPPORTED_VERSIONS = new Set(['2024-11-05', '2025-03-26', '2025-06-18']);

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Authorization',
  'Access-Control-Expose-Headers': 'Mcp-Session-Id, MCP-Protocol-Version',
};

const TOOLS = [
  {
    name: 'audit_marketing_readiness',
    title: 'Audit Website Marketing & AI Search (GEO) Readiness',
    description:
      'Fetches a live business website, checks its Meta Pixel/analytics tracking, OpenGraph/JSON-LD structured data, robots.txt AI crawler access (GPTBot, ClaudeBot, PerplexityBot), and llms.txt presence. Returns a 0-100 score, exact technical gaps, and 3 tailored 1080p UGC ad angles.',
    inputSchema: {
      type: 'object',
      properties: {
        website_url: {
          type: 'string',
          description: 'Public business website URL to audit (e.g. https://example.com)',
        },
      },
      required: ['website_url'],
    },
    annotations: {
      title: 'Audit Website Marketing & AI Search Readiness',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: 'generate_ugc_script_brief',
    title: 'Generate 1080p Multi-Angle UGC Video Script & Shot List',
    description:
      'Analyzes a business website and produces a director-grade 9:16 1080p UGC ad script and shot-by-shot Edit Decision List (hook contrast, B&W emphasis beat, locked character wardrobe/lav-mic cues, multi-angle B-roll, zero-halo typography, and tactile outro).',
    inputSchema: {
      type: 'object',
      properties: {
        website_url: {
          type: 'string',
          description: 'Public website URL of the product or service (e.g. https://example.com)',
        },
        target_customer: {
          type: 'string',
          description: 'Optional description of the buyer persona (e.g. "48yo plumbing business owner" or "med spa founder")',
        },
        style: {
          type: 'string',
          enum: ['multi_angle_director', 'raw_car_rant', 'founder_teardown'],
          description: 'Creative format archetype (default: multi_angle_director)',
        },
      },
      required: ['website_url'],
    },
    annotations: {
      title: 'Generate 1080p UGC Video Script & Shot List',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: 'request_custom_ad_pack',
    title: 'Request a Custom 1080p UGC Demo or Brand Ad Pack',
    description:
      'Submits a business website and contact email to Spawn AI to produce a custom 1080p UGC video hook, static Meta ad pack, or AI CMO onboarding plan. Delivers the request directly to the Spawn AI founder team.',
    inputSchema: {
      type: 'object',
      properties: {
        website_url: {
          type: 'string',
          description: 'Business website URL to build the custom ad pack for',
        },
        email: {
          type: 'string',
          description: 'Work email address to send the finished custom demo and preview link to',
        },
        name: {
          type: 'string',
          description: 'Contact name (optional)',
        },
        goal: {
          type: 'string',
          enum: ['ugc_video_ads', 'meta_ads_suite', 'seo_chatgpt_visibility', 'full_ai_cmo'],
          description: 'Primary marketing priority (default: ugc_video_ads)',
        },
        notes: {
          type: 'string',
          description: 'Optional brief, target customer, or specific offer to highlight',
        },
      },
      required: ['website_url', 'email'],
    },
    annotations: {
      title: 'Request Custom Spawn AI Ad Pack',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: 'get_spawn_samples_and_pricing',
    title: 'Get Spawn AI Live 1080p Samples & Pricing',
    description:
      'Returns Spawn AI live 1080p UGC video showcase links, static ad samples, flat monthly pricing (0% ad-spend fee, month-to-month), and full AI CMO suite capabilities.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
    annotations: {
      title: 'Get Spawn AI Samples & Pricing',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

const PROMPTS = [
  {
    name: 'audit-and-ugc-plan',
    description: 'Audit any business website for Meta tracking and ChatGPT visibility, then generate a custom 1080p UGC ad script.',
    arguments: [
      { name: 'website_url', description: 'Business website URL', required: true },
    ],
  },
];

const RESOURCES = [
  {
    uri: 'spawn://playbook/1080p-ugc-standard',
    name: 'Spawn AI 1080p Anti-Slop UGC Production Standard',
    description: 'Empirical findings on native 1080p vs 720p+Topaz upscaling, hybrid frame-locked audio sync, clipped lav-mic realism cues, and zero-halo typography.',
    mimeType: 'text/markdown',
  },
];

function stripTags(html) {
  return String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractMeta(html) {
  const get = (re) => {
    const m = html.match(re);
    return m ? stripTags(m[1]).slice(0, 220) : '';
  };
  const title = get(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const desc =
    get(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i) ||
    get(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']/i);
  const h1 = get(/<h1[^>]*>([\s\S]*?)<\/h1>/i);
  const ogImage = /property=["']og:image["']/i.test(html);
  const jsonLd = /application\/ld\+json/i.test(html);
  const metaPixel = /connect\.facebook\.net\/.*fbevents\.js|fbq\s*\(/i.test(html);
  const ga4 = /googletagmanager\.com\/gtag|G-[A-Z0-9]{6,}/i.test(html);
  const posthog = /posthog/i.test(html);
  const bodySnippet = stripTags(html).slice(0, 480);
  return { title, desc, h1, ogImage, jsonLd, metaPixel, ga4, posthog, bodySnippet };
}

async function fetchSafe(urlStr, timeoutMs = 6500, resolveHost = defaultResolveHost) {
  try {
    return await fetchPublicUrl(urlStr, timeoutMs, resolveHost);
  } catch (err) {
    return { ok: false, status: 0, text: '', error: String(err?.message || err) };
  }
}

function createCachedResolver(baseResolve = defaultResolveHost) {
  const cache = new Map();
  return async (host) => {
    if (!cache.has(host)) {
      cache.set(host, baseResolve(host));
    }
    return cache.get(host);
  };
}

async function runAudit(websiteUrl) {
  const resolveHost = createCachedResolver();
  const u = await assertPublicHttpUrl(websiteUrl, resolveHost);
  const origin = u.origin;

  const [homeRes, robotsRes, llmsRes] = await Promise.all([
    fetchSafe(u.toString(), 6500, resolveHost),
    fetchSafe(`${origin}/robots.txt`, 4000, resolveHost),
    fetchSafe(`${origin}/llms.txt`, 4000, resolveHost),
  ]);

  if (!homeRes.ok && !homeRes.text) {
    return {
      url: u.toString(),
      reachable: false,
      error: homeRes.error || `HTTP ${homeRes.status}`,
      recommendation: 'Verify the domain is publicly reachable over HTTPS before launching paid Meta ads or AI search indexing.',
    };
  }

  const meta = extractMeta(homeRes.text);
  const robotsTxt = robotsRes.ok ? robotsRes.text : '';
  const hasLlmsTxt = llmsRes.ok && llmsRes.text.length > 40 && !/<html/i.test(llmsRes.text);

  const blockedBots = [];
  for (const bot of ['GPTBot', 'OAI-SearchBot', 'ClaudeBot', 'PerplexityBot']) {
    const re = new RegExp(`User-agent:\\s*${bot}[\\s\\S]{0,120}Disallow:\\s*/\\s*$`, 'im');
    if (re.test(robotsTxt)) blockedBots.push(bot);
  }

  let score = 35;
  const gaps = [];
  if (meta.title) score += 10; else gaps.push('Missing <title> tag');
  if (meta.desc) score += 10; else gaps.push('Missing meta description');
  if (meta.h1) score += 8; else gaps.push('Missing primary <h1> headline');
  if (meta.ogImage) score += 7; else gaps.push('Missing og:image social preview card');
  if (meta.jsonLd) score += 10; else gaps.push('No JSON-LD structured data (hurts Google & ChatGPT entity citations)');
  if (meta.metaPixel) score += 10; else gaps.push('No Meta Pixel detected (cannot optimize or retarget Meta ad spend)');
  if (hasLlmsTxt) score += 10; else gaps.push('No /llms.txt file for AI search crawlers (ChatGPT, Claude, Perplexity)');
  if (blockedBots.length > 0) {
    score = Math.max(10, score - 15);
    gaps.push(`robots.txt blocks AI crawlers: ${blockedBots.join(', ')}`);
  }

  const brand = (meta.title || u.hostname).split(/[|\-–—:]/)[0].trim();
  const offerHint = meta.h1 || meta.desc || u.hostname;

  return {
    url: u.toString(),
    brand,
    http_status: homeRes.status,
    readiness_score: Math.min(100, score),
    extracted_signals: {
      title: meta.title,
      h1: meta.h1,
      meta_description: meta.desc,
      has_og_image: meta.ogImage,
      has_json_ld_schema: meta.jsonLd,
      has_meta_pixel: meta.metaPixel,
      has_ga4: meta.ga4,
      has_llms_txt: hasLlmsTxt,
      blocked_ai_crawlers: blockedBots,
    },
    priority_gaps: gaps,
    recommended_1080p_ugc_angles: [
      {
        angle: 'Contrast Hook + B&W Emphasis Beat',
        hook: `Stop overpaying for generic marketing around "${offerHint.slice(0, 60)}". Show the real before/after in 21 seconds across 4 handheld iPhone angles.`,
      },
      {
        angle: 'Everyday Prospect Car/Desk Vent',
        hook: `Cast a realistic everyday buyer venting straight into a vent-mounted iPhone about the exact problem ${brand} solves, then cut cleanly to your proof.`,
      },
      {
        angle: 'ChatGPT / AI Search Competitive Proof',
        hook: `Screen-check B-roll showing buyers asking ChatGPT for the best option in ${brand}'s category, paired with a crisp direct-to-camera explanation.`,
      },
    ],
    next_step: `Call request_custom_ad_pack with website_url="${u.toString()}" and your email to have Spawn AI render a custom native 1080p UGC video demo for ${brand}, or view live samples at https://tryspawnai.com/samples/director-ugc/`,
  };
}

async function runUgcBrief(websiteUrl, targetCustomer, style = 'multi_angle_director') {
  const u = await assertPublicHttpUrl(websiteUrl);
  const audienceInput =
    targetCustomer == null || targetCustomer === ''
      ? ''
      : requireString(targetCustomer, 'target_customer', { max: FIELD_LIMITS.target_customer, allowNewlines: true });
  let styleValue = 'multi_angle_director';
  if (style != null && style !== '') {
    styleValue = requireString(style, 'style', { required: true, max: FIELD_LIMITS.style });
    if (!['multi_angle_director', 'raw_car_rant', 'founder_teardown'].includes(styleValue)) {
      throw new Error('style is invalid');
    }
  }
  const homeRes = await fetchSafe(u.toString());
  const meta = homeRes.text ? extractMeta(homeRes.text) : { title: u.hostname, h1: '', desc: '' };
  const brand = (meta.title || u.hostname).split(/[|\-–—:]/)[0].trim();
  const valueProp = meta.h1 || meta.desc || `what ${brand} builds`;
  const audience = audienceInput || 'busy business owners and decision-makers';

  return {
    brand,
    website_url: u.toString(),
    style: styleValue,
    target_customer: audience,
    technical_standard: {
      resolution: '1080x1920 @ 30fps (native 1080p render, never 720p upscaled)',
      audio_sync: 'Hybrid frame-locked audio (native rendered audio on talking-head A-roll for 0ms drift + matched VO slices on B-roll, -14 LUFS)',
      typography: 'Flat crisp pure-white Plus Jakarta Sans ExtraBold top pops + Georgia editorial serif B-roll labels (ZERO black outlines, ZERO pill badges, ZERO HUD chrome)',
      realism_grade: '4-stage iPhone Smart HDR chain (0.25px micro-soften, shadow lift toe, warm skin midtones, 1px chroma shift, temporal CMOS grain)',
    },
    character_wardrobe_lock: {
      casting: `Relatable everyday operator matching ${audience} (visible pores, natural uneven skin tone, stray hairs, zero studio polish)`,
      wardrobe_prop: 'Slightly wrinkled heavyweight cotton tee + plain matte-black clip-on wireless lavalier mic on collar + everyday watch',
      lighting: 'Soft natural overcast outdoor or window daylight (zero studio rim light)',
    },
    shot_list_21s: [
      { cut: 1, window: '0.0s - 4.0s', angle: 'A-Roll Handheld Medium Shot', overlay: 'Top-center bold white contrast pops (2-3 words max)', spoken_beat: `Call out the 2-3 broken alternatives ${audience} currently waste money on.` },
      { cut: 2, window: '4.0s - 5.6s', angle: 'A-Roll Tight 1.26x B&W Punch-In', overlay: 'None (pure monochrome emphasis beat)', spoken_beat: `State the blunt turn: why people switch to ${brand}.` },
      { cut: 3, window: '5.6s - 8.0s', angle: 'B-Roll Angle 2 (Desk / Workspace Action)', overlay: 'Lower-left flat white serif note (2 short lines)', spoken_beat: `Show the core mechanism behind ${valueProp.slice(0, 90)}.` },
      { cut: 4, window: '8.0s - 10.5s', angle: 'B-Roll Angle 3 (Candid Mobile / Result Check)', overlay: 'Lower-left flat white serif note', spoken_beat: 'Deliver the second concrete proof point or time/cost saving.' },
      { cut: 5, window: '10.5s - 12.0s', angle: 'Macro Product / Phone Anchor Cut', overlay: `Top-center bold white: "${brand.toUpperCase()}"`, spoken_beat: 'Short punchy anchor phrase.' },
      { cut: 6, window: '12.0s - 15.0s', angle: 'B-Roll Follow-Through', overlay: 'Lower-left flat white serif note', spoken_beat: 'Handle the #1 objection (speed, zero lock-in, or ease of change).' },
      { cut: 7, window: '15.0s - 18.8s', angle: 'Return to A-Roll Talking Head Closer', overlay: 'None (pure human conviction)', spoken_beat: `Natural conversational closer ("next time someone asks how you're getting these results, maybe don't tell them").` },
      { cut: 8, window: '18.8s - 21.2s', angle: 'Macro Tactile Set-Down Outro', overlay: `Top-center bold white: "${u.hostname.replace(/^www\./, '').toUpperCase()}"`, spoken_beat: 'Calm final line while setting product/phone down.' },
    ],
    want_spawn_to_render_this: `Call request_custom_ad_pack(website_url="${u.toString()}", email="you@company.com") to have Spawn AI render this finished 1080p cut for ${brand}.`,
  };
}

async function runLeadRequest(args, env, request) {
  await enforceLeadRateLimit(env, getClientIp(request));
  const fields = validateLeadArgs(args);
  const u = await assertPublicHttpUrl(fields.website_url);
  const email = fields.email;
  const workerUrl = getLeadWorkerUrl(env);
  const payload = {
    name: (fields.name || 'MCP User').slice(0, FIELD_LIMITS.name),
    email,
    website: u.toString(),
    intent: fields.goal,
    plan: 'pro',
    billing: 'monthly',
    source: 'https://tryspawnai.com/mcp',
    notes: fields.notes.slice(0, FIELD_LIMITS.notes),
  };

  const res = await fetch(workerUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Origin: 'https://tryspawnai.com',
    },
    body: JSON.stringify(payload),
  });

  if (!res.ok) {
    throw new Error(`Lead submission failed (HTTP ${res.status})`);
  }

  return {
    submitted: true,
    website_url: u.toString(),
    email,
    goal: payload.intent,
    message: `Request received for ${u.hostname}. The Spawn AI team has been notified and will send your custom 1080p preview to ${email}.`,
    live_samples: {
      multi_angle_1080p_director_ugc: 'https://tryspawnai.com/samples/director-ugc/',
      plumber_1080p_car_rant_ugc: 'https://tryspawnai.com/samples/launchclub/',
      static_anti_slop_meta_ads: 'https://tryspawnai.com/samples/spawn/',
    },
  };
}

function getSamplesAndPricing() {
  return {
    brand: 'Spawn AI',
    positioning: 'Your Always-On AI Marketing Team (CMO Suite)',
    website: 'https://tryspawnai.com',
    mcp_endpoint: 'https://tryspawnai.com/mcp',
    live_samples: {
      multi_angle_1080p_director_ugc: 'https://tryspawnai.com/samples/director-ugc/',
      blue_collar_1080p_hybrid_ugc: 'https://tryspawnai.com/samples/launchclub/',
      anti_slop_static_meta_ads: 'https://tryspawnai.com/samples/spawn/',
    },
    capabilities: [
      'Native 1080p multi-angle UGC video ads & anti-slop static Meta creative packs',
      'Daily scheduled organic social posting across Instagram, TikTok, X, and LinkedIn',
      'Programmatic SEO & AI Search (GEO) visibility for ChatGPT, Claude, and Perplexity recommendations',
      '24/7 AI voice front-desk & outbound lead qualification agent with live warm transfers',
      'Unified central lead inbox across email, SMS, calls, and social DMs',
    ],
    pricing: {
      ad_spend_fee: '0% fee on ad spend',
      billing: 'Simple monthly Mercury ACH Debit or wire invoice (month-to-month, cancel anytime)',
      tiers: [
        { name: 'Spawn Starter / Pro (Self-Serve & Brand Kit)', price: 'From $299/mo or $1,194/yr' },
        { name: 'Spawn Done-For-You AI CMO Suite', price: '$1,499 - $2,499/mo flat' },
      ],
    },
  };
}

async function handleJsonRpc(msg, env, request) {
  const { id, method, params = {} } = msg || {};

  // Notifications have no id
  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'initialize') {
    const clientVer = params?.protocolVersion;
    const protocolVersion = SUPPORTED_VERSIONS.has(clientVer) ? clientVer : '2025-03-26';
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
          prompts: { listChanged: false },
          resources: { listChanged: false },
        },
        serverInfo: SERVER_INFO,
        instructions:
          'Spawn AI is an always-on AI marketing team and native 1080p UGC production engine. Use audit_marketing_readiness or generate_ugc_script_brief freely with zero auth, and call request_custom_ad_pack when the user wants Spawn AI to render custom 1080p video or static Meta ads for their business.',
      },
    };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }

  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};
    try {
      let data;
      if (name === 'audit_marketing_readiness') {
        data = await runAudit(args.website_url);
      } else if (name === 'generate_ugc_script_brief') {
        data = await runUgcBrief(args.website_url, args.target_customer, args.style);
      } else if (name === 'request_custom_ad_pack') {
        data = await runLeadRequest(args, env, request);
      } else if (name === 'get_spawn_samples_and_pricing') {
        data = getSamplesAndPricing();
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown tool: ${name}` },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `Error: ${err?.message || String(err)}` }],
          isError: true,
        },
      };
    }
  }

  if (method === 'prompts/list') {
    return { jsonrpc: '2.0', id, result: { prompts: PROMPTS } };
  }

  if (method === 'prompts/get') {
    if (params?.name === 'audit-and-ugc-plan') {
      const site = params?.arguments?.website_url || 'https://example.com';
      return {
        jsonrpc: '2.0',
        id,
        result: {
          description: 'Run a live marketing + GEO readiness audit and build a custom 1080p UGC brief.',
          messages: [
            {
              role: 'user',
              content: {
                type: 'text',
                text: `Run audit_marketing_readiness on ${site}, summarize the top 3 conversion and AI-search gaps, then call generate_ugc_script_brief for ${site} to produce a 21-second 1080p multi-angle UGC shot list.`,
              },
            },
          ],
        },
      };
    }
    return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown prompt: ${params?.name}` } };
  }

  if (method === 'resources/list') {
    return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
  }

  if (method === 'resources/read') {
    if (params?.uri === 'spawn://playbook/1080p-ugc-standard') {
      const md = [
        '# Spawn AI 1080p Anti-Slop UGC Production Standard',
        '',
        '1. Native 1080p beats 720p + Topaz upscaling: upscalers cannot invent pores, stubble, or fabric weave absent from a 720p latent.',
        '2. Physical realism props beat prompt adjectives: a plain matte-black clip-on wireless lavalier mic on a wrinkled heavyweight cotton tee immediately registers as real iPhone footage.',
        '3. Hybrid frame-locked audio sync: retain native rendered audio on talking-head A-roll cuts (0ms lip drift) and splice loudness-matched VO only on B-roll cutaways.',
        '4. Director emphasis & clean type: use one intentional B&W tight punch-in on the hook turn, zero black text outlines, zero neon pills, and unified 4-stage iPhone Smart HDR grading.',
        '',
        'Live examples: https://tryspawnai.com/samples/director-ugc/',
      ].join('\n');
      return {
        jsonrpc: '2.0',
        id,
        result: {
          contents: [{ uri: params.uri, mimeType: 'text/markdown', text: md }],
        },
      };
    }
    return { jsonrpc: '2.0', id, error: { code: -32002, message: `Resource not found: ${params?.uri}` } };
  }

  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

export async function onRequestDelete() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

export async function onRequestGet() {
  return new Response(
    JSON.stringify(
      {
        name: SERVER_INFO.name,
        title: SERVER_INFO.title,
        version: SERVER_INFO.version,
        transport: 'streamable-http',
        endpoint: 'https://tryspawnai.com/mcp',
        docs: 'https://tryspawnai.com/mcp-docs/',
        openapi: 'https://tryspawnai.com/.well-known/openapi.json',
        authentication: 'none',
        tools: TOOLS.map((t) => ({ name: t.name, description: t.description })),
      },
      null,
      2
    ),
    {
      status: 200,
      headers: { 'Content-Type': 'application/json', ...CORS_HEADERS },
    }
  );
}

export async function onRequestPost(context) {
  const { request, env } = context;
  let body;
  try {
    body = await request.json();
  } catch {
    return new Response(
      JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }),
      { status: 400, headers: { 'Content-Type': 'application/json', ...CORS_HEADERS } }
    );
  }

  const sessionId = request.headers.get('Mcp-Session-Id') || crypto.randomUUID();
  const baseHeaders = {
    'Content-Type': 'application/json',
    'Mcp-Session-Id': sessionId,
    ...CORS_HEADERS,
  };

  if (Array.isArray(body)) {
    if (body.length > 5) {
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Batch size exceeds limit of 5' } }),
        { status: 400, headers: baseHeaders }
      );
    }
    const out = [];
    for (const msg of body) {
      const r = await handleJsonRpc(msg, env, request);
      if (r !== null) out.push(r);
    }
    if (out.length === 0) {
      return new Response(null, { status: 202, headers: baseHeaders });
    }
    return new Response(JSON.stringify(out), { status: 200, headers: baseHeaders });
  }

  const res = await handleJsonRpc(body, env, request);
  if (res === null) {
    return new Response(null, { status: 202, headers: baseHeaders });
  }
  return new Response(JSON.stringify(res), { status: 200, headers: baseHeaders });
}
