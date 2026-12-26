import test from 'node:test';
import assert from 'node:assert/strict';
import { API_ORIGIN, SITE_ORIGIN } from './config.ts';
import {
  buildUpstreamHeaders,
  isSameOriginMatch,
  resolveUpstreamTarget,
  rewriteHtml,
  rewriteLocationHeader,
  rewriteSetCookieHeader,
  rewriteUrlForProxy,
  sanitizeResponseHeaders,
} from './rewrite.ts';

test('resolveUpstreamTarget maps root and site paths to ghost-mail.cc', () => {
  assert.deepEqual(resolveUpstreamTarget('/'), {
    kind: 'site',
    origin: SITE_ORIGIN,
    url: 'https://ghost-mail.cc/',
    path: '/',
  });

  assert.deepEqual(resolveUpstreamTarget('/status?tab=health'), {
    kind: 'site',
    origin: SITE_ORIGIN,
    url: 'https://ghost-mail.cc/status?tab=health',
    path: '/status?tab=health',
  });

  assert.deepEqual(resolveUpstreamTarget('/assets/index-D5dvdPOb.js'), {
    kind: 'site',
    origin: SITE_ORIGIN,
    url: 'https://ghost-mail.cc/assets/index-D5dvdPOb.js',
    path: '/assets/index-D5dvdPOb.js',
  });
});

test('resolveUpstreamTarget maps /__gm_api paths to api.ghost-mail.cc', () => {
  assert.deepEqual(resolveUpstreamTarget('/__gm_api/domains'), {
    kind: 'api',
    origin: API_ORIGIN,
    url: 'https://api.ghost-mail.cc/domains',
    path: '/domains',
  });

  assert.deepEqual(resolveUpstreamTarget('/__gm_api/gmail-alias/generate'), {
    kind: 'api',
    origin: API_ORIGIN,
    url: 'https://api.ghost-mail.cc/gmail-alias/generate',
    path: '/gmail-alias/generate',
  });

  assert.deepEqual(resolveUpstreamTarget('/__gm_api/mail/user%2Btag%40gmail.com?limit=10'), {
    kind: 'api',
    origin: API_ORIGIN,
    url: 'https://api.ghost-mail.cc/mail/user%2Btag%40gmail.com?limit=10',
    path: '/mail/user%2Btag%40gmail.com?limit=10',
  });

  assert.deepEqual(resolveUpstreamTarget('/__gm_api'), {
    kind: 'api',
    origin: API_ORIGIN,
    url: 'https://api.ghost-mail.cc/',
    path: '/',
  });
});

test('resolveUpstreamTarget prevents origin escape via malformed prefixes', () => {
  const doubleSlash = resolveUpstreamTarget('//evil.com/path');
  assert.equal(doubleSlash.origin, SITE_ORIGIN);
  assert.equal(doubleSlash.url, 'https://ghost-mail.cc/evil.com/path');

  const apiLookalike = resolveUpstreamTarget('/__gm_api@evil.com/steal');
  assert.equal(apiLookalike.kind, 'site');
  assert.equal(apiLookalike.origin, SITE_ORIGIN);

  const dotDot = resolveUpstreamTarget('/__gm_api/../health');
  assert.equal(dotDot.origin, API_ORIGIN);
  assert.equal(dotDot.url, 'https://api.ghost-mail.cc/health');
});

test('rewriteUrlForProxy routes ghost-mail origins through proxy and preserves others', () => {
  assert.equal(
    rewriteUrlForProxy('https://api.ghost-mail.cc/domains'),
    '/__gm_api/domains',
  );
  assert.equal(
    rewriteUrlForProxy('https://api.ghost-mail.cc/mail/a%40gmail.com?since=1'),
    '/__gm_api/mail/a%40gmail.com?since=1',
  );
  assert.equal(
    rewriteUrlForProxy('https://ghost-mail.cc/status#top'),
    '/status#top',
  );
  assert.equal(
    rewriteUrlForProxy('https://example.com/resource'),
    'https://example.com/resource',
  );
  assert.equal(rewriteUrlForProxy('/already-relative'), '/already-relative');
});

test('buildUpstreamHeaders sets GhostMail origin/host and preserves auth headers', () => {
  const headers = buildUpstreamHeaders(
    {
      host: 'localhost:3000',
      origin: 'http://localhost:3000',
      referer: 'http://localhost:3000/status',
      connection: 'keep-alive, x-custom-hop',
      'x-custom-hop': 'drop-me',
      authorization: 'Bearer tok_123',
      'x-api-key': 'gm_live_abc',
      'content-type': 'application/json',
      'x-forwarded-for': '203.0.113.5',
    },
    API_ORIGIN,
    'POST',
  );

  assert.equal(headers.get('host'), 'api.ghost-mail.cc');
  assert.equal(headers.get('origin'), SITE_ORIGIN);
  assert.equal(headers.get('referer'), `${SITE_ORIGIN}/`);
  assert.equal(headers.get('authorization'), 'Bearer tok_123');
  assert.equal(headers.get('x-api-key'), 'gm_live_abc');
  assert.equal(headers.get('content-type'), 'application/json');
  assert.equal(headers.get('x-custom-hop'), null);
  assert.equal(headers.get('x-forwarded-for'), null);
});

test('rewriteLocationHeader and rewriteSetCookieHeader keep navigation and cookies compatible', () => {
  assert.equal(rewriteLocationHeader('https://ghost-mail.cc/auth'), '/auth');
  assert.equal(
    rewriteLocationHeader('https://api.ghost-mail.cc/health'),
    '/__gm_api/health',
  );
  assert.equal(
    rewriteSetCookieHeader('sid=abc; Domain=ghost-mail.cc; Path=/; HttpOnly; SameSite=Lax', true),
    'sid=abc; Path=/; HttpOnly; Secure; SameSite=None; Partitioned',
  );
  assert.equal(
    rewriteSetCookieHeader('sid=abc; Domain=ghost-mail.cc; Path=/; HttpOnly; SameSite=Lax', false),
    'sid=abc; Path=/; HttpOnly; SameSite=Lax',
  );
});

test('sanitizeResponseHeaders strips framing/encoding blockers and handles same-origin CORS', () => {
  const upstream = new Headers({
    'content-type': 'application/json',
    'content-encoding': 'br',
    'content-length': '999',
    'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'self'",
    'access-control-allow-origin': 'https://ghost-mail.cc',
    location: 'https://ghost-mail.cc/status',
    'x-content-type-options': 'nosniff',
  });

  const result = sanitizeResponseHeaders(upstream, {
    kind: 'api',
    isSecure: true,
    requestOrigin: 'https://proxy.example.com',
    requestHost: 'proxy.example.com',
  });

  const map = new Map(result.headers);
  assert.equal(map.get('content-type'), 'application/json');
  assert.equal(map.get('x-content-type-options'), 'nosniff');
  assert.equal(map.get('location'), '/status');
  assert.equal(map.get('access-control-allow-origin'), 'https://proxy.example.com');
  assert.equal(map.get('access-control-allow-credentials'), 'true');
  assert.equal(map.has('x-frame-options'), false);
  assert.equal(map.has('content-security-policy'), false);
  assert.equal(map.has('content-encoding'), false);
  assert.equal(map.has('content-length'), false);

  assert.equal(isSameOriginMatch('https://evil.example.com', 'proxy.example.com'), false);
  assert.equal(isSameOriginMatch('https://proxy.example.com', 'proxy.example.com'), true);
});

test('rewriteHtml injects proxy shim at start of head and removes meta CSP', () => {
  const input =
    '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"><script type="module" src="/assets/app.js"></script></head><body></body></html>';
  const output = rewriteHtml(input);

  assert.equal(output.includes('http-equiv="Content-Security-Policy"'), false);
  const shimIdx = output.indexOf('data-gm-proxy-shim="1"');
  const headIdx = output.indexOf('<head>');
  const moduleIdx = output.indexOf('<script type="module"');
  assert.ok(shimIdx > headIdx);
  assert.ok(shimIdx < moduleIdx);
  assert.ok(output.includes('https://api.ghost-mail.cc'));
  assert.ok(output.includes('/__gm_api'));
});
