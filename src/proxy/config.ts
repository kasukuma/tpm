export const SITE_ORIGIN = 'https://ghost-mail.cc';
export const API_ORIGIN = 'https://api.ghost-mail.cc';
export const API_PROXY_PREFIX = '/__gm_api';

export const ALLOWED_UPSTREAM_ORIGINS: ReadonlySet<string> = new Set([
  SITE_ORIGIN,
  API_ORIGIN,
]);

export const MAX_REQUEST_BODY_BYTES = 25 * 1024 * 1024;
export const UPSTREAM_TIMEOUT_MS = 25_000;

export const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'host',
]);

export const STRIPPED_RESPONSE_HEADERS: ReadonlySet<string> = new Set([
  ...HOP_BY_HOP_HEADERS,
  'content-encoding',
  'content-length',
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'alt-svc',
  'strict-transport-security',
  'report-to',
  'nel',
]);
