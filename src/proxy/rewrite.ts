import type { IncomingHttpHeaders } from 'node:http';
import {
  ALLOWED_UPSTREAM_ORIGINS,
  API_ORIGIN,
  API_PROXY_PREFIX,
  HOP_BY_HOP_HEADERS,
  SITE_ORIGIN,
  STRIPPED_RESPONSE_HEADERS,
} from './config.ts';

export type UpstreamKind = 'site' | 'api';

export interface ResolvedTarget {
  kind: UpstreamKind;
  origin: string;
  url: string;
  path: string;
}

export interface SanitizedHeadersResult {
  headers: Array<[string, string]>;
  setCookies: string[];
}

function isApiPrefixPath(pathname: string): boolean {
  return pathname === API_PROXY_PREFIX || pathname.startsWith(`${API_PROXY_PREFIX}/`);
}

function normalizeLeadingSlash(rawPath: string): string {
  const withLeadingSlash = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
  // Collapse leading multiple slashes so "//evil.com" cannot be parsed as a protocol-relative URL.
  return withLeadingSlash.replace(/^\/+/, '/');
}

export function resolveUpstreamTarget(rawOriginalUrl: string): ResolvedTarget {
  const safeInput = typeof rawOriginalUrl === 'string' && rawOriginalUrl.length > 0
    ? rawOriginalUrl
    : '/';

  const queryIndex = safeInput.indexOf('?');
  const rawPathname = queryIndex >= 0 ? safeInput.slice(0, queryIndex) : safeInput;
  const search = queryIndex >= 0 ? safeInput.slice(queryIndex) : '';
  const normalizedPathname = normalizeLeadingSlash(rawPathname);

  const isApi = isApiPrefixPath(normalizedPathname);
  const kind: UpstreamKind = isApi ? 'api' : 'site';
  const origin = isApi ? API_ORIGIN : SITE_ORIGIN;

  const strippedPath = isApi
    ? normalizedPathname.slice(API_PROXY_PREFIX.length) || '/'
    : normalizedPathname;
  const safeUpstreamPath = normalizeLeadingSlash(strippedPath);

  const parsed = new URL(`${safeUpstreamPath}${search}`, origin);
  if (!ALLOWED_UPSTREAM_ORIGINS.has(parsed.origin) || parsed.origin !== origin) {
    throw new Error('Disallowed upstream target origin');
  }

  return {
    kind,
    origin,
    url: parsed.toString(),
    path: `${parsed.pathname}${parsed.search}`,
  };
}

export function rewriteUrlForProxy(rawUrl: string): string {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return rawUrl;
  }

  if (rawUrl.startsWith('/') || rawUrl.startsWith('#') || rawUrl.startsWith('?')) {
    return rawUrl;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return rawUrl;
  }

  if (parsed.origin === API_ORIGIN) {
    return `${API_PROXY_PREFIX}${parsed.pathname}${parsed.search}${parsed.hash}`;
  }

  if (parsed.origin === SITE_ORIGIN) {
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  }

  return rawUrl;
}

export function buildUpstreamHeaders(
  incomingHeaders: IncomingHttpHeaders,
  targetOrigin: string,
  method: string,
): Headers {
  const headers = new Headers();
  const targetHost = new URL(targetOrigin).host;

  const connectionTokens = new Set<string>();
  const connectionHeader = incomingHeaders.connection;
  if (typeof connectionHeader === 'string') {
    for (const token of connectionHeader.split(',')) {
      const normalized = token.trim().toLowerCase();
      if (normalized) connectionTokens.add(normalized);
    }
  }

  for (const [rawKey, rawValue] of Object.entries(incomingHeaders)) {
    const key = rawKey.toLowerCase();
    if (
      rawValue === undefined ||
      HOP_BY_HOP_HEADERS.has(key) ||
      connectionTokens.has(key) ||
      key === 'origin' ||
      key === 'referer' ||
      key === 'content-length' ||
      key === 'accept-encoding' ||
      key.startsWith('x-forwarded-') ||
      key === 'forwarded' ||
      key === 'cf-connecting-ip' ||
      key === 'cf-ray' ||
      key === 'cf-visitor' ||
      key === 'cf-ipcountry'
    ) {
      continue;
    }

    if (Array.isArray(rawValue)) {
      for (const value of rawValue) {
        headers.append(key, value);
      }
    } else {
      headers.set(key, rawValue);
    }
  }

  headers.set('host', targetHost);
  headers.set('origin', SITE_ORIGIN);
  headers.set('referer', `${SITE_ORIGIN}/`);
  // Let Node fetch negotiate standard compression that it transparently decodes.
  headers.set('accept-encoding', 'gzip, deflate, br');

  if (method.toUpperCase() === 'GET' || method.toUpperCase() === 'HEAD') {
    headers.delete('content-type');
  }

  return headers;
}

export function rewriteLocationHeader(location: string): string {
  return rewriteUrlForProxy(location);
}

export function rewriteSetCookieHeader(cookieValue: string, isSecure: boolean): string {
  const parts = cookieValue
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part.length > 0)
    .filter((part) => !/^domain=/i.test(part));

  if (!isSecure) {
    return parts
      .filter((part) => !/^partitioned$/i.test(part))
      .join('; ');
  }

  const filtered = parts.filter(
    (part) =>
      !/^samesite=/i.test(part) &&
      !/^secure$/i.test(part) &&
      !/^partitioned$/i.test(part),
  );
  filtered.push('Secure', 'SameSite=None', 'Partitioned');
  return filtered.join('; ');
}

export function isSameOriginMatch(
  requestOriginHeader: string | undefined,
  requestHostHeader: string | undefined,
): boolean {
  if (!requestOriginHeader || !requestHostHeader) {
    return false;
  }
  try {
    const parsedOrigin = new URL(requestOriginHeader);
    return parsedOrigin.host.toLowerCase() === requestHostHeader.toLowerCase();
  } catch {
    return false;
  }
}

export function sanitizeResponseHeaders(
  upstreamHeaders: Headers,
  options: {
    kind: UpstreamKind;
    isSecure: boolean;
    requestOrigin?: string;
    requestHost?: string;
  },
): SanitizedHeadersResult {
  const headers: Array<[string, string]> = [];
  const rawSetCookies =
    typeof upstreamHeaders.getSetCookie === 'function'
      ? upstreamHeaders.getSetCookie()
      : (() => {
          const single = upstreamHeaders.get('set-cookie');
          return single ? [single] : [];
        })();

  const setCookies = rawSetCookies.map((cookie) =>
    rewriteSetCookieHeader(cookie, options.isSecure),
  );

  upstreamHeaders.forEach((value, rawKey) => {
    const key = rawKey.toLowerCase();
    if (key === 'set-cookie' || STRIPPED_RESPONSE_HEADERS.has(key)) {
      return;
    }

    if (key.startsWith('access-control-')) {
      return;
    }

    if (key === 'location') {
      headers.push([key, rewriteLocationHeader(value)]);
      return;
    }

    headers.push([key, value]);
  });

  // For same-origin proxied API traffic, reflect the caller Origin only when it matches our host.
  if (
    options.kind === 'api' &&
    isSameOriginMatch(options.requestOrigin, options.requestHost) &&
    options.requestOrigin
  ) {
    headers.push(['access-control-allow-origin', options.requestOrigin]);
    headers.push(['access-control-allow-credentials', 'true']);
    headers.push([
      'access-control-allow-methods',
      'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    ]);
    headers.push([
      'access-control-allow-headers',
      'Content-Type, Authorization, X-API-Key, X-Requested-With',
    ]);
    headers.push(['vary', 'Origin']);
  }

  return { headers, setCookies };
}

export function buildClientShimScript(): string {
  // Static runtime shim with zero user-input interpolation.
  return `<script data-gm-proxy-shim="1">
(function () {
  var API_ORIGIN = "https://api.ghost-mail.cc";
  var SITE_ORIGIN = "https://ghost-mail.cc";
  var API_PREFIX = "/__gm_api";

  function rewrite(raw) {
    if (typeof raw !== "string" || !raw) return raw;
    if (raw.charAt(0) === "/" || raw.charAt(0) === "#" || raw.charAt(0) === "?") return raw;
    try {
      var parsed = new URL(raw, window.location.href);
      if (parsed.origin === API_ORIGIN) {
        return API_PREFIX + parsed.pathname + parsed.search + parsed.hash;
      }
      if (parsed.origin === SITE_ORIGIN) {
        return parsed.pathname + parsed.search + parsed.hash;
      }
      return raw;
    } catch (_) {
      return raw;
    }
  }

  if (typeof window.fetch === "function") {
    var origFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
      if (typeof input === "string") {
        return origFetch(rewrite(input), init);
      }
      if (typeof URL !== "undefined" && input instanceof URL) {
        return origFetch(rewrite(input.toString()), init);
      }
      if (typeof Request !== "undefined" && input instanceof Request) {
        var nextUrl = rewrite(input.url);
        if (nextUrl !== input.url) {
          var nextReq = new Request(nextUrl, input);
          return origFetch(nextReq, init);
        }
      }
      return origFetch(input, init);
    };
  }

  if (typeof XMLHttpRequest !== "undefined" && XMLHttpRequest.prototype && XMLHttpRequest.prototype.open) {
    var origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      var args = Array.prototype.slice.call(arguments);
      if (typeof url === "string") {
        args[1] = rewrite(url);
      } else if (typeof URL !== "undefined" && url instanceof URL) {
        args[1] = rewrite(url.toString());
      }
      return origOpen.apply(this, args);
    };
  }

  if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {
    var origBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (url, data) {
      var target = typeof url === "string" ? rewrite(url) : url;
      return origBeacon(target, data);
    };
  }

  if (typeof window.EventSource === "function") {
    var OrigEventSource = window.EventSource;
    var ProxiedEventSource = function (url, config) {
      var nextUrl = typeof url === "string" ? rewrite(url) : url;
      return config !== undefined ? new OrigEventSource(nextUrl, config) : new OrigEventSource(nextUrl);
    };
    ProxiedEventSource.prototype = OrigEventSource.prototype;
    ProxiedEventSource.CONNECTING = OrigEventSource.CONNECTING;
    ProxiedEventSource.OPEN = OrigEventSource.OPEN;
    ProxiedEventSource.CLOSED = OrigEventSource.CLOSED;
    window.EventSource = ProxiedEventSource;
  }
})();
</script>`;
}

export function rewriteHtml(html: string): string {
  // Strip meta CSP tags so the reverse-proxy client shim and proxied API calls are not blocked.
  const withoutMetaCsp = html.replace(
    /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi,
    '',
  );

  const shim = buildClientShimScript();
  const headMatch = /<head\b[^>]*>/i.exec(withoutMetaCsp);
  if (headMatch) {
    const insertAt = headMatch.index + headMatch[0].length;
    return `${withoutMetaCsp.slice(0, insertAt)}${shim}${withoutMetaCsp.slice(insertAt)}`;
  }

  return `${shim}${withoutMetaCsp}`;
}
