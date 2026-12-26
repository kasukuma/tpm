import type { Request, Response } from 'express';
import { MAX_REQUEST_BODY_BYTES, UPSTREAM_TIMEOUT_MS } from './config.ts';
import {
  buildUpstreamHeaders,
  isSameOriginMatch,
  resolveUpstreamTarget,
  rewriteHtml,
  sanitizeResponseHeaders,
} from './rewrite.ts';

function readRequestBody(req: Request, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (error: Error & { statusCode?: number }) => {
      if (settled) return;
      settled = true;
      reject(error);
    };

    req.on('data', (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.byteLength;
      if (total > maxBytes) {
        const err = new Error('Request body exceeds limit') as Error & { statusCode?: number };
        err.statusCode = 413;
        req.destroy();
        fail(err);
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });

    req.on('error', (err) => fail(err));
    req.on('aborted', () => fail(new Error('Client request aborted')));
  });
}

function getEffectiveHost(req: Request): string | undefined {
  const forwardedHost = req.headers['x-forwarded-host'];
  if (typeof forwardedHost === 'string' && forwardedHost.trim().length > 0) {
    return forwardedHost.split(',')[0].trim();
  }
  const host = req.headers.host;
  return typeof host === 'string' ? host : undefined;
}

function getIsSecure(req: Request): boolean {
  const forwardedProto = req.headers['x-forwarded-proto'];
  if (typeof forwardedProto === 'string') {
    return forwardedProto.split(',')[0].trim().toLowerCase() === 'https';
  }
  return req.secure;
}

function isBodylessStatus(status: number): boolean {
  return status === 204 || status === 205 || status === 304 || (status >= 100 && status < 200);
}

export async function handleProxyRequest(req: Request, res: Response): Promise<void> {
  const method = req.method.toUpperCase();
  const requestOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
  const requestHost = getEffectiveHost(req);
  const isSecure = getIsSecure(req);

  let target;
  try {
    target = resolveUpstreamTarget(req.originalUrl || req.url || '/');
  } catch {
    res.status(400).json({ error: 'Invalid proxy path' });
    return;
  }

  // Answer same-origin API preflight requests locally to avoid upstream origin mismatch.
  if (target.kind === 'api' && method === 'OPTIONS') {
    if (requestOrigin && isSameOriginMatch(requestOrigin, requestHost)) {
      res.setHeader('Access-Control-Allow-Origin', requestOrigin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type, Authorization, X-API-Key, X-Requested-With',
      );
      res.setHeader('Access-Control-Max-Age', '86400');
      res.setHeader('Vary', 'Origin');
    }
    res.status(204).end();
    return;
  }

  let body: Buffer | undefined;
  if (method !== 'GET' && method !== 'HEAD') {
    try {
      const raw = await readRequestBody(req, MAX_REQUEST_BODY_BYTES);
      body = raw.byteLength > 0 ? raw : undefined;
    } catch (err) {
      const status = (err as { statusCode?: number }).statusCode === 413 ? 413 : 400;
      res.status(status).json({ error: status === 413 ? 'Payload too large' : 'Invalid request body' });
      return;
    }
  }

  const upstreamHeaders = buildUpstreamHeaders(req.headers, target.origin, method);

  let upstreamRes: globalThis.Response;
  try {
    upstreamRes = await fetch(target.url, {
      method,
      headers: upstreamHeaders,
      body: body ? new Uint8Array(body) : undefined,
      redirect: 'manual',
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'TimeoutError';
    console.error('[proxy] upstream fetch failed:', target.kind, target.path, err instanceof Error ? err.message : err);
    res.status(isTimeout ? 504 : 502).json({
      error: isTimeout ? 'Upstream request timed out' : 'Failed to reach upstream server',
    });
    return;
  }

  const { headers, setCookies } = sanitizeResponseHeaders(upstreamRes.headers, {
    kind: target.kind,
    isSecure,
    requestOrigin,
    requestHost,
  });

  res.status(upstreamRes.status);
  for (const [key, value] of headers) {
    res.setHeader(key, value);
  }
  if (setCookies.length > 0) {
    res.setHeader('set-cookie', setCookies);
  }

  if (method === 'HEAD' || isBodylessStatus(upstreamRes.status)) {
    res.end();
    return;
  }

  const contentType = upstreamRes.headers.get('content-type') || '';
  const isHtml = target.kind === 'site' && contentType.toLowerCase().includes('text/html');

  try {
    if (isHtml) {
      const html = await upstreamRes.text();
      const rewritten = rewriteHtml(html);
      const buf = Buffer.from(rewritten, 'utf8');
      res.setHeader('content-type', 'text/html; charset=utf-8');
      res.setHeader('content-length', String(buf.byteLength));
      res.send(buf);
      return;
    }

    const arrayBuffer = await upstreamRes.arrayBuffer();
    const buf = Buffer.from(arrayBuffer);
    res.setHeader('content-length', String(buf.byteLength));
    res.send(buf);
  } catch (err) {
    console.error('[proxy] upstream body read failed:', target.kind, target.path, err instanceof Error ? err.message : err);
    if (!res.headersSent) {
      res.status(502).json({ error: 'Failed to read upstream response' });
    } else {
      res.end();
    }
  }
}
