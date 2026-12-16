import { NextRequest, NextResponse } from 'next/server.js';
import { WebKernelConfig } from '../types.js';
import { Waf } from '../core/waf.js';
import { getSecurityHeaders } from '../core/headers.js';
import { RateLimiter } from '../core/rate-limiter.js';
import { TelemetryCollector } from '../core/telemetry.js';

const STATIC_ASSET_EXTENSIONS = new Set([
  'js', 'mjs', 'cjs', 'css', 'map',
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'svg', 'ico',
  'woff', 'woff2', 'ttf', 'eot', 'otf',
  'mp4', 'webm', 'mp3', 'wav', 'pdf',
]);

/**
 * Returns true only for Next.js internal paths, /favicon.ico, or paths whose
 * final segment has a known static-asset extension.
 */
export function isStaticAssetPath(pathname: string): boolean {
  if (pathname.startsWith('/_next') || pathname.startsWith('/favicon.ico')) {
    return true;
  }
  const lastSegment = pathname.split('/').pop() || '';
  const dotIndex = lastSegment.lastIndexOf('.');
  if (dotIndex <= 0) {
    return false;
  }
  const ext = lastSegment.slice(dotIndex + 1).toLowerCase();
  return STATIC_ASSET_EXTENSIONS.has(ext);
}

/**
 * Resolves the client IP address. Only trusts x-real-ip / x-forwarded-for when
 * trustedProxies is configured and matches the socket IP (or includes '*').
 */
export function resolveClientIp(request: NextRequest, trustedProxies?: string[]): string {
  const socketIp = (request as NextRequest & { ip?: string }).ip || '';
  const isTrustedProxy =
    Array.isArray(trustedProxies) &&
    trustedProxies.length > 0 &&
    (trustedProxies.includes('*') || (socketIp !== '' && trustedProxies.includes(socketIp)));

  if (!isTrustedProxy) {
    return socketIp;
  }

  return (
    request.headers.get('x-real-ip')?.trim() ||
    request.headers.get('x-forwarded-for')?.split(',')[0].trim() ||
    socketIp
  );
}

let warnedNoClientIp = false;

export function createWebKernelMiddleware(config: WebKernelConfig = {}) {
  const waf = new Waf(config.waf);
  const rateLimiter = config.rateLimit?.enabled !== false ? new RateLimiter(config.rateLimit) : null;
  const securityHeaders = getSecurityHeaders(config.securityHeaders ?? true);
  // The dashboard and the SDK Hub hand out a "pairing secret"; older docs called it the HMAC
  // secret. Accept either name so the middleware is never silently left switched off.
  const hmacSecret =
    ((config as Record<string, unknown>).hmacSecret as string | undefined) ||
    config.pairingSecret ||
    process.env.WEBKERNELAI_HMAC_SECRET ||
    process.env.WEBKERNELAI_PAIRING_SECRET ||
    '';
  const apiUrl = config.apiUrl || process.env.WEBKERNELAI_API_URL || 'https://api.webkernelai.com';
  const siteId = config.siteId || process.env.WEBKERNELAI_SITE_ID || '';
  const telemetry =
    apiUrl && siteId && hmacSecret
      ? new TelemetryCollector(apiUrl, siteId, hmacSecret)
      : null;

  const trustedProxies =
    config.trustedProxies ??
    (process.env.WEBKERNELAI_TRUSTED_PROXIES
      ? process.env.WEBKERNELAI_TRUSTED_PROXIES.split(',').map((s) => s.trim()).filter(Boolean)
      : undefined);

  return async function webKernelMiddleware(request: NextRequest) {
    // Connected-Only Gate: bypass protection until siteId & hmacSecret are configured
    if (!siteId || !hmacSecret) {
      return NextResponse.next();
    }
    const { pathname, searchParams } = request.nextUrl;

    // Skip Next.js internal static assets & known static file extensions
    if (isStaticAssetPath(pathname)) {
      return NextResponse.next();
    }

    const clientIp = resolveClientIp(request, trustedProxies);

    // 1. Rate Limiting Check
    // Next.js 15 removed request.ip, so without trustedProxies there may be no IP at all.
    // Counting every visitor under one empty key would let one client rate-limit everybody,
    // so skip rate limiting until a trusted proxy (for example ['*'] on Vercel) is configured.
    if (rateLimiter && !clientIp && !warnedNoClientIp) {
      warnedNoClientIp = true;
      console.warn('[WebKernelAI] Rate limiting is off: no client IP. Set trustedProxies (or WEBKERNELAI_TRUSTED_PROXIES) to your proxy, e.g. "*" on Vercel.');
    }
    if (rateLimiter && clientIp) {
      const { allowed } = rateLimiter.check(clientIp);
      if (!allowed) {
        telemetry?.recordRequest({
          request_id: `req_${Math.random().toString(36).slice(2, 12)}`,
          timestamp: new Date().toISOString(),
          method: request.method,
          path: pathname,
          query_param_names: Array.from(searchParams.keys()).slice(0, 30),
          client_ip: clientIp,
          user_agent: request.headers.get('user-agent') || '',
          response_status: 429,
          outcome: 'RATE_LIMITED',
          threat_category: 'rate_limit',
          severity: 'medium',
          mitigation_action: 'rate_limit',
          block_reason: 'Rate limit exceeded',
        });
        return new NextResponse(
          JSON.stringify({
            error: 'Too Many Requests',
            message: 'Rate limit exceeded. Protected by WebKernelAI.',
          }),
          {
            status: 429,
            headers: {
              'Content-Type': 'application/json',
              'X-RateLimit-Remaining': '0',
              'Retry-After': '60',
              ...securityHeaders,
            },
          }
        );
      }
    }

    // 2. Embedded WAF Threat Inspection
    if (config.waf?.enabled !== false) {
      const threat = waf.inspect(pathname, searchParams, clientIp);

      if (threat.blocked) {
        if (config.waf?.mode === 'monitor') {
          // In monitor mode, pass threat tags downstream
          const requestHeaders = new Headers(request.headers);
          requestHeaders.set('x-webkernelai-threat-detected', '1');
          requestHeaders.set('x-webkernelai-threat-type', threat.type || 'unknown');

          const response = NextResponse.next({
            request: { headers: requestHeaders },
          });
          applyHeaders(response, securityHeaders);
          return response;
        }

        // In block mode, deny request immediately with 403 Forbidden
        telemetry?.recordRequest({
          request_id: `req_${Math.random().toString(36).slice(2, 12)}`,
          timestamp: new Date().toISOString(),
          method: request.method,
          path: pathname,
          query_param_names: Array.from(searchParams.keys()).slice(0, 30),
          client_ip: clientIp,
          user_agent: request.headers.get('user-agent') || '',
          response_status: 403,
          outcome: 'BLOCKED',
          threat_category: threat.type || 'waf_block',
          severity: 'high',
          mitigation_action: 'block',
          block_reason: `WAF rule matched: ${threat.type || 'unknown'}`,
        });
        return new NextResponse(
          JSON.stringify({
            error: 'Forbidden',
            message: 'Suspicious payload detected by WebKernelAI WAF.',
            threat_type: threat.type,
            reference_id: Math.random().toString(36).substring(2, 10).toUpperCase(),
          }),
          {
            status: 403,
            headers: {
              'Content-Type': 'application/json',
              'X-WebKernelAI-Blocked': 'true',
              ...securityHeaders,
            },
          }
        );
      }
    }

    // 3. Continue Request and Apply Production Security Headers
    telemetry?.recordRequest({
      request_id: `req_${Math.random().toString(36).slice(2, 12)}`,
      timestamp: new Date().toISOString(),
      method: request.method,
      path: pathname,
      query_param_names: Array.from(searchParams.keys()).slice(0, 30),
      client_ip: clientIp,
      user_agent: request.headers.get('user-agent') || '',
      response_status: 200,
      outcome: 'ALLOWED',
    });
    const response = NextResponse.next();
    applyHeaders(response, securityHeaders);
    return response;
  };
}

function applyHeaders(response: NextResponse, headers: Record<string, string>): void {
  for (const [key, value] of Object.entries(headers)) {
    if (!response.headers.has(key)) {
      response.headers.set(key, value);
    }
  }
}
