# @webkernelai/next

Official **WebKernelAI** Security, WAF, Rate Limiting, and Request Telemetry SDK for **Next.js (App Router & Middleware)**.

## Installation

```bash
npm install @webkernelai/next
```

## Environment Variables

```env
WEBKERNELAI_SITE_ID=your_site_id
WEBKERNELAI_HMAC_SECRET=your_hmac_secret
WEBKERNELAI_API_URL=https://api.webkernelai.com

# Needed for rate limiting on Next.js 15+ (see below)
WEBKERNELAI_TRUSTED_PROXIES=*
```

The middleware stays inactive until `WEBKERNELAI_SITE_ID` and `WEBKERNELAI_HMAC_SECRET` are set.

### Client IP and rate limiting

Next.js 15 no longer gives middleware the visitor's IP (`request.ip` was removed), so the SDK reads it from `X-Real-IP` / `X-Forwarded-For`. Those headers can be faked, so they're only used when you say which proxy sets them:

- **Vercel, or any host that is only reachable through its proxy:** `WEBKERNELAI_TRUSTED_PROXIES=*` (or `trustedProxies: ['*']`).
- **Your own proxy or load balancer:** list its IPs, e.g. `WEBKERNELAI_TRUSTED_PROXIES=10.0.0.5,10.0.0.6`.

If the SDK can't determine a visitor's IP, it skips rate limiting and logs one warning, instead of counting every visitor as the same client. The WAF and security headers still apply.

## Quick Start

### 1. Middleware (`middleware.ts`)

```ts
import { createWebKernelMiddleware } from '@webkernelai/next/middleware';

export const middleware = createWebKernelMiddleware({
  apiUrl: process.env.WEBKERNELAI_API_URL,
  siteId: process.env.WEBKERNELAI_SITE_ID,
  waf: { enabled: true, mode: 'block' },
  rateLimit: { enabled: true, requestsPerMinute: 120 },
  securityHeaders: true,
  trustedProxies: ['*'], // only when your app is reachable solely through its proxy (e.g. Vercel)
});

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
```

### 2. Cloud Control Endpoint (`app/api/webkernelai/route.ts`)

```ts
import { createWebKernelApiHandler } from '@webkernelai/next/api';

export const { GET, POST } = createWebKernelApiHandler({
  siteId: process.env.WEBKERNELAI_SITE_ID!,
  hmacSecret: process.env.WEBKERNELAI_HMAC_SECRET!,
});
```

## Features
- **Layer-7 WAF**: SQLi, XSS, Path Traversal, RCE, and WordPress probe filtering.
- **Real-Time Telemetry**: Non-blocking, HMAC-SHA256 signed request & threat streaming to WebKernelAI Cloud.
- **Security Headers**: Automatic `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Strict-Transport-Security`, and `CSP`.
- **Zero-Trust Redaction**: Sensitive query values, cookies, and auth headers are never stored.

## Changelog

### 1.1.1
- **Fixed:** on Next.js 15+, where `request.ip` no longer exists, every visitor was counted under one rate-limit key, so one client could get everyone rate-limited. Rate limiting now needs a known client IP (see "Client IP and rate limiting").
- The control endpoint now reports the package version consistently.

## License
MIT
