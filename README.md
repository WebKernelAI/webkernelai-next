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
```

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

## License
MIT
