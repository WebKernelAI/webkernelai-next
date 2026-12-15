import assert from 'node:assert/strict';
import { NextRequest } from 'next/server.js';
import {
  createWebKernelMiddleware,
  isStaticAssetPath,
  resolveClientIp,
} from '../src/middleware/index.js';

function makeRequest(
  url: string,
  options: { headers?: Record<string, string>; ip?: string } = {}
): NextRequest {
  const req = new NextRequest(url, { headers: options.headers });
  if (options.ip !== undefined) {
    Object.defineProperty(req, 'ip', { value: options.ip, configurable: true });
  }
  return req;
}

// 1. isStaticAssetPath tests
assert.equal(isStaticAssetPath('/_next/static/chunks/main.js'), true);
assert.equal(isStaticAssetPath('/favicon.ico'), true);
assert.equal(isStaticAssetPath('/assets/app.js'), true);
assert.equal(isStaticAssetPath('/styles/main.CSS'), true);
assert.equal(isStaticAssetPath('/fonts/inter.woff2'), true);
assert.equal(isStaticAssetPath('/images/logo.png'), true);

assert.equal(isStaticAssetPath('/sitemap.xml'), false);
assert.equal(isStaticAssetPath('/api/v1.0/x'), false);
assert.equal(isStaticAssetPath('/blog/post.v2'), false);
assert.equal(isStaticAssetPath('/search'), false);
assert.equal(isStaticAssetPath('/.env'), false);
assert.equal(isStaticAssetPath('/.git/config'), false);

// 2. resolveClientIp tests
const spoofedReq = makeRequest('https://example.com/search', {
  ip: '127.0.0.1',
  headers: {
    'x-real-ip': '10.0.0.99',
    'x-forwarded-for': '10.0.0.88, 10.0.0.1',
  },
});

assert.equal(resolveClientIp(spoofedReq), '127.0.0.1');
assert.equal(resolveClientIp(spoofedReq, []), '127.0.0.1');
assert.equal(resolveClientIp(spoofedReq, ['10.1.1.1']), '127.0.0.1');
assert.equal(resolveClientIp(spoofedReq, ['127.0.0.1']), '10.0.0.99');
assert.equal(resolveClientIp(spoofedReq, ['*']), '10.0.0.99');

const xffOnlyReq = makeRequest('https://example.com/search', {
  ip: '127.0.0.1',
  headers: { 'x-forwarded-for': '203.0.113.5, 127.0.0.1' },
});
assert.equal(resolveClientIp(xffOnlyReq, ['127.0.0.1']), '203.0.113.5');

// 3. Middleware end-to-end tests
async function runMiddlewareTests() {
  const middleware = createWebKernelMiddleware({
    siteId: 'site_test',
    hmacSecret: 'secret_test',
    rateLimit: { enabled: true, requestsPerMinute: 3, burstLimit: 3 },
  } as Record<string, unknown>);

  // Dotted non-asset paths must be inspected by WAF
  for (const path of [
    '/sitemap.xml?q=<script>',
    '/api/v1.0/x?q=<script>',
    '/blog/post.v2?q=union%20select%201',
  ]) {
    const res = await middleware(makeRequest(`https://example.com${path}`, { ip: '198.51.100.1' }));
    assert.equal(res.status, 403, `Expected 403 for ${path}`);
    assert.equal(res.headers.get('x-webkernelai-blocked'), 'true');
  }

  // Real static asset should skip WAF
  const assetRes = await middleware(
    makeRequest('https://example.com/assets/app.js?q=<script>', { ip: '198.51.100.2' })
  );
  assert.equal(assetRes.status, 200);

  // Rotating X-Forwarded-For without trustedProxies must not bypass rate limit
  const statuses: number[] = [];
  for (let i = 0; i < 5; i++) {
    const res = await middleware(
      makeRequest('https://example.com/search', {
        ip: '198.51.100.10',
        headers: { 'x-forwarded-for': `10.9.9.${i}` },
      })
    );
    statuses.push(res.status);
  }
  assert.deepEqual(statuses, [200, 200, 200, 429, 429]);

  console.log('All middleware tests passed.');
}

runMiddlewareTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
