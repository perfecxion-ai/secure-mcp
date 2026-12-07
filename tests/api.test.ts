import { test } from 'node:test';
import type { TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import { fixture, text } from './helpers.js';

async function listen(t: TestContext, server: Server) {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(
    () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  );
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  return `http://127.0.0.1:${address.port}`;
}

test('fixed-destination API tool refuses redirects, arbitrary URL arguments, and oversized output', async (t) => {
  let otherConnections = 0;
  const other = createServer((_request, response) => response.end('other'));
  other.on('connection', () => otherConnections++);
  const otherUrl = (await listen(t, other)) + '/other';
  let mode = 'normal';
  const calls: string[] = [];
  const upstream = createServer((request, response) => {
    calls.push(`${request.method} ${request.url}`);
    assert.equal(request.headers.authorization, undefined);
    if (mode === 'redirect') {
      response.writeHead(302, { location: otherUrl }).end();
      return;
    }
    response.end(mode === 'large' ? 'x'.repeat(2048) : '{"status":"ok"}');
  });
  const url = (await listen(t, upstream)) + '/status';
  const { runtime, principal } = await fixture(t, {
    config: {
      allowedTools: ['api_read'],
      localScopes: ['api:read'],
      api: { url, maxBytes: 1024 },
    },
  });
  assert.equal(text(await runtime.invoke(principal, 'api_read', {})), '{"status":"ok"}');
  assert.equal(
    text(await runtime.invoke(principal, 'api_read', { url: otherUrl })),
    'invalid_input',
  );
  assert.equal(text(await runtime.invoke({ ...principal, scopes: [] }, 'api_read', {})), 'denied');
  assert.deepEqual(calls, ['GET /status']);
  assert.equal(otherConnections, 0);
  mode = 'redirect';
  assert.equal(text(await runtime.invoke(principal, 'api_read', {})), 'upstream_failed');
  assert.deepEqual(calls, ['GET /status', 'GET /status']);
  assert.equal(otherConnections, 0);
  mode = 'large';
  assert.equal(text(await runtime.invoke(principal, 'api_read', {})), 'output_too_large');
  assert.deepEqual(calls, ['GET /status', 'GET /status', 'GET /status']);
  // Exercise the same listener so zero connections above is a meaningful observation.
  assert.equal(await (await fetch(otherUrl)).text(), 'other');
  assert.equal(otherConnections, 1);
});
