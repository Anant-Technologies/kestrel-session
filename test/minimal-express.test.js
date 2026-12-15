// The minimal Express example (examples/minimal-express) starts and protects its route.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { app, kestrel } from '../examples/minimal-express/server.js';

test('the minimal example signs in and protects /api/me', async (t) => {
  const server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}`;

  for (const path of ['/', '/session-client.js', '/session-core.js', '/namespace.js']) {
    assert.equal((await fetch(url + path)).status, 200, path);
  }
  assert.equal((await fetch(`${url}/api/me`)).status, 401);

  const login = await fetch(`${url}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'alice' }),
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.getSetCookie()[0].split(';')[0];
  assert.ok(cookie.startsWith(`${kestrel.config.cookieName}=`));
  const me = await fetch(`${url}/api/me`, { headers: { Cookie: cookie } });
  assert.deepEqual(await me.json(), { user: 'alice' });
});
