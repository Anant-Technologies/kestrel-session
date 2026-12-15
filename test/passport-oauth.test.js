// The redirect sign-in example (examples/minimal-passport/oauth-server.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createApp } from '../examples/minimal-passport/oauth-server.js';
import { generateDeviceKey, exportPublicJwk, signProof } from '../public/session-core.js';
import { NAMESPACE } from '../public/namespace.js';

const { subtle } = globalThis.crypto;

test('a redirect sign-in registers a key from the callback page', async (t) => {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}`;
  const { app, kestrel } = createApp({ baseUrl: url, kestrelOptions: { secureCookies: false } });
  server.on('request', app);

  const jar = new Map(); // a browser's cookies
  const cookies = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
  const send = async (path, { method = 'GET', cookie = cookies(), body } = {}) => {
    const res = await fetch(new URL(path, url), {
      method,
      redirect: 'manual',
      headers: { Cookie: cookie, ...(body && { 'Content-Type': 'application/json' }) },
      body: body && JSON.stringify(body),
    });
    for (const c of res.headers.getSetCookie()) {
      const [name, value] = c.split(';')[0].split(/=(.*)/);
      jar.set(name, value);
    }
    return { status: res.status, headers: res.headers, location: res.headers.get('location'), text: await res.text() };
  };

  const toProvider = await send('/auth/login');
  assert.equal(toProvider.status, 302);
  const back = (await send(`${toProvider.location}&as=alice`)).location;

  const forged = new URL(back);
  forged.searchParams.set('state', 'wrong');
  assert.equal((await send(forged.href)).location, '/', 'a callback with another state is refused');

  // The refused callback used up the stored state, so sign in again.
  const again = (await send('/auth/login')).location;
  const callback = await send((await send(`${again}&as=alice`)).location);
  assert.equal(callback.status, 200);
  assert.equal(callback.headers.get('cache-control'), 'no-store');

  const { sid, challenge } = JSON.parse(/id="registration">(.*?)<\/script>/.exec(callback.text)[1]);
  const keys = await generateDeviceKey(subtle);
  const jwk = await exportPublicJwk(subtle, keys.publicKey);
  const proof = await signProof(subtle, keys.privateKey, jwk, { sid, jti: challenge });
  assert.equal((await send(`/${NAMESPACE}/register`, { method: 'POST', body: { proof } })).status, 200);

  assert.deepEqual(JSON.parse((await send('/api/me')).text), { user: 'alice' });
  const passportOnly = `connect.sid=${jar.get('connect.sid')}`;
  assert.equal(JSON.parse((await send('/api/me', { cookie: passportOnly })).text).error, 'no_session');

  assert.equal((await send('/logout', { method: 'POST' })).status, 200);
  assert.equal((await send('/api/me')).status, 401);
  assert.equal((await kestrel.stats()).revoked, 1);
});
