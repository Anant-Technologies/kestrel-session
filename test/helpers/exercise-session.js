// What every framework example must do: sign in, register a key, protect the
// route, renew, refuse a wrong key, end on old-cookie reuse and sign out.
import assert from 'node:assert/strict';
import { generateDeviceKey, exportPublicJwk, signProof } from '../../public/session-core.js';
import { NAMESPACE } from '../../public/namespace.js';

const { subtle } = globalThis.crypto;
const BASE = `/${NAMESPACE}`;

export async function exerciseSession(url, kestrel) {
  const send = async (path, { method = 'POST', cookie, body, headers = {} } = {}) => {
    const res = await fetch(url + path, {
      method,
      headers: { ...(body && { 'Content-Type': 'application/json' }), ...(cookie && { Cookie: cookie }), ...headers },
      body: body && JSON.stringify(body),
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: res.status, json, headers: res.headers, cookie: res.headers.getSetCookie()[0]?.split(';')[0] };
  };
  const me = (cookie) => send('/api/me', { method: 'GET', cookie });
  const key = async () => {
    const keys = await generateDeviceKey(subtle);
    const jwk = await exportPublicJwk(subtle, keys.publicKey);
    return (claims) => signProof(subtle, keys.privateKey, jwk, claims);
  };

  for (const path of ['/', '/session-client.js', '/session-core.js', '/namespace.js']) {
    assert.equal((await send(path, { method: 'GET' })).status, 200, path);
  }
  assert.equal((await send('/login', { body: {} })).status, 400, 'a name is required');
  assert.deepEqual((await me()).json, { error: 'no_session' });

  const login = await send('/login', { body: { username: 'alice' } });
  assert.equal(login.status, 200);
  assert.ok(login.headers.get('secure-session-registration'), 'DBSC is offered');
  const sid = login.headers.get(`${NAMESPACE}-id`);
  const sign = await key();
  const registered = await send(`${BASE}/register`, {
    cookie: login.cookie,
    body: { proof: await sign({ sid, jti: login.headers.get(`${NAMESPACE}-challenge`) }) },
  });
  assert.equal(registered.status, 200);
  const first = registered.cookie;
  assert.deepEqual((await me(first)).json, { user: 'alice' });

  // Other spellings of the protected path must not slip past the check.
  for (const path of ['/api/me/', '/API/ME', '/api/%6de', '//api/me', '/api/me?x=1']) {
    const r = await send(path, { method: 'GET' });
    assert.ok([401, 404].includes(r.status), `${path} answered ${r.status} without a cookie`);
  }

  const challenge = async () => (await send(`${BASE}/refresh`, { body: { sid } })).json.challenge;
  const thief = await key();
  const forged = await send(`${BASE}/refresh`, { body: { sid, proof: await thief({ sid, jti: await challenge() }) } });
  assert.equal(forged.json.error, 'key_mismatch');

  const renewed = await send(`${BASE}/refresh`, { body: { sid, proof: await sign({ sid, jti: await challenge() }) } });
  assert.equal(renewed.status, 200);
  assert.deepEqual((await me(renewed.cookie)).json, { user: 'alice' });

  // Move past the grace time, then bring the old cookie back.
  const { now } = Date;
  Date.now = () => now() + (kestrel.config.rotationGraceSec + 1) * 1000;
  try {
    assert.deepEqual((await me(first)).json, { error: 'revoked' });
    assert.deepEqual((await me(renewed.cookie)).json, { error: 'no_session' }, 'the real user is signed out too');
  } finally {
    Date.now = now;
  }

  const again = await send('/login', { body: { username: 'bob' } });
  const out = await send(`${BASE}/logout`, { cookie: again.cookie });
  assert.equal(out.status, 200);
  assert.equal((await me(again.cookie)).status, 401, 'signed out');
}
