// The Passport example (examples/minimal-passport): a copied cookie must not be enough.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../examples/minimal-passport/server.js';
import { generateDeviceKey, exportPublicJwk, signProof } from '../public/session-core.js';
import { NAMESPACE } from '../public/namespace.js';

const { subtle } = globalThis.crypto;
const BASE = `/${NAMESPACE}`;

async function setup(t) {
  const s = { clock: Date.now() };
  const { app, kestrel } = createApp({ kestrelOptions: { now: () => s.clock, secureCookies: false } });
  s.kestrel = kestrel;
  const server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}`;

  s.send = async (method, path, { cookies = [], body } = {}) => {
    const res = await fetch(url + path, {
      method,
      headers: { 'Content-Type': 'application/json', Cookie: cookies.filter(Boolean).join('; ') },
      body: body && JSON.stringify(body),
    });
    const set = res.headers.getSetCookie().map((c) => c.split(';')[0]);
    return {
      status: res.status,
      json: await res.json().catch(() => null),
      headers: res.headers,
      passport: set.find((c) => c.startsWith('connect.sid=')),
      bound: set.find((c) => c.startsWith(`${kestrel.config.cookieName}=`)),
    };
  };

  /** Sign in through Passport and register a device key. */
  s.user = async (name) => {
    const login = await s.send('POST', '/login', { body: { username: name, password: 'x' } });
    assert.equal(login.status, 200);
    const sid = login.headers.get(`${NAMESPACE}-id`);
    const keys = await generateDeviceKey(subtle);
    const jwk = await exportPublicJwk(subtle, keys.publicKey);
    const sign = (jti) => signProof(subtle, keys.privateKey, jwk, { jti, sid });
    const registered = await s.send('POST', `${BASE}/register`, {
      cookies: [login.bound],
      body: { proof: await sign(login.headers.get(`${NAMESPACE}-challenge`)) },
    });
    assert.equal(registered.status, 200);
    const user = { sid, passport: login.passport, bound: registered.bound };
    user.renew = async () => {
      const { json } = await s.send('POST', `${BASE}/refresh`, { body: { sid } });
      const r = await s.send('POST', `${BASE}/refresh`, { body: { sid, proof: await sign(json.challenge) } });
      assert.equal(r.status, 200);
      user.bound = r.bound;
    };
    return user;
  };
  s.me = (...cookies) => s.send('GET', '/api/me', { cookies });
  return s;
}

test('a signed-in request needs both cookies', async (t) => {
  const s = await setup(t);
  const a = await s.user('alice');
  assert.deepEqual((await s.me(a.passport, a.bound)).json, { user: 'alice' });
  assert.equal((await s.me(a.passport)).json.error, 'no_session', 'the Passport cookie alone is refused');
  assert.equal((await s.me(a.bound)).json.error, 'not_signed_in', 'the bound cookie alone is refused');
});

test('cookies from two sign-ins cannot be mixed', async (t) => {
  const s = await setup(t);
  const a = await s.user('alice');
  const other = await s.user('mallory');
  assert.equal((await s.me(a.passport, other.bound)).json.error, 'session_mismatch');
  const again = await s.user('alice');
  assert.equal((await s.me(a.passport, again.bound)).json.error, 'session_mismatch', 'the same user, another sign-in');
});

test('copied cookies stop at expiry, and the real browser carries on', async (t) => {
  const s = await setup(t);
  const a = await s.user('alice');
  const copy = [a.passport, a.bound];
  s.clock += s.kestrel.config.cookieTtlSec * 1000 + 1;
  assert.equal((await s.me(...copy)).json.error, 'session_expired');
  await a.renew();
  assert.equal((await s.me(a.passport, a.bound)).status, 200, 'being refused did not end the Passport session');
});

test('reusing an old cookie ends both sessions', async (t) => {
  const s = await setup(t);
  const a = await s.user('alice');
  const copy = [a.passport, a.bound];
  await a.renew();
  s.clock += (s.kestrel.config.rotationGraceSec + 1) * 1000;
  assert.equal((await s.me(...copy)).json.error, 'revoked');
  assert.equal((await s.me(a.passport, a.bound)).json.error, 'revoked', 'the real user is signed out too');
  assert.equal((await s.me(a.passport, a.bound)).json.error, 'not_signed_in', 'Passport\'s session is gone');
});

test('signing out ends both sessions', async (t) => {
  const s = await setup(t);
  const a = await s.user('alice');
  assert.equal((await s.send('POST', '/logout', { cookies: [a.passport] })).status, 200);
  assert.equal((await s.me(a.passport, a.bound)).json.error, 'not_signed_in');
  assert.equal((await s.kestrel.stats()).revoked, 1);
});
