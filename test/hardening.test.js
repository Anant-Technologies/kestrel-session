// Registration secret, hashed tokens, rate limit, signed actions, signed logout.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { createKestrel, NAMESPACE, RedisStore } from '../src/index.js';
import { EXTEND, FENCED_DEL, FENCED_GETDEL, FENCED_SET, RELEASE } from '../src/redis-store.js';
import { generateDeviceKey, exportPublicJwk, signProof } from '../public/session-core.js';

const { subtle } = globalThis.crypto;
const BASE = `/${NAMESPACE}`;

async function setup(t, opts = {}) {
  const s = { clock: Date.now(), risks: [] };
  s.kestrel = createKestrel({
    now: () => s.clock, secureCookies: false, onRisk: (ev) => s.risks.push(ev), ...opts,
  });
  const app = express();
  app.use(BASE, s.kestrel.router);
  app.post('/login', s.kestrel.rateLimit, async (req, res) => {
    res.json({ sid: (await s.kestrel.startSession(req, res, 'u')).id });
  });
  app.post('/transfer', s.kestrel.requireProof, (req, res) => res.json({ ok: true }));
  app.get('/me', s.kestrel.requireSession, (req, res) => res.json({ ok: true }));
  const server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}`;

  s.send = async (method, path, { cookie, body, headers = {} } = {}) => {
    const res = await fetch(url + path, {
      method,
      headers: { 'Content-Type': 'application/json', ...(cookie && { Cookie: cookie }), ...headers },
      body: body && JSON.stringify(body),
    });
    const json = await res.json().catch(() => null);
    return { status: res.status, json, headers: res.headers, cookie: res.headers.get('set-cookie')?.split(';')[0] };
  };
  /** Log in and register a device key. */
  s.user = async () => {
    const login = await s.send('POST', '/login');
    const keys = await generateDeviceKey(subtle);
    const jwk = await exportPublicJwk(subtle, keys.publicKey);
    const c = { sid: login.json.sid };
    c.sign = (claims, typ) => signProof(subtle, keys.privateKey, jwk, { sid: c.sid, ...claims }, typ);
    const jti = login.headers.get(`${NAMESPACE}-challenge`);
    const r = await s.send('POST', `${BASE}/register`, { cookie: login.cookie, body: { proof: await c.sign({ jti }) } });
    assert.equal(r.status, 200);
    c.cookie = r.cookie;
    c.challenge = async () => (await s.send('POST', `${BASE}/refresh`, { body: { sid: c.sid } })).json.challenge;
    c.action = async (claims = {}, typ = `${NAMESPACE}-action+jwt`) =>
      c.sign({ jti: await c.challenge(), htm: 'POST', htu: '/transfer', ...claims }, typ);
    return c;
  };
  s.transfer = (c, proof) => s.send('POST', '/transfer', {
    cookie: c.cookie, headers: proof ? { [`${NAMESPACE}-Proof`]: proof } : {},
  });
  s.advance = (sec) => { s.clock += sec * 1000; };
  return s;
}

test('the cookie alone cannot obtain a registration challenge', async (t) => {
  const s = await setup(t);
  const login = await s.send('POST', '/login');
  const r = await s.send('GET', `${BASE}/challenge`, { cookie: login.cookie });
  assert.deepEqual(r.json, { sid: login.json.sid, bound: false });
});

test('the store holds no usable cookie value or challenge', async (t) => {
  const s = await setup(t);
  const login = await s.send('POST', '/login');
  const value = login.cookie.split('=')[1];
  const { tokens, challenges, sessions } = s.kestrel.store;
  const dump = JSON.stringify([...tokens, ...challenges, ...sessions]);
  assert.ok(!dump.includes(value));
  assert.ok(!dump.includes(login.headers.get(`${NAMESPACE}-challenge`)));
});

test('too many requests from one address are refused until the next minute', async (t) => {
  const s = await setup(t, { rateLimitPerMin: 2 });
  assert.equal((await s.send('POST', '/login')).status, 200);
  assert.equal((await s.send('POST', '/login')).status, 200);
  const r = await s.send('POST', '/login');
  assert.equal(r.status, 429);
  assert.ok(Number(r.headers.get('retry-after')) > 0);
  s.advance(60);
  assert.equal((await s.send('POST', '/login')).status, 200);
});

test('a sensitive action needs a fresh signature over that request', async (t) => {
  const s = await setup(t);
  const c = await s.user();
  assert.equal((await s.transfer(c)).json.error, 'proof_required', 'cookie alone');

  const proof = await c.action();
  assert.equal((await s.transfer(c, proof)).status, 200);
  assert.equal((await s.transfer(c, proof)).json.error, 'stale_challenge', 'single use');
  assert.equal((await s.transfer(c, await c.action({ htu: '/other' }))).json.error, 'proof_invalid');
  assert.equal((await s.transfer(c, await c.action({}, `${NAMESPACE}+jwt`))).json.error, 'proof_invalid');
});

test('a signed logout ends the session after the cookie has expired', async (t) => {
  const s = await setup(t);
  const c = await s.user();
  s.advance(301);
  await s.send('POST', `${BASE}/logout`, { body: { sid: c.sid, proof: await c.action({}) } });
  assert.equal((await s.kestrel.stats()).revoked, 0, 'an action proof is not a logout');
  const proof = await c.sign({ jti: await c.challenge() }, `${NAMESPACE}-logout+jwt`);
  await s.send('POST', `${BASE}/logout`, { body: { sid: c.sid, proof } });
  assert.equal((await s.kestrel.stats()).revoked, 1);
});

/** Stands in for a node-redis client: just the calls RedisStore makes. */
function fakeRedis() {
  const data = new Map(); // key -> { value, until }
  const live = (key) => {
    const entry = data.get(key);
    if (entry && entry.until <= Date.now()) data.delete(key);
    return data.get(key);
  };
  const members = (key) => live(key)?.value ?? new Set();
  return {
    data,
    async set(key, value, { PX, NX } = {}) {
      if (NX && live(key)) return null;
      data.set(key, { value, until: PX ? Date.now() + PX : Infinity });
      return 'OK';
    },
    async get(key) { return live(key)?.value ?? null; },
    async getDel(key) { const v = live(key)?.value ?? null; data.delete(key); return v; },
    async del(key) { data.delete(key); },
    async sAdd(key, m) { data.set(key, { until: Infinity, ...live(key), value: members(key).add(m) }); },
    async sRem(key, m) { members(key).delete(m); },
    async sMembers(key) { return [...members(key)]; },
    async pExpire(key, ms) { if (live(key)) live(key).until = Date.now() + ms; },
    async eval(script, { keys: [key, target], arguments: [owner, ms, px] }) {
      if (live(key)?.value !== owner) {
        // The fenced deletes answer -1, as a real server does, so a late
        // delete is refused rather than landing on nothing at all.
        if (script === FENCED_DEL || script === FENCED_GETDEL) return -1;
        return 0;
      }
      if (script === FENCED_SET) data.set(target, { value: ms, until: Date.now() + Number(px) });
      if (script === RELEASE) data.delete(key);
      else if (script === EXTEND) live(key).until = Date.now() + Number(ms);
      if (script === FENCED_DEL) return data.delete(target) ? 1 : 0;
      if (script === FENCED_GETDEL) { const found = live(target)?.value ?? null; data.delete(target); return found; }
      return 1;
    },
  };
}

test('RedisStore: two servers share sessions, and a restart keeps them', async (t) => {
  const client = fakeRedis();
  const first = await setup(t, { store: new RedisStore(client) });
  const second = await setup(t, { store: new RedisStore(client) });
  const c = await first.user();
  assert.equal((await second.send('GET', '/me', { cookie: c.cookie })).status, 200);
  const proof = await c.sign({ jti: await c.challenge() });
  assert.equal((await second.send('POST', `${BASE}/refresh`, { body: { sid: c.sid, proof } })).status, 200);
  assert.equal((await second.kestrel.stats()).bound.webcrypto, 1);
  await second.kestrel.revoke({ id: c.sid });
  assert.equal((await first.send('GET', '/me', { cookie: c.cookie })).status, 401);
});

test('RedisStore: only one change to a session at a time', async () => {
  const client = fakeRedis();
  const [a, b] = [new RedisStore(client), new RedisStore(client)];
  const order = [];
  const work = (name) => async () => {
    order.push(`${name} in`);
    await new Promise((r) => setTimeout(r, 15));
    order.push(`${name} out`);
  };
  await Promise.all([a.withSession('s', work('a')), b.withSession('s', work('b'))]);
  assert.deepEqual(order, ['a in', 'a out', 'b in', 'b out']);
});
