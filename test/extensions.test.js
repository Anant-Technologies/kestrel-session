// Plug-in points and database-style (async) stores.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { createKestrel, MemoryStore } from '../src/index.js';
import { generateDeviceKey, exportPublicJwk, signProof } from '../public/session-core.js';

const { subtle } = globalThis.crypto;

/** A store that answers late, as Redis or Postgres would. */
function slowStore() {
  const memory = new MemoryStore();
  const later = () => new Promise((r) => setTimeout(r, 2));
  const store = { sessions: memory.sessions, withSession: (id, fn) => memory.withSession(id, fn) };
  for (const name of ['createSession', 'getSession', 'saveSession', 'listSessions', 'putToken', 'getToken',
    'deleteToken', 'tokensForSession', 'putChallenge', 'takeChallenge', 'sweep']) {
    store[name] = async (...args) => { await later(); return memory[name](...args); };
  }
  return store;
}

async function setup(t, options = {}) {
  const events = [];
  const kestrel = createKestrel({ store: slowStore(), secureCookies: false, onRisk: (ev) => events.push(ev), ...options });
  const app = express();
  app.use('/kestrel', kestrel.router);
  app.post('/login', async (req, res) => res.json({ sid: (await kestrel.startSession(req, res, 'u')).id }));
  app.get('/me', kestrel.requireSession, (req, res) => res.json({ ok: true }));
  app.use((err, req, res, next) => (res.headersSent ? next(err) : res.status(500).json({ error: err.message })));
  const server = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;

  const login = await fetch(`${base}/login`, { method: 'POST' });
  let cookie = login.headers.get('set-cookie').split(';')[0];
  const { sid } = await login.json();
  const call = async (path, body) => {
    const res = await fetch(base + path, {
      method: body ? 'POST' : 'GET',
      headers: { Cookie: cookie, ...(body && { 'Content-Type': 'application/json' }) },
      body: body && JSON.stringify(body),
    });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return { status: res.status, json: await res.json() };
  };
  const keys = await generateDeviceKey(subtle);
  const jwk = await exportPublicJwk(subtle, keys.publicKey);
  const sign = (claims) => signProof(subtle, keys.privateKey, jwk, claims);
  const register = async (ext) => call('/kestrel/register', {
    proof: await sign({ jti: login.headers.get('kestrel-challenge'), ext }),
  });
  const refresh = async (claims) => {
    const first = await call('/kestrel/refresh', { sid, ext: claims });
    if (!first.json.challenge) return first;
    return call('/kestrel/refresh', { sid, proof: await sign({ jti: first.json.challenge, ext: claims }) });
  };
  return { kestrel, events, sid, call, register, refresh, sign };
}

/** Records what each hook was given. */
function recorder(overrides = {}) {
  const seen = [];
  return {
    seen,
    name: 'demo',
    onBind(c) { seen.push(['bind', c.claims, c.state]); return { state: 'bound', response: 'hello' }; },
    onChallenge(c) { seen.push(['challenge', c.claims, c.state]); return { data: 'kept', response: 'asked' }; },
    onRefresh(c) { seen.push(['refresh', c.claims, c.state, c.challenge]); return { state: 'refreshed', response: 'done' }; },
    ...overrides,
  };
}

test('everything works with a store that returns promises', async (t) => {
  const s = await setup(t);
  assert.equal((await s.register()).status, 200);
  assert.equal((await s.refresh()).status, 200);
  assert.equal((await s.call('/me')).status, 200);
  assert.equal((await s.kestrel.stats()).bound.webcrypto, 1);
  await s.kestrel.revoke({ id: s.sid });
  assert.equal((await s.call('/me')).status, 401);
});

test('two registrations at once: only one key is bound', async (t) => {
  const s = await setup(t);
  const results = await Promise.all([s.register(), s.register()]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 409]);
});

test('hooks receive claims, state and challenge data, and reply to the client', async (t) => {
  const ext = recorder();
  const s = await setup(t, { extensions: [ext] });
  assert.deepEqual((await s.register({ demo: 1 })).json.ext, { demo: 'hello' });
  const r = await s.refresh({ demo: 2 });
  assert.deepEqual(r.json.ext, { demo: 'done' });
  assert.deepEqual(ext.seen, [
    ['bind', 1, undefined],
    ['challenge', 2, 'bound'],
    ['refresh', 2, 'bound', 'kept'],
  ]);
});

test('an extension can refuse a renewal and revoke the session', async (t) => {
  const s = await setup(t, {
    extensions: [recorder({ onRefresh: () => ({ reject: { error: 'nope', action: 'revoke' } }) })],
  });
  await s.register();
  const r = await s.refresh();
  assert.equal(r.status, 401);
  assert.equal(r.json.error, 'nope');
  assert.equal((await s.call('/me')).status, 401);
  assert.deepEqual(s.events.map((e) => [e.type, e.action]), [['demo_rejected', 'revoke']]);
});

test('if a later extension fails, earlier state is not saved', async (t) => {
  const failing = { name: 'broken', onRefresh() { throw new Error('boom'); } };
  const s = await setup(t, { extensions: [recorder(), failing] });
  await s.register();
  const r = await s.refresh();
  assert.equal(r.status, 500);
  assert.equal(s.kestrel.store.sessions.get(s.sid).ext.demo, 'bound');
});

test('unusable stores and extensions are refused at startup', () => {
  assert.throws(() => createKestrel({ store: {} }), /store is missing: withSession/);
  assert.throws(() => createKestrel({ extensions: [{}] }), /unique name/);
  assert.throws(() => createKestrel({ extensions: [{ name: 'a' }, { name: 'a' }] }), /unique name/);
  assert.throws(() => createKestrel({ extensions: [{ name: 'a', onBind: 1 }] }), /must be a function/);
});
