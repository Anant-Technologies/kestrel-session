// The behaviour documented in CONFIGURATION.md.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { createKestrel } from '../src/index.js';
import { generateDeviceKey, exportPublicJwk, signProof } from '../public/session-core.js';

const { subtle } = globalThis.crypto;

/** Log in against a real server; returns helpers for that one session. */
async function setup(t, options) {
  let time = 0;
  const events = [];
  const kestrel = createKestrel({ now: () => time, onRisk: (ev) => events.push(ev), ...options });
  const app = express();
  app.use('/kestrel', kestrel.router);
  app.post('/login', async (req, res) => res.json({ sid: (await kestrel.startSession(req, res, 'u')).id }));
  app.get('/me', kestrel.requireSession, (req, res) => res.json({ ok: true }));
  const server = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;

  const login = await fetch(`${base}/login`, { method: 'POST' });
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const { sid } = await login.json();
  const post = (path, body) => fetch(base + path, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: JSON.stringify(body),
  });
  const me = () => fetch(`${base}/me`, { headers: { Cookie: cookie } });
  const newKey = async () => {
    const keys = await generateDeviceKey(subtle);
    return { keys, jwk: await exportPublicJwk(subtle, keys.publicKey) };
  };
  return { kestrel, events, sid, post, me, newKey, challenge: login.headers.get('kestrel-challenge'), advance: (s) => { time += s * 1000; } };
}

test('misspelled settings and a non-function onRisk are refused', () => {
  assert.throws(() => createKestrel({ mode: 'enforced' }), /mode must be one of/);
  assert.throws(() => createKestrel({ keyMismatchAction: 'Revoke' }), /keyMismatchAction must be one of/);
  assert.throws(() => createKestrel({ onRisk: 'log' }), /must be a function/);
  assert.throws(() => createKestrel().setOnRisk(), /must be a function/);
});

for (const [mode, status] of [['enforce', 401], ['monitor', 200]]) {
  test(`mode ${mode}: an unbound session gets ${status} after the grace time`, async (t) => {
    const s = await setup(t, { mode });
    s.advance(61);
    assert.equal((await s.me()).status, status);
    assert.deepEqual(s.events.map((e) => [e.type, e.action]), [['unbound_session', 'alert']]);
  });
}

for (const [keyMismatchAction, after] of [['revoke', 401], ['alert', 200]]) {
  test(`keyMismatchAction ${keyMismatchAction}: wrong-key renewal is refused; session then answers ${after}`, async (t) => {
    const s = await setup(t, { keyMismatchAction });
    const own = await s.newKey();
    const proof = await signProof(subtle, own.keys.privateKey, own.jwk, { jti: s.challenge });
    assert.equal((await s.post('/kestrel/register', { proof })).status, 200);

    const other = await s.newKey();
    const { challenge } = await (await s.post('/kestrel/refresh', { sid: s.sid })).json();
    const bad = await signProof(subtle, other.keys.privateKey, other.jwk, { jti: challenge });
    const r = await s.post('/kestrel/refresh', { sid: s.sid, proof: bad });
    assert.equal((await r.json()).error, 'key_mismatch');
    assert.equal((await s.me()).status, after);
    assert.equal(s.events[0].action, keyMismatchAction);
  });
}

test('setOnRisk replaces the handler, and a rejecting handler breaks nothing', async (t) => {
  const s = await setup(t, {});
  let calls = 0;
  s.kestrel.setOnRisk(async () => { calls += 1; throw new Error('webhook down'); });
  s.advance(61);
  assert.equal((await s.me()).status, 401);
  assert.equal(calls, 1);
  assert.equal(s.events.length, 0, 'old handler no longer called');
});
