// Regression tests for the problems found by the penetration test of 2026-12-13.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { webcrypto } from 'node:crypto';
import { createKestrel, verifyProof, NAMESPACE } from '../src/index.js';
import { generateDeviceKey, exportPublicJwk, signProof } from '../public/session-core.js';

const subtle = webcrypto.subtle;
const BASE = `/${NAMESPACE}`;

async function setup(t, opts = {}) {
  const s = { clock: Date.parse('2026-12-13T12:00:00Z'), risks: [] };
  s.kestrel = createKestrel({
    now: () => s.clock, secureCookies: false, onRisk: (ev) => s.risks.push(ev), ...opts,
  });
  const app = express();
  app.use(BASE, s.kestrel.router);
  app.post('/login', async (req, res) => {
    const session = await s.kestrel.startSession(req, res, 'u');
    res.json({ sid: session.id });
  });
  app.get('/api/me', s.kestrel.requireSession, (req, res) => res.json({}));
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
  s.login = async () => {
    const r = await s.send('POST', '/login');
    return { cookie: r.cookie, sid: r.json.sid, challenge: r.headers.get(`${NAMESPACE}-challenge`) };
  };
  s.proof = async (jti, sid, typ) => {
    const keys = await generateDeviceKey(subtle);
    const jwk = await exportPublicJwk(subtle, keys.publicKey);
    return signProof(subtle, keys.privateKey, jwk, { jti, sid }, typ);
  };
  s.bind = async (c) => {
    const r = await s.send('POST', `${BASE}/register`, { cookie: c.cookie, body: { proof: await s.proof(c.challenge, c.sid) } });
    assert.equal(r.status, 200);
    return r.cookie;
  };
  s.advance = (sec) => { s.clock += sec * 1000; };
  return s;
}

test('an expired cookie cannot register a key', async (t) => {
  const s = await setup(t);
  const c = await s.login();
  s.advance(301);
  const refresh = await s.send('POST', `${BASE}/refresh`, { body: { sid: c.sid } });
  assert.deepEqual(refresh.json, { error: 'not_bound' }, 'no challenge for a session without a key');
  for (const path of ['register', 'dbsc/start']) {
    const r = await s.send('POST', `${BASE}/${path}`, { cookie: c.cookie, body: { proof: await s.proof(c.challenge, c.sid) } });
    assert.equal(r.status, 401);
    assert.equal(r.cookie, undefined);
  }
});

for (const mode of ['enforce', 'monitor']) {
  test(`${mode}: registration closes after the grace time, even with a live cookie`, async (t) => {
    const s = await setup(t, { mode });
    const c = await s.login();
    s.advance(61);
    assert.equal((await s.send('GET', `${BASE}/challenge`, { cookie: c.cookie })).json.error, 'binding_window_closed');
    const r = await s.send('POST', `${BASE}/register`, { cookie: c.cookie, body: { proof: await s.proof(c.challenge, c.sid) } });
    assert.equal(r.json.error, 'binding_window_closed');
    assert.ok(s.risks.some((e) => e.type === 'late_bind'));
  });
}

test('logout with an expired cookie does not end the session', async (t) => {
  const s = await setup(t);
  const c = await s.login();
  const cookie = await s.bind(c);
  s.advance(301);
  await s.send('POST', `${BASE}/logout`, { cookie });
  assert.equal((await s.kestrel.stats()).revoked, 0);
});

test('logout with a rotated-away cookie is reported as reuse', async (t) => {
  const s = await setup(t);
  const c = await s.login();
  await s.bind(c);
  s.advance(15);
  await s.send('POST', `${BASE}/logout`, { cookie: c.cookie });
  assert.ok(s.risks.some((e) => e.type === 'rotated_token_reuse' && e.action === 'revoke'));
});

test('a malformed cookie is ignored, not a server error', async (t) => {
  const s = await setup(t);
  const c = await s.login();
  const bad = await s.send('GET', '/api/me', { cookie: `${NAMESPACE}=x%ZZ; __Host-${NAMESPACE}=x%` });
  assert.equal(bad.status, 401);
  assert.equal((await s.send('GET', '/api/me', { cookie: `other=%E0%A4%A; ${c.cookie}` })).status, 200);
});

test('the event log stays bounded', async (t) => {
  const s = await setup(t, { maxRecentEvents: 2 });
  const c = await s.login();
  s.advance(61);
  for (let i = 0; i < 5; i += 1) await s.send('POST', `${BASE}/register`, { cookie: c.cookie, body: {} });
  assert.equal((await s.kestrel.stats()).events.length, 2);
});

test('sweep() removes finished sessions and keeps live ones', async (t) => {
  const s = await setup(t, { expiredTokenRetentionSec: 10 });
  const bound = await s.login();
  await s.bind(bound);
  const gone = await s.login();
  await s.send('POST', `${BASE}/logout`, { cookie: gone.cookie });
  await s.login(); // never registers a key
  s.advance(311);
  await s.kestrel.sweep();
  assert.deepEqual((await s.kestrel.store.listSessions()).map((x) => x.id), [bound.sid]);
  s.advance(31 * 24 * 60 * 60);
  await s.kestrel.sweep();
  assert.equal((await s.kestrel.store.listSessions()).length, 0);
});

test('a token with a null header or payload is malformed, not a crash', () => {
  const part = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
  for (const [header, payload] of [[null, {}], [{ alg: 'ES256', jwk: {} }, null], [{ alg: 'ES256', jwk: {} }, 1]]) {
    assert.throws(() => verifyProof(`${part(header)}.${part(payload)}.AA`), /^Error: malformed_token$/);
  }
});
