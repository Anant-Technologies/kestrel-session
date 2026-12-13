// End-to-end tests: a real Express server, real HTTP, real ES256 signatures.
// Clients use the same signing core as the browser script (public/session-core.js).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createSessionManager, PACKAGE_NAME } from '../src/index.js';
import { generateDeviceKey, exportPublicJwk, signProof } from '../public/session-core.js';

const subtle = webcrypto.subtle;
let clock = Date.parse('2026-12-11T12:00:00Z');
const risks = [];
const BASE = `/${PACKAGE_NAME}`;
const TYP = `${PACKAGE_NAME}+jwt`;
let server, base, manager;

before(async () => {
  manager = createSessionManager({
    now: () => clock,
    secureCookies: false,
    onRisk: (ev) => risks.push(ev),
  });
  const app = express();
  app.set('trust proxy', true); // tests set X-Forwarded-For to simulate networks
  app.use(BASE, manager.router);
  app.use(express.json());
  app.post('/login', (req, res) => {
    const s = manager.startSession(req, res, req.body.user);
    res.json({ sid: s.id });
  });
  app.get('/api/me', manager.requireSession, (req, res) => res.json({ user: req.boundSession.userId, method: req.boundSession.method }));
  await new Promise((r) => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const advance = (sec) => { clock += sec * 1000; };

/** Minimal HTTP client with a one-cookie jar and a configurable source IP. */
class Client {
  constructor(ip = '203.0.113.10') { this.ip = ip; this.cookie = null; }
  async req(method, path, { body, headers = {} } = {}) {
    const h = { 'X-Forwarded-For': this.ip, ...headers };
    if (this.cookie) h.Cookie = this.cookie;
    if (body !== undefined) h['Content-Type'] = 'application/json';
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    const sc = res.headers.get('set-cookie');
    if (sc) {
      const pair = sc.split(';')[0];
      this.cookie = pair.endsWith('=') ? null : pair;
    }
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* empty */ }
    return { status: res.status, json, headers: res.headers };
  }
}

/** Simulated browser: logs in and binds with a device key (fallback or DBSC envelope). */
async function loginAndBind(user, { dbsc = false, ip } = {}) {
  const c = new Client(ip);
  const login = await c.req('POST', '/login', { body: { user } });
  assert.equal(login.status, 200);
  c.sid = login.headers.get(`${PACKAGE_NAME}-id`);
  c.keys = await generateDeviceKey(subtle);
  c.jwk = await exportPublicJwk(subtle, c.keys.publicKey);

  if (dbsc) {
    const m = /challenge="([^"]+)"/.exec(login.headers.get('secure-session-registration'));
    const proof = await signProof(subtle, c.keys.privateKey, c.jwk, { jti: m[1] }, 'dbsc+jwt');
    const r = await c.req('POST', `${BASE}/dbsc/start`, { headers: { 'Secure-Session-Response': proof } });
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.equal(r.json.session_identifier, c.sid);
  } else {
    const challenge = login.headers.get(`${PACKAGE_NAME}-challenge`);
    const proof = await signProof(subtle, c.keys.privateKey, c.jwk, { jti: challenge, sid: c.sid });
    const r = await c.req('POST', `${BASE}/register`, { body: { proof } });
    assert.equal(r.status, 200, JSON.stringify(r.json));
  }
  return c;
}

async function fallbackRefresh(c, keys = c.keys, jwk = c.jwk) {
  const first = await c.req('POST', `${BASE}/refresh`, { body: { sid: c.sid } });
  if (!first.json?.challenge) return first;
  const proof = await signProof(subtle, keys.privateKey, jwk, { jti: first.json.challenge, sid: c.sid });
  return c.req('POST', `${BASE}/refresh`, { body: { sid: c.sid, proof } });
}

async function dbscRefresh(c) {
  const first = await c.req('POST', `${BASE}/dbsc/refresh`, { headers: { 'Sec-Secure-Session-Id': c.sid } });
  assert.equal(first.status, 403);
  const m = /^"([^"]+)";id="([^"]+)"$/.exec(first.headers.get('secure-session-challenge'));
  assert.ok(m, 'challenge header format');
  const proof = await signProof(subtle, c.keys.privateKey, c.jwk, { jti: m[1] }, 'dbsc+jwt');
  return c.req('POST', `${BASE}/dbsc/refresh`, { headers: { 'Sec-Secure-Session-Id': c.sid, 'Secure-Session-Response': proof } });
}

// ---------------------------------------------------------------------------

test('bound session works, expires after 5 minutes, and renews with the device key', async () => {
  const c = await loginAndBind('alice');
  assert.deepEqual((await c.req('GET', '/api/me')).json, { user: 'alice', method: 'webcrypto' });

  advance(301);
  const expired = await c.req('GET', '/api/me');
  assert.equal(expired.status, 401);
  assert.equal(expired.json.error, 'session_expired');

  const r = await fallbackRefresh(c);
  assert.equal(r.status, 200);
  assert.equal((await c.req('GET', '/api/me')).status, 200);
});

test('DBSC envelope: registration and the 403-challenge refresh dance', async () => {
  const c = await loginAndBind('dana', { dbsc: true });
  assert.equal((await c.req('GET', '/api/me')).json.method, 'dbsc');
  advance(301);
  assert.equal((await c.req('GET', '/api/me')).status, 401);
  const r = await dbscRefresh(c);
  assert.equal(r.status, 200);
  assert.equal(r.json.refresh_url, `${BASE}/dbsc/refresh`);
  assert.equal((await c.req('GET', '/api/me')).status, 200);
});

test('DBSC refresh accepts a quoted session id', async () => {
  const c = await loginAndBind('quinn', { dbsc: true });
  const r = await c.req('POST', `${BASE}/dbsc/refresh`, { headers: { 'Sec-Secure-Session-Id': `"${c.sid}"` } });
  assert.equal(r.status, 403, 'session found, challenge issued');
});

test('stolen cookie dies at expiry: the thief cannot refresh without the key', async () => {
  const victim = await loginAndBind('bob');
  const thief = new Client('198.51.100.66');
  thief.cookie = victim.cookie; // infostealer copies the cookie
  thief.sid = victim.sid;       // and even knows the session id

  // Honest limit: the copied cookie works until it expires (5 minutes max).
  assert.equal((await thief.req('GET', '/api/me')).status, 200);

  advance(301);
  assert.equal((await thief.req('GET', '/api/me')).json.error, 'session_expired');
  const r = await thief.req('POST', `${BASE}/refresh`, { body: { sid: thief.sid } });
  assert.ok(r.json.challenge, 'thief can get a challenge...');
  // ...but has no private key to sign it. Its best attempt: its own key.
  const k = await generateDeviceKey(subtle);
  const jwk = await exportPublicJwk(subtle, k.publicKey);
  const proof = await signProof(subtle, k.privateKey, jwk, { jti: r.json.challenge, sid: thief.sid });
  const attempt = await thief.req('POST', `${BASE}/refresh`, { body: { sid: thief.sid, proof } });
  assert.equal(attempt.status, 401);
  assert.equal(attempt.json.error, 'key_mismatch');

  // Default policy: a wrong-key refresh revokes the session and raises an event.
  assert.ok(risks.some((e) => e.type === 'refresh_key_mismatch' && e.sessionId === victim.sid && e.action === 'revoke'));
  assert.equal((await fallbackRefresh(victim)).status, 401, 'victim must log in again');
});

test('reusing a rotated cookie revokes the session', async () => {
  const victim = await loginAndBind('carol');
  const stolen = victim.cookie;
  advance(301);
  assert.equal((await fallbackRefresh(victim)).status, 200); // victim rotates to a new cookie

  advance(30); // past the 10s in-flight grace window
  const thief = new Client('198.51.100.7');
  thief.cookie = stolen;
  const r = await thief.req('GET', '/api/me');
  assert.equal(r.json.error, 'revoked');
  assert.ok(risks.some((e) => e.type === 'rotated_token_reuse' && e.sessionId === victim.sid));
  assert.equal((await victim.req('GET', '/api/me')).status, 401, 'session is gone for everyone');
});

test('in-flight requests with the previous cookie are tolerated briefly', async () => {
  const c = await loginAndBind('erin');
  const previous = c.cookie;
  advance(200); // clients refresh proactively, before the cookie expires
  assert.equal((await fallbackRefresh(c)).status, 200);
  advance(2); // previous cookie still within its lifetime and the grace window
  const tab2 = new Client(c.ip);
  tab2.cookie = previous;
  assert.equal((await tab2.req('GET', '/api/me')).status, 200);
});

test('a challenge can be used only once', async () => {
  const c = await loginAndBind('frank');
  advance(301);
  const first = await c.req('POST', `${BASE}/refresh`, { body: { sid: c.sid } });
  const proof = await signProof(subtle, c.keys.privateKey, c.jwk, { jti: first.json.challenge, sid: c.sid });
  assert.equal((await c.req('POST', `${BASE}/refresh`, { body: { sid: c.sid, proof } })).status, 200);
  const replay = await c.req('POST', `${BASE}/refresh`, { body: { sid: c.sid, proof } });
  assert.equal(replay.status, 401);
  assert.equal(replay.json.error, 'stale_challenge');
});

test('challenges expire after 60 seconds', async () => {
  const c = await loginAndBind('gina');
  advance(301);
  const first = await c.req('POST', `${BASE}/refresh`, { body: { sid: c.sid } });
  advance(61);
  const proof = await signProof(subtle, c.keys.privateKey, c.jwk, { jti: first.json.challenge, sid: c.sid });
  assert.equal((await c.req('POST', `${BASE}/refresh`, { body: { sid: c.sid, proof } })).json.error, 'stale_challenge');
});

test('unbound sessions are blocked after the grace period in enforce mode', async () => {
  const c = new Client();
  await c.req('POST', '/login', { body: { user: 'henry' } });
  assert.equal((await c.req('GET', '/api/me')).status, 200, 'allowed during grace');
  advance(61);
  const r = await c.req('GET', '/api/me');
  assert.equal(r.json.error, 'binding_required');
  assert.ok(risks.some((e) => e.type === 'unbound_session'));
});

test('a network change raises an alert but does not block', async () => {
  const c = await loginAndBind('ivy', { ip: '203.0.113.20' });
  c.ip = '192.0.2.99';
  assert.equal((await c.req('GET', '/api/me')).status, 200);
  const ev = risks.find((e) => e.type === 'network_change' && e.detail.to === '192.0.2.99');
  assert.ok(ev);
  assert.equal(ev.action, 'alert');
});

test('tampered and malformed proofs are rejected', async () => {
  const c = new Client();
  const login = await c.req('POST', '/login', { body: { user: 'jack' } });
  const sid = login.headers.get(`${PACKAGE_NAME}-id`);
  const k = await generateDeviceKey(subtle);
  const jwk = await exportPublicJwk(subtle, k.publicKey);
  const good = await signProof(subtle, k.privateKey, jwk, { jti: login.headers.get(`${PACKAGE_NAME}-challenge`), sid });

  const [h, , s] = good.split('.');
  const forgedPayload = Buffer.from(JSON.stringify({ jti: 'x', sid })).toString('base64url');
  assert.equal((await c.req('POST', `${BASE}/register`, { body: { proof: `${h}.${forgedPayload}.${s}` } })).json.error, 'bad_signature');

  const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: TYP, jwk })).toString('base64url');
  assert.equal((await c.req('POST', `${BASE}/register`, { body: { proof: `${noneHeader}.${forgedPayload}.` } })).json.error, 'bad_alg');

  assert.equal((await c.req('POST', `${BASE}/register`, { body: { proof: 'garbage' } })).json.error, 'malformed_token');

  // The honest proof still works afterwards, and a second bind is refused.
  assert.equal((await c.req('POST', `${BASE}/register`, { body: { proof: good } })).status, 200);
  assert.equal((await c.req('POST', `${BASE}/register`, { body: { proof: good } })).json.error, 'already_bound');
});

test('logout revokes the session and the device key can no longer refresh', async () => {
  const c = await loginAndBind('kim');
  const saved = { ...c };
  assert.equal((await c.req('POST', `${BASE}/logout`)).status, 200);
  assert.equal((await c.req('GET', '/api/me')).status, 401);
  c.cookie = null;
  assert.equal((await fallbackRefresh(Object.assign(c, { sid: saved.sid }))).json.error, 'revoked');
});

test('dashboard stats count bindings, revocations and events', () => {
  const s = manager.stats();
  assert.ok(s.bound.webcrypto >= 1);
  assert.ok(s.bound.dbsc >= 1);
  assert.ok(s.revoked >= 3);
  assert.ok(s.events.length > 0);
});

test('package.json and the shared name constant match', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(pkg.name, PACKAGE_NAME);
});

test('sweep() keeps expired tokens for the configured time', () => {
  let time = 0;
  const m = createSessionManager({ now: () => time, expiredTokenRetentionSec: 10 });
  m.store.putToken('t', { sessionId: 's', exp: 0 });
  time = 9_000;
  m.sweep();
  assert.ok(m.store.getToken('t'), 'kept inside the retention time');
  time = 10_000;
  m.sweep();
  assert.equal(m.store.getToken('t'), null);
});

test('stats() returns at most maxRecentEvents events', () => {
  for (const max of [0, 2]) {
    const m = createSessionManager({ maxRecentEvents: max, bindGraceSec: 0, now: () => clock });
    const headers = {};
    const res = { append: (k, v) => { headers[k] = v; }, set() {} };
    const cookies = [1, 2, 3].map(() => {
      m.startSession({ ip: '203.0.113.1' }, res, 'u');
      return headers['Set-Cookie'].split(';')[0];
    });
    advance(1); // past the zero-second binding grace, so each request raises an event
    for (const cookie of cookies) {
      const reply = { status() { return this; }, json() {} };
      m.requireSession({ headers: { cookie }, ip: '203.0.113.1' }, reply, () => {});
    }
    assert.equal(m.stats().events.length, max);
  }
});
