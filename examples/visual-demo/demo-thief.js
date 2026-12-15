// The simulated thief behind the demo page. It takes a copy of the visitor's own
// cookie and sends real HTTP requests with it, so the library answers it as it
// would answer anyone. The page never receives the cookie value.

import express from 'express';
import { createHash, randomBytes, webcrypto } from 'node:crypto';
import { generateDeviceKey, exportPublicJwk, signProof } from '../../public/session-core.js';

const VISITOR_COOKIE = 'demo_visitor';
const KEEP_MS = 60 * 60 * 1000; // a visitor and their stolen copy are forgotten after this
const MAX_VISITORS = 5000;
const MAX_EVENTS = 20;
const THIEF_PER_MIN = 20; // thief actions per visitor

const digest = (value) => createHash('sha256').update(value).digest('base64url');
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);

function readCookie(req, name) {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return rest.join('=');
  }
  return null;
}

/**
 * getKestrel: the SDK instance, which does not exist yet when this is created.
 * baseUrl: where the thief sends its requests (this same app).
 */
export function createThiefDemo({ getKestrel, baseUrl }) {
  const visitors = new Map(); // visitor id -> record, oldest first
  const bySession = new Map(); // session id -> visitor id

  function forget(id) {
    const visitor = visitors.get(id);
    if (!visitor) return;
    bySession.delete(visitor.sid);
    visitors.delete(id);
  }

  function sweep(now = Date.now()) {
    for (const [id, v] of visitors) {
      if (v.at + KEEP_MS > now) break;
      forget(id);
    }
  }

  /** Call after startSession: remembers who this browser is, apart from the session cookie. */
  function remember(req, res, sid) {
    forget(readCookie(req, VISITOR_COOKIE));
    sweep();
    if (visitors.size >= MAX_VISITORS) forget(visitors.keys().next().value);
    const id = randomBytes(24).toString('base64url');
    visitors.set(id, { sid, at: Date.now(), stolen: null, events: [], recent: [] });
    bySession.set(sid, id);
    const secure = req.secure ? '; Secure' : '';
    res.append('Set-Cookie', `${VISITOR_COOKIE}=${id}; Max-Age=${KEEP_MS / 1000}; Path=/; HttpOnly; SameSite=Strict${secure}`);
  }

  /** Give each visitor their own alerts, and nobody else's. */
  function record(ev) {
    const visitor = visitors.get(bySession.get(ev.sessionId));
    if (!visitor) return;
    visitor.events.push({ type: ev.type, action: ev.action, at: ev.at });
    if (visitor.events.length > MAX_EVENTS) visitor.events.shift();
  }

  const find = (req) => visitors.get(readCookie(req, VISITOR_COOKIE));

  /** A short label and the time left for a cookie. Never the value itself. */
  async function describe(token) {
    if (!token) return null;
    const kestrel = getKestrel();
    const rec = await kestrel.store.getToken(digest(token));
    return {
      label: digest(token).slice(0, 6),
      secondsLeft: rec ? Math.max(0, Math.ceil((rec.exp - kestrel.config.now()) / 1000)) : 0,
    };
  }

  async function send(path, { method = 'GET', headers, body } = {}) {
    const res = await fetch(baseUrl() + path, {
      method,
      headers: { ...headers, ...(body && { 'Content-Type': 'application/json' }) },
      body: body && JSON.stringify(body),
    });
    return { status: res.status, headers: res.headers, json: await res.json().catch(() => ({})) };
  }

  /** The thief has no device key, so it makes one of its own and signs with that. */
  async function tryRenew(visitor, session, cookie) {
    const { basePath } = getKestrel().config;
    const keys = await generateDeviceKey(webcrypto.subtle);
    const jwk = await exportPublicJwk(webcrypto.subtle, keys.publicKey);
    const sign = (jti, typ) => signProof(webcrypto.subtle, keys.privateKey, jwk, { jti, sid: visitor.sid }, typ);

    if (session?.method === 'dbsc') {
      const path = `${basePath}/dbsc/refresh`;
      const headers = { Cookie: cookie, 'Sec-Secure-Session-Id': visitor.sid };
      const first = await send(path, { method: 'POST', headers });
      const jti = /^"([^"]+)"/.exec(first.headers.get('secure-session-challenge') ?? '')?.[1];
      if (!jti) return { path, ...first };
      const proof = await sign(jti, 'dbsc+jwt');
      return { path, ...await send(path, { method: 'POST', headers: { ...headers, 'Secure-Session-Response': proof } }) };
    }

    const path = `${basePath}/refresh`;
    const headers = { Cookie: cookie };
    const first = await send(path, { method: 'POST', headers, body: { sid: visitor.sid } });
    if (!first.json.challenge) return { path, ...first };
    const proof = await sign(first.json.challenge);
    return { path, ...await send(path, { method: 'POST', headers, body: { sid: visitor.sid, proof } }) };
  }

  const router = express.Router();

  // Read only: looking at the state never renews, rotates or revokes anything.
  router.get('/state', wrap(async (req, res) => {
    const kestrel = getKestrel();
    const visitor = find(req);
    res.set('Cache-Control', 'no-store');
    if (!visitor) return res.json({ signedIn: false, ttl: kestrel.config.cookieTtlSec });
    const session = await kestrel.store.getSession(visitor.sid);
    res.json({
      signedIn: true,
      ttl: kestrel.config.cookieTtlSec,
      sid: visitor.sid,
      method: session?.method ?? null,
      ended: session ? session.revoked?.reason ?? null : 'gone',
      yours: await describe(readCookie(req, kestrel.config.cookieName)),
      thief: await describe(visitor.stolen),
      events: visitor.events,
    });
  }));

  /** Steal: only from yourself, and only a cookie that works right now. */
  router.post('/steal', (req, res, next) => getKestrel().requireSession(req, res, next), (req, res) => {
    const visitor = find(req);
    if (!visitor || visitor.sid !== req.boundSession.sessionId) return res.status(409).json({ error: 'sign_in_again' });
    visitor.stolen = readCookie(req, getKestrel().config.cookieName);
    res.json({ ok: true });
  });

  /** Start over: drop this visitor's record, stolen copy and alerts. */
  router.post('/reset', (req, res) => {
    forget(readCookie(req, VISITOR_COOKIE));
    res.append('Set-Cookie', `${VISITOR_COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict`);
    res.json({ ok: true });
  });

  function thief(action) {
    return wrap(async (req, res) => {
      const visitor = find(req);
      if (!visitor?.stolen) return res.status(409).json({ error: 'nothing_stolen' });
      const now = Date.now();
      visitor.recent = visitor.recent.filter((t) => now - t < 60_000);
      if (visitor.recent.length >= THIEF_PER_MIN) return res.status(429).json({ error: 'slow_down' });
      visitor.recent.push(now);
      const { cookieName } = getKestrel().config;
      const answer = await action(visitor, `${cookieName}=${visitor.stolen}`);
      res.json({ path: answer.path, status: answer.status, error: answer.json.error, user: answer.json.user });
    });
  }

  router.post('/thief/use', thief(async (visitor, cookie) => (
    { path: '/api/me', ...await send('/api/me', { headers: { Cookie: cookie } }) }
  )));

  router.post('/thief/renew', thief(async (visitor, cookie) => (
    tryRenew(visitor, await getKestrel().store.getSession(visitor.sid), cookie)
  )));

  return { router, remember, record, sweep };
}
