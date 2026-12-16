// Device-bound sessions for Express.
//
// Two binding paths share one core:
//   1. Chrome DBSC: the browser holds a TPM-backed key and runs the refresh
//      itself via Secure-Session-* headers (W3C DBSC draft).
//   2. Fallback (public/session-client.js): a non-extractable WebCrypto key signs refresh
//      challenges for Safari, Firefox and older Chrome.
// In both, the session cookie lives only a few minutes and can be renewed only
// by proving possession of the bound private key. A copied cookie dies at expiry.
//
// NOTE: the DBSC header formats follow the W3C draft / Chrome docs as of 2026.
// Verify against the current spec and a real Chrome build before production.

import express from 'express';
import { createHash } from 'node:crypto';
import { MemoryStore, newId } from './store.js';
import { verifyProof, jwkThumbprint } from './jwt.js';
import { DEFAULTS, CHOICES, REQUEST_BODY_LIMIT, CHALLENGE_BYTES } from './defaults.js';
import { NAMESPACE } from '../public/namespace.js';

const DBSC_TYP = 'dbsc+jwt';
const FALLBACK_TYP = `${NAMESPACE}+jwt`;
// Separate types, so a proof made for one purpose cannot be used for another.
const ACTION_TYP = `${NAMESPACE}-action+jwt`;
const LOGOUT_TYP = `${NAMESPACE}-logout+jwt`;
const RATE_WINDOW_MS = 60_000;
const METHOD_OF = { [DBSC_TYP]: 'dbsc', [FALLBACK_TYP]: 'webcrypto' };
// What each challenge was issued for. It can be redeemed for nothing else.
const PURPOSE = {
  bind: { [DBSC_TYP]: 'dbsc-start', [FALLBACK_TYP]: 'register' },
  refresh: { [DBSC_TYP]: 'dbsc-refresh', [FALLBACK_TYP]: 'refresh' },
};
const NO_HOOKS = { state: {}, data: {}, response: {}, reject: null };

/** The store only ever sees hashes, so a leaked database holds no usable cookie. */
const digest = (secret) => createHash('sha256').update(secret).digest('base64url');

const STORE_METHODS = [
  'withSession', 'createSession', 'getSession', 'saveSession', 'listSessions',
  'putToken', 'getToken', 'deleteToken', 'tokensForSession', 'putChallenge', 'takeChallenge',
];
const HOOKS = ['onBind', 'onChallenge', 'onRefresh'];

// Express 4 does not catch rejected promises, so pass them to next().
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    try {
      out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
    } catch { /* a malformed cookie counts as absent */ }
  }
  return out;
}

export function createKestrel(opts = {}) {
  const cfg = {
    store: opts.store ?? new MemoryStore(),
    cookieName: opts.cookieName ?? `__Host-${NAMESPACE}`,
    cookieTtlSec: opts.cookieTtlSec ?? DEFAULTS.cookieTtlSec,
    challengeTtlSec: opts.challengeTtlSec ?? DEFAULTS.challengeTtlSec,
    bindGraceSec: opts.bindGraceSec ?? DEFAULTS.bindGraceSec,
    sessionMaxAgeSec: opts.sessionMaxAgeSec ?? DEFAULTS.sessionMaxAgeSec,
    rotationGraceSec: opts.rotationGraceSec ?? DEFAULTS.rotationGraceSec,
    expiredTokenRetentionSec: opts.expiredTokenRetentionSec ?? DEFAULTS.expiredTokenRetentionSec,
    maxRecentEvents: opts.maxRecentEvents ?? DEFAULTS.maxRecentEvents,
    mode: opts.mode ?? DEFAULTS.mode,
    keyMismatchAction: opts.keyMismatchAction ?? DEFAULTS.keyMismatchAction,
    rateLimitPerMin: opts.rateLimitPerMin ?? DEFAULTS.rateLimitPerMin,
    basePath: opts.basePath ?? `/${NAMESPACE}`,
    secureCookies: opts.secureCookies ?? true,
    onRisk: opts.onRisk ?? (() => {}),
    now: opts.now ?? (() => Date.now()),
    extensions: opts.extensions ?? [],
  };
  // Fail at startup: a typo such as 'enforced' must not silently weaken protection.
  for (const [name, allowed] of Object.entries(CHOICES)) {
    if (!allowed.includes(cfg[name])) {
      throw new TypeError(`${name} must be one of ${allowed.join(', ')}; got ${JSON.stringify(cfg[name])}`);
    }
  }
  const { store, extensions } = cfg;
  const events = [];

  const missing = STORE_METHODS.filter((m) => typeof store[m] !== 'function');
  if (missing.length) throw new TypeError(`store is missing: ${missing.join(', ')}`);
  if (!Array.isArray(extensions)) throw new TypeError('extensions must be an array');
  const names = new Set();
  for (const ext of extensions) {
    if (typeof ext?.name !== 'string' || !ext.name || names.has(ext.name)) {
      throw new TypeError('every extension needs a unique name');
    }
    names.add(ext.name);
    for (const hook of HOOKS) {
      if (ext[hook] !== undefined && typeof ext[hook] !== 'function') {
        throw new TypeError(`${ext.name}.${hook} must be a function`);
      }
    }
  }

  /** Replace the risk handler, at startup or while running. */
  function setOnRisk(handler) {
    if (typeof handler !== 'function') throw new TypeError('onRisk must be a function');
    cfg.onRisk = handler;
  }
  setOnRisk(cfg.onRisk);

  // ---------- helpers ----------

  function cookieAttrs() {
    return `Path=/; HttpOnly; SameSite=Lax${cfg.secureCookies ? '; Secure' : ''}`;
  }

  const hits = new Map(); // ip -> requests in the current window
  let windowStart = 0;

  /** Per-address limit, counted in this process. Also usable on your login route. */
  function rateLimit(req, res, next) {
    if (!cfg.rateLimitPerMin) return next();
    const now = cfg.now();
    if (now - windowStart >= RATE_WINDOW_MS) {
      windowStart = now;
      hits.clear();
    }
    const count = (hits.get(req.ip) ?? 0) + 1;
    hits.set(req.ip, count);
    if (count <= cfg.rateLimitPerMin) return next();
    res.set('Retry-After', String(Math.ceil((windowStart + RATE_WINDOW_MS - now) / 1000)));
    return res.status(429).json({ error: 'rate_limited' });
  }

  const locked = (sessionId, fn) => (sessionId ? store.withSession(sessionId, fn) : fn());
  /** For ids taken from a request body or header: a made-up id costs one read, not a lock. */
  const lockedExisting = async (sessionId, fn) => (
    sessionId && await store.getSession(sessionId) ? store.withSession(sessionId, fn) : fn()
  );

  async function issueToken(session, res) {
    const now = cfg.now();
    // Supersede the current token: reuse after the grace window = theft signal.
    if (session.currentToken) {
      const old = await store.getToken(session.currentToken);
      if (old && !old.supersededAt) await store.putToken(session.currentToken, { ...old, supersededAt: now });
    }
    const token = newId();
    const exp = now + cfg.cookieTtlSec * 1000;
    await store.putToken(digest(token), { sessionId: session.id, exp });
    session.currentToken = digest(token);
    await store.saveSession(session);
    res.append('Set-Cookie', `${cfg.cookieName}=${token}; Max-Age=${cfg.cookieTtlSec}; ${cookieAttrs()}`);
    return { token, exp };
  }

  async function newChallenge(session, purpose, ext) {
    const c = newId(CHALLENGE_BYTES);
    await store.putChallenge(digest(c), { sessionId: session.id, purpose, exp: cfg.now() + cfg.challengeTtlSec * 1000, ext });
    return c;
  }

  /**
   * Returns the stored record when the challenge is valid for this session and
   * purpose, else null. Another session's challenge is left in place.
   */
  async function consumeChallenge(session, c, purpose) {
    const rec = typeof c === 'string' ? await store.takeChallenge(digest(c), session.id) : null;
    return rec && rec.sessionId === session.id && rec.purpose === purpose && rec.exp > cfg.now() ? rec : null;
  }

  // Chrome resends the same DBSC refresh proof when a reply is lost. One resend,
  // from the same address and within the rotation grace time, is answered again.
  const retryKey = (proof) => digest(`retry:${proof}`);

  async function allowRetry(session, proof, req) {
    if (!cfg.rotationGraceSec) return;
    const exp = cfg.now() + cfg.rotationGraceSec * 1000;
    await store.putChallenge(retryKey(proof), { sessionId: session.id, purpose: 'retry', exp, ip: req.ip });
  }

  async function isRetry(session, proof, req) {
    const rec = await store.takeChallenge(retryKey(proof), session.id);
    // A replay from another address must not burn the resend the client needs.
    if (rec && rec.ip !== req.ip && rec.exp > cfg.now()) await store.putChallenge(retryKey(proof), rec);
    return !!rec && rec.sessionId === session.id && rec.purpose === 'retry' && rec.exp > cfg.now() && rec.ip === req.ip;
  }

  // ---------- extensions ----------

  /**
   * Run one hook on every extension. Returned state is only collected here; the
   * caller stores it, so a later rejection or error leaves nothing half-done.
   */
  async function runHooks(hook, session, req, claims, challenge) {
    const out = { state: {}, data: {}, response: {}, reject: null };
    const { id, userId, method, createdAt } = session;
    for (const ext of extensions) {
      const r = await ext[hook]?.({
        session: { id, userId, method, createdAt },
        req,
        claims: claims?.[ext.name],
        challenge: challenge?.[ext.name],
        state: session.ext?.[ext.name],
      });
      if (!r) continue;
      if (r.reject) {
        const state = r.state === undefined ? {} : { [ext.name]: r.state };
        return { ...out, state, response: {}, reject: { type: `${ext.name}_rejected`, ...r.reject } };
      }
      if (r.state !== undefined) out.state[ext.name] = r.state;
      if (r.data !== undefined) out.data[ext.name] = r.data;
      if (r.response !== undefined) out.response[ext.name] = r.response;
    }
    return out;
  }

  const some = (obj) => (Object.keys(obj).length ? obj : undefined);

  /** Store what the hooks returned. Returns an error reply when one rejected. */
  async function settle(session, hooks) {
    if (some(hooks.state)) {
      session.ext = { ...session.ext, ...hooks.state };
      await store.saveSession(session);
    }
    if (!hooks.reject) return null;
    const { type, error = 'rejected', action } = hooks.reject;
    if (action) await risk(session, type, action);
    return { status: 401, error };
  }

  async function risk(session, type, action, detail = {}) {
    const ev = { type, action, sessionId: session?.id, userId: session?.userId, at: cfg.now(), detail };
    events.push(ev);
    if (events.length > cfg.maxRecentEvents) events.splice(0, events.length - cfg.maxRecentEvents);
    if (action === 'revoke' && session) await revokeLocked(session, type);
    // Never let a webhook break auth, whether it throws or returns a rejected promise.
    try { Promise.resolve(cfg.onRisk(ev)).catch(() => {}); } catch { /* ignored */ }
    return ev;
  }

  /** Only call while holding the session's lock. */
  async function revokeLocked(session, reason) {
    session.revoked = { reason, at: cfg.now() };
    for (const [tok] of await store.tokensForSession(session.id)) await store.deleteToken(tok);
    session.currentToken = null;
    await store.saveSession(session);
  }

  /** End a session. Do not await this inside an extension hook: return `reject` there. */
  async function revoke(session, reason = 'manual') {
    await locked(session.id, async () => {
      const current = (await store.getSession(session.id)) ?? session;
      await revokeLocked(current, reason);
      Object.assign(session, { revoked: current.revoked, currentToken: null });
    });
  }

  async function sessionFromCookie(req) {
    const token = parseCookies(req.headers.cookie)[cfg.cookieName];
    if (!token) return { token: null };
    const rec = await store.getToken(digest(token));
    if (!rec) return { token, rec: null };
    return { token, rec, session: await store.getSession(rec.sessionId) };
  }

  /** Find the cookie's session, then run fn on a fresh copy while holding its lock. */
  async function withCookieSession(req, fn) {
    const { rec } = await sessionFromCookie(req);
    return locked(rec?.sessionId, async () => fn(await sessionFromCookie(req)));
  }

  function sessionUsable(session) {
    if (!session) return 'unknown_session';
    if (session.revoked) return 'revoked';
    if (cfg.now() - session.createdAt > cfg.sessionMaxAgeSec * 1000) return 'session_too_old';
    return null;
  }

  /**
   * Why this cookie may not change its session (register a key, log out), or null.
   * A rotated-away cookie counts as reuse, as in requireSession. Hold the lock.
   */
  async function staleCookie(req, { rec, session }) {
    if (!rec || !session) return 'no_session';
    if (rotatedAway(rec)) {
      await risk(session, 'rotated_token_reuse', 'revoke', { ip: req.ip });
      return 'revoked';
    }
    return rec.exp <= cfg.now() ? 'no_session' : null;
  }

  function dbscConfig(session) {
    // Session configuration returned to Chrome after registration and refresh.
    return {
      session_identifier: session.id,
      refresh_url: `${cfg.basePath}/dbsc/refresh`,
      scope: { include_site: false, scope_specification: [] },
      credentials: [{ type: 'cookie', name: cfg.cookieName, attributes: cookieAttrs() }],
    };
  }

  // ---------- core operations ----------

  /** Call after your own login succeeds (password, passkey, OAuth callback...). */
  async function startSession(req, res, userId) {
    const now = cfg.now();
    const session = await store.createSession({
      id: newId(),
      userId,
      createdAt: now,
      jwk: null,
      jkt: null,
      method: null,
      lastIp: req.ip,
      revoked: null,
      currentToken: null,
      flaggedUnbound: false,
    });
    await issueToken(session, res);
    const c = await newChallenge(session, PURPOSE.bind[DBSC_TYP]);
    // Chrome with DBSC picks this up and registers a TPM-backed key automatically.
    res.set('Secure-Session-Registration', `(ES256);path="${cfg.basePath}/dbsc/start";challenge="${c}"`);
    // The fallback client binds with these. They are given out only here, in the
    // login response, so holding the cookie is not enough to register a key.
    const challenge = await newChallenge(session, PURPOSE.bind[FALLBACK_TYP]);
    res.set(`${NAMESPACE}-Challenge`, challenge);
    res.set(`${NAMESPACE}-Id`, session.id);
    return { ...session, registration: { sid: session.id, challenge } };
  }

  async function bind(session, proof, typ, req) {
    const err = sessionUsable(session);
    if (err) return { status: 401, error: err };
    if (session.jwk) return { status: 409, error: 'already_bound' };
    // Registration closes with the grace time, so a cookie copied later cannot claim the session.
    if (bindOverdue(session)) {
      await risk(session, 'late_bind', 'alert', { ip: req.ip });
      return { status: 401, error: 'binding_window_closed' };
    }
    let verified;
    try {
      verified = verifyProof(proof, { expectedTyp: typ });
      jwkThumbprint(verified.jwk); // throws on unsupported key types
    } catch (e) {
      return { status: 400, error: e.message };
    }
    const challenge = await consumeChallenge(session, verified.payload.jti, PURPOSE.bind[typ]);
    if (!challenge) return { status: 401, error: 'stale_challenge' };
    const method = METHOD_OF[typ];
    // Nothing proves a "dbsc" key is held in hardware, so onBind runs for both
    // kinds. Only the fallback's proof carries claims and can take a reply.
    const claims = method === 'webcrypto' ? verified.payload.ext : undefined;
    const hooks = await runHooks('onBind', { ...session, method }, req, claims);
    if (hooks.reject) return settle(session, hooks);
    if (some(hooks.state)) session.ext = { ...session.ext, ...hooks.state };
    const response = method === 'webcrypto' ? some(hooks.response) : undefined;
    // Keep the public parts only, whatever else the client put in its key.
    const { kty, crv, x, y } = verified.jwk;
    session.jwk = { kty, crv, x, y };
    session.jkt = jwkThumbprint(session.jwk);
    session.method = method;
    await store.saveSession(session);
    return { status: 200, ext: response };
  }

  async function refresh(session, proof, typ, req) {
    const err = sessionUsable(session);
    if (err) return { status: 401, error: err };
    if (!session.jwk) return { status: 401, error: 'not_bound' };
    if (session.method !== METHOD_OF[typ]) return { status: 401, error: 'wrong_method' };
    let verified;
    try {
      verified = verifyProof(proof, { expectedJwk: session.jwk, expectedTyp: typ });
    } catch (e) {
      if (e.message === 'key_mismatch') {
        // Anyone who knows the session id can send a wrong key. Act on it only when
        // the request also carries one of this session's unexpired cookies.
        const { rec } = await sessionFromCookie(req);
        const action = rec?.sessionId === session.id && rec.exp > cfg.now() ? cfg.keyMismatchAction : 'alert';
        await risk(session, 'refresh_key_mismatch', action, { ip: req.ip });
        return { status: 401, error: 'key_mismatch' };
      }
      return { status: 400, error: e.message };
    }
    const challenge = await consumeChallenge(session, verified.payload.jti, PURPOSE.refresh[typ]);
    if (!challenge) {
      if (typ === DBSC_TYP && await isRetry(session, proof, req)) return { status: 200 };
      await risk(session, 'challenge_replay', 'alert', { ip: req.ip });
      return { status: 401, error: 'stale_challenge' };
    }
    if (session.method !== 'webcrypto') {
      await allowRetry(session, proof, req);
      return { status: 200 };
    }
    const hooks = await runHooks('onRefresh', session, req, verified.payload.ext, challenge.ext);
    return (await settle(session, hooks)) ?? { status: 200, ext: some(hooks.response) };
  }

  /** End the session if the signed logout is good. Returns an error word, or null. */
  async function signedLogout(session, proof) {
    if (!session.jwk) return 'not_bound';
    let verified;
    try {
      verified = verifyProof(proof, { expectedJwk: session.jwk, expectedTyp: LOGOUT_TYP });
    } catch {
      return 'proof_invalid';
    }
    if (!(await consumeChallenge(session, verified.payload.jti, PURPOSE.refresh[FALLBACK_TYP]))) return 'stale_challenge';
    await revokeLocked(session, 'logout');
    return null;
  }

  // ---------- routes ----------

  const router = express.Router();
  router.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); }); // replies are per user
  router.use(rateLimit);
  router.use(express.json({ limit: REQUEST_BODY_LIMIT }));

  // DBSC registration: Chrome POSTs a signed JWT carrying its new public key.
  router.post('/dbsc/start', wrap(async (req, res) => {
    await withCookieSession(req, async (found) => {
      const { session } = found;
      const stale = await staleCookie(req, found);
      if (stale) return res.status(401).json({ error: stale });
      const result = await bind(session, req.get('Secure-Session-Response'), DBSC_TYP, req);
      if (result.status !== 200) return res.status(result.status).json({ error: result.error });
      await issueToken(session, res);
      res.json(dbscConfig(session));
    });
  }));

  // DBSC refresh: first call gets a challenge, second call carries the proof.
  router.post('/dbsc/refresh', wrap(async (req, res) => {
    // Chrome sends Sec-Secure-Session-Id. It may arrive as a quoted string, so strip quotes.
    const sid = (req.get('Sec-Secure-Session-Id') ?? '').replace(/^"(.*)"$/, '$1');
    await lockedExisting(sid, async () => {
      const session = await store.getSession(sid);
      const proof = req.get('Secure-Session-Response');
      if (!proof) {
        const err = sessionUsable(session)
          ?? (session.jwk ? null : 'not_bound')
          ?? (session.method === 'dbsc' ? null : 'wrong_method');
        if (err) return res.status(401).json({ error: err });
        const c = await newChallenge(session, PURPOSE.refresh[DBSC_TYP]);
        res.set('Secure-Session-Challenge', `"${c}";id="${session.id}"`);
        return res.status(403).end();
      }
      const result = await refresh(session, proof, DBSC_TYP, req);
      if (result.status !== 200) return res.status(result.status).json({ error: result.error });
      await issueToken(session, res);
      res.json(dbscConfig(session));
    });
  }));

  // Fallback: ask whether this session still needs a key. Hands out no challenge.
  router.get('/challenge', wrap(async (req, res) => {
    await withCookieSession(req, async (found) => {
      const { session } = found;
      const err = (await staleCookie(req, found))
        ?? sessionUsable(session)
        ?? (bindOverdue(session) ? 'binding_window_closed' : null);
      if (err) return res.status(401).json({ error: err });
      res.json({ sid: session.id, bound: !!session.jwk });
    });
  }));

  // Fallback registration.
  router.post('/register', wrap(async (req, res) => {
    await withCookieSession(req, async (found) => {
      const { session } = found;
      const stale = await staleCookie(req, found);
      if (stale) return res.status(401).json({ error: stale });
      const result = await bind(session, req.body?.proof, FALLBACK_TYP, req);
      if (result.status !== 200) return res.status(result.status).json({ error: result.error });
      const { exp } = await issueToken(session, res);
      res.json({ ok: true, sid: session.id, method: session.method, exp, ext: result.ext });
    });
  }));

  // Fallback refresh: no proof -> challenge; with proof -> fresh cookie.
  router.post('/refresh', wrap(async (req, res) => {
    const sid = typeof req.body?.sid === 'string' ? req.body.sid : '';
    await lockedExisting(sid, async () => {
      const session = await store.getSession(sid);
      if (!req.body?.proof) {
        // Nothing to renew without a key, so issue no challenge.
        const err = sessionUsable(session)
          ?? (session.jwk ? null : 'not_bound')
          ?? (session.method === 'webcrypto' ? null : 'wrong_method');
        if (err) return res.status(401).json({ error: err });
        // Nothing here is signed, and a session id is enough to get this far. So
        // onChallenge can refuse this one request but cannot change the session.
        const hooks = extensions.length
          ? await runHooks('onChallenge', { ...session, ext: structuredClone(session.ext) }, req, req.body?.ext)
          : NO_HOOKS;
        if (hooks.reject) {
          const { type, error = 'rejected', action } = hooks.reject;
          if (action) await risk(session, type, 'alert', { ip: req.ip });
          return res.status(401).json({ error });
        }
        const challenge = await newChallenge(session, PURPOSE.refresh[FALLBACK_TYP], some(hooks.data));
        return res.status(401).json({ error: 'proof_required', challenge, ext: some(hooks.response) });
      }
      const result = await refresh(session, req.body.proof, FALLBACK_TYP, req);
      if (result.status !== 200) return res.status(result.status).json({ error: result.error });
      const { exp } = await issueToken(session, res);
      res.json({ ok: true, exp, ext: result.ext });
    });
  }));

  // Answers ok only when nothing is left of the session the caller named.
  router.post('/logout', wrap(async (req, res) => {
    // A signed request ends the session even when the cookie has already expired.
    const sid = typeof req.body?.sid === 'string' ? req.body.sid : '';
    let revoked = false;
    let failure = null;
    if (sid && req.body.proof) {
      await lockedExisting(sid, async () => {
        const session = await store.getSession(sid);
        if (sessionUsable(session)) return; // already over
        failure = await signedLogout(session, req.body.proof);
        if (!failure) revoked = true;
        else await risk(session, 'logout_rejected', 'alert', { ip: req.ip });
      });
    }
    await withCookieSession(req, async (found) => {
      // Only a current cookie may end the session.
      if (await staleCookie(req, found) || found.session.revoked) return;
      await revokeLocked(found.session, 'logout');
      revoked = true;
      if (found.session.id === sid) failure = null;
    });
    res.append('Set-Cookie', `${cfg.cookieName}=; Max-Age=0; ${cookieAttrs()}`);
    if (failure) return res.status(401).json({ ok: false, revoked, error: failure });
    res.json({ ok: true, revoked });
  }));

  // A busy or lost session lock is temporary: ask the client to try again.
  router.use((err, req, res, next) => {
    if (err.status !== 503 || res.headersSent) return next(err);
    res.status(503).json({ error: 'busy' });
  });

  // ---------- guard for your own routes ----------

  const rotatedAway = (rec) => !!rec.supersededAt && cfg.now() - rec.supersededAt > cfg.rotationGraceSec * 1000;
  const bindOverdue = (session) => !session.jwk && cfg.now() - session.createdAt > cfg.bindGraceSec * 1000;

  /** True when checking this request will change the session, so it needs the lock. */
  function needsWrite(req, { rec, session }) {
    if (!rec || !session) return false;
    if (rotatedAway(rec)) return true;
    if (sessionUsable(session) || rec.exp <= cfg.now()) return false;
    return (bindOverdue(session) && !session.flaggedUnbound) || (!!session.lastIp && req.ip !== session.lastIp);
  }

  /** Returns { error, sid? } to refuse the request, or { session } to allow it. */
  async function check(req, { token, rec, session }) {
    if (!token || !rec) return { error: 'no_session' };

    if (rotatedAway(rec)) {
      // Someone is using a cookie the real client already rotated away from.
      await risk(session, 'rotated_token_reuse', 'revoke', { ip: req.ip });
      return { error: 'revoked' };
    }
    const err = sessionUsable(session);
    if (err) return { error: err };
    if (rec.exp <= cfg.now()) return { error: 'session_expired', sid: session.id };

    if (bindOverdue(session)) {
      if (!session.flaggedUnbound) {
        session.flaggedUnbound = true;
        await store.saveSession(session);
        await risk(session, 'unbound_session', 'alert');
      }
      if (cfg.mode === 'enforce') return { error: 'binding_required' };
    }

    if (session.lastIp && req.ip !== session.lastIp) {
      await risk(session, 'network_change', 'alert', { from: session.lastIp, to: req.ip });
      session.lastIp = req.ip;
      await store.saveSession(session);
    }
    return { session };
  }

  const requireSession = wrap(async (req, res, next) => {
    const found = await sessionFromCookie(req);
    const result = needsWrite(req, found)
      ? await withCookieSession(req, (fresh) => check(req, fresh))
      : await check(req, found);
    const { session, ...refusal } = result;
    if (!session) return res.status(401).json(refusal);
    req.boundSession = { sessionId: session.id, userId: session.userId, method: session.method };
    next();
  });

  /** Check the signature sent with this request. Returns an error word, or null. */
  async function checkProof(req, session) {
    if (!session || session.revoked) return 'revoked';
    // Chrome signs DBSC proofs itself, so the page cannot sign an action with that key.
    if (session.method !== 'webcrypto') return 'reauth_required';
    const proof = req.get(`${NAMESPACE}-Proof`);
    if (!proof) return 'proof_required';
    let verified;
    try {
      verified = verifyProof(proof, { expectedJwk: session.jwk, expectedTyp: ACTION_TYP });
    } catch (e) {
      if (e.message === 'key_mismatch') await risk(session, 'action_key_mismatch', cfg.keyMismatchAction, { ip: req.ip });
      return 'proof_invalid';
    }
    const { htm, htu } = verified.payload;
    if (htm !== req.method || htu !== req.originalUrl) return 'proof_invalid';
    if (!(await consumeChallenge(session, verified.payload.jti, PURPOSE.refresh[FALLBACK_TYP]))) {
      await risk(session, 'challenge_replay', 'alert', { ip: req.ip });
      return 'stale_challenge';
    }
    return null;
  }

  const proofGuard = wrap(async (req, res, next) => {
    const { sessionId } = req.boundSession;
    const error = await locked(sessionId, async () => checkProof(req, await store.getSession(sessionId)));
    if (error) return res.status(401).json({ error });
    next();
  });

  // For sensitive actions: a current cookie and a signature over this method and URL.
  const requireProof = [requireSession, proofGuard];

  // ---------- dashboard data ----------

  async function stats() {
    const all = await store.listSessions();
    const live = all.filter((s) => !s.revoked);
    return {
      sessions: all.length,
      live: live.length,
      bound: { dbsc: live.filter((s) => s.method === 'dbsc').length, webcrypto: live.filter((s) => s.method === 'webcrypto').length },
      unbound: live.filter((s) => !s.jwk).length,
      revoked: all.length - live.length,
      events: events.slice(Math.max(0, events.length - cfg.maxRecentEvents)),
    };
  }

  /** Drop expired and finished records. Call periodically in a long-running process. */
  async function sweep() {
    await store.sweep?.(cfg.now(), cfg.expiredTokenRetentionSec * 1000, cfg.sessionMaxAgeSec * 1000);
  }

  return { router, requireSession, requireProof, rateLimit, startSession, revoke, stats, sweep, setOnRisk, config: cfg, store };
}
