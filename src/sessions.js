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
import { MemoryStore, newId } from './store.js';
import { verifyProof, jwkThumbprint } from './jwt.js';
import { DEFAULTS, CHOICES, REQUEST_BODY_LIMIT, CHALLENGE_BYTES } from './defaults.js';
import { NAMESPACE } from '../public/namespace.js';

const DBSC_TYP = 'dbsc+jwt';
const FALLBACK_TYP = `${NAMESPACE}+jwt`;

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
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
    basePath: opts.basePath ?? `/${NAMESPACE}`,
    secureCookies: opts.secureCookies ?? true,
    onRisk: opts.onRisk ?? (() => {}),
    now: opts.now ?? (() => Date.now()),
  };
  // Fail at startup: a typo such as 'enforced' must not silently weaken protection.
  for (const [name, allowed] of Object.entries(CHOICES)) {
    if (!allowed.includes(cfg[name])) {
      throw new TypeError(`${name} must be one of ${allowed.join(', ')}; got ${JSON.stringify(cfg[name])}`);
    }
  }
  const { store } = cfg;
  const events = [];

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

  function issueToken(session, res) {
    const now = cfg.now();
    // Supersede the current token: reuse after the grace window = theft signal.
    if (session.currentToken) {
      const old = store.getToken(session.currentToken);
      if (old && !old.supersededAt) store.putToken(session.currentToken, { ...old, supersededAt: now });
    }
    const token = newId();
    const exp = now + cfg.cookieTtlSec * 1000;
    store.putToken(token, { sessionId: session.id, exp });
    session.currentToken = token;
    store.saveSession(session);
    res.append('Set-Cookie', `${cfg.cookieName}=${token}; Max-Age=${cfg.cookieTtlSec}; ${cookieAttrs()}`);
    return { token, exp };
  }

  function newChallenge(session) {
    const c = newId(CHALLENGE_BYTES);
    store.putChallenge(c, { sessionId: session.id, exp: cfg.now() + cfg.challengeTtlSec * 1000 });
    return c;
  }

  function consumeChallenge(session, c) {
    const rec = c ? store.takeChallenge(c) : null;
    return !!rec && rec.sessionId === session.id && rec.exp > cfg.now();
  }

  function risk(session, type, action, detail = {}) {
    const ev = { type, action, sessionId: session?.id, userId: session?.userId, at: cfg.now(), detail };
    events.push(ev);
    if (action === 'revoke' && session) revoke(session, type);
    // Never let a webhook break auth, whether it throws or returns a rejected promise.
    try { Promise.resolve(cfg.onRisk(ev)).catch(() => {}); } catch { /* ignored */ }
    return ev;
  }

  function revoke(session, reason = 'manual') {
    session.revoked = { reason, at: cfg.now() };
    for (const [tok] of store.tokensForSession(session.id)) store.deleteToken(tok);
    session.currentToken = null;
    store.saveSession(session);
  }

  function sessionFromCookie(req) {
    const token = parseCookies(req.headers.cookie)[cfg.cookieName];
    if (!token) return { token: null };
    const rec = store.getToken(token);
    if (!rec) return { token, rec: null };
    return { token, rec, session: store.getSession(rec.sessionId) };
  }

  function sessionUsable(session) {
    if (!session) return 'unknown_session';
    if (session.revoked) return 'revoked';
    if (cfg.now() - session.createdAt > cfg.sessionMaxAgeSec * 1000) return 'session_too_old';
    return null;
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
  function startSession(req, res, userId) {
    const now = cfg.now();
    const session = store.createSession({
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
    issueToken(session, res);
    const c = newChallenge(session);
    // Chrome with DBSC picks this up and registers a TPM-backed key automatically.
    res.set('Secure-Session-Registration', `(ES256);path="${cfg.basePath}/dbsc/start";challenge="${c}"`);
    // The fallback client reads these to bind on browsers without DBSC.
    const c2 = newChallenge(session);
    res.set(`${NAMESPACE}-Challenge`, c2);
    res.set(`${NAMESPACE}-Id`, session.id);
    return session;
  }

  function bind(session, proof, typ) {
    const err = sessionUsable(session);
    if (err) return { status: 401, error: err };
    if (session.jwk) return { status: 409, error: 'already_bound' };
    let verified;
    try {
      verified = verifyProof(proof, { expectedTyp: typ });
      jwkThumbprint(verified.jwk); // throws on unsupported key types
    } catch (e) {
      return { status: 400, error: e.message };
    }
    if (!consumeChallenge(session, verified.payload.jti)) return { status: 401, error: 'stale_challenge' };
    session.jwk = verified.jwk;
    session.jkt = jwkThumbprint(verified.jwk);
    session.method = typ === DBSC_TYP ? 'dbsc' : 'webcrypto';
    store.saveSession(session);
    return { status: 200 };
  }

  function refresh(session, proof, typ, req) {
    const err = sessionUsable(session);
    if (err) return { status: 401, error: err };
    if (!session.jwk) return { status: 401, error: 'not_bound' };
    let verified;
    try {
      verified = verifyProof(proof, { expectedJwk: session.jwk, expectedTyp: typ });
    } catch (e) {
      if (e.message === 'key_mismatch') {
        risk(session, 'refresh_key_mismatch', cfg.keyMismatchAction, { ip: req.ip });
        return { status: 401, error: 'key_mismatch' };
      }
      return { status: 400, error: e.message };
    }
    if (!consumeChallenge(session, verified.payload.jti)) {
      risk(session, 'challenge_replay', 'alert', { ip: req.ip });
      return { status: 401, error: 'stale_challenge' };
    }
    return { status: 200 };
  }

  // ---------- routes ----------

  const router = express.Router();
  router.use(express.json({ limit: REQUEST_BODY_LIMIT }));

  // DBSC registration: Chrome POSTs a signed JWT carrying its new public key.
  router.post('/dbsc/start', (req, res) => {
    const { session } = sessionFromCookie(req);
    const result = bind(session, req.get('Secure-Session-Response'), DBSC_TYP);
    if (result.status !== 200) return res.status(result.status).json({ error: result.error });
    issueToken(session, res);
    res.json(dbscConfig(session));
  });

  // DBSC refresh: first call gets a challenge, second call carries the proof.
  router.post('/dbsc/refresh', (req, res) => {
    // Chrome sends Sec-Secure-Session-Id. It may arrive as a quoted string, so strip quotes.
    const sid = (req.get('Sec-Secure-Session-Id') ?? '').replace(/^"(.*)"$/, '$1');
    const session = store.getSession(sid);
    const proof = req.get('Secure-Session-Response');
    if (!proof) {
      const err = sessionUsable(session);
      if (err) return res.status(401).json({ error: err });
      const c = newChallenge(session);
      res.set('Secure-Session-Challenge', `"${c}";id="${session.id}"`);
      return res.status(403).end();
    }
    const result = refresh(session, proof, DBSC_TYP, req);
    if (result.status !== 200) return res.status(result.status).json({ error: result.error });
    issueToken(session, res);
    res.json(dbscConfig(session));
  });

  // Fallback: fetch a registration challenge (if the login headers were missed).
  router.get('/challenge', (req, res) => {
    const { rec, session } = sessionFromCookie(req);
    const err = !rec || rec.exp <= cfg.now() ? 'no_session' : sessionUsable(session);
    if (err) return res.status(401).json({ error: err });
    res.json({ challenge: newChallenge(session), sid: session.id, bound: !!session.jwk });
  });

  // Fallback registration.
  router.post('/register', (req, res) => {
    const { session } = sessionFromCookie(req);
    const result = bind(session, req.body?.proof, FALLBACK_TYP);
    if (result.status !== 200) return res.status(result.status).json({ error: result.error });
    const { exp } = issueToken(session, res);
    res.json({ ok: true, sid: session.id, method: session.method, exp });
  });

  // Fallback refresh: no proof -> challenge; with proof -> fresh cookie.
  router.post('/refresh', (req, res) => {
    const session = store.getSession(req.body?.sid ?? '');
    if (!req.body?.proof) {
      const err = sessionUsable(session);
      if (err) return res.status(401).json({ error: err });
      return res.status(401).json({ error: 'proof_required', challenge: newChallenge(session) });
    }
    const result = refresh(session, req.body.proof, FALLBACK_TYP, req);
    if (result.status !== 200) return res.status(result.status).json({ error: result.error });
    const { exp } = issueToken(session, res);
    res.json({ ok: true, exp });
  });

  router.post('/logout', (req, res) => {
    const { session } = sessionFromCookie(req);
    if (session) revoke(session, 'logout');
    res.append('Set-Cookie', `${cfg.cookieName}=; Max-Age=0; ${cookieAttrs()}`);
    res.json({ ok: true });
  });

  // ---------- guard for your own routes ----------

  function requireSession(req, res, next) {
    const now = cfg.now();
    const { token, rec, session } = sessionFromCookie(req);
    if (!token || !rec) return res.status(401).json({ error: 'no_session' });

    if (rec.supersededAt && now - rec.supersededAt > cfg.rotationGraceSec * 1000) {
      // Someone is using a cookie the real client already rotated away from.
      risk(session, 'rotated_token_reuse', 'revoke', { ip: req.ip });
      return res.status(401).json({ error: 'revoked' });
    }
    const err = sessionUsable(session);
    if (err) return res.status(401).json({ error: err });
    if (rec.exp <= now) return res.status(401).json({ error: 'session_expired', sid: session.id });

    if (!session.jwk && now - session.createdAt > cfg.bindGraceSec * 1000) {
      if (!session.flaggedUnbound) {
        session.flaggedUnbound = true;
        store.saveSession(session);
        risk(session, 'unbound_session', 'alert');
      }
      if (cfg.mode === 'enforce') return res.status(401).json({ error: 'binding_required' });
    }

    if (session.lastIp && req.ip !== session.lastIp) {
      risk(session, 'network_change', 'alert', { from: session.lastIp, to: req.ip });
      session.lastIp = req.ip;
      store.saveSession(session);
    }

    req.boundSession = { sessionId: session.id, userId: session.userId, method: session.method };
    next();
  }

  // ---------- dashboard data ----------

  function stats() {
    const all = [...store.sessions.values()];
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

  /** Drop expired challenges and tokens. Call periodically in a long-running process. */
  function sweep() {
    store.sweep?.(cfg.now(), cfg.expiredTokenRetentionSec * 1000);
  }

  return { router, requireSession, startSession, revoke, stats, sweep, setOnRisk, config: cfg, store };
}
