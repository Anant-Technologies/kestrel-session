// Browser fallback for sessions on browsers without DBSC.
// Usage:
//   import { kestrelClient } from '/session-client.js';
//   await kestrelClient.afterLogin();             // binds this browser (skips if Chrome DBSC already did)
//   const res = await kestrelClient.fetch('/api/me'); // refreshes the short-lived cookie when needed
//
// Security note: the private key is non-extractable, so scripts cannot read it.
// It is stored by the browser in IndexedDB; malware that copies the entire
// browser profile may be able to reuse it. DBSC (TPM-backed) is the strong tier.

import { generateDeviceKey, exportPublicJwk, signProof } from './session-core.js';
import { NAMESPACE } from './namespace.js';

const BASE = `/${NAMESPACE}`;
const DB = NAMESPACE;
const STORE = 'keys';
const DB_VERSION = 1;
const DBSC_WAIT_MS = 1500; // head start for Chrome DBSC before the fallback binds
const subtle = globalThis.crypto.subtle;

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, DB_VERSION);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function idbGet(key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const r = db.transaction(STORE).objectStore(STORE).get(key);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function idbPut(key, value) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

let refreshing = null;
const extensions = new Map(); // name -> { claims?(state), update?(data, state) }

/** What each extension wants to send, from its saved state. */
async function claimsFor(state = {}) {
  const out = {};
  for (const [name, ext] of extensions) out[name] = await ext.claims?.(state[name]);
  return extensions.size ? out : undefined;
}

/** Let each extension turn the server's reply into the state to save. */
async function nextState(data = {}, state = {}) {
  const out = { ...state };
  for (const [name, ext] of extensions) {
    if (ext.update) out[name] = await ext.update(data[name], state[name]);
  }
  return out;
}

/** Fetch a challenge and sign it for one purpose. Gives { proof }, or { error } when refused. */
async function signedRequest(saved, typ, claims = {}) {
  const r = await fetch(`${BASE}/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sid: saved.sid, ext: await claimsFor(saved.ext) }),
  });
  const { challenge, error } = await r.json();
  if (!challenge) return { error };
  return { proof: await signProof(subtle, saved.keys.privateKey, saved.jwk, { jti: challenge, sid: saved.sid, ...claims }, typ) };
}

async function refresh() {
  const saved = await idbGet('device');
  if (!saved) throw new Error('not_bound');
  const ext = await claimsFor(saved.ext);
  let r = await fetch(`${BASE}/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sid: saved.sid, ext }),
  });
  const { challenge } = await r.json();
  if (!challenge) throw new Error('refresh_denied');
  const proof = await signProof(subtle, saved.keys.privateKey, saved.jwk, { jti: challenge, sid: saved.sid, ext });
  r = await fetch(`${BASE}/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sid: saved.sid, proof }),
  });
  if (!r.ok) throw new Error((await r.json()).error ?? 'refresh_failed');
  if (extensions.size) {
    await idbPut('device', { ...saved, ext: await nextState((await r.json()).ext, saved.ext) });
  }
}

export const kestrelClient = {
  /** Add a client extension that matches a server one. Call before afterLogin(). */
  use(extension) {
    if (!extension?.name) throw new TypeError('an extension needs a name');
    extensions.set(extension.name, extension);
    return this;
  },

  /** Bind this browser to the current session. Call once after login. */
  async afterLogin({ response, registration, waitForDbscMs = DBSC_WAIT_MS } = {}) {
    // Pass the login fetch() Response, or { sid, challenge } rendered by your server.
    const reg = registration ?? (response && {
      sid: response.headers.get(`${NAMESPACE}-Id`),
      challenge: response.headers.get(`${NAMESPACE}-Challenge`),
    });
    // Before any wait, so leaving the page cannot keep an earlier sign-in's key.
    if (reg?.sid && (await idbGet('device'))?.sid !== reg.sid) await idbPut('device', null);
    // Give Chrome a moment to complete DBSC registration on its own.
    await new Promise((r) => setTimeout(r, waitForDbscMs));
    const r = await fetch(`${BASE}/challenge`, { credentials: 'same-origin' });
    if (!r.ok) throw new Error('no_session');
    const { sid, bound } = await r.json();
    // A key saved for an earlier sign-in must never renew that session again.
    if ((await idbGet('device'))?.sid !== sid) await idbPut('device', null);
    if (bound) return { method: 'dbsc' };
    if (!reg?.challenge || reg.sid !== sid) throw new Error('missing_registration');
    const { challenge } = reg;

    const keys = await generateDeviceKey(subtle);
    const jwk = await exportPublicJwk(subtle, keys.publicKey);
    const proof = await signProof(subtle, keys.privateKey, jwk, { jti: challenge, sid, ext: await claimsFor() });
    const res = await fetch(`${BASE}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ proof }),
    });
    if (!res.ok) throw new Error((await res.json()).error ?? 'register_failed');
    const ext = extensions.size ? await nextState((await res.json()).ext) : undefined;
    await idbPut('device', { sid, keys, jwk, ext }); // CryptoKey objects are stored, not exported
    return { method: 'webcrypto' };
  },

  /** fetch() that transparently renews an expired session cookie once. */
  async fetch(input, init = {}) {
    const opts = { credentials: 'same-origin', ...init };
    let res = await fetch(input, opts);
    if (res.status !== 401) return res;
    const body = await res.clone().json().catch(() => ({}));
    // A real browser drops the cookie at Max-Age, so expiry usually shows up as no_session.
    if (body.error !== 'session_expired' && body.error !== 'no_session') return res;
    refreshing ??= refresh().finally(() => { refreshing = null; });
    try {
      await refreshing;
    } catch {
      return res; // can't renew (never bound, logged out, revoked): hand back the 401
    }
    return fetch(input, opts);
  },

  /**
   * fetch() for a sensitive action: signs the method and URL with the device key.
   * Without a key (Chrome DBSC) the server answers reauth_required.
   */
  async confirmedFetch(input, init = {}) {
    const saved = await idbGet('device');
    const url = new URL(input, globalThis.location?.href ?? 'http://localhost/');
    const headers = new Headers(init.headers);
    if (saved) {
      const { proof } = await signedRequest(saved, `${NAMESPACE}-action+jwt`, {
        htm: (init.method ?? 'GET').toUpperCase(),
        htu: url.pathname + url.search,
      });
      if (proof) headers.set(`${NAMESPACE}-Proof`, proof);
    }
    return this.fetch(input, { ...init, headers });
  },

  /**
   * End the session. The device key is deleted only once the server confirms
   * the session is over. Otherwise this throws 'logout_failed': try again.
   */
  async logout() {
    const saved = await idbGet('device');
    const attempt = async () => {
      // Signing the logout ends the server session even if the cookie has expired.
      const { proof, error } = saved
        ? await signedRequest(saved, `${NAMESPACE}-logout+jwt`).catch(() => ({}))
        : {};
      const r = await fetch(`${BASE}/logout`, {
        method: 'POST',
        ...(proof && { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sid: saved.sid, proof }) }),
      });
      const reply = await r.json().catch(() => ({}));
      const gone = ['unknown_session', 'revoked', 'session_too_old'].includes(error);
      const revoked = !!reply.revoked || gone;
      return { done: r.ok && (!saved || !!proof || revoked), revoked };
    };
    let result = await attempt();
    if (!result.done) result = await attempt(); // a challenge can go stale
    if (!result.done) throw new Error('logout_failed');
    await idbPut('device', null);
    return { revoked: result.revoked };
  },
};
