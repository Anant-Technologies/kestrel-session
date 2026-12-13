// Browser fallback for sessions on browsers without DBSC.
// Usage:
//   import { SessionClient } from '/session-client.js';
//   await SessionClient.afterLogin();             // binds this browser (skips if Chrome DBSC already did)
//   const res = await SessionClient.fetch('/api/me'); // refreshes the short-lived cookie when needed
//
// Security note: the private key is non-extractable, so scripts cannot read it.
// It is stored by the browser in IndexedDB; malware that copies the entire
// browser profile may be able to reuse it. DBSC (TPM-backed) is the strong tier.

import { generateDeviceKey, exportPublicJwk, signProof } from './session-core.js';
import { PACKAGE_NAME } from './package-name.js';

const BASE = `/${PACKAGE_NAME}`;
const DB = PACKAGE_NAME;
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

async function refresh() {
  const saved = await idbGet('device');
  if (!saved) throw new Error('not_bound');
  let r = await fetch(`${BASE}/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sid: saved.sid }),
  });
  const { challenge } = await r.json();
  if (!challenge) throw new Error('refresh_denied');
  const proof = await signProof(subtle, saved.keys.privateKey, saved.jwk, { jti: challenge, sid: saved.sid });
  r = await fetch(`${BASE}/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sid: saved.sid, proof }),
  });
  if (!r.ok) throw new Error((await r.json()).error ?? 'refresh_failed');
}

export const SessionClient = {
  /** Bind this browser to the current session. Call once after login. */
  async afterLogin({ waitForDbscMs = DBSC_WAIT_MS } = {}) {
    // Give Chrome a moment to complete DBSC registration on its own.
    await new Promise((r) => setTimeout(r, waitForDbscMs));
    const r = await fetch(`${BASE}/challenge`, { credentials: 'same-origin' });
    if (!r.ok) throw new Error('no_session');
    const { challenge, sid, bound } = await r.json();
    if (bound) return { method: 'dbsc' };

    const keys = await generateDeviceKey(subtle);
    const jwk = await exportPublicJwk(subtle, keys.publicKey);
    const proof = await signProof(subtle, keys.privateKey, jwk, { jti: challenge, sid });
    const res = await fetch(`${BASE}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ proof }),
    });
    if (!res.ok) throw new Error((await res.json()).error ?? 'register_failed');
    await idbPut('device', { sid, keys, jwk }); // CryptoKey objects are stored, not exported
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

  async logout() {
    await fetch(`${BASE}/logout`, { method: 'POST' });
    await idbPut('device', null);
  },
};
