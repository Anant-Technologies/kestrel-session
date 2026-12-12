// Browser-client tests. The server is stubbed; it mimics how requireSession and
// the refresh route answer once a real browser has dropped an expired cookie.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateDeviceKey, exportPublicJwk } from '../public/session-core.js';
import { PACKAGE_NAME } from '../public/package-name.js';

const subtle = globalThis.crypto.subtle;
const keys = await generateDeviceKey(subtle);
const jwk = await exportPublicJwk(subtle, keys.publicKey);

// Minimal IndexedDB: only what session-client.js uses.
let saved;
const later = (fn) => queueMicrotask(fn);
globalThis.indexedDB = {
  open() {
    const req = {};
    req.result = {
      transaction() {
        const tx = {
          objectStore: () => ({
            get() {
              const r = {};
              later(() => { r.result = saved; r.onsuccess(); });
              return r;
            },
            put(value) { saved = value; later(() => tx.oncomplete()); },
          }),
        };
        return tx;
      },
    };
    later(() => req.onsuccess());
    return req;
  },
};

let hasCookie, revoked, refreshCalls;
const reply = (status, body) => new Response(JSON.stringify(body), { status });
globalThis.fetch = async (url, init = {}) => {
  if (url !== `/${PACKAGE_NAME}/refresh`) {
    return hasCookie ? reply(200, { user: 'alice' }) : reply(401, { error: 'no_session' });
  }
  refreshCalls += 1;
  if (revoked) return reply(401, { error: 'revoked' });
  if (!JSON.parse(init.body).proof) return reply(401, { error: 'proof_required', challenge: 'c1' });
  hasCookie = true;
  return reply(200, { ok: true });
};

const { SessionClient } = await import('../public/session-client.js');

beforeEach(() => {
  saved = { sid: 's1', keys, jwk };
  hasCookie = false; // the browser deleted it at Max-Age
  revoked = false;
  refreshCalls = 0;
});

test('renews after the browser has dropped the expired cookie', async () => {
  const res = await SessionClient.fetch('/api/me');
  assert.equal(res.status, 200);
  assert.equal(refreshCalls, 2);
});

test('returns the original 401 when this browser has no device key', async () => {
  saved = null;
  const res = await SessionClient.fetch('/api/me');
  assert.equal((await res.json()).error, 'no_session');
  assert.equal(refreshCalls, 0);
});

test('returns the original 401 when the server refuses to renew', async () => {
  revoked = true;
  const res = await SessionClient.fetch('/api/me');
  assert.equal((await res.json()).error, 'no_session');
});
