// Browser-client tests. The server is stubbed; it mimics how requireSession and
// the refresh route answer once a real browser has dropped an expired cookie.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateDeviceKey, exportPublicJwk } from '../public/session-core.js';
import { NAMESPACE } from '../public/namespace.js';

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
  if (url !== `/${NAMESPACE}/refresh`) {
    return hasCookie ? reply(200, { user: 'alice' }) : reply(401, { error: 'no_session' });
  }
  refreshCalls += 1;
  if (revoked) return reply(401, { error: 'revoked' });
  if (!JSON.parse(init.body).proof) return reply(401, { error: 'proof_required', challenge: 'c1' });
  hasCookie = true;
  return reply(200, { ok: true });
};

const { kestrelClient } = await import('../public/session-client.js');

beforeEach(() => {
  saved = { sid: 's1', keys, jwk };
  hasCookie = false; // the browser deleted it at Max-Age
  revoked = false;
  refreshCalls = 0;
});

test('renews after the browser has dropped the expired cookie', async () => {
  const res = await kestrelClient.fetch('/api/me');
  assert.equal(res.status, 200);
  assert.equal(refreshCalls, 2);
});

test('returns the original 401 when this browser has no device key', async () => {
  saved = null;
  const res = await kestrelClient.fetch('/api/me');
  assert.equal((await res.json()).error, 'no_session');
  assert.equal(refreshCalls, 0);
});

test('returns the original 401 when the server refuses to renew', async () => {
  revoked = true;
  const res = await kestrelClient.fetch('/api/me');
  assert.equal((await res.json()).error, 'no_session');
});

test('logout keeps the device key until the server confirms', async (t) => {
  const stub = globalThis.fetch;
  t.after(() => { globalThis.fetch = stub; });
  let answer = reply(401, { ok: false, revoked: false, error: 'stale_challenge' });
  globalThis.fetch = async (url, init) => (url === `/${NAMESPACE}/logout` ? answer.clone() : stub(url, init));
  await assert.rejects(kestrelClient.logout(), /logout_failed/);
  assert.equal(saved.sid, 's1');

  answer = reply(200, { ok: true, revoked: true });
  assert.deepEqual(await kestrelClient.logout(), { revoked: true });
  assert.equal(saved, null);
});

test('a new sign-in does not keep the previous session\'s device key', async (t) => {
  const stub = globalThis.fetch;
  t.after(() => { globalThis.fetch = stub; });
  let current;
  globalThis.fetch = async (url, init) => (url === `/${NAMESPACE}/challenge`
    ? reply(200, { sid: current, bound: true })
    : stub(url, init));

  current = 's1'; // the same session again, as after a page reload
  await kestrelClient.afterLogin({ waitForDbscMs: 0 });
  assert.equal(saved.sid, 's1', 'its key is kept');

  current = 's2'; // someone else signs in, and DBSC binds them
  assert.deepEqual(await kestrelClient.afterLogin({ waitForDbscMs: 0 }), { method: 'dbsc' });
  assert.equal(saved, null);
  assert.equal((await kestrelClient.fetch('/api/me')).status, 401);
  assert.equal(refreshCalls, 0, 'the previous session is not renewed');
});

test('the previous key is dropped before afterLogin waits for DBSC', async (t) => {
  const stub = globalThis.fetch;
  t.after(() => { globalThis.fetch = stub; });
  globalThis.fetch = async () => reply(500, {}); // the check after the wait fails too

  const done = assert.rejects(
    kestrelClient.afterLogin({ registration: { sid: 's2', challenge: 'c' }, waitForDbscMs: 200 }),
    /no_session/,
  );
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(saved, null, 'gone while still waiting');
  await done;
});

// Keep last: use() registers the extension for the rest of this file.
test('a client extension signs its saved state and stores the reply', async () => {
  const sent = [];
  const stub = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : {};
    if (url !== `/${NAMESPACE}/refresh`) return stub(url, init);
    sent.push(body.proof ? JSON.parse(Buffer.from(body.proof.split('.')[1], 'base64url')).ext : body.ext);
    if (!body.proof) return reply(401, { error: 'proof_required', challenge: 'c1' });
    hasCookie = true;
    return reply(200, { ok: true, ext: { demo: 'new' } });
  };
  kestrelClient.use({ name: 'demo', claims: (state) => state, update: (data) => data });
  saved = { sid: 's1', keys, jwk, ext: { demo: 'old' } };
  assert.equal((await kestrelClient.fetch('/api/me')).status, 200);
  assert.deepEqual(sent, [{ demo: 'old' }, { demo: 'old' }]);
  assert.equal(saved.ext.demo, 'new');
  globalThis.fetch = stub;
});
