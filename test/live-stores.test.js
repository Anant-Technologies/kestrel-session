// The database stores against real servers. Skipped unless a URL is set, and it
// writes to that database, so point it at a throwaway one:
//   npm install --no-save pg redis
//   KESTREL_TEST_DATABASE_URL=postgres://... KESTREL_TEST_REDIS_URL=redis://... npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { randomBytes } from 'node:crypto';
import { createKestrel, NAMESPACE, PostgresStore, RedisStore } from '../src/index.js';
import { generateDeviceKey, exportPublicJwk, signProof } from '../public/session-core.js';

const { subtle } = globalThis.crypto;
const { KESTREL_TEST_DATABASE_URL: postgresUrl, KESTREL_TEST_REDIS_URL: redisUrl } = process.env;
const run = randomBytes(4).toString('hex'); // keeps each run's records apart

/** Two stores with their own connections, as two app servers would have. */
async function postgres(t) {
  const { default: pg } = await import('pg');
  return Promise.all([0, 1].map(async () => {
    // A small pool shows that waiting for a lock cannot use up every connection.
    const pool = new pg.Pool({ connectionString: postgresUrl, max: 2 });
    t.after(() => pool.end());
    const store = new PostgresStore(pool, { prefix: `kt_${run}_`, lockWaitMs: 1000 });
    await store.init();
    return store;
  }));
}

async function redis(t) {
  const { createClient } = await import('redis');
  return Promise.all([0, 1].map(async () => {
    const client = await createClient({ url: redisUrl }).connect();
    t.after(() => client.close());
    return new RedisStore(client, { prefix: `kt:${run}:`, lockWaitMs: 1000 });
  }));
}

async function server(t, store, risks) {
  const kestrel = createKestrel({ store, secureCookies: false, onRisk: (ev) => risks.push(ev.type) });
  const app = express();
  app.use('/kestrel', kestrel.router);
  app.post('/login', async (req, res) => res.json({ sid: (await kestrel.startSession(req, res, "o'brien")).id }));
  app.get('/me', kestrel.requireSession, (req, res) => res.json({ user: req.boundSession.userId }));
  app.use((err, req, res, next) => (res.headersSent ? next(err) : res.status(500).json({ error: err.message })));
  const listening = app.listen(0);
  await new Promise((r) => listening.once('listening', r));
  t.after(() => listening.close());
  return { kestrel, url: `http://127.0.0.1:${listening.address().port}` };
}

async function exercise(t, [a, b]) {
  const risks = [];
  const [one, two] = [await server(t, a, risks), await server(t, b, risks)];
  let cookie;
  const call = async (srv, path, body, method = body ? 'POST' : 'GET') => {
    const res = await fetch(srv.url + path, {
      method,
      headers: { 'Content-Type': 'application/json', ...(cookie && { Cookie: cookie }) },
      body: body && JSON.stringify(body),
    });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return { status: res.status, headers: res.headers, json: await res.json() };
  };

  const login = await call(one, '/login', undefined, 'POST');
  const { sid } = login.json;
  const keys = await generateDeviceKey(subtle);
  const jwk = await exportPublicJwk(subtle, keys.publicKey);
  const sign = (jti) => signProof(subtle, keys.privateKey, jwk, { jti, sid });

  const registered = await call(one, '/kestrel/register', { proof: await sign(login.headers.get(`${NAMESPACE}-challenge`)) });
  assert.equal(registered.status, 200, JSON.stringify(registered.json));
  assert.equal((await call(two, '/me')).json.user, "o'brien", 'made on one server, used on the other');

  const { challenge } = (await call(two, '/kestrel/refresh', { sid })).json;
  const proof = await sign(challenge);
  const both = await Promise.all([one, two].map((srv) => call(srv, '/kestrel/refresh', { sid, proof })));
  assert.deepEqual(both.map((r) => r.status).sort(), [200, 401], 'one proof is accepted once');
  assert.ok(risks.includes('challenge_replay'));

  // Many changes to one session at once, from both servers, never overlap.
  let inside = 0;
  let most = 0;
  await Promise.all(Array.from({ length: 12 }, (_, i) => (i % 2 ? a : b).withSession('busy', async () => {
    most = Math.max(most, inside += 1);
    await (i % 2 ? a : b).getSession(sid);
    inside -= 1;
  })));
  assert.equal(most, 1);

  let release;
  const holding = a.withSession('held', () => new Promise((r) => { release = r; }));
  while (!release) await new Promise((r) => setTimeout(r, 10));
  await assert.rejects(b.withSession('held', async () => {}), /lock/);
  release();
  await holding;
  await assert.rejects(a.withSession('held', async () => { throw new Error('boom'); }), /boom/);
  await b.withSession('held', async () => {});

  assert.equal((await two.kestrel.stats()).bound.webcrypto, 1);
  await two.kestrel.revoke({ id: sid });
  assert.equal((await call(one, '/me')).status, 401);
  assert.equal((await a.tokensForSession(sid)).length, 0);
  await one.kestrel.sweep();
}

test('PostgresStore against a real server', { skip: !postgresUrl && 'KESTREL_TEST_DATABASE_URL not set' }, async (t) => {
  await exercise(t, await postgres(t));
});

test('RedisStore against a real server', { skip: !redisUrl && 'KESTREL_TEST_REDIS_URL not set' }, async (t) => {
  await exercise(t, await redis(t));
});
