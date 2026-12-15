// Redis store. Pass a connected node-redis client (version 4 or later, Redis 6.2+):
//   import { createClient } from 'redis';
//   const client = await createClient({ url: process.env.REDIS_URL }).connect();
//   createKestrel({ store: new RedisStore(client) });
// Redis expires the records itself. Needs a single primary, not Redis Cluster.
import { AsyncLocalStorage } from 'node:async_hooks';
import { randomBytes } from 'node:crypto';
import { DEFAULTS } from './defaults.js';
import { sessionExpiry } from './session-expiry.js';

// Act on the lock only while this caller still owns it.
export const RELEASE = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end return 0";
export const EXTEND = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) end return 0";

// Write only while this caller still owns the lock.
export const FENCED_SET = "if redis.call('get', KEYS[1]) == ARGV[1] then redis.call('set', KEYS[2], ARGV[2], 'PX', ARGV[3]) return 1 end return 0";
// Delete only while this caller still owns the lock. -1 means the lock was lost.
export const FENCED_DEL = "if redis.call('get', KEYS[1]) ~= ARGV[1] then return -1 end return redis.call('del', KEYS[2])";
// Read and delete only while this caller still owns the lock. -1 means the lock was lost.
export const FENCED_GETDEL = "if redis.call('get', KEYS[1]) ~= ARGV[1] then return -1 end return redis.call('getdel', KEYS[2])";

const unavailable = (message) => Object.assign(new Error(message), { status: 503 });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class RedisStore {
  constructor(client, {
    prefix = 'kestrel:',
    retentionMs = DEFAULTS.expiredTokenRetentionSec * 1000,
    maxAgeMs = DEFAULTS.sessionMaxAgeSec * 1000, // match sessionMaxAgeSec
    lockMs = 10_000,
    lockWaitMs = 5_000,
    now = () => Date.now(),
  } = {}) {
    Object.assign(this, { client, prefix, retentionMs, maxAgeMs, lockMs, lockWaitMs, now });
    this.held = new AsyncLocalStorage(); // the lock this caller holds
  }

  key(kind, id = '') { return `${this.prefix}${kind}:${id}`; }
  ttl(until) { return Math.max(1000, Math.ceil(until - this.now())); }

  async read(key) {
    const raw = await this.client.get(key);
    return raw ? JSON.parse(raw) : null;
  }

  async write(key, value, until) {
    const lock = this.held.getStore();
    const data = JSON.stringify(value);
    if (!lock) {
      await this.client.set(key, data, { PX: this.ttl(until) });
      return;
    }
    // A blocked process can lose its lock. Its late writes must not land.
    const written = await this.client.eval(FENCED_SET, { keys: [lock.key, key], arguments: [lock.owner, data, String(this.ttl(until))] });
    if (!written) throw unavailable('session_lock_lost');
  }

  /** One change at a time per session, across every server using this Redis. */
  async withSession(id, fn) {
    const key = this.key('lock', id);
    const owner = randomBytes(16).toString('hex');
    const deadline = Date.now() + this.lockWaitMs;
    while (!(await this.client.set(key, owner, { NX: true, PX: this.lockMs }))) {
      if (Date.now() > deadline) throw unavailable('session_lock_timeout');
      await sleep(5 + Math.random() * 20);
    }
    const renew = setInterval(() => {
      this.client.eval(EXTEND, { keys: [key], arguments: [owner, String(this.lockMs)] }).catch(() => {});
    }, this.lockMs / 3);
    try {
      return await this.held.run({ key, owner }, fn);
    } finally {
      clearInterval(renew);
      await this.client.eval(RELEASE, { keys: [key], arguments: [owner] });
    }
  }

  // sessions
  async createSession(rec) {
    await this.saveSession(rec);
    return rec;
  }

  getSession(id) { return this.read(this.key('session', id)); }

  async saveSession(rec) {
    await this.write(this.key('session', rec.id), rec, sessionExpiry(rec, this));
    await this.client.sAdd(this.key('sessions'), rec.id);
  }

  async listSessions() {
    const found = [];
    for (const id of await this.client.sMembers(this.key('sessions'))) {
      const rec = await this.getSession(id);
      if (rec) found.push(rec);
      else await this.client.sRem(this.key('sessions'), id);
    }
    return found;
  }

  // cookie tokens (the core passes hashes, never cookie values)
  async putToken(token, rec) {
    await this.write(this.key('token', token), rec, rec.exp + this.retentionMs);
    const index = this.key('tokens', rec.sessionId);
    await this.client.sAdd(index, token);
    await this.client.pExpire(index, this.maxAgeMs);
  }

  getToken(token) { return this.read(this.key('token', token)); }

  async deleteToken(token) {
    const lock = this.held.getStore();
    const key = this.key('token', token);
    if (!lock) { await this.client.del(key); return; }
    // A blocked process can lose its lock. Its late deletes must not land.
    const deleted = await this.client.eval(FENCED_DEL, { keys: [lock.key, key], arguments: [lock.owner] });
    if (deleted === -1) throw unavailable('session_lock_lost');
  }

  async tokensForSession(sessionId) {
    const index = this.key('tokens', sessionId);
    const found = [];
    for (const token of await this.client.sMembers(index)) {
      const rec = await this.getToken(token);
      if (rec) found.push([token, rec]);
      else await this.client.sRem(index, token);
    }
    return found;
  }

  // challenges: single use
  async putChallenge(c, rec) { await this.write(this.key('challenge', c), rec, rec.exp); }

  async takeChallenge(c, sessionId) {
    const key = this.key('challenge', c);
    // A challenge never changes owner, so looking first is safe.
    if (sessionId !== undefined && (await this.read(key))?.sessionId !== sessionId) return null;
    const lock = this.held.getStore();
    // A blocked process can lose its lock. Its late deletes must not land.
    const raw = lock
      ? await this.client.eval(FENCED_GETDEL, { keys: [lock.key, key], arguments: [lock.owner] })
      : await this.client.getDel(key);
    if (raw === -1) throw unavailable('session_lock_lost');
    return raw ? JSON.parse(raw) : null;
  }

  /** Redis expires records; this only tidies the list of session ids. */
  async sweep() { await this.listSessions(); }
}
