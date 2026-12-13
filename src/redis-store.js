// Redis store. Pass a connected node-redis client (version 4 or later, Redis 6.2+):
//   import { createClient } from 'redis';
//   const client = await createClient({ url: process.env.REDIS_URL }).connect();
//   createKestrel({ store: new RedisStore(client) });
// Redis expires the records itself.
import { randomBytes } from 'node:crypto';
import { DEFAULTS } from './defaults.js';
import { sessionExpiry } from './session-expiry.js';

// Act on the lock only while this caller still owns it.
export const RELEASE = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end return 0";
export const EXTEND = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) end return 0";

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
  }

  key(kind, id = '') { return `${this.prefix}${kind}:${id}`; }
  ttl(until) { return Math.max(1000, Math.ceil(until - this.now())); }

  async read(key) {
    const raw = await this.client.get(key);
    return raw ? JSON.parse(raw) : null;
  }

  async write(key, value, until) {
    await this.client.set(key, JSON.stringify(value), { PX: this.ttl(until) });
  }

  /** One change at a time per session, across every server using this Redis. */
  async withSession(id, fn) {
    const key = this.key('lock', id);
    const owner = randomBytes(16).toString('hex');
    const deadline = Date.now() + this.lockWaitMs;
    while (!(await this.client.set(key, owner, { NX: true, PX: this.lockMs }))) {
      if (Date.now() > deadline) throw new Error('session_lock_timeout');
      await sleep(5 + Math.random() * 20);
    }
    const renew = setInterval(() => {
      this.client.eval(EXTEND, { keys: [key], arguments: [owner, String(this.lockMs)] }).catch(() => {});
    }, this.lockMs / 3);
    try {
      return await fn();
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

  async deleteToken(token) { await this.client.del(this.key('token', token)); }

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

  async takeChallenge(c) {
    const raw = await this.client.getDel(this.key('challenge', c));
    return raw ? JSON.parse(raw) : null;
  }

  /** Redis expires records; this only tidies the list of session ids. */
  async sweep() { await this.listSessions(); }
}
