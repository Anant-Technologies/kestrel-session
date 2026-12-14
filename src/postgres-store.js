// Postgres store (11 or later). Pass a `pg` Pool:
//   import pg from 'pg';
//   const store = new PostgresStore(new pg.Pool({ connectionString: process.env.DATABASE_URL }));
//   await store.init();   // creates the tables if they are missing
//   createKestrel({ store });
// Call kestrel.sweep() regularly: Postgres does not expire rows itself.
// Locks belong to a connection, so PgBouncer must not be in transaction mode.
import { AsyncLocalStorage } from 'node:async_hooks';
import { DEFAULTS } from './defaults.js';
import { sessionExpiry } from './session-expiry.js';

export class PostgresStore {
  constructor(pool, {
    prefix = 'kestrel_',
    retentionMs = DEFAULTS.expiredTokenRetentionSec * 1000,
    maxAgeMs = DEFAULTS.sessionMaxAgeSec * 1000, // match sessionMaxAgeSec
    lockWaitMs = 5_000,
    now = () => Date.now(),
  } = {}) {
    // Table names cannot be query parameters, so allow only plain identifiers.
    if (!/^[a-z_][a-z0-9_]*$/.test(prefix)) throw new TypeError('prefix may use a-z, 0-9 and _ only');
    Object.assign(this, { pool, retentionMs, maxAgeMs, lockWaitMs, now });
    this.sessions = `${prefix}sessions`;
    this.tokens = `${prefix}tokens`;
    this.challenges = `${prefix}challenges`;
    this.held = new AsyncLocalStorage(); // the connection holding this caller's lock
    this.queues = new Map(); // one waiting connection per session in this process
  }

  /** Run a query, on the lock's own connection when there is one. */
  async query(text, params) {
    const { rows } = await (this.held.getStore() ?? this.pool).query(text, params);
    return rows;
  }

  /** Create the tables. Safe when several servers start at the same moment. */
  async init() {
    // IF NOT EXISTS alone can still collide, so one server creates at a time.
    await this.withSession(`init:${this.sessions}`, () => this.createTables());
  }

  async createTables() {
    const columns = 'data jsonb NOT NULL, expires_at bigint NOT NULL';
    await this.query(`CREATE TABLE IF NOT EXISTS ${this.sessions} (id text PRIMARY KEY, ${columns})`);
    await this.query(`CREATE TABLE IF NOT EXISTS ${this.tokens} (id text PRIMARY KEY, session_id text NOT NULL, ${columns})`);
    await this.query(`CREATE INDEX IF NOT EXISTS ${this.tokens}_session ON ${this.tokens} (session_id)`);
    await this.query(`CREATE TABLE IF NOT EXISTS ${this.challenges} (id text PRIMARY KEY, ${columns})`);
  }

  /** One change at a time per session, across every server using this database. */
  async withSession(id, fn) {
    const previous = this.queues.get(id) ?? Promise.resolve();
    let done;
    const mine = new Promise((r) => { done = r; });
    const tail = previous.then(() => mine);
    this.queues.set(id, tail);
    await previous;
    try {
      return await this.withAdvisoryLock(id, fn);
    } finally {
      done();
      if (this.queues.get(id) === tail) this.queues.delete(id);
    }
  }

  // A session-level lock, not a transaction: each write is visible at once, so a
  // browser never receives a cookie that other requests cannot see yet.
  async withAdvisoryLock(id, fn) {
    const client = await this.pool.connect();
    let broken;
    try {
      await client.query("SELECT set_config('lock_timeout', $1, false)", [String(this.lockWaitMs)]);
      await client.query('SELECT pg_advisory_lock(hashtextextended($1, 0))', [id])
        .catch((e) => { throw e.code === '55P03' ? Object.assign(e, { status: 503 }) : e; });
      try {
        return await this.held.run(client, fn);
      } finally {
        try {
          await client.query('SELECT pg_advisory_unlock(hashtextextended($1, 0))', [id]);
        } catch (e) {
          broken = e; // closing the connection frees the lock
        }
      }
    } finally {
      if (!broken) await client.query('RESET lock_timeout').catch((e) => { broken = e; });
      client.release(broken);
    }
  }

  /** Insert or update one row. `extra` adds columns that never change. */
  async upsert(table, id, rec, until, extra = {}) {
    const row = { id, data: JSON.stringify(rec), expires_at: Math.ceil(until), ...extra };
    const columns = Object.keys(row);
    await this.query(
      `INSERT INTO ${table} (${columns.join(', ')}) VALUES (${columns.map((_, i) => `$${i + 1}`).join(', ')})
       ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, expires_at = EXCLUDED.expires_at`,
      Object.values(row),
    );
  }

  async read(table, id) {
    const rows = await this.query(`SELECT data FROM ${table} WHERE id = $1 AND expires_at > $2`, [id, this.now()]);
    return rows[0]?.data ?? null;
  }

  // sessions
  async createSession(rec) {
    await this.saveSession(rec);
    return rec;
  }

  getSession(id) { return this.read(this.sessions, id); }

  saveSession(rec) { return this.upsert(this.sessions, rec.id, rec, sessionExpiry(rec, this)); }

  async listSessions() {
    const rows = await this.query(`SELECT data FROM ${this.sessions} WHERE expires_at > $1`, [this.now()]);
    return rows.map((r) => r.data);
  }

  // cookie tokens (the core passes hashes, never cookie values)
  putToken(token, rec) {
    return this.upsert(this.tokens, token, rec, rec.exp + this.retentionMs, { session_id: rec.sessionId });
  }

  getToken(token) { return this.read(this.tokens, token); }

  async deleteToken(token) { await this.query(`DELETE FROM ${this.tokens} WHERE id = $1`, [token]); }

  async tokensForSession(sessionId) {
    const rows = await this.query(
      `SELECT id, data FROM ${this.tokens} WHERE session_id = $1 AND expires_at > $2`, [sessionId, this.now()],
    );
    return rows.map((r) => [r.id, r.data]);
  }

  // challenges: single use, read and deleted in one statement
  putChallenge(c, rec) { return this.upsert(this.challenges, c, rec, rec.exp); }

  async takeChallenge(c, sessionId) {
    const rows = await this.query(
      `DELETE FROM ${this.challenges} WHERE id = $1 AND ($2::text IS NULL OR data->>'sessionId' = $2) RETURNING data`,
      [c, sessionId ?? null],
    );
    return rows[0]?.data ?? null;
  }

  async sweep(now = this.now()) {
    for (const table of [this.sessions, this.tokens, this.challenges]) {
      await this.query(`DELETE FROM ${table} WHERE expires_at <= $1`, [now]);
    }
  }
}
