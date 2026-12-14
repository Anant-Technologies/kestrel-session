// In-memory store. The interface is deliberately small so it can be swapped for
// Redis or Postgres: sessions, short-lived cookie tokens, one-time challenges.
//
// The core awaits every method, so a database store may return promises. It must
// also provide:
//   withSession(sessionId, fn)  run fn while no other change to that session can
//                               run, across every server sharing the database
//   takeChallenge(c, sessionId) read and delete in one step, only if it belongs
//                               to that session
import { randomBytes } from 'node:crypto';
import { DEFAULTS, ID_BYTES, MAX_CHALLENGES } from './defaults.js';

export const newId = (bytes = ID_BYTES) => randomBytes(bytes).toString('base64url');

export class MemoryStore {
  constructor({ maxChallenges = MAX_CHALLENGES } = {}) {
    this.maxChallenges = maxChallenges;
    this.tokensBySession = new Map(); // sessionId -> its cookie tokens, so lookups stay quick
    this.sessions = new Map();   // sessionId -> session record
    this.tokens = new Map();     // cookie token -> { sessionId, exp, supersededAt? }
    this.challenges = new Map(); // challenge -> { sessionId, exp, ext? }
    this.locks = new Map();      // sessionId -> end of that session's queue
  }

  /** One change at a time per session. Covers this process only. */
  async withSession(id, fn) {
    const previous = this.locks.get(id) ?? Promise.resolve();
    let release;
    const mine = new Promise((r) => { release = r; });
    const tail = previous.then(() => mine);
    this.locks.set(id, tail);
    await previous;
    try {
      return await fn();
    } finally {
      release();
      if (this.locks.get(id) === tail) this.locks.delete(id);
    }
  }

  // sessions
  createSession(rec) { this.sessions.set(rec.id, rec); return rec; }
  getSession(id) { return this.sessions.get(id) ?? null; }
  saveSession(rec) { this.sessions.set(rec.id, rec); }
  listSessions() { return [...this.sessions.values()]; }

  // cookie tokens
  putToken(token, rec) {
    this.tokens.set(token, rec);
    let mine = this.tokensBySession.get(rec.sessionId);
    if (!mine) this.tokensBySession.set(rec.sessionId, mine = new Set());
    mine.add(token);
  }

  getToken(token) { return this.tokens.get(token) ?? null; }

  deleteToken(token) {
    const rec = this.tokens.get(token);
    if (!rec) return;
    this.tokens.delete(token);
    const mine = this.tokensBySession.get(rec.sessionId);
    mine?.delete(token);
    if (!mine?.size) this.tokensBySession.delete(rec.sessionId);
  }

  tokensForSession(sessionId) {
    return [...(this.tokensBySession.get(sessionId) ?? [])].map((t) => [t, this.tokens.get(t)]);
  }

  // challenges: single use, and the oldest are dropped when there are too many
  putChallenge(c, rec) {
    this.challenges.set(c, rec);
    if (this.challenges.size > this.maxChallenges) this.challenges.delete(this.challenges.keys().next().value);
  }

  takeChallenge(c, sessionId) {
    const rec = this.challenges.get(c);
    if (!rec || (sessionId !== undefined && rec.sessionId !== sessionId)) return null;
    this.challenges.delete(c);
    return rec;
  }

  /**
   * Drop expired entries, and sessions that can never be used again. Call
   * periodically in a long-running process.
   */
  sweep(now, retentionMs = DEFAULTS.expiredTokenRetentionSec * 1000, maxAgeMs = DEFAULTS.sessionMaxAgeSec * 1000) {
    for (const [k, v] of this.challenges) if (v.exp <= now) this.challenges.delete(k);
    for (const [k, v] of this.tokens) if (v.exp + retentionMs <= now) this.deleteToken(k);

    for (const [id, s] of this.sessions) {
      const revoked = s.revoked && s.revoked.at + retentionMs <= now;
      const tooOld = s.createdAt + maxAgeMs <= now;
      // Never bound and no cookie left: nothing can reach it.
      const abandoned = !s.jwk && !this.tokensBySession.has(id) && s.createdAt + retentionMs <= now;
      if (!revoked && !tooOld && !abandoned) continue;
      this.sessions.delete(id);
      for (const [tok] of this.tokensForSession(id)) this.deleteToken(tok);
    }
  }
}
