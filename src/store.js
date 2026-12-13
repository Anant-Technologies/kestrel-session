// In-memory store. The interface is deliberately small so it can be swapped for
// Redis or Postgres: sessions, short-lived cookie tokens, one-time challenges.
import { randomBytes } from 'node:crypto';
import { DEFAULTS, ID_BYTES } from './defaults.js';

export const newId = (bytes = ID_BYTES) => randomBytes(bytes).toString('base64url');

export class MemoryStore {
  constructor() {
    this.sessions = new Map();   // sessionId -> session record
    this.tokens = new Map();     // cookie token -> { sessionId, exp, supersededAt? }
    this.challenges = new Map(); // challenge -> { sessionId, exp }
  }

  // sessions
  createSession(rec) { this.sessions.set(rec.id, rec); return rec; }
  getSession(id) { return this.sessions.get(id) ?? null; }
  saveSession(rec) { this.sessions.set(rec.id, rec); }

  // cookie tokens
  putToken(token, rec) { this.tokens.set(token, rec); }
  getToken(token) { return this.tokens.get(token) ?? null; }
  deleteToken(token) { this.tokens.delete(token); }
  tokensForSession(sessionId) {
    return [...this.tokens.entries()].filter(([, r]) => r.sessionId === sessionId);
  }

  // challenges: single use
  putChallenge(c, rec) { this.challenges.set(c, rec); }
  takeChallenge(c) {
    const rec = this.challenges.get(c) ?? null;
    this.challenges.delete(c);
    return rec;
  }

  /** Drop expired entries. Call periodically in a long-running process. */
  sweep(now, retentionMs = DEFAULTS.expiredTokenRetentionSec * 1000) {
    for (const [k, v] of this.challenges) if (v.exp <= now) this.challenges.delete(k);
    for (const [k, v] of this.tokens) if (v.exp + retentionMs <= now) this.tokens.delete(k);
  }
}
