/** When a database store may drop a session record (ms since the epoch). */
export function sessionExpiry(rec, { retentionMs, maxAgeMs }) {
  if (rec.revoked) return rec.revoked.at + retentionMs;
  if (!rec.jwk) return rec.createdAt + retentionMs; // never bound
  return rec.createdAt + maxAgeMs;
}
