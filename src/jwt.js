// Server-side verification of ES256 proof tokens using only node:crypto.
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';

function b64urlDecode(s) {
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

/** RFC 7638 JWK thumbprint for an EC key. Used as the session's binding id. */
export function jwkThumbprint(jwk) {
  if (jwk?.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) {
    throw new Error('unsupported_key');
  }
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return createHash('sha256').update(canonical).digest('base64url');
}

/**
 * Verify a compact ES256 JWS.
 * - With `expectedJwk`, the token must be signed by that key (refresh).
 * - Without it, the key embedded in the header is used (registration).
 * Returns { header, payload, jwk } or throws.
 */
export function verifyProof(token, { expectedJwk, expectedTyp } = {}) {
  if (typeof token !== 'string') throw new Error('malformed_token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('malformed_token');
  const [h, p, s] = parts;

  let header, payload;
  try {
    header = JSON.parse(b64urlDecode(h).toString('utf8'));
    payload = JSON.parse(b64urlDecode(p).toString('utf8'));
  } catch {
    throw new Error('malformed_token');
  }
  if (!header || typeof payload !== 'object' || !payload) throw new Error('malformed_token'); // JSON null parses
  if (header.alg !== 'ES256') throw new Error('bad_alg'); // pinned: no "none", no HS256 confusion
  if (expectedTyp && header.typ !== expectedTyp) throw new Error('bad_typ');

  const jwk = expectedJwk ?? header.jwk;
  if (!jwk) throw new Error('missing_key');
  // If the client sends a key on refresh, it must be the bound one.
  if (expectedJwk && header.jwk && jwkThumbprint(header.jwk) !== jwkThumbprint(expectedJwk)) {
    throw new Error('key_mismatch');
  }

  let key;
  try {
    key = createPublicKey({ key: { ...jwk }, format: 'jwk' });
  } catch {
    throw new Error('bad_key');
  }
  const ok = cryptoVerify(
    'sha256',
    Buffer.from(`${h}.${p}`),
    { key, dsaEncoding: 'ieee-p1363' },
    b64urlDecode(s),
  );
  if (!ok) throw new Error(expectedJwk ? 'key_mismatch' : 'bad_signature');
  return { header, payload, jwk };
}
