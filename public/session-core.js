// Isomorphic signing core shared by the browser client (session-client.js) and the tests.
// Works anywhere WebCrypto exists: browsers, Node 20+, Deno, workers.
// Produces compact ES256 JWS tokens whose header carries the public JWK.

import { PACKAGE_NAME } from './package-name.js';

const enc = new TextEncoder();

export function b64url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (const b of arr) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlJson(obj) {
  return b64url(enc.encode(JSON.stringify(obj)));
}

/**
 * Create a device key pair. The private key is NON-EXTRACTABLE: page scripts
 * (including injected XSS) can ask it to sign, but cannot read or export it.
 */
export async function generateDeviceKey(subtle) {
  return subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
}

/** Public half as a minimal JWK (kty, crv, x, y). */
export async function exportPublicJwk(subtle, publicKey) {
  const { kty, crv, x, y } = await subtle.exportKey('jwk', publicKey);
  return { kty, crv, x, y };
}

/**
 * Sign a proof-of-possession token.
 * @param {SubtleCrypto} subtle WebCrypto implementation used to sign.
 * @param {CryptoKey} privateKey Device private key.
 * @param {JsonWebKey} publicJwk Matching public key, sent in the token header.
 * @param {object} payload Token claims, e.g. the challenge as `jti`.
 * @param {string} [typ] 'dbsc+jwt' for the DBSC envelope, `<package-name>+jwt` for the fallback.
 * @returns {Promise<string>} Compact ES256 JWS.
 */
export async function signProof(subtle, privateKey, publicJwk, payload, typ = `${PACKAGE_NAME}+jwt`) {
  const header = { alg: 'ES256', typ, jwk: publicJwk };
  const signingInput = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, enc.encode(signingInput));
  return `${signingInput}.${b64url(sig)}`;
}
