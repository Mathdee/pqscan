// Hybrid key exchange: X25519 + ML-KEM-768 (FIPS 203).
// Tested with: npm i @noble/post-quantum@0.8.0 @noble/curves@2.5.0 @noble/hashes@2.5.0
// If either component is broken, the derived key is still secure.
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

const enc = new TextEncoder();

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
}

const combine = (ssClassical, ssPq, context) =>
  hkdf(sha256, concat(ssClassical, ssPq), undefined, enc.encode('hybrid-kex|' + context), 32);

/** Responder publishes { x.publicKey, kem.publicKey } and keeps the secret keys. */
export function responderKeys() {
  return { x: x25519.keygen(), kem: ml_kem768.keygen() };
}

/** Initiator: returns the values to send back plus the shared 32-byte key. */
export function initiate(responderXPublic, responderKemPublic, context = 'v1') {
  const x = x25519.keygen();
  const ssC = x25519.getSharedSecret(x.secretKey, responderXPublic);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(responderKemPublic);
  return { xPublic: x.publicKey, cipherText, key: combine(ssC, sharedSecret, context) };
}

export function finish(responder, initiatorXPublic, cipherText, context = 'v1') {
  const ssC = x25519.getSharedSecret(responder.x.secretKey, initiatorXPublic);
  const ssPq = ml_kem768.decapsulate(cipherText, responder.kem.secretKey);
  return combine(ssC, ssPq, context);
}
