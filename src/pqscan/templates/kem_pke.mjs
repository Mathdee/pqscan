// Replace RSA public-key encryption with ML-KEM-768 + AES-256-GCM (KEM/DEM, FIPS 203).
// Tested with: npm i @noble/post-quantum@0.8.0 @noble/hashes@2.5.0   (Node 18+)
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const CT_LEN = 1088; // ML-KEM-768 ciphertext length in bytes
const deriveKey = (sharedSecret) => hkdf(sha256, sharedSecret, undefined, new TextEncoder().encode('kem-dem|v1'), 32);

export const newRecipient = () => ml_kem768.keygen(); // { publicKey, secretKey }

export function seal(recipientPublic, plaintext, aad = Buffer.alloc(0)) {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(recipientPublic);
  const nonce = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', deriveKey(sharedSecret), nonce);
  c.setAAD(aad);
  const body = Buffer.concat([c.update(plaintext), c.final()]);
  return Buffer.concat([cipherText, nonce, body, c.getAuthTag()]);
}

export function openSealed(secretKey, blob, aad = Buffer.alloc(0)) {
  const ct = blob.subarray(0, CT_LEN);
  const nonce = blob.subarray(CT_LEN, CT_LEN + 12);
  const tag = blob.subarray(blob.length - 16);
  const body = blob.subarray(CT_LEN + 12, blob.length - 16);
  const d = createDecipheriv('aes-256-gcm', deriveKey(ml_kem768.decapsulate(ct, secretKey)), nonce);
  d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(body), d.final()]);
}
