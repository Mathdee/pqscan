type KeyAlgo = 'RSA-OAEP' | 'ECDH';  // @decoy
interface RsaKeyPair { publicKey: CryptoKey; privateKey: CryptoKey }  // @decoy

const subtle = globalThis.crypto.subtle;

export async function newExchangeKey() {
  return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);  // @tp sev=high
}

export async function newInboxKey(): Promise<CryptoKeyPair> {
  return subtle.generateKey(  // @tp sev=high span=10
    {
      name: 'RSA-OAEP',
      modulusLength: 4096,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  ) as Promise<CryptoKeyPair>;
}

export async function newSessionKey() {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);  // @decoy
}

export const digest = (b: Uint8Array) => crypto.subtle.digest('SHA-256', b);

const signAlg = { name: 'Ed25519' } as const;  // @alt

export async function sign(key: CryptoKey, data: Uint8Array) {
  return crypto.subtle.sign(signAlg, key, data);  // @tp sev=medium
}
