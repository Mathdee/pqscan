import { SignJWT, generateKeyPair } from 'jose';

export async function newKeys() {
  return generateKeyPair('ES256');  // @tp sev=medium
}

export async function mint(privateKey: CryptoKey) {
  return new SignJWT({ sub: 'u1' })
    .setProtectedHeader({ alg: 'ES256' })  // @tp sev=medium
    .sign(privateKey);
}

export async function mintInternal(secret: Uint8Array) {
  return new SignJWT({ sub: 'svc' }).setProtectedHeader({ alg: 'HS256' }).sign(secret);
}
