'use strict';
const crypto = require('node:crypto');
const { generateKeyPairSync: genKeys } = require('crypto');

// Old approach, removed in v3: crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })  // @decoy
const RSA_NOTE = `RSA keys here use a ${process.env.BITS || 2048}-bit modulus`;  // @decoy
const ecdsaEnabled = false;  // @decoy

function newTlsIdentity() {
  return crypto.generateKeyPairSync('rsa', {  // @tp sev=medium span=3
    modulusLength: 2048,
  });
}

function newDeviceKey() {
  return genKeys('ed25519');  // @tp sev=medium
}

function startHandshake() {
  const ecdh = crypto.createECDH('secp256k1');  // @tp sev=high
  ecdh.generateKeys();
  return ecdh;
}

function groupExchange() {
  return crypto.createDiffieHellman(2048);  // @tp sev=high
}

function wrapKey(pub, key) {
  return crypto.publicEncrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, key);  // @tp sev=high
}

function signManifest(manifest, priv) {
  const s = crypto.createSign('RSA-SHA256');  // @tp sev=medium
  s.update(manifest);
  return s.sign(priv);
}

// Key type chosen at runtime from configuration.
function keyFor(kind) {
  return crypto.generateKeyPairSync(kind, { modulusLength: 2048, namedCurve: 'P-256' });  // @tp sev=medium hard=1
}

function viaIndex() {
  return crypto['generateKeyPairSync']('rsa', { modulusLength: 3072 });  // @tp sev=medium hard=1
}

// symmetric and hashing: nothing to migrate
const aesKey = crypto.generateKeySync('aes', { length: 256 });  // @decoy
const digest = (b) => crypto.createHash('sha256').update(b).digest('hex');
const rand = () => crypto.randomBytes(32);

module.exports = { newTlsIdentity, newDeviceKey, startHandshake, groupExchange, wrapKey, signManifest,
  keyFor, viaIndex, aesKey, digest, rand };
