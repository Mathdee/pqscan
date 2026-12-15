// Replace RSA/ECDSA/EdDSA signatures with ML-DSA-65 (FIPS 204).
// Tested with: npm i @noble/post-quantum@0.8.0
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export const keygen = () => ml_dsa65.keygen(); // { publicKey, secretKey }
export const sign = (message, secretKey) => ml_dsa65.sign(message, secretKey);
export const verify = (signature, message, publicKey) => ml_dsa65.verify(signature, message, publicKey);
