const crypto = require('crypto');
const jwt = require('jsonwebtoken');

// TODO: audit our dependency on RSA-2048 certificates (tracked in issue 42)  // @decoy
const algorithmTable = { rsa_docs: 'https://example.test/rsa', ecdsa_note: 'unused' };  // @decoy
function rsaDocsUrl() { return algorithmTable.rsa_docs; }  // @decoy

const hmac = (k, m) => crypto.createHmac('sha256', k).update(m).digest('hex');
const token = (p, k) => jwt.sign(p, k, { algorithm: 'HS512' });

module.exports = { rsaDocsUrl, hmac, token };
