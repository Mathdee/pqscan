const jwt = require('jsonwebtoken');

function issue(payload, privateKey) {
  return jwt.sign(payload, privateKey, { algorithm: 'RS256', expiresIn: '1h' });  // @tp sev=medium
}

function check(token, publicKey) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] });  // @tp sev=medium
}

function issueInternal(payload) {
  return jwt.sign(payload, process.env.SHARED_SECRET, { algorithm: 'HS512' });
}

module.exports = { issue, check, issueInternal };
