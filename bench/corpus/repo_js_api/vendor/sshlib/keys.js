const crypto = require('crypto');

exports.dsaKey = () => crypto.generateKeyPairSync('dsa', { modulusLength: 2048, divisorLength: 224 });  // @tp sev=low
