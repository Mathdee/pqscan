const crypto = require('crypto');

test('keypair', () => {
  const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });  // @tp sev=low
  expect(kp.publicKey).toBeDefined();
});
