const { lib } = require('../test/helpers')

test('key pairs, signatures and agreement', async () => {
  const a = lib.generateKeyPair()
  const b = lib.generateKeyPair()
  expect(a.pubKey).toHaveLength(33)
  expect(a.pubKey[0]).toBe(5)
  expect(a.privKey).toHaveLength(32)
  expect(lib.calculateAgreement(b.pubKey, a.privKey)).toEqual(lib.calculateAgreement(a.pubKey, b.privKey))

  const msg = Buffer.from('mensaje')
  const sig = lib.signMessage(a.privKey, msg)
  expect(sig).toHaveLength(64)
  expect(lib.verifySignature(sig, a.pubKey, msg)).toBe(true)
  expect(lib.verifySignature(sig, a.pubKey.subarray(1), msg)).toBe(true)
  const bad = Buffer.from(sig)
  bad[0] ^= 1
  expect(lib.verifySignature(bad, a.pubKey, msg)).toBe(false)
  expect(lib.verifySignature(sig, b.pubKey, msg)).toBe(false)

  const many = await lib.generateKeyPairsAsync(100)
  expect(new Set(many.map((k) => k.privKey.toString('hex'))).size).toBe(100)
  expect(lib.generateKeyPairs(3)).toHaveLength(3)
})

test('malformed public keys give errors instead of crashing the process', () => {
  const a = lib.generateKeyPair()
  const sig = lib.signMessage(a.privKey, Buffer.from('msg'))
  for (const badPub of [Buffer.alloc(0), Buffer.alloc(5), Buffer.alloc(31), Buffer.alloc(34), Buffer.concat([Buffer.from([9]), a.pubKey.subarray(1)])]) {
    expect(lib.verifySignature(sig, badPub, Buffer.from('msg'))).toBe(false)
    expect(() => lib.calculateAgreement(badPub, a.privKey)).toThrow()
  }
  // A small-order point would make the shared secret all zeros.
  expect(() => lib.calculateAgreement(Buffer.alloc(33, 0), a.privKey)).toThrow()
})

test('app state LTHash and key expansion match WhatsApp Web', () => {
  const out = lib.appStateLthash(Buffer.alloc(128, 1), [Buffer.alloc(32, 2)], [Buffer.alloc(32, 3), Buffer.alloc(32, 4)])
  expect(out.toString('hex')).toBe(
    'e524596beb22b4eec54e95d42c310be567e1ffcfd1e68e2f6ba1f90f0d4e5ad3a14be5dda2f019f67b0f4ffdba124c87444364ee42d20b7bd5b42562a601199c88cc693a539e58e2aacb65683884ca7426ebf5b443818307bbadc1e1859fe623eea3f1fe219ceaadb25c03e00c0e20dd5dee967e150c7464c355233d93a99020'
  )
  expect(() => lib.appStateLthash(Buffer.alloc(127), [], [])).toThrow()
  expect(lib.appStateExpandKeys(Buffer.alloc(32, 5)).patchMac.toString('hex')).toBe(
    '1c4722420470e54e0cbc4786ff6cc9587fb0c4dfa51737b087bee2da985f6ce5'
  )
})

test('parseJid splits user, agent, device and server', () => {
  expect(lib.parseJid('5215512345678@s.whatsapp.net')).toMatchObject({ user: '5215512345678', server: 's.whatsapp.net', device: 0 })
  expect(lib.parseJid('123456789012345:7@lid')).toMatchObject({ user: '123456789012345', server: 'lid', device: 7 })
})
