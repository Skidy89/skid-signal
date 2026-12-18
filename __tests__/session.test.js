const { lib, makeParty, encryptOne, openSession } = require('../test/helpers')

test('X3DH + double ratchet: pre-key message, replies and fresh records', async () => {
  const { alice, bob, aliceRecord, bobRecord, first, opened } = await openSession()
  expect(first.msgType).toBe(3)
  expect(opened.plaintext.toString()).toBe('hola')
  expect(opened.usedPreKeyId).toBe(7)
  expect(lib.sessionHaveOpen(aliceRecord)).toBe(true)
  expect(lib.sessionHaveOpen(bobRecord)).toBe(true)

  // After Bob's reply Alice sends plain WhisperMessages.
  const msg = await encryptOne(aliceRecord, 'segundo', alice)
  expect(msg.msgType).toBe(1)
  expect(msg.registrationId).toBe(222)
  const [out] = await lib.sessionDecryptWhisperBatchAsync([{ record: bobRecord, msgs: [msg.body] }], bob.identity.pubKey)
  expect(out.results[0].plaintext.toString()).toBe('segundo')
})

test('pre-key message header can be read before decrypting', async () => {
  const { alice, first } = await openSession()
  const parsed = lib.parsePrekeyMessage(first.body)
  expect(parsed.registrationId).toBe(111)
  expect(parsed.preKeyId).toBe(7)
  expect(parsed.signedPreKeyId).toBe(1)
  expect(parsed.identityKey).toEqual(alice.identity.pubKey)
  expect(lib.extractIdentityFromPkmsg(first.body)).toEqual(alice.identity.pubKey)
  expect(lib.extractIdentityFromPkmsg(Buffer.from([1, 2, 3]))).toBeNull()
})

test('a bundle without a one-time pre-key works; a bad signature is rejected', async () => {
  const alice = makeParty(1)
  const bob = makeParty(2)
  const { preKeyId, preKey, ...noPreKey } = bob.bundle
  const record = await lib.sessionProcessPrekeyBundleAsync(null, alice.identity, noPreKey)
  const first = await encryptOne(record, 'sin prekey', alice)
  const opened = await lib.sessionDecryptPrekeyAsync(null, bob.identity, bob.signedPreKey, null, first.body)
  expect(opened.plaintext.toString()).toBe('sin prekey')
  expect(opened.usedPreKeyId).toBeUndefined()

  const badSig = Buffer.from(bob.bundle.signedPreKeySignature)
  badSig[5] ^= 1
  expect(() => lib.sessionProcessPrekeyBundle(null, alice.identity, { ...bob.bundle, signedPreKeySignature: badSig })).toThrow()
  expect(() => lib.sessionProcessPrekeyBundle(null, alice.identity, { ...bob.bundle, preKey: undefined })).toThrow()
})

test('batch decrypt: out-of-order messages, a bad one does not break the rest, replays fail', async () => {
  const { alice, bob, aliceRecord, bobRecord } = await openSession()
  let record = aliceRecord
  const msgs = []
  for (const text of ['uno', 'dos', 'tres', 'cuatro']) {
    const out = await encryptOne(record, text, alice)
    record = out.newRecord
    msgs.push(out.body)
  }
  const bad = Buffer.from(msgs[1])
  bad[bad.length - 1] ^= 1

  const [out] = await lib.sessionDecryptWhisperBatchAsync(
    [{ record: bobRecord, msgs: [msgs[3], bad, msgs[0], msgs[1], msgs[2]] }],
    bob.identity.pubKey,
  )
  expect(out.results.map((r) => r.plaintext?.toString())).toEqual(['cuatro', undefined, 'uno', 'dos', 'tres'])
  expect(out.results[1].error).toBeTruthy()
  expect(out.newRecord).toBeInstanceOf(Buffer)

  const [replay] = await lib.sessionDecryptWhisperBatchAsync([{ record: out.newRecord, msgs: [msgs[0]] }], bob.identity.pubKey)
  expect(replay.results[0].error).toBeTruthy()
  expect(replay.newRecord).toBeUndefined()

  const [none] = await lib.sessionDecryptWhisperBatchAsync([{ record: null, msgs: [msgs[0]] }], bob.identity.pubKey)
  expect(none.results[0].error).toMatch(/No session/)
})

test('encrypt many: one bad record reports an error and the others still encrypt', async () => {
  const { alice, aliceRecord } = await openSession()
  const out = await lib.sessionEncryptManyAsync(
    [{ record: aliceRecord, plaintext: Buffer.from('a') }, { record: Buffer.from([9, 9, 9]), plaintext: Buffer.from('b') }],
    alice.identity.pubKey,
    alice.registrationId,
  )
  expect(out[0].body).toBeInstanceOf(Buffer)
  expect(out[0].newRecord).toBeInstanceOf(Buffer)
  expect(out[1].error).toBeTruthy()
  expect(out[1].body).toBeUndefined()
  expect(out[1].newRecord).toBeUndefined()
})

test('a tampered pre-key message fails and the record stays usable', async () => {
  const alice = makeParty(1)
  const bob = makeParty(2)
  const record = lib.sessionProcessPrekeyBundle(null, alice.identity, bob.bundle)
  const first = await encryptOne(record, 'hola', alice)
  // Flip a byte of the inner message's MAC (the pre-key message ends with
  // the registration id and signed pre-key id fields, 2 bytes each).
  const tampered = Buffer.from(first.body)
  tampered[tampered.length - 6] ^= 1
  expect(() => lib.sessionDecryptPrekey(null, bob.identity, bob.signedPreKey, bob.preKey, tampered)).toThrow()
  const opened = lib.sessionDecryptPrekey(null, bob.identity, bob.signedPreKey, bob.preKey, first.body)
  expect(opened.plaintext.toString()).toBe('hola')
})
