const { lib, makeParty, openSession } = require('../test/helpers')

// Packed results and the Rust-side session cache must give exactly what the
// object-returning functions give, byte for byte.

const encPacked = (buf) => {
  const bodyLen = buf.readUInt32LE(5)
  return {
    msgType: buf[0],
    registrationId: buf.readUInt32LE(1),
    body: buf.subarray(9, 9 + bodyLen),
    newRecord: buf.subarray(9 + bodyLen),
  }
}
const lenPacked = (buf) => {
  const n = buf.readUInt32LE(0)
  return { data: buf.subarray(4, 4 + n), newRecord: buf.subarray(4 + n) }
}

test('sessionEncryptPacked gives the same bytes as sessionEncryptMany', async () => {
  const { alice, aliceRecord } = await openSession()
  let a = aliceRecord
  let b = aliceRecord
  for (const text of ['uno', 'dos', 'tres']) {
    const [many] = lib.sessionEncryptMany([{ record: a, plaintext: Buffer.from(text) }], alice.identity.pubKey, alice.registrationId)
    const packed = encPacked(lib.sessionEncryptPacked(b, Buffer.from(text), alice.identity.pubKey, alice.registrationId))
    expect(packed.msgType).toBe(many.msgType)
    expect(packed.registrationId).toBe(many.registrationId)
    expect(Buffer.compare(packed.body, many.body)).toBe(0)
    expect(Buffer.compare(packed.newRecord, many.newRecord)).toBe(0)
    a = many.newRecord
    b = packed.newRecord
  }
})

test('sessionDecryptWhisperPacked gives the same bytes as sessionDecryptWhisperBatch, and throws on a bad message', async () => {
  const { alice, bob, aliceRecord, bobRecord } = await openSession()
  let record = aliceRecord
  const msgs = []
  for (const text of ['a', 'b', 'c']) {
    const out = encPacked(lib.sessionEncryptPacked(record, Buffer.from(text), alice.identity.pubKey, alice.registrationId))
    record = out.newRecord
    msgs.push(out.body)
  }
  let viaBatch = bobRecord
  let viaPacked = bobRecord
  for (const [i, msg] of msgs.entries()) {
    const [batch] = lib.sessionDecryptWhisperBatch([{ record: viaBatch, msgs: [msg] }], bob.identity.pubKey)
    const packed = lenPacked(lib.sessionDecryptWhisperPacked(viaPacked, msg, bob.identity.pubKey))
    expect(packed.data.toString()).toBe(['a', 'b', 'c'][i])
    expect(Buffer.compare(packed.data, batch.results[0].plaintext)).toBe(0)
    // decrypting stamps the session's last-used time, so compare shape, not bytes;
    // the next round decrypts against both records
    expect(packed.newRecord.length).toBe(batch.newRecord.length)
    viaBatch = batch.newRecord
    viaPacked = packed.newRecord
  }
  expect(() => lib.sessionDecryptWhisperPacked(viaPacked, Buffer.from([1, 2, 3]), bob.identity.pubKey)).toThrow()
  expect(() => lib.sessionDecryptWhisperPacked(Buffer.from([9, 9, 9]), msgs[0], bob.identity.pubKey)).toThrow()
})

test('groupEncryptPacked and groupDecryptPacked round-trip and match groupDecryptBatch', () => {
  const created = lib.groupEncryptWithSkdm(null, Buffer.alloc(0))
  let sender = created.newRecord
  let viaBatch = lib.groupProcessDistributionMessage(null, created.skdm)
  let viaPacked = viaBatch
  for (const text of ['x', 'y', 'z']) {
    const enc = lenPacked(lib.groupEncryptPacked(sender, Buffer.from(text)))
    sender = enc.newRecord
    const [batch] = lib.groupDecryptBatch([{ record: viaBatch, msgs: [enc.data] }])
    const dec = lenPacked(lib.groupDecryptPacked(viaPacked, enc.data))
    expect(dec.data.toString()).toBe(text)
    expect(Buffer.compare(dec.newRecord, batch.newRecord)).toBe(0)
    viaBatch = batch.newRecord
    viaPacked = dec.newRecord
  }
  expect(() => lib.groupDecryptPacked(viaPacked, Buffer.from([1, 2, 3]))).toThrow()
})

test('SessionCache encrypts and decrypts like the stateless calls, and takeDirty gives the same record', async () => {
  const { alice, bob, aliceRecord, bobRecord } = await openSession()
  const ca = new lib.SessionCache()
  const cb = new lib.SessionCache()
  ca.load('bob.0', aliceRecord)
  cb.load('alice.0', bobRecord)
  expect(ca.has('bob.0')).toBe(true)
  expect(ca.size).toBe(1)
  expect(ca.takeDirty()).toEqual([])

  let stateless = aliceRecord
  for (const text of ['hola', 'qué tal', 'adiós']) {
    const cached = ca.encrypt('bob.0', Buffer.from(text), alice.identity.pubKey, alice.registrationId)
    const plain = encPacked(lib.sessionEncryptPacked(stateless, Buffer.from(text), alice.identity.pubKey, alice.registrationId))
    expect(cached[0]).toBe(plain.msgType)
    expect(cached.readUInt32LE(1)).toBe(plain.registrationId)
    expect(Buffer.compare(cached.subarray(5), plain.body)).toBe(0)
    stateless = plain.newRecord
    expect(cb.decryptWhisper('alice.0', cached.subarray(5), bob.identity.pubKey).toString()).toBe(text)
  }

  const dirty = ca.takeDirty()
  expect(dirty.map((d) => d.address)).toEqual(['bob.0'])
  expect(Buffer.compare(dirty[0].record, stateless)).toBe(0)
  expect(ca.takeDirty()).toEqual([])
  expect(Buffer.compare(ca.get('bob.0'), stateless)).toBe(0)
  expect(cb.takeDirty()).toHaveLength(1)
})

test('SessionCache keeps the record on a bad message, throws when not loaded, and never evicts dirty records', async () => {
  const { alice, bob, aliceRecord, bobRecord } = await openSession()
  const cb = new lib.SessionCache(1)
  cb.load('alice.0', bobRecord)
  expect(() => cb.decryptWhisper('alice.0', Buffer.from([1, 2, 3]), bob.identity.pubKey)).toThrow()
  expect(cb.takeDirty()).toEqual([])
  const msg = encPacked(lib.sessionEncryptPacked(aliceRecord, Buffer.from('sigue'), alice.identity.pubKey, alice.registrationId))
  expect(cb.decryptWhisper('alice.0', msg.body, bob.identity.pubKey).toString()).toBe('sigue')

  expect(() => cb.encrypt('nadie.0', Buffer.from('x'), bob.identity.pubKey, bob.registrationId)).toThrow(/No session in cache/)
  expect(() => cb.load('roto.0', Buffer.from([9, 9, 9]))).toThrow()

  // full (max 1) and dirty: the dirty record stays, the new one is added
  cb.load('otro.0', aliceRecord)
  expect(cb.has('alice.0')).toBe(true)
  expect(cb.size).toBe(2)
  cb.takeDirty()
  // now clean: loading a third drops a clean one
  cb.load('tercero.0', aliceRecord)
  expect(cb.size).toBe(2)
  expect(cb.delete('tercero.0')).toBe(true)
  expect(cb.delete('tercero.0')).toBe(false)
  cb.clear()
  expect(cb.size).toBe(0)
})

test('makeParty sessions still start with the packed encrypt (pkmsg)', () => {
  const alice = makeParty(5)
  const bob = makeParty(6)
  const record = lib.sessionProcessPrekeyBundle(null, alice.identity, bob.bundle)
  const out = encPacked(lib.sessionEncryptPacked(record, Buffer.from('hola'), alice.identity.pubKey, alice.registrationId))
  expect(out.msgType).toBe(3)
  expect(lib.sessionDecryptPrekey(null, bob.identity, bob.signedPreKey, bob.preKey, out.body).plaintext.toString()).toBe('hola')
})
