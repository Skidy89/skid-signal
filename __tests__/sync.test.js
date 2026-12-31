const { lib, makeParty, openSession } = require('../test/helpers')

// The sync functions must give exactly what their async twins give.

test('sessionEncryptMany encrypts like sessionEncryptManyAsync, one item or many', async () => {
  const { alice, bob, aliceRecord, bobRecord } = await openSession()
  const items = [
    { record: aliceRecord, plaintext: Buffer.from('uno') },
    { record: Buffer.from([9, 9, 9]), plaintext: Buffer.from('dos') },
  ]
  const sync = lib.sessionEncryptMany(items, alice.identity.pubKey, alice.registrationId)
  const async = await lib.sessionEncryptManyAsync(items, alice.identity.pubKey, alice.registrationId)
  expect(sync.map((o) => o.msgType)).toEqual(async.map((o) => o.msgType))
  expect(sync[1].error).toBe(async[1].error)
  expect(sync[1].body).toBeUndefined()

  const [one] = lib.sessionEncryptMany([items[0]], alice.identity.pubKey, alice.registrationId)
  const [opened] = lib.sessionDecryptWhisperBatch([{ record: bobRecord, msgs: [one.body] }], bob.identity.pubKey)
  expect(opened.results[0].plaintext.toString()).toBe('uno')
})

test('sessionDecryptWhisperBatch keeps order, survives a bad message and fails without a record', async () => {
  const { alice, bob, aliceRecord, bobRecord } = await openSession()
  let record = aliceRecord
  const msgs = []
  for (const text of ['a', 'b', 'c']) {
    const [out] = lib.sessionEncryptMany([{ record, plaintext: Buffer.from(text) }], alice.identity.pubKey, alice.registrationId)
    record = out.newRecord
    msgs.push(out.body)
  }
  const input = [
    { record: bobRecord, msgs: [msgs[2], Buffer.from([1, 2, 3]), msgs[0], msgs[1]] },
    { record: null, msgs: [msgs[0]] },
  ]
  const sync = lib.sessionDecryptWhisperBatch(input, bob.identity.pubKey)
  const async = await lib.sessionDecryptWhisperBatchAsync(input, bob.identity.pubKey)
  for (const out of [sync, async]) {
    expect(out[0].results.map((r) => r.plaintext?.toString())).toEqual(['c', undefined, 'a', 'b'])
    expect(out[0].newRecord).toBeInstanceOf(Buffer)
    expect(out[1].results[0].error).toMatch(/No session/)
  }
})

test('groupDecryptBatch decrypts like groupDecryptBatchAsync', async () => {
  const created = lib.groupEncryptWithSkdm(null, Buffer.alloc(0))
  const receiver = lib.groupProcessDistributionMessage(null, created.skdm)
  let sender = created.newRecord
  const cts = []
  for (const text of ['x', 'y']) {
    const out = lib.groupEncryptWithSkdm(sender, Buffer.from(text))
    sender = out.newRecord
    cts.push(out.ciphertext)
  }
  const input = [{ record: receiver, msgs: [cts[1], cts[0]] }, { record: null, msgs: [cts[0]] }]
  const sync = lib.groupDecryptBatch(input)
  const async = await lib.groupDecryptBatchAsync(input)
  expect(sync[0].results.map((r) => r.plaintext.toString())).toEqual(['y', 'x'])
  expect(sync[0].results.map((r) => r.plaintext.toString())).toEqual(async[0].results.map((r) => r.plaintext.toString()))
  expect(sync[1].results[0].error).toBe(async[1].results[0].error)
})

test('makeParty is still usable for a fresh pre-key session with the sync encrypt', () => {
  const alice = makeParty(5)
  const bob = makeParty(6)
  const record = lib.sessionProcessPrekeyBundle(null, alice.identity, bob.bundle)
  const [out] = lib.sessionEncryptMany([{ record, plaintext: Buffer.from('hola') }], alice.identity.pubKey, alice.registrationId)
  expect(out.msgType).toBe(3)
  expect(lib.sessionDecryptPrekey(null, bob.identity, bob.signedPreKey, bob.preKey, out.body).plaintext.toString()).toBe('hola')
})
