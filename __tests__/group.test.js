const { lib } = require('../test/helpers')

test('sender keys: distribute, encrypt, batch decrypt in any order', async () => {
  const created = lib.groupEncryptWithSkdm(null, Buffer.alloc(0))
  const receiver = lib.groupProcessDistributionMessage(null, created.skdm)
  let sender = created.newRecord
  const cts = []
  for (const text of ['a', 'b', 'c']) {
    const out = lib.groupEncryptWithSkdm(sender, Buffer.from(text))
    sender = out.newRecord
    cts.push(out.ciphertext)
  }
  const [out, empty] = await lib.groupDecryptBatchAsync([
    { record: receiver, msgs: [cts[2], cts[0], cts[1]] },
    { record: null, msgs: [cts[0]] },
  ])
  expect(out.results.map((r) => r.plaintext.toString())).toEqual(['c', 'a', 'b'])
  expect(out.newRecord).toBeInstanceOf(Buffer)
  expect(empty.results[0].error).toBeTruthy()
  expect(empty.newRecord).toBeUndefined()
})

test('groupEncryptWithSkdm creates the sender key on first use and returns its SKDM', async () => {
  const first = lib.groupEncryptWithSkdm(null, Buffer.from('primero'))
  const receiver = lib.groupProcessDistributionMessage(null, first.skdm)
  const [out] = await lib.groupDecryptBatchAsync([{ record: receiver, msgs: [first.ciphertext] }])
  expect(out.results[0].plaintext.toString()).toBe('primero')

  // A later message keeps the same chain, and its SKDM lets a new member in.
  const next = lib.groupEncryptWithSkdm(first.newRecord, Buffer.from('segundo'))
  const [out2] = await lib.groupDecryptBatchAsync([{ record: out.newRecord, msgs: [next.ciphertext] }])
  expect(out2.results[0].plaintext.toString()).toBe('segundo')
  const newcomer = lib.groupProcessDistributionMessage(null, next.skdm)
  const [out3] = await lib.groupDecryptBatchAsync([{ record: newcomer, msgs: [next.ciphertext] }])
  expect(out3.results[0].plaintext.toString()).toBe('segundo')
})

test('a tampered group message fails without breaking the batch', async () => {
  const created = lib.groupEncryptWithSkdm(null, Buffer.alloc(0))
  const receiver = lib.groupProcessDistributionMessage(null, created.skdm)
  const a = lib.groupEncryptWithSkdm(created.newRecord, Buffer.from('ok'))
  const b = lib.groupEncryptWithSkdm(a.newRecord, Buffer.from('ok2'))
  const bad = Buffer.from(a.ciphertext)
  bad[bad.length - 1] ^= 1
  const [out] = await lib.groupDecryptBatchAsync([{ record: receiver, msgs: [bad, a.ciphertext, b.ciphertext] }])
  expect(out.results[0].error).toBeTruthy()
  expect(out.results.slice(1).map((r) => r.plaintext.toString())).toEqual(['ok', 'ok2'])
  expect(() => lib.groupProcessDistributionMessage(null, Buffer.from([1, 2, 3]))).toThrow()
})
