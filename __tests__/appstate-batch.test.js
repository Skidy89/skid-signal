const crypto = require('crypto')
const lib = require('../native')

// Builds mutations the way WhatsApp does, with skid-signal's own MAC helpers,
// and checks appStateDecryptMutations against them.
const key = lib.appStateExpandKeys(Buffer.alloc(32, 7))
const keyId = Buffer.from('00000000000a', 'hex')
const pb = (field, bytes) => Buffer.concat([Buffer.from([(field << 3) | 2, bytes.length]), bytes])

function mutation(i, operation = i % 3 === 0 ? 1 : 0) {
  const index = Buffer.from(JSON.stringify(['mute', `${1000 + i}@lid`]))
  const data = Buffer.concat([pb(1, index), pb(2, crypto.randomBytes(20 + (i % 9))), Buffer.from([0x20, i & 0x7f])])
  const iv = crypto.randomBytes(16)
  const c = crypto.createCipheriv('aes-256-cbc', key.valueEncryption, iv)
  const content = Buffer.concat([iv, c.update(data), c.final()])
  const valueMac = lib.appStateContentMac(operation, content, keyId, key.valueMac)
  return { operation, data, blob: Buffer.concat([content, valueMac]), indexMac: lib.appStateIndexMac(index, key.index) }
}

function decrypt(muts) {
  const packed = lib.appStateDecryptMutations(
    keyId, key.valueEncryption, key.valueMac, key.index,
    Uint8Array.from(muts.map((m) => m.operation)),
    Buffer.concat(muts.map((m) => m.blob)),
    Uint32Array.from(muts.map((m) => m.blob.length)),
    Buffer.concat(muts.map((m) => m.indexMac)),
  )
  const out = []
  for (let at = 0; at < packed.length;) {
    const len = packed.readUInt32LE(at + 1)
    out.push({ status: packed[at], data: packed.subarray(at + 5, at + 5 + len) })
    at += 5 + len
  }
  return out
}

test('decrypts a small and a large (parallel) batch in order', () => {
  for (const n of [1, 5, 200]) {
    const muts = Array.from({ length: n }, (_, i) => mutation(i))
    const out = decrypt(muts)
    expect(out).toHaveLength(n)
    out.forEach((o, i) => {
      expect(o.status).toBe(0)
      expect(Buffer.compare(o.data, muts[i].data)).toBe(0)
    })
  }
})

test('reports each bad mutation without stopping the batch', () => {
  const muts = Array.from({ length: 6 }, (_, i) => mutation(i))
  muts[1].blob = Buffer.from(muts[1].blob)
  muts[1].blob[20] ^= 1 // value MAC no longer matches
  muts[2].indexMac = Buffer.alloc(32) // wrong index MAC
  muts[3].blob = muts[3].blob.subarray(0, 40) // too short
  muts[4].operation = 9 // not SET or REMOVE
  muts[5].operation = muts[5].operation ^ 1 // the MAC covers the operation
  expect(decrypt(muts).map((o) => o.status)).toEqual([0, 1, 2, 3, 3, 1])
  expect(decrypt(muts).slice(1).every((o) => o.data.length === 0)).toBe(true)
})

test('throws on inputs that disagree', () => {
  const m = mutation(0)
  const call = (ops, blobs, lens, macs, indexKey = key.index) =>
    lib.appStateDecryptMutations(keyId, key.valueEncryption, key.valueMac, indexKey, ops, blobs, lens, macs)
  expect(() => call(Uint8Array.of(0), m.blob, Uint32Array.of(m.blob.length + 1), m.indexMac)).toThrow(/run past/)
  expect(() => call(Uint8Array.of(0, 0), m.blob, Uint32Array.of(m.blob.length), m.indexMac)).toThrow(/disagree/)
  expect(() => call(Uint8Array.of(0), m.blob, Uint32Array.of(m.blob.length), m.indexMac, Buffer.alloc(8))).toThrow(/32 bytes/)
  expect(call(new Uint8Array(0), Buffer.alloc(0), new Uint32Array(0), Buffer.alloc(0))).toHaveLength(0)
})
