const crypto = require('crypto')
const zlib = require('zlib')
const {
  WireSocket, NoiseXxHandshake,
  sessionDecryptWhisperBatchAsync, groupDecryptBatchAsync,
  ProtocolAddress, SessionBuilder, SessionCipher, keyhelper,
  SenderKeyName, SenderKeyRecord, SenderKeyDistributionMessage,
  GroupSessionBuilder, GroupCipher,
} = require('../dist')
const { pub33 } = require('../dist/signal/util')

const K1 = Buffer.alloc(32, 1)
const K2 = Buffer.alloc(32, 2)
const pair = () => [WireSocket.fromKeys(K1, K2), WireSocket.fromKeys(K2, K1)]

const message = {
  tag: 'message',
  attrs: {
    id: '3EB0C431C26A1916E9D0',
    from: '5215512345678@s.whatsapp.net',
    participant: '123456789:12@lid',
    type: 'text',
    t: '1765900000',
  },
  content: [
    { tag: 'enc', attrs: { v: '2', type: 'msg' }, content: crypto.randomBytes(180) },
    { tag: 'meta', attrs: {} },
  ],
}

// Same comparison a Baileys consumer cares about: tag, string attrs, and
// content as children / bytes.
const plain = (node) => ({
  tag: node.tag,
  attrs: { ...node.attrs },
  content: Array.isArray(node.content)
    ? node.content.map(plain)
    : node.content === undefined ? undefined : Buffer.from(node.content).toString('hex'),
})

test('WireSocket: envío y recepción dan el mismo nodo', () => {
  const [a, b] = pair()
  const [got] = b.receive(a.send(message))
  expect(plain(got)).toEqual(plain(message))
  expect(Buffer.isBuffer(got.content[0].content)).toBe(true)
})

test('WireSocket: varios frames en un chunk y un frame partido en varios chunks', () => {
  const [a, b] = pair()
  const frames = Buffer.concat([
    a.send(message),
    a.send({ tag: 'iq', attrs: { id: '1', type: 'get', xmlns: 'w:p', to: 's.whatsapp.net' } }),
    a.send({ tag: 'ack', attrs: { id: '2', class: 'receipt' } }),
  ])
  const out = []
  for (let i = 0; i < frames.length; i += 7) out.push(...b.receive(frames.subarray(i, i + 7)))
  expect(out.map((n) => n.tag)).toEqual(['message', 'iq', 'ack'])
  expect(b.buffered).toBe(0)

  const [c, d] = pair()
  const burst = d.receive(Buffer.concat([c.send(message), c.send(message), c.send(message)]))
  expect(burst).toHaveLength(3)
})

test('WireSocket: atributos undefined/null se omiten y números se vuelven texto', () => {
  const [a, b] = pair()
  const [got] = b.receive(a.send({ tag: 'receipt', attrs: { id: 'x', t: 17, skip: undefined, none: null } }))
  expect(got.attrs).toEqual({ id: 'x', t: '17' })
})

test('WireSocket: stanzas comprimidas (zlib) se descomprimen', () => {
  const [a, b] = pair()
  // receiveRaw hands back the node bytes; the server's compressed form is
  // format byte 2 + deflate(node bytes).
  const [c, d] = pair()
  const nodeBytes = d.receiveRaw(c.send(message))[0]
  const compressed = Buffer.concat([Buffer.from([2]), zlib.deflateSync(nodeBytes)])
  const [got] = b.receive(a.sendRaw(compressed))
  expect(plain(got)).toEqual(plain(message))
})

test('WireSocket lee frames cifrados como los cifra Baileys (AES-256-GCM, IV con contador, sin AAD)', () => {
  // Baileys' noise-handler after finishInit: encKey/decKey from HKDF, hash = [].
  const encKey = crypto.randomBytes(32)
  const decKey = crypto.randomBytes(32)
  const sock = WireSocket.fromKeys(encKey, decKey)
  const peer = WireSocket.fromKeys(decKey, encKey)
  const packed = Buffer.from(peer.send(message)).subarray(3) // ciphertext of frame 0

  const iv = (counter) => { const b = Buffer.alloc(12); b.writeUInt32BE(counter, 8); return b }
  const d = crypto.createDecipheriv('aes-256-gcm', decKey, iv(0))
  d.setAAD(Buffer.alloc(0))
  d.setAuthTag(packed.subarray(packed.length - 16))
  const nodeBytes = Buffer.concat([d.update(packed.subarray(0, packed.length - 16)), d.final()])
  expect(nodeBytes[0]).toBe(0) // plain format byte

  const e = crypto.createCipheriv('aes-256-gcm', decKey, iv(0))
  e.setAAD(Buffer.alloc(0))
  const ct = Buffer.concat([e.update(nodeBytes), e.final(), e.getAuthTag()])
  const frame = Buffer.concat([Buffer.from([0, ct.length >> 8, ct.length & 255]), ct])
  expect(plain(sock.receive(frame)[0])).toEqual(plain(message))
})

test('WireSocket: un frame alterado da error y deja el socket inservible, sin cerrar el proceso', () => {
  const [a, b] = pair()
  const frame = Buffer.from(a.send(message))
  frame[10] ^= 1
  expect(() => b.receive(frame)).toThrow()
  expect(() => b.receive(a.send(message))).toThrow(/broken/)
  expect(() => WireSocket.fromKeys(Buffer.alloc(31), K1)).toThrow(/32 bytes/)
  const [c] = pair()
  expect(() => c.send({ attrs: {} })).toThrow()
  expect(() => c.send({ tag: 'x', attrs: {}, content: 5 })).toThrow()
})

test('WireSocket rechaza anidación excesiva en vez de agotar la pila', () => {
  const [a] = pair()
  let node = { tag: 'x', attrs: {} }
  for (let i = 0; i < 100; i++) node = { tag: 'x', attrs: {}, content: [node] }
  expect(() => a.send(node)).toThrow(/too deep/)
})

test('NoiseXxHandshake expone finishSocket', () => {
  expect(typeof NoiseXxHandshake.prototype.finishSocket).toBe('function')
})

function makeStore(identity, registrationId, signed, preKeys = new Map()) {
  const sessions = new Map()
  return {
    sessions,
    loadSession: async (id) => sessions.get(id),
    storeSession: async (id, rec) => { sessions.set(id, rec) },
    isTrustedIdentity: async () => true,
    loadPreKey: async (id) => preKeys.get(Number(id)),
    removePreKey: async (id) => { preKeys.delete(Number(id)) },
    loadSignedPreKey: async () => signed.keyPair,
    getOurRegistrationId: async () => registrationId,
    getOurIdentity: async () => identity,
  }
}

async function openSession() {
  const aId = keyhelper.generateIdentityKeyPair()
  const bId = keyhelper.generateIdentityKeyPair()
  const bSigned = keyhelper.generateSignedPreKey(bId, 1)
  const bPre = keyhelper.generatePreKey(7)
  const alice = makeStore(aId, 111, null)
  const bob = makeStore(bId, 222, bSigned, new Map([[7, bPre.keyPair]]))
  const aAddr = new ProtocolAddress('alice', 1)
  const bAddr = new ProtocolAddress('bob', 1)
  await new SessionBuilder(alice, bAddr).initOutgoing({
    registrationId: 222,
    identityKey: bId.pubKey,
    signedPreKey: { keyId: 1, publicKey: bSigned.keyPair.pubKey, signature: bSigned.signature },
    preKey: { keyId: 7, publicKey: bPre.keyPair.pubKey },
  })
  const a = new SessionCipher(alice, bAddr)
  const b = new SessionCipher(bob, aAddr)
  await b.decryptPreKeyWhisperMessage((await a.encrypt(Buffer.from('hola'))).body)
  await a.decryptWhisperMessage((await b.encrypt(Buffer.from('ok'))).body)
  return { a, b, bob, bId, aKey: aAddr.toString() }
}

test('descifrado por lotes: mismo resultado que uno por uno, y un mensaje malo no rompe el resto', async () => {
  const { a, bob, bId, aKey } = await openSession()
  const texts = ['uno', 'dos', 'tres', 'cuatro']
  const msgs = []
  for (const t of texts) msgs.push((await a.encrypt(Buffer.from(t))).body)
  const bad = Buffer.from(msgs[1]); bad[bad.length - 1] ^= 1
  const record = bob.sessions.get(aKey).raw

  const [out] = await sessionDecryptWhisperBatchAsync(
    [{ record, msgs: [msgs[0], bad, msgs[1], msgs[2], msgs[3]] }],
    pub33(bId.pubKey),
  )
  expect(out.results.map((r) => r.plaintext?.toString())).toEqual(['uno', undefined, 'dos', 'tres', 'cuatro'])
  expect(out.results[1].error).toBeTruthy()
  expect(out.newRecord).toBeInstanceOf(Buffer)

  // The record after the batch keeps working for the next message.
  const next = (await a.encrypt(Buffer.from('cinco'))).body
  const [again] = await sessionDecryptWhisperBatchAsync([{ record: out.newRecord, msgs: [next] }], pub33(bId.pubKey))
  expect(again.results[0].plaintext.toString()).toBe('cinco')

  // A replayed message fails and leaves no new record to store.
  const [replay] = await sessionDecryptWhisperBatchAsync([{ record: again.newRecord, msgs: [next] }], pub33(bId.pubKey))
  expect(replay.results[0].error).toBeTruthy()
  expect(replay.newRecord).toBeUndefined()

  const [none] = await sessionDecryptWhisperBatchAsync([{ record: null, msgs: [next] }], pub33(bId.pubKey))
  expect(none.results[0].error).toMatch(/No session/)
})

test('descifrado por lotes de grupo', async () => {
  const mk = () => {
    const m = new Map()
    return {
      m,
      loadSenderKey: async (n) => m.get(String(n)) ?? new SenderKeyRecord(),
      storeSenderKey: async (n, r) => { m.set(String(n), r) },
    }
  }
  const name = new SenderKeyName('grp@g.us', new ProtocolAddress('alice', 1))
  const a = mk(), b = mk()
  const skdm = await new GroupSessionBuilder(a).create(name)
  await new GroupSessionBuilder(b).process(name, new SenderKeyDistributionMessage(null, null, null, null, skdm.serialize()))
  const cipher = new GroupCipher(a, name)
  const cts = []
  for (const t of ['a', 'b', 'c']) cts.push(await cipher.encrypt(Buffer.from(t)))

  const [out, empty] = await groupDecryptBatchAsync([
    { record: b.m.get(String(name)).raw, msgs: [cts[2], cts[0], cts[1]] },
    { record: null, msgs: [cts[0]] },
  ])
  expect(out.results.map((r) => r.plaintext.toString())).toEqual(['c', 'a', 'b'])
  expect(empty.results[0].error).toBeTruthy()
  expect(empty.newRecord).toBeUndefined()
})
