const crypto = require('crypto')
const zlib = require('zlib')
const { WireSocket, NoiseXxHandshake, FrameDecoder, encodeFrame } = require('../native')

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

test('WireSocket: send then receive gives back the same node', () => {
  const [a, b] = pair()
  const [got] = b.receive(a.send(message))
  expect(plain(got)).toEqual(plain(message))
  expect(Buffer.isBuffer(got.content[0].content)).toBe(true)
})

test('WireSocket: several frames in one chunk and one frame split over many chunks', () => {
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

test('WireSocket: undefined/null attributes are skipped and numbers become strings', () => {
  const [a, b] = pair()
  const [got] = b.receive(a.send({ tag: 'receipt', attrs: { id: 'x', t: 17, skip: undefined, none: null } }))
  expect(got.attrs).toEqual({ id: 'x', t: '17' })
})

// Node bytes (without the format byte) of `node`, read back from a frame with
// node:crypto, the way the server would see them.
function nodeBytes(node) {
  const key = crypto.randomBytes(32)
  const body = WireSocket.fromKeys(key, K1).send(node).subarray(3)
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.alloc(12))
  d.setAuthTag(body.subarray(body.length - 16))
  return Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]).subarray(1)
}

// A frame encrypted with node:crypto (AES-256-GCM, counter IV, no AAD).
function serverFrame(key, counter, packed) {
  const iv = Buffer.alloc(12)
  iv.writeUInt32BE(counter, 8)
  const e = crypto.createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([e.update(packed), e.final(), e.getAuthTag()])
  return Buffer.concat([Buffer.from([ct.length >> 16, (ct.length >> 8) & 255, ct.length & 255]), ct])
}

test('WireSocket: compressed (zlib) stanzas are inflated', () => {
  const sock = WireSocket.fromKeys(K1, K2)
  const packed = Buffer.concat([Buffer.from([2]), zlib.deflateSync(nodeBytes(message))])
  expect(plain(sock.receive(serverFrame(K2, 0, packed))[0])).toEqual(plain(message))
  const corrupt = Buffer.concat([Buffer.from([2]), Buffer.from([0x78, 0x9c, 1, 2, 3])])
  expect(() => sock.receive(serverFrame(K2, 1, corrupt))).toThrow()
})

test('WireSocket reads frames encrypted like Baileys does (AES-256-GCM, counter IV, no AAD)', () => {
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

test('WireSocket: a tampered frame throws and leaves the socket unusable, without crashing', () => {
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

test('WireSocket rejects deep nesting instead of overflowing the stack', () => {
  const [a] = pair()
  let node = { tag: 'x', attrs: {} }
  for (let i = 0; i < 100; i++) node = { tag: 'x', attrs: {}, content: [node] }
  expect(() => a.send(node)).toThrow(/too deep/)
})

test('NoiseXxHandshake exposes finishSocket', () => {
  expect(typeof NoiseXxHandshake.prototype.finishSocket).toBe('function')
})

test('WireSocket.send survives a bad node without breaking the socket', () => {
  const [a, b] = pair()
  expect(() => a.send({ attrs: {} })).toThrow(/tag/)
  expect(() => a.send({ tag: 'x', attrs: {}, content: new Float32Array(2) })).toThrow(/content/)
  // Frame counters did not move, so the next frame still decrypts.
  expect(b.receive(a.send({ tag: 'ok', attrs: {} }))[0]).toEqual({ tag: 'ok', attrs: {} })
})

test('FrameDecoder and encodeFrame split and build length-prefixed frames', () => {
  const dec = new FrameDecoder()
  const one = encodeFrame(Buffer.from('hola'))
  const two = encodeFrame(Buffer.from('mundo'))
  expect(one.subarray(0, 3)).toEqual(Buffer.from([0, 0, 4]))
  const both = Buffer.concat([one, two])
  dec.feed(both.subarray(0, 5))
  expect(dec.nextFrame()).toBeNull()
  dec.feed(both.subarray(5))
  expect(dec.nextFrame().toString()).toBe('hola')
  expect(dec.nextFrame().toString()).toBe('mundo')
  expect(dec.nextFrame()).toBeNull()
})

