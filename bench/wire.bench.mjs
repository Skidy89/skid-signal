// Before/after benchmark for the one-call-per-message APIs.
//
//   yarn build && node bench/wire.bench.mjs
//   bun bench/wire.bench.mjs
//   BAILEYS_SRC=../Baileys/src bun bench/wire.bench.mjs   # adds the fork's JS codec
//
// "Before" runs the receive and send paths the way the Baileys fork does them
// today (or, without BAILEYS_SRC, with the native exports that existed before
// this change), counting every call into the Rust addon. "After" uses
// WireSocket and the batch decrypt. Numbers are µs per operation, median of 7
// runs; native calls are counted in a separate pass so the counting wrapper
// does not distort the timing.
import { createRequire } from 'node:module'
import crypto from 'node:crypto'

const require = createRequire(import.meta.url)
const lib = require('../dist')
const { pack: msgpack, unpack: msgunpack } = require('msgpackr')
const { pub33 } = require('../dist/signal/util')

const runtime = typeof Bun !== 'undefined' ? `bun ${Bun.version}` : `node ${process.version}`
let baileys = null
if (process.env.BAILEYS_SRC) {
  baileys = await import(`${process.env.BAILEYS_SRC.replace(/\/$/, '')}/WABinary/index.ts`)
}

// ---- counting native calls -------------------------------------------------
let calls = 0
const native = new Proxy(lib, {
  get(target, key) {
    const v = target[key]
    if (typeof v !== 'function') return v
    if (/^[A-Z]/.test(String(key))) return v // classes: methods wrapped below
    return (...args) => { calls++; return v(...args) }
  },
})
for (const Cls of [lib.FrameDecoder, lib.WireSocket]) {
  for (const name of Object.getOwnPropertyNames(Cls.prototype)) {
    if (name === 'constructor') continue
    const d = Object.getOwnPropertyDescriptor(Cls.prototype, name)
    if (typeof d.value !== 'function') continue
    const orig = d.value
    Cls.prototype[`__counted_${name}`] = function (...a) { calls++; return orig.apply(this, a) }
  }
}
const call = (obj, name, ...args) => (counting ? obj[`__counted_${name}`](...args) : obj[name](...args))
let counting = false

// ---- workload --------------------------------------------------------------
const rnd = (n) => crypto.randomBytes(n)
const nodes = [
  { tag: 'message', attrs: { id: '3EB0C431C26A1916E9D0', from: '5215512345678@s.whatsapp.net', type: 'text', t: '1765900000', notify: 'Ana' },
    content: [{ tag: 'enc', attrs: { v: '2', type: 'msg' }, content: rnd(160) }] },
  { tag: 'message', attrs: { id: '3EB0AB12CD34EF567890', from: '120363042345678901@g.us', participant: '123456789012345:7@lid', type: 'text', t: '1765900001', addressing_mode: 'lid' },
    content: [
      { tag: 'enc', attrs: { v: '2', type: 'pkmsg' }, content: rnd(520) },
      { tag: 'enc', attrs: { v: '2', type: 'skmsg' }, content: rnd(210) },
    ] },
  { tag: 'receipt', attrs: { id: '3EB0C431C26A1916E9D1', from: '5215512345678@s.whatsapp.net', type: 'read', t: '1765900002' },
    content: [{ tag: 'list', attrs: {}, content: [1, 2, 3, 4, 5].map((i) => ({ tag: 'item', attrs: { id: `3EB0C431C26A1916E9D${i}` } })) }] },
  { tag: 'notification', attrs: { id: '1234567890', from: '5215512345678@s.whatsapp.net', type: 'devices', t: '1765900003' },
    content: [{ tag: 'add', attrs: {}, content: [{ tag: 'device', attrs: { jid: '5215512345678:3@s.whatsapp.net', 'key-index': '2' } }, { tag: 'key-index-list', attrs: { ts: '1765900003' }, content: rnd(120) }] }] },
  { tag: 'ack', attrs: { id: '3EB0C431C26A1916E9D0', class: 'message', from: 's.whatsapp.net', t: '1765900004' } },
]

const encKey = rnd(32)
const decKey = rnd(32)

// ---- receive paths -----------------------------------------------------------
const iv = (c) => { const b = Buffer.alloc(12); b.writeUInt32BE(c, 8); return b }
const aesGcmDecrypt = (ct, key, counter) => {
  // Baileys src/Utils/crypto.ts aesDecryptGCM
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv(counter))
  d.setAAD(Buffer.alloc(0))
  d.setAuthTag(ct.subarray(ct.length - 16))
  const p = d.update(ct.subarray(0, ct.length - 16))
  const f = d.final()
  return f.length ? Buffer.concat([p, f]) : p
}
const aesGcmEncrypt = (pt, key, counter) => {
  const c = crypto.createCipheriv('aes-256-gcm', key, iv(counter))
  c.setAAD(Buffer.alloc(0))
  return Buffer.concat([c.update(pt), c.final(), c.getAuthTag()])
}

// Before (fork today): native FrameDecoder, node:crypto AES-GCM, JS node codec.
function makeForkReceiver() {
  const fd = new lib.FrameDecoder()
  let counter = 0
  return async (chunk) => {
    const out = []
    call(fd, 'feed', chunk)
    let frame
    while ((frame = call(fd, 'nextFrame'))) {
      out.push(await baileys.decodeBinaryNode(aesGcmDecrypt(frame, decKey, counter++)))
    }
    return out
  }
}
// Before (native exports, one call per step): frame, unpack, unmarshal + msgpack.
function makeStepReceiver() {
  const fd = new lib.FrameDecoder()
  let counter = 0
  return (chunk) => {
    const out = []
    call(fd, 'feed', chunk)
    let frame
    while ((frame = call(fd, 'nextFrame'))) {
      const packed = aesGcmDecrypt(frame, decKey, counter++)
      const nodeBytes = native.binaryUnpack(packed)
      out.push(msgunpack(native.binaryUnmarshalNode(nodeBytes)))
    }
    return out
  }
}
// After: one call.
function makeWireReceiver() {
  const ws = lib.WireSocket.fromKeys(encKey, decKey)
  return (chunk) => call(ws, 'receive', chunk)
}

// ---- send paths --------------------------------------------------------------
function makeForkSender() {
  let counter = 0
  return (node) => native.encodeFrame(aesGcmEncrypt(baileys.encodeBinaryNode(node), encKey, counter++))
}
function makeWireSender() {
  const ws = lib.WireSocket.fromKeys(encKey, decKey)
  return (node) => call(ws, 'send', node)
}

// ---- harness -------------------------------------------------------------------
async function time(label, iterations, fn) {
  for (let i = 0; i < Math.min(iterations, 200); i++) await fn(i)
  const runs = []
  for (let r = 0; r < 7; r++) {
    const t0 = performance.now()
    for (let i = 0; i < iterations; i++) await fn(i)
    runs.push(((performance.now() - t0) * 1000) / iterations)
  }
  runs.sort((a, b) => a - b)
  return runs[3]
}
async function countCalls(fn) {
  counting = true; calls = 0
  await fn(0)
  counting = false
  return calls
}

const rows = []
async function compare(name, before, after, iterations, unit) {
  const res = []
  for (const [label, fn] of [...before, after]) {
    const us = await time(label, iterations, fn)
    const n = await countCalls(fn)
    res.push({ label, us, n })
  }
  const a = res[res.length - 1]
  for (const r of res) {
    rows.push({
      escenario: name,
      camino: r.label,
      'µs/op': r.us.toFixed(2),
      'llamadas a Rust': r.n,
      'vs después': r === a ? '—' : `${(r.us / a.us).toFixed(2)}x`,
    })
  }
}

// Receive: one frame per WebSocket message, and an offline burst of 50.
for (const [name, perChunk, iters] of [['recibir 1 stanza', 1, 20000], ['recibir ráfaga de 50 stanzas', 50, 600]]) {
  const total = iters * 7 + 400
  // Every receiver gets its own pre-encrypted stream starting at counter 0,
  // since Noise counters must advance in step on both sides.
  const before = []
  const build = (label, factory) => {
    const s = lib.WireSocket.fromKeys(decKey, encKey)
    const frames = Array.from({ length: total * perChunk + 1 }, (_, i) => s.send(nodes[i % nodes.length]))
    const chunks = []
    for (let i = 0; i < frames.length; i += perChunk) chunks.push(Buffer.concat(frames.slice(i, i + perChunk)))
    const recv = factory()
    let i = 0
    return [label, () => recv(chunks[i++])]
  }
  if (baileys) before.push(build('antes: fork (FrameDecoder + node:crypto + codec JS)', makeForkReceiver))
  before.push(build('antes: exports nativos paso a paso', makeStepReceiver))
  await compare(name, before, build('después: WireSocket.receive', makeWireReceiver), iters)
}

// Send one stanza.
{
  const before = []
  if (baileys) before.push(['antes: fork (codec JS + node:crypto + encodeFrame)', ((s) => (i) => s(nodes[i % nodes.length]))(makeForkSender())])
  before.push(['antes: exports nativos (msgpack + binaryMarshalNode + node:crypto + encodeFrame)', (() => {
    let c = 0
    return (i) => native.encodeFrame(aesGcmEncrypt(native.binaryMarshalNode(msgpack(toRustNode(nodes[i % nodes.length]))), encKey, c++))
  })()])
  if (baileys) {
    // Keeps the fork's JS encoder and moves only encryption + framing to Rust.
    const ws = lib.WireSocket.fromKeys(encKey, decKey)
    before.push(['alternativa: codec JS del fork + WireSocket.sendRaw', (i) => call(ws, 'sendRaw', baileys.encodeBinaryNode(nodes[i % nodes.length]))])
  }
  await compare('enviar 1 stanza', before, ['después: WireSocket.send', ((s) => (i) => s(nodes[i % nodes.length]))(makeWireSender())], 20000)
}

// msgpack shape the old binaryMarshalNode expects (serde of wacore Node).
function toRustNode(n) {
  const content = n.content === undefined ? null
    : Array.isArray(n.content) ? { Nodes: n.content.map(toRustNode) }
    : typeof n.content === 'string' ? { String: n.content } : { Bytes: n.content }
  return { tag: n.tag, attrs: Object.entries(n.attrs).map(([k, v]) => [k, { String: v }]), content }
}

// ---- Signal: decrypt an offline backlog ---------------------------------------
async function signalFixture(senders, perSender) {
  const { SessionBuilder, SessionCipher, ProtocolAddress, keyhelper } = lib
  const bId = keyhelper.generateIdentityKeyPair()
  const bSigned = keyhelper.generateSignedPreKey(bId, 1)
  const store = (id, reg, signed, pre = new Map()) => {
    const sessions = new Map()
    return { sessions, loadSession: async (k) => sessions.get(k), storeSession: async (k, r) => { sessions.set(k, r) },
      isTrustedIdentity: async () => true, loadPreKey: async (k) => pre.get(Number(k)), removePreKey: async (k) => { pre.delete(Number(k)) },
      loadSignedPreKey: async () => signed.keyPair, getOurRegistrationId: async () => reg, getOurIdentity: async () => id }
  }
  const bob = store(bId, 2, bSigned)
  const entries = []
  for (let s = 0; s < senders; s++) {
    const aId = keyhelper.generateIdentityKeyPair()
    const alice = store(aId, 1, null)
    const bAddr = new ProtocolAddress('bob', 1), aAddr = new ProtocolAddress(`a${s}`, 1)
    await new SessionBuilder(alice, bAddr).initOutgoing({ registrationId: 2, identityKey: bId.pubKey,
      signedPreKey: { keyId: 1, publicKey: bSigned.keyPair.pubKey, signature: bSigned.signature } })
    const a = new SessionCipher(alice, bAddr), b = new SessionCipher(bob, aAddr)
    await b.decryptPreKeyWhisperMessage((await a.encrypt(Buffer.from('hi'))).body)
    await a.decryptWhisperMessage((await b.encrypt(Buffer.from('ok'))).body)
    const msgs = []
    for (let m = 0; m < perSender; m++) msgs.push((await a.encrypt(rnd(120))).body)
    entries.push({ record: bob.sessions.get(aAddr.toString()).raw, msgs })
  }
  return { entries, ours: pub33(bId.pubKey) }
}

for (const [senders, per] of [[1, 20], [20, 1], [10, 10]]) {
  const { entries, ours } = await signalFixture(senders, per)
  const total = senders * per
  // Each iteration decrypts the same backlog from the same starting records.
  const oneByOne = async () => {
    for (const e of entries) {
      let record = e.record
      for (const m of e.msgs) record = (await native.sessionDecryptWhisperAsync(record, ours, m)).newRecord
    }
  }
  const batch = () => native.sessionDecryptWhisperBatchAsync(entries, ours)
  await compare(`descifrar ${total} mensajes (${senders} remitente(s) x ${per})`,
    [['antes: sessionDecryptWhisperAsync uno por uno', oneByOne]],
    ['después: sessionDecryptWhisperBatchAsync', batch], 60)
}

// ---- differential check against the fork's JS codec -------------------------
if (baileys) {
  const plain = (n) => ({ tag: n.tag, attrs: { ...n.attrs }, content: Array.isArray(n.content) ? n.content.map(plain) : n.content === undefined ? undefined : Buffer.from(n.content).toString('hex') })
  const s = lib.WireSocket.fromKeys(decKey, encKey), r = lib.WireSocket.fromKeys(encKey, decKey)
  let same = 0
  for (const n of nodes) {
    const viaWire = r.receive(s.send(n))[0]
    const viaJs = await baileys.decodeBinaryNode(Buffer.from(baileys.encodeBinaryNode(n)))
    if (JSON.stringify(plain(viaWire)) === JSON.stringify(plain(viaJs))) same++
    else console.log('DIFF', JSON.stringify(plain(viaWire)), JSON.stringify(plain(viaJs)))
  }
  console.log(`codec nativo vs codec JS del fork: ${same}/${nodes.length} stanzas idénticas`)
}

console.log(`\n${runtime} · ${process.platform}-${process.arch}`)
console.table(rows)
