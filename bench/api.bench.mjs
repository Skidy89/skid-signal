// Micro-benchmarks for the hot paths a WhatsApp client calls on every message.
//
//   yarn build:native
//   node bench/api.bench.mjs
//   bun bench/api.bench.mjs
//   SKID_SIGNAL=/path/to/other/checkout node bench/api.bench.mjs   # compare builds
//
// Every case talks to the native addon directly (`native/index.js`), so the same
// file runs against any build that has these exports. Numbers are microseconds
// per operation, the median of 9 timed runs after a warm-up.
import { createRequire } from 'node:module'
import crypto from 'node:crypto'
import zlib from 'node:zlib'
import path from 'node:path'

const require = createRequire(import.meta.url)
const root = process.env.SKID_SIGNAL ? path.resolve(process.env.SKID_SIGNAL) : path.resolve(import.meta.dirname, '..')
const lib = require(path.join(root, 'native'))
const runtime = typeof Bun !== 'undefined' ? `bun ${Bun.version}` : `node ${process.version}`

const rnd = (n) => crypto.randomBytes(n)

// ---- harness ---------------------------------------------------------------
const results = []
async function time(label, iterations, fn) {
  for (let i = 0; i < Math.min(iterations, 300); i++) await fn(i)
  const runs = []
  for (let r = 0; r < 9; r++) {
    const t0 = performance.now()
    for (let i = 0; i < iterations; i++) await fn(i)
    runs.push(((performance.now() - t0) * 1000) / iterations)
  }
  runs.sort((a, b) => a - b)
  results.push({ case: label, 'µs/op': Number(runs[4].toFixed(2)) })
}

// ---- transport: WireSocket -------------------------------------------------
const encKey = rnd(32)
const decKey = rnd(32)
const message = {
  tag: 'message',
  attrs: { id: '3EB0C431C26A1916E9D0', from: '5215512345678@s.whatsapp.net', participant: '123456789012345:7@lid', type: 'text', t: '1765900000', notify: 'Ana' },
  content: [
    { tag: 'enc', attrs: { v: '2', type: 'msg' }, content: rnd(160) },
    { tag: 'enc', attrs: { v: '2', type: 'skmsg' }, content: rnd(210) },
  ],
}
const receipt = {
  tag: 'receipt',
  attrs: { id: '3EB0C431C26A1916E9D1', from: '5215512345678@s.whatsapp.net', type: 'read', t: '1765900002' },
  content: [{ tag: 'list', attrs: {}, content: [1, 2, 3, 4, 5].map((i) => ({ tag: 'item', attrs: { id: `3EB0C431C26A1916E9D${i}` } })) }],
}

// The peer side: a WireSocket with the keys swapped produces real frames.
const makePeer = () => lib.WireSocket.fromKeys(decKey, encKey)
function frames(node, count) {
  const peer = makePeer()
  const out = []
  for (let i = 0; i < count; i++) out.push(peer.send(node))
  return out
}

const RECV = 20000
{
  const one = frames(message, RECV + 300 * 10)
  let ws, i
  await time('WireSocket.receive: 1 message stanza', RECV, (n) => {
    if (n === 0) { ws = lib.WireSocket.fromKeys(encKey, decKey); i = 0 }
    return ws.receive(one[i++])
  })
}
{
  const burst = Buffer.concat(frames(receipt, 50 * (400 + 300 * 10)))
  const size = burst.length / (400 + 300 * 10)
  let ws, i
  await time('WireSocket.receive: burst of 50 receipts in one chunk', 400, (n) => {
    if (n === 0) { ws = lib.WireSocket.fromKeys(encKey, decKey); i = 0 }
    const chunk = burst.subarray(i * size, (i + 1) * size)
    i++
    return ws.receive(chunk)
  })
}
{
  // Compressed stanza (flag byte 2 + zlib body), as large notifications arrive.
  // Build the frames with node:crypto AES-GCM, the way the server does.
  const iv = (c) => { const b = Buffer.alloc(12); b.writeUInt32BE(c, 8); return b }
  const packed = Buffer.concat([Buffer.from([2]), zlib.deflateSync(innerBytes(message))])
  const out = []
  for (let c = 0; c < 6000 + 300 * 10; c++) {
    const ci = crypto.createCipheriv('aes-256-gcm', decKey, iv(c))
    const body = Buffer.concat([ci.update(packed), ci.final(), ci.getAuthTag()])
    const head = Buffer.alloc(3); head.writeUIntBE(body.length, 0, 3)
    out.push(Buffer.concat([head, body]))
  }
  let ws, i
  await time('WireSocket.receive: 1 zlib-compressed stanza', 6000, (n) => {
    if (n === 0) { ws = lib.WireSocket.fromKeys(encKey, decKey); i = 0 }
    return ws.receive(out[i++])
  })
}
function innerBytes(node) {
  // Unencrypted node bytes from a send(): decrypt one frame with JS AES-GCM.
  const k = rnd(32)
  const ws = lib.WireSocket.fromKeys(k, rnd(32))
  const frame = ws.send(node)
  const body = frame.subarray(3)
  const d = crypto.createDecipheriv('aes-256-gcm', k, Buffer.alloc(12))
  d.setAuthTag(body.subarray(body.length - 16))
  const p = Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()])
  return p.subarray(1) // drop the format byte
}
{
  const ws = lib.WireSocket.fromKeys(encKey, decKey)
  await time('WireSocket.send: 1 message stanza', RECV, () => ws.send(message))
}

// ---- Signal sessions -------------------------------------------------------
const aId = lib.generateKeyPair()
const bId = lib.generateKeyPair()
const spk = lib.generateKeyPair()
const spkSig = lib.signMessage(bId.privKey, spk.pubKey)

async function openSession() {
  const pre = lib.generateKeyPair()
  const bundle = {
    registrationId: 222, identityKey: bId.pubKey,
    signedPreKeyId: 1, signedPreKey: spk.pubKey, signedPreKeySignature: spkSig,
    preKeyId: 7, preKey: pre.pubKey,
  }
  let aRec = lib.sessionProcessPrekeyBundle(null, aId, bundle)
  const [first] = await lib.sessionEncryptManyAsync([{ record: aRec, plaintext: Buffer.from('hola') }], aId.pubKey, 111)
  aRec = first.newRecord
  const opened = lib.sessionDecryptPrekey(null, bId, spk, pre, first.body)
  let bRec = opened.newRecord
  // Bob answers so Alice's next messages are plain WhisperMessages.
  const [reply] = await lib.sessionEncryptManyAsync([{ record: bRec, plaintext: Buffer.from('ok') }], bId.pubKey, 222)
  bRec = reply.newRecord
  const [back] = await lib.sessionDecryptWhisperBatchAsync([{ record: aRec, msgs: [reply.body] }], aId.pubKey)
  aRec = back.newRecord
  return { aRec, bRec, bundle, pre }
}

{
  const { aRec, bRec } = await openSession()
  const pt = rnd(120)
  // 10 messages from one sender, decrypted in one call.
  let rec = aRec
  let recv = bRec
  const batches = []
  for (let b = 0; b < 400; b++) {
    // Encrypt one at a time so the sending chain advances like real traffic.
    const msgs = []
    for (let k = 0; k < 10; k++) {
      const [o] = await lib.sessionEncryptManyAsync([{ record: rec, plaintext: pt }], aId.pubKey, 111)
      rec = o.newRecord
      msgs.push(o.body)
    }
    // Keep Bob's record from before this batch, then advance it.
    batches.push({ record: recv, msgs })
    const [o] = await lib.sessionDecryptWhisperBatchAsync([{ record: recv, msgs }], bId.pubKey)
    recv = o.newRecord
  }
  let i = 0
  await time('sessionDecryptWhisperBatchAsync: 1 sender x 10 msgs', 400, () => {
    return lib.sessionDecryptWhisperBatchAsync([batches[i++ % batches.length]], bId.pubKey)
  })
}
{
  // Fan-out: the same plaintext to 50 devices (50 independent sessions).
  const recs = []
  for (let k = 0; k < 50; k++) recs.push((await openSession()).aRec)
  const pt = rnd(300)
  await time('sessionEncryptManyAsync: 50 devices', 300, () =>
    lib.sessionEncryptManyAsync(recs.map((record) => ({ record, plaintext: pt })), aId.pubKey, 111))
}
{
  const { bundle } = await openSession()
  await time('sessionProcessPrekeyBundle', 3000, () => lib.sessionProcessPrekeyBundle(null, aId, bundle))
}

// ---- groups ----------------------------------------------------------------
{
  const created = lib.groupEncryptWithSkdm(null, Buffer.alloc(0))
  const recv = lib.groupProcessDistributionMessage(null, created.skdm)
  let send = created.newRecord
  const pt = rnd(200)
  const cts = []
  for (let k = 0; k < 10; k++) {
    const o = lib.groupEncryptWithSkdm(send, pt)
    send = o.newRecord
    cts.push(o.ciphertext)
  }
  await time('groupEncryptWithSkdm', 5000, () => lib.groupEncryptWithSkdm(send, pt))
  await time('groupDecryptBatchAsync: 1 sender x 10 msgs', 1000, () =>
    lib.groupDecryptBatchAsync([{ record: recv, msgs: cts }]))
}

// ---- keys, app state -------------------------------------------------------
await time('generateKeyPair', 5000, () => lib.generateKeyPair())
await time('generateKeyPairsAsync(812)', 20, () => lib.generateKeyPairsAsync(812))
{
  const base = rnd(128)
  const add = Array.from({ length: 20 }, () => rnd(32))
  const sub = Array.from({ length: 5 }, () => rnd(32))
  await time('appStateLthash: 5 out, 20 in', 5000, () => lib.appStateLthash(base, sub, add))
}

console.log(`${runtime} · ${root}`)
console.table(results)
