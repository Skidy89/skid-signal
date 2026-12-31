# API reference

Everything below is exported from `@skidy89/signal-protocol` (the package's
`native/index.js`). Types match `native/index.d.ts`.

Conventions used throughout:

- **Keys.** Public keys are 33 bytes (`0x05` + 32-byte Curve25519 key);
  functions that take a public key also accept the bare 32 bytes. Private keys
  are 32 bytes.
- **Records.** Session and sender-key records are opaque `Buffer`s. Pass
  `null` when your store has none yet, and store the `newRecord` a call
  returns. A call that throws leaves your stored record valid; do not store
  anything from it.
- **Errors.** Synchronous functions throw `Error` with a short message. Batch
  functions never throw for a single bad message; they report it in that
  message's `error` field.
- **Async.** `...Async` functions run on a worker thread and return a
  `Promise`. They copy their inputs before the call returns, so you can reuse
  the buffers right away.

Contents:

1. [Transport](#transport): `WireSocket`, `NoiseXxHandshake`, `FrameDecoder`,
   `encodeFrame`
2. [Signal sessions](#signal-sessions)
3. [Sender keys (groups)](#sender-keys-groups)
4. [Keys and signatures](#keys-and-signatures)
5. [App state sync](#app-state-sync)
6. [Calls (VoIP)](#calls-voip)

---

## Transport

### `BinaryNode`

```ts
interface BinaryNode {
  tag: string
  attrs: { [key: string]: string }
  content?: BinaryNode[] | string | Uint8Array
}
```

The same shape Baileys uses. On **receive**, `content` is a `BinaryNode[]`
or a `Buffer` (string content arrives as bytes, as in Baileys' decoder), and
JID attributes come back as strings. On **send**, `content` may be an array of
nodes, a `Buffer`/`Uint8Array`, a string, or absent; attribute values that are
`undefined` or `null` are skipped and numbers or booleans are converted with
`String()`.

### `class WireSocket`

The transport after the Noise handshake: a frame buffer plus both AES-GCM
ciphers and their counters. Use one per connection.

| Member | Description |
| --- | --- |
| `static fromKeys(encKey: Buffer, decKey: Buffer): WireSocket` | Build from the two 32-byte keys a finished handshake yields (Baileys: after `finishInit`). Both counters start at 0. Throws if a key is not 32 bytes. |
| `receive(chunk: Uint8Array): BinaryNode[]` | Feed bytes from the WebSocket. Returns every stanza the chunk completes, decrypted, inflated (zlib) and decoded; possibly an empty array. Bytes of an unfinished frame stay buffered. |
| `send(node: BinaryNode): Buffer` | Encode, encrypt and frame one stanza. The result goes straight to `ws.send`. |
| `buffered: number` (getter) | Bytes of an incomplete frame waiting for the rest. |

Errors:

- `receive` throws if a frame fails to decrypt or decode. The socket is then
  **broken** (the read counter no longer matches the server's) and every later
  call throws `... broken ...`. Reconnect.
- `send` throws `node.tag must be a string`, `node.content must be an array,
  Uint8Array or string` or `node nesting too deep` for a bad node. That does
  **not** break the socket: nothing was encrypted, so the counters did not
  move.

```js
const wire = WireSocket.fromKeys(encKey, decKey)   // or handshake.finishSocket()
ws.on('message', (data) => {
  for (const node of wire.receive(data)) dispatch(node)
})
ws.send(wire.send({ tag: 'iq', attrs: { id, type: 'get', xmlns: 'w:p', to: 's.whatsapp.net' } }))
```

Performance notes: one call per WebSocket message and one per outgoing stanza.
An outgoing frame is built in a single buffer (encode, encrypt in place, write
the 3-byte header). Incoming frames are decrypted in place. When one chunk
completes several frames, the attribute-name strings are created once and
reused across them.

### `class NoiseXxHandshake`

The client side of WhatsApp's Noise XX handshake.

| Member | Description |
| --- | --- |
| `constructor(staticPrivate: Buffer, staticPublic: Buffer, clientPayload: Buffer, prologue?: Buffer)` | Your 32-byte static (Noise) key pair and the encoded `ClientPayload` protobuf. `prologue` defaults to the 4-byte WhatsApp connection header (`WA`, then the protocol version). Throws if `staticPublic` is not 32 bytes. |
| `buildClientHello(): Buffer` | The `ClientHello` handshake message to send. |
| `readServerHelloAndBuildClientFinish(serverHello: Buffer): Buffer` | Process the server's hello (the server certificate is checked strictly) and return the `ClientFinish` message. |
| `finishSocket(): WireSocket` | Finish the handshake and return the `WireSocket` for the rest of the connection. The handshake object cannot be used afterwards. |

Every method throws `handshake already finished` after `finishSocket()`.

### `class FrameDecoder`

Splits a byte stream into length-prefixed frames (3-byte big-endian length),
for code that handles encryption itself.

| Member | Description |
| --- | --- |
| `constructor()` | |
| `feed(data: Buffer): void` | Append bytes. |
| `nextFrame(): Buffer \| null` | The next complete frame body, without its length prefix, or `null`. |

### `encodeFrame(payload: Buffer, header?: Buffer): Buffer`

Prefix `payload` with its 3-byte length, after `header` if given (the first
frame of a connection carries the 4-byte connection header). Throws if the payload does not
fit the 3-byte length (16 MiB − 1).

---

## Signal sessions

Types:

```ts
interface KeyPairIn { pubKey: Buffer; privKey: Buffer }

interface PreKeyBundleIn {
  registrationId: number
  identityKey: Buffer
  signedPreKeyId: number
  signedPreKey: Buffer
  signedPreKeySignature: Buffer
  preKeyId?: number      // both or neither
  preKey?: Buffer
}
```

### `sessionProcessPrekeyBundle(record, ourIdentity, bundle): Buffer`

### `sessionProcessPrekeyBundleAsync(record, ourIdentity, bundle): Promise<Buffer>`

Start an outgoing session from the peer's pre-key bundle (X3DH). `record` is
the existing record for that device or `null`. Returns the new record; the
next message you encrypt with it is a pre-key message (`msgType` 3).

Throws if the signed pre-key signature does not verify, if only one of
`preKeyId` / `preKey` is given, or if a key is malformed.

### `sessionEncryptManyAsync(items, ourIdentityPub, ourRegistrationId): Promise<EncryptManyItem[]>`

Encrypt to many sessions in one call (fan-out to every device of every
recipient). Items run in parallel.

```ts
interface EncryptItemIn { record: Buffer; plaintext: Buffer }

interface EncryptManyItem {
  msgType: number          // 1 = msg (WhisperMessage), 3 = pkmsg (PreKeyWhisperMessage)
  body?: Buffer            // the ciphertext to put in <enc>
  registrationId: number   // the peer's registration id
  newRecord?: Buffer       // store this
  error?: string           // set instead of body/newRecord on failure
}
```

Results are in input order. A failed item has only `error` (and `msgType` /
`registrationId` set to 0); the others are unaffected.

### `sessionEncryptMany(items, ourIdentityPub, ourRegistrationId): EncryptManyItem[]`

The same without the thread-pool round trip, which costs more than encrypting
a message. Reads the buffers in place. Several items still run in parallel on
the calling thread's pool; the event loop waits, so keep very large fan-outs on
the async version.

### `sessionEncryptPacked(record, plaintext, ourIdentityPub, ourRegistrationId): Buffer`

Encrypt one message and return one buffer instead of an object, which is
cheaper to build:

```
[u8 msgType][u32 LE registrationId][u32 LE bodyLen][body][newRecord]
```

Read it with `readUInt32LE` and `subarray`, which copy nothing. Throws on
failure (no open session, bad record).

### `sessionDecryptPrekey(record, ourIdentity, signedPreKey, preKey, msg): PreKeyDecryptResult`

### `sessionDecryptPrekeyAsync(record, ourIdentity, signedPreKey, preKey, msg): Promise<PreKeyDecryptResult>`

Decrypt a `pkmsg`, creating the session. Look up the keys the message names
first with `parsePrekeyMessage`, then pass them here (`preKey` may be `null`
when the message names none).

```ts
interface PreKeyDecryptResult {
  plaintext: Buffer
  newRecord: Buffer
  usedPreKeyId?: number    // delete this one-time pre-key from your store
}
```

Throws on a bad MAC, a missing or wrong key, or a malformed message. Nothing
changes in that case.

### `sessionDecryptWhisperBatchAsync(sessions, ourIdentityPub): Promise<DecryptBatchOut[]>`

Decrypt `msg` (WhisperMessage) ciphertexts for many sessions in one call.

```ts
interface DecryptBatchIn {
  record?: Buffer | null   // that session's record
  msgs: Buffer[]           // its messages, in arrival order
}

interface DecryptBatchOut {
  results: { plaintext?: Buffer; error?: string }[]   // one per message, same order
  newRecord?: Buffer       // absent if no message succeeded
}
```

- Put **all** messages of one session in the **same** entry. Two entries for
  the same session both start from the same record, and one of them loses its
  progress.
- Entries run in parallel; messages within an entry run in order. Out-of-order
  messages within the entry are handled (skipped message keys are kept).
- A bad message gets an `error` and the rest of the entry continues. A
  replayed message fails with an error. An entry with `record: null` fails
  every message with `No session ...`.
- `pkmsg` goes through `sessionDecryptPrekey(Async)` instead.

### `sessionDecryptWhisperBatch(sessions, ourIdentityPub): DecryptBatchOut[]`

The same without the thread-pool round trip (see `sessionEncryptMany`).

### `sessionDecryptWhisperPacked(record, msg, ourIdentityPub): Buffer`

Decrypt one `msg` and return `[u32 LE plaintextLen][plaintext][newRecord]`.
Throws on failure; the record you passed is not changed.

### `class SessionCache`

1:1 records kept deserialized in Rust, by address, so a message neither parses
nor serializes its record. Encrypting or decrypting marks the record dirty;
`takeDirty()` serializes the dirty ones for you to store. Flush after each
burst and before closing: a record that was never flushed is lost on a crash,
and the next message from that contact will not decrypt until WhatsApp
retries.

| Member | Description |
| --- | --- |
| `constructor(maxEntries = 4096)` | When full, `load` drops a clean record; a dirty one is never dropped. |
| `size` | Records in the cache. |
| `has(address)` | |
| `load(address, record)` | Put a stored record in, replacing any cached one. Not dirty. Throws on a bad record. |
| `encrypt(address, plaintext, ourIdentityPub, ourRegistrationId): Buffer` | `[u8 msgType][u32 LE registrationId][body]`. Throws if the address is not loaded. |
| `decryptWhisper(address, msg, ourIdentityPub): Buffer` | The plaintext. A bad message throws and leaves the record as it was. |
| `takeDirty(): { address: string; record: Buffer }[]` | Serialize the changed records and mark them clean. |
| `get(address): Buffer \| null` | The cached record, serialized. |
| `delete(address): boolean`, `clear()` | Drop records, pending changes included. |

### `parsePrekeyMessage(msg: Buffer): ParsedPreKeyMessage`

Read the header of a `pkmsg` without decrypting it, to find which keys to load.

```ts
interface ParsedPreKeyMessage {
  registrationId: number
  preKeyId?: number
  signedPreKeyId: number
  baseKey: Buffer
  identityKey: Buffer      // the sender's identity key, 33 bytes
}
```

Throws on a malformed message.

### `extractIdentityFromPkmsg(ciphertext: Uint8Array): Buffer | null`

The sender's identity key from a `pkmsg`, or `null` if the bytes are not a
valid pre-key message. Never throws; useful for an identity-change check
before decrypting.

### `sessionHaveOpen(record: Buffer): boolean`

Whether the record has a usable current session. Throws if the record cannot
be parsed.

---

## Sender keys (groups)

### `groupProcessDistributionMessage(record: Buffer | null, skdm: Buffer): Buffer`

Process a member's SKDM. `record` is your stored record for that
group + sender pair. Returns the new record. Throws on a malformed SKDM.

### `groupEncryptWithSkdm(record, plaintext, legacyIterations?): GroupEncryptWithSkdmResult`

Encrypt one group message (`skmsg`). Creates the sender key on first use.
Returns the ciphertext, the SKDM (send it to members who do not have your key
yet) and the new record.

```ts
interface GroupEncryptWithSkdmResult { ciphertext: Buffer; skdm: Buffer; newRecord: Buffer }
```

`legacyIterations` (default `false`): when the chain is past iteration 0,
encrypt at the next iteration instead of the current one, matching
libsignal-node's numbering. Leave it off unless you share records with code
that numbers iterations that way.

### `groupDecryptBatchAsync(senders: DecryptBatchIn[]): Promise<DecryptBatchOut[]>`

Decrypt `skmsg` ciphertexts for many group senders in one call. One entry per
sender key (group + author), messages in arrival order. Same input and output
shapes and rules as `sessionDecryptWhisperBatchAsync`.

### `groupDecryptBatch(senders: DecryptBatchIn[]): DecryptBatchOut[]`

The same without the thread-pool round trip.

### `groupEncryptPacked(record, plaintext, legacyIterations?): Buffer`

### `groupDecryptPacked(record, msg): Buffer`

One message, one buffer: `[u32 LE len][ciphertext or plaintext][newRecord]`.
`groupEncryptPacked` does not build an SKDM; use `groupEncryptWithSkdm` when
members still need your key. Both throw on failure.

---

## Keys and signatures

```ts
interface CreateKeyPair { pubKey: Buffer; privKey: Buffer }   // 33 and 32 bytes
```

| Function | Description |
| --- | --- |
| `generateKeyPair(): CreateKeyPair` | One Curve25519 key pair from the OS RNG. |
| `generateKeyPairs(count: number): CreateKeyPair[]` | `count` key pairs, synchronously. |
| `generateKeyPairsAsync(count: number, signal?: AbortSignal): Promise<CreateKeyPair[]>` | Same, on a worker thread; large batches use all cores. Use it for pre-key uploads. |
| `signMessage(privKey: Buffer, message: Buffer): Buffer` | XEdDSA signature (64 bytes) with a random nonce. Throws if `privKey` is not 32 bytes. |
| `verifySignature(sig: Buffer, pubKey: Buffer, message: Buffer): boolean` | `false` for a wrong signature or a malformed key; throws only if `sig` is not 64 bytes. |
| `calculateAgreement(pubKey: Buffer, privKey: Buffer): Buffer` | X25519 shared secret (32 bytes). Throws on a malformed key or a small-order public key (all-zero result). |

---

## App state sync

| Function | Description |
| --- | --- |
| `appStateExpandKeys(masterKey: Buffer): ExpandedAppStateKeys` | Derive `index`, `valueEncryption`, `valueMac`, `snapshotMac` and `patchMac` keys from an app-state sync key (HKDF, as WhatsApp Web). |
| `appStateLthash(base: Buffer, subtract: Buffer[], add: Buffer[]): Buffer` | Update a 128-byte LTHash: remove the `subtract` value MACs and add the `add` ones. Throws if `base` is not 128 bytes. |
| `appStateIndexMac(index: Buffer, key: Buffer): Buffer` | HMAC-SHA256 of a mutation index. |
| `appStateContentMac(operation: number, data: Buffer, keyId: Buffer, key: Buffer): Buffer` | Value MAC of a mutation. `operation` is 0 (SET) or 1 (REMOVE). Throws for another operation or an empty key. |
| `appStateDecryptMutations(keyId, valueEncryptionKey, valueMacKey, indexKey, operations, blobs, blobLengths, indexMacs): Buffer` | Check both MACs and decrypt many mutations in one call (in parallel past 32). `operations`: one byte each, 0 SET or 1 REMOVE. `blobs`: the `value.blob`s back to back, lengths in `blobLengths` (`Uint32Array`). `indexMacs`: the 32-byte `index.blob`s back to back. Returns `[u8 status][u32 LE length][data]` per mutation: 0 with the `SyncActionData` bytes, 1 value MAC mismatch, 2 index MAC mismatch, 3 incomplete record. Throws if the inputs disagree. |

---

## Calls (VoIP)

The call stack is event driven: you feed it packets, microphone frames and
timer ticks, and poll it for things to do. Times (`now`, `nowMs`) are
milliseconds on a monotonic clock you choose.

### `class CallEngine`

| Member | Description |
| --- | --- |
| `static create(config: VoipConfig): CallEngine` | `config.direction` is `'incoming'` or `'outgoing'`; `config.audio` is `'mlow'` or `'opus'` (optional). Throws on other values or bad key lengths. |
| `start(now, wallclockMs)` | Start the call. |
| `handleRelayPacket(now, packet)` | Feed a media packet from the relay. |
| `handleMicFrame(now, pcm: Int16Array)` | Feed captured PCM audio. |
| `handleEncodedAudio(now, payload)` / `handleVideoFrame(now, frame)` | Feed already-encoded audio or a video frame. |
| `handleTimeout(now)` | Call when the deadline from `pollTimeout()` passes. |
| `relayReconnected(now)` | Tell the engine the relay connection was re-established. |
| `pollOutput(): VoipOutput` / `pollOutputs(max): VoipOutput[]` | Next action(s); see below. |
| `pollTimeout(): number \| null` | Next deadline, or `null`. |
| `enableVideo(gated)`, `disableVideo()`, `isVideoEnabled()` | Video control. |
| `rekeyRecv(answeringPeerLid)`, `applyGroupEpoch(transactionId, epochKey)` | Re-key after answer / group epoch change. |
| `isAllocated()`, `isTerminated()`, `lastTimeout()`, `eventCode()`, `mediaStats()` | State inspection. |

`VoipOutput.kind`: 0 timeout (`timeout`), 1 transmit (`data` to send to the
relay), 2 playout (`pcm` to play), 3 event (`event`), 4 video frame (`data`),
5 other, 6 encoded audio (`data`), 7 reconnect request (`address`).

### `class RelayChannel`

The connection to a call's relay server.

| Member | Description |
| --- | --- |
| `constructor(ip: string, port: number)` | Dial the relay. Nothing is sent until `pollTransmit()` is drained. |
| `pump(engine, nowMs): RelayPumpResult` | Move data between the engine and the channel in one call: returns datagrams to send and engine outputs. |
| `handleDatagram(nowMs, data)` | Feed a datagram from the relay. Returns an error text when the channel ended or failed. |
| `write(nowMs, data)` | Queue one media message from the engine. |
| `pollTransmit(): Buffer \| null` / `pollInbound(): Buffer \| null` | Next datagram to send / next media message received. |
| `pollTimeout(): number` / `handleTimeout(nowMs)` | Timer; `-1` when none is due. |
| `isOpen()`, `close(nowMs)` | |

### `class GroupSession`

Tracks a group call's roster from the server's `ack`, `invite` and `update`
stanzas and builds engines for it.

| Member | Description |
| --- | --- |
| `constructor(callId, creator, selfJid)` | |
| `applyAck(encoded)`, `applyInvite(encoded)`, `applyUpdate(encoded)` | Apply a packed stanza (format byte + node bytes). Returns a JSON string: `applied`, `transactionId`, `media`, `rekeyRequested`, `rekeyOwed`, `hasRelay`, `epochRecipients`, `members`, `participants`. Throws if the stanza belongs to another call. |
| `createEngine(incoming, opus, video): CallEngine` | An engine configured for this group call. |
| `pushToEngine(engine, now)` | Push roster changes into a running engine. |

### `binaryMarshalPackedNode(node: BinaryNode | string): Buffer`

Encode a stanza into the packed bytes `GroupSession.applyAck`, `applyInvite`
and `applyUpdate` take. Pass the `BinaryNode` object (no JSON involved), or the
JSON string Baileys' `packGroupCallNode` builds:
`{ tag, attrs: [[key, { String: value }]], content: null | { Nodes } | { Bytes } | { String } }`.

### `binaryUnmarshalPackedNode(data: Uint8Array): string`

Decode packed stanza bytes into that JSON shape. Text content comes back as
`Bytes`, because the wire format does not mark it as text.
