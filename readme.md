# @skidy89/signal-protocol

Native Signal Protocol and WhatsApp wire layer for
[pawsocket](https://github.com/Skidy89/pawsocket), written in Rust and loaded
through [napi-rs](https://napi.rs). It works under Node.js and Bun.

It covers the parts of a WhatsApp Web client that are hot or security
sensitive:

- **Transport**: the Noise XX handshake and `WireSocket`, which turns raw
  WebSocket bytes into decoded stanzas (and back) in one call each way.
- **Signal sessions**: X3DH, the double ratchet, and batch encrypt/decrypt that
  runs off the JS thread.
- **Sender keys** for groups.
- **Keys and signatures**: Curve25519 key pairs, XEdDSA signatures, agreement.
- **App state sync**: LTHash and the MAC/key helpers.
- **Calls**: the VoIP engine and relay channel.

State lives in JavaScript. Every function takes the serialized session or
sender-key record and returns the new one; your store decides where it goes.

> Since 0.1 this package is built for pawsocket only. The libsignal-node
> compatible TypeScript layer (`SessionCipher`, `GroupCipher`, stores, ...)
> that Baileys forks used is gone. Pin `0.0.5` if you depend on it. See
> [Migrating from 0.0.x](#migrating-from-00x).

## Install

```sh
npm install @skidy89/signal-protocol
# or
bun add @skidy89/signal-protocol
```

Prebuilt binaries cover Linux (x64 and arm64, glibc and musl), Windows (x64
and arm64) and macOS (x64 and arm64). Each one is its own small package
(`@skidy89/signal-protocol-linux-x64-gnu`, `-darwin-arm64`, ...) listed in
`optionalDependencies`, so npm, yarn, pnpm and bun download only the one for
your machine (4 to 5 MB). For any other target, build from source (see below).

If the binary is missing (for example after `npm install --omit=optional`),
loading the package throws an error with code `ERR_SKID_SIGNAL_NO_BINDING`
that names the package to install.

### Docker images and `bun build --compile`

The package manager picks the binary for the machine that runs the install.
To install or bundle for another platform, ask for it explicitly:

```sh
npm install --os=linux --cpu=arm64 --libc=glibc   # e.g. an arm64 image built on x64
bun install --os=linux --cpu=arm64
bun install --os='*' --cpu='*'                    # every binary, for several --target builds
```

`bun build --compile` embeds only the binary that is installed, so a
`--target=bun-linux-arm64` build needs the arm64 package in `node_modules`.

## Quick start

```js
const {
  WireSocket,
  generateKeyPair,
  signMessage,
  sessionProcessPrekeyBundle,
  sessionEncryptManyAsync,
  sessionDecryptWhisperBatchAsync,
} = require('@skidy89/signal-protocol')

// Transport, once the Noise handshake gave you the two keys.
const wire = WireSocket.fromKeys(encKey, decKey)
ws.on('message', (data) => {
  for (const node of wire.receive(data)) handleStanza(node) // { tag, attrs, content }
})
ws.send(wire.send({ tag: 'presence', attrs: { type: 'available' } }))

// Signal: start a session from a pre-key bundle and encrypt to it.
const record = sessionProcessPrekeyBundle(null, myIdentity, bundle)
const [out] = await sessionEncryptManyAsync(
  [{ record, plaintext }],
  myIdentity.pubKey,
  myRegistrationId,
)
// out.msgType is 3 (pkmsg) for the first message, then 1 (msg).
await store.saveSession(jid, out.newRecord)
```

The full list of exports, with arguments, return values and errors, is in
[docs/api.md](docs/api.md).

## Design notes

- **No `unsafe` code.** The vendored crates are compiled with
  `unsafe_code = "forbid"`. The napi crate uses `deny`, because the
  `#[napi]` macro emits its own registration glue; nothing hand-written there
  uses `unsafe`.
- **Few boundary crossings.** One call per WebSocket message in each
  direction, and batch functions for Signal so a burst of messages is one call.
  Crossing between JS and Rust has a fixed cost, so the API is shaped to cross
  rarely.
- **Few copies.** An outgoing frame is encoded, encrypted and framed in a
  single buffer. Incoming frames are decrypted in place and decoded without
  copying until the JS objects are built. Async functions copy their inputs
  once, on purpose: the work runs on another thread after the call returns,
  so it cannot borrow JS memory.
- **Errors are values where a batch is involved.** One bad message in a batch
  reports `error` for that message and the rest still go through.

## Building from source

```sh
yarn install
yarn build:native   # cargo build --release + regenerate native/binding.js and native/index.d.ts
```

Requirements: Rust 1.85 or newer, `protoc` (protobuf compiler), Node.js 18+.

## Tests and benchmarks

```sh
yarn test                          # jest, against native/
(cd signal && cargo test --release --workspace)
yarn bench                         # node bench/api.bench.mjs
bun bench/api.bench.mjs
SKID_SIGNAL=../other-checkout node bench/api.bench.mjs   # same cases, other build
```

Six `wacore-voip` tests fail on `main` as well; they are unrelated to this
package's JS surface.

## Repository layout

| Path | What it is |
| --- | --- |
| `signal/src/` | The napi crate: the JS-facing functions and classes. |
| `signal/src/check/` | Vendored crates (binary node codec, Noise, libsignal core, app state, VoIP, protobufs). |
| `signal/compat/` | Small shims that replace upstream crates. |
| `native/` | `index.js` (entry point), the generated loader `binding.js` and types `index.d.ts`; a local build also puts its `.node` here. |
| `npm/` | One package per platform (`package.json` + readme). CI drops each binary in at publish time. |
| `scripts/prepare-publish.mjs` | Sets platform package versions and the root `optionalDependencies` before publishing. |
| `__tests__/`, `test/` | Jest tests and their helpers. |
| `bench/` | Benchmarks. |

## Migrating from 0.0.x

0.1 removes everything pawsocket does not call:

- The TypeScript layer in `dist/` (`SessionCipher`, `SessionBuilder`,
  `SessionRecord`, `GroupCipher`, `GroupSessionBuilder`, `SenderKeyName`,
  `SenderKeyRecord`, `SenderKeyDistributionMessage`, `ProtocolAddress`,
  `keyhelper`, `curve`, store types).
- Native exports: `sessionEncrypt`, `sessionDecryptWhisper`, `groupEncrypt`,
  `groupDecrypt`, `sharedSecret`, `x25519*`, the `binary*` / `jidTo*`
  helpers, `NoiseTransport`, `NoiseXxHandshake.finish`,
  `WireSocket.sendRaw` / `receiveRaw`.

If your code uses any of these, stay on `0.0.5` (`"@skidy89/signal-protocol":
"0.0.5"`). The native functions that remain keep their names and arguments,
except that `EncryptManyItem.body` and `newRecord` are now absent on error
instead of empty buffers.

## License

MIT
