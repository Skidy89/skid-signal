const lib = require('../native')

// A fresh identity, signed pre-key and one-time pre-key for one side.
function makeParty(registrationId, preKeyId = 7) {
  const identity = lib.generateKeyPair()
  const signedPreKey = lib.generateKeyPair()
  const preKey = lib.generateKeyPair()
  return {
    registrationId,
    identity,
    signedPreKey,
    preKey,
    bundle: {
      registrationId,
      identityKey: identity.pubKey,
      signedPreKeyId: 1,
      signedPreKey: signedPreKey.pubKey,
      signedPreKeySignature: lib.signMessage(identity.privKey, signedPreKey.pubKey),
      preKeyId,
      preKey: preKey.pubKey,
    },
  }
}

async function encryptOne(record, plaintext, from) {
  const [out] = await lib.sessionEncryptManyAsync(
    [{ record, plaintext: Buffer.from(plaintext) }],
    from.identity.pubKey,
    from.registrationId,
  )
  if (out.error) throw new Error(out.error)
  return out
}

// Alice starts a session from Bob's bundle, Bob accepts it and replies, so
// both records are past the pre-key stage.
async function openSession() {
  const alice = makeParty(111)
  const bob = makeParty(222)
  let aliceRecord = lib.sessionProcessPrekeyBundle(null, alice.identity, bob.bundle)
  const first = await encryptOne(aliceRecord, 'hola', alice)
  aliceRecord = first.newRecord
  const opened = lib.sessionDecryptPrekey(null, bob.identity, bob.signedPreKey, bob.preKey, first.body)
  const reply = await encryptOne(opened.newRecord, 'ok', bob)
  const [back] = await lib.sessionDecryptWhisperBatchAsync(
    [{ record: aliceRecord, msgs: [reply.body] }],
    alice.identity.pubKey,
  )
  return { alice, bob, aliceRecord: back.newRecord, bobRecord: reply.newRecord, first, opened }
}

module.exports = { lib, makeParty, encryptOne, openSession }
