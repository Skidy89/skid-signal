//! Batched Signal decryption: one native call for a whole burst of messages.
//!
//! `sessionDecryptWhisperAsync` and `groupDecryptAsync` cost one crossing plus
//! one thread-pool round trip per message, and each copies and re-serializes
//! the record. After a reconnect WhatsApp delivers the offline backlog in
//! bursts, often several messages from the same sender, and Baileys decrypted
//! them one by one.
//!
//! These functions take one entry per session (or per group sender key) with
//! that sender's messages in arrival order. Messages of one entry are
//! decrypted in order against the evolving record, so the ratchet advances
//! exactly as if they had been decrypted one call at a time, and the record is
//! deserialized and serialized once per entry instead of once per message.
//! Different entries run in parallel on the rayon pool.
//!
//! A failing message does not abort the batch and does not change the record:
//! its slot gets `error` and the next message continues from the last good
//! state. `newRecord` is `null` when no message of the entry decrypted, so the
//! caller can skip the store write.
//!
//! Callers must put every message for one session in the same entry. Two
//! entries holding the same record would each advance their own copy and the
//! store would keep only one of them.

use napi::bindgen_prelude::*;
use napi::Task;
use napi_derive::napi;
use rayon::prelude::*;
use signal_proto::signal::session::SessionRecord;

use crate::group;
use crate::session_cipher;
use crate::session_record::SessionRecordExt;

#[napi(object)]
pub struct DecryptBatchIn {
  /// Serialized record; `null`/absent when the store has none yet.
  pub record: Option<Either<Buffer, Null>>,
  /// That sender's ciphertexts, in the order they arrived.
  pub msgs: Vec<Buffer>,
}

#[napi(object)]
pub struct DecryptBatchMsg {
  pub plaintext: Option<Buffer>,
  pub error: Option<String>,
}

#[napi(object)]
pub struct DecryptBatchOut {
  /// One result per input message, same order.
  pub results: Vec<DecryptBatchMsg>,
  /// Record after the last successful message; `null` if none succeeded.
  pub new_record: Option<Buffer>,
}

type MsgResult = std::result::Result<Vec<u8>, String>;

pub struct EntryOut {
  results: Vec<MsgResult>,
  new_record: Option<Vec<u8>>,
}

fn owned(entries: &[DecryptBatchIn]) -> Vec<(Option<Vec<u8>>, Vec<Vec<u8>>)> {
  entries
    .iter()
    .map(|e| {
      (
        match &e.record {
          Some(Either::A(r)) => Some(r.to_vec()),
          _ => None,
        },
        e.msgs.iter().map(|m| m.to_vec()).collect(),
      )
    })
    .collect()
}

fn into_js(outs: Vec<EntryOut>) -> Vec<DecryptBatchOut> {
  outs
    .into_iter()
    .map(|o| DecryptBatchOut {
      results: o
        .results
        .into_iter()
        .map(|r| match r {
          Ok(p) => DecryptBatchMsg {
            plaintext: Some(p.into()),
            error: None,
          },
          Err(e) => DecryptBatchMsg {
            plaintext: None,
            error: Some(e),
          },
        })
        .collect(),
      new_record: o.new_record.map(Buffer::from),
    })
    .collect()
}

fn whisper_entry<M: AsRef<[u8]> + Sync>(
  record: Option<&[u8]>,
  msgs: &[M],
  ours: &[u8],
) -> EntryOut {
  let fail_all = |e: String| EntryOut {
    results: msgs.iter().map(|_| Err(e.clone())).collect(),
    new_record: None,
  };
  let Some(record) = record else {
    return fail_all("No session record".into());
  };
  let mut rec = match SessionRecord::deserialize(record) {
    Ok(r) => r,
    Err(e) => return fail_all(e.to_string()),
  };
  let mut any_ok = false;
  let results = msgs
    .iter()
    .map(|msg| {
      // keep-on-error variant: a bad message must not disturb the state the
      // next message of the same sender decrypts against.
      let r = session_cipher::decrypt_whisper_message(&mut rec, ours, msg.as_ref())
        .map_err(|e| e.to_string());
      any_ok |= r.is_ok();
      r
    })
    .collect();
  EntryOut {
    results,
    new_record: any_ok.then(|| rec.serialize()),
  }
}

fn group_entry<M: AsRef<[u8]> + Sync>(record: Option<&[u8]>, msgs: &[M]) -> EntryOut {
  let mut rec = match record {
    Some(b) => match group::deserialize_record(b) {
      Ok(r) => r,
      Err(e) => {
        let e = e.to_string();
        return EntryOut {
          results: msgs.iter().map(|_| Err(e.clone())).collect(),
          new_record: None,
        };
      }
    },
    None => Default::default(),
  };
  let mut any_ok = false;
  let results = msgs
    .iter()
    .map(|msg| {
      let r = group::decrypt(&mut rec, msg.as_ref()).map_err(|e| e.to_string());
      any_ok |= r.is_ok();
      r
    })
    .collect();
  EntryOut {
    results,
    new_record: any_ok.then(|| group::serialize_record(&rec)),
  }
}

pub struct SessionDecryptBatchTask {
  entries: Vec<(Option<Vec<u8>>, Vec<Vec<u8>>)>,
  our_identity_pub: Vec<u8>,
}

impl Task for SessionDecryptBatchTask {
  type Output = Vec<EntryOut>;
  type JsValue = Vec<DecryptBatchOut>;

  fn compute(&mut self) -> napi::Result<Self::Output> {
    let ours = &self.our_identity_pub;
    Ok(
      self
        .entries
        .par_iter()
        .map(|(rec, msgs)| whisper_entry(rec.as_deref(), msgs, ours))
        .collect(),
    )
  }

  fn resolve(&mut self, _env: Env, outs: Self::Output) -> napi::Result<Self::JsValue> {
    Ok(into_js(outs))
  }
}

/// Decrypt `msg`-type (WhisperMessage) ciphertexts for many sessions in one
/// call. One entry per session, messages in arrival order. `pkmsg` still goes
/// through `sessionDecryptPrekeyAsync`, because it needs the prekeys from the
/// store and usually arrives alone.
#[napi(ts_return_type = "Promise<Array<DecryptBatchOut>>")]
pub fn session_decrypt_whisper_batch_async(
  sessions: Vec<DecryptBatchIn>,
  our_identity_pub: Buffer,
) -> AsyncTask<SessionDecryptBatchTask> {
  AsyncTask::new(SessionDecryptBatchTask {
    entries: owned(&sessions),
    our_identity_pub: our_identity_pub.to_vec(),
  })
}

pub struct GroupDecryptBatchTask {
  entries: Vec<(Option<Vec<u8>>, Vec<Vec<u8>>)>,
}

impl Task for GroupDecryptBatchTask {
  type Output = Vec<EntryOut>;
  type JsValue = Vec<DecryptBatchOut>;

  fn compute(&mut self) -> napi::Result<Self::Output> {
    Ok(
      self
        .entries
        .par_iter()
        .map(|(rec, msgs)| group_entry(rec.as_deref(), msgs))
        .collect(),
    )
  }

  fn resolve(&mut self, _env: Env, outs: Self::Output) -> napi::Result<Self::JsValue> {
    Ok(into_js(outs))
  }
}

/// Decrypt `skmsg` (SenderKeyMessage) ciphertexts for many group senders in
/// one call. One entry per sender key (group + author), messages in arrival
/// order.
#[napi(ts_return_type = "Promise<Array<DecryptBatchOut>>")]
pub fn group_decrypt_batch_async(senders: Vec<DecryptBatchIn>) -> AsyncTask<GroupDecryptBatchTask> {
  AsyncTask::new(GroupDecryptBatchTask {
    entries: owned(&senders),
  })
}

/// `sessionDecryptWhisperBatchAsync` without the async round trip, which costs
/// more than decrypting a message. The calling thread waits; several entries
/// are spread over the rayon pool, as in the async version.
#[napi]
pub fn session_decrypt_whisper_batch(
  sessions: Vec<DecryptBatchIn>,
  our_identity_pub: Buffer,
) -> Vec<DecryptBatchOut> {
  let ours: &[u8] = &our_identity_pub;
  let one = |e: &DecryptBatchIn| {
    let msgs: Vec<&[u8]> = e.msgs.iter().map(|m| m.as_ref()).collect();
    whisper_entry(record_of(e), &msgs, ours)
  };
  into_js(if sessions.len() > 1 {
    sessions.par_iter().map(one).collect()
  } else {
    sessions.iter().map(one).collect()
  })
}

/// `groupDecryptBatchAsync` without the async round trip; see
/// `sessionDecryptWhisperBatch`.
#[napi]
pub fn group_decrypt_batch(senders: Vec<DecryptBatchIn>) -> Vec<DecryptBatchOut> {
  let one = |e: &DecryptBatchIn| {
    let msgs: Vec<&[u8]> = e.msgs.iter().map(|m| m.as_ref()).collect();
    group_entry(record_of(e), &msgs)
  };
  into_js(if senders.len() > 1 {
    senders.par_iter().map(one).collect()
  } else {
    senders.iter().map(one).collect()
  })
}

fn record_of(entry: &DecryptBatchIn) -> Option<&[u8]> {
  match &entry.record {
    Some(Either::A(r)) => Some(r.as_ref()),
    _ => None,
  }
}
