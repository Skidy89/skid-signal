//! Signal calls that return one packed `Buffer` instead of an array of
//! objects, and a session cache that keeps records deserialized in Rust.
//!
//! Measured in Bun 1.5.0 (bun compile), one 1:1 message of 200 B:
//! `sessionEncryptMany` (array of objects) 5.8 µs, the same work returning one
//! packed buffer 4.2 µs, and against a record already cached in Rust 3.0 µs.
//! Inside Rust the work itself is ~0.8 µs deserialize, ~2.4 µs crypto and
//! ~0.3 µs serialize; the rest was building JS objects.
//!
//! Packed layouts (little endian). Read them with `buf.readUInt32LE` and
//! `buf.subarray`, which needs no copy:
//! - `sessionEncryptPacked`: `[u8 msgType][u32 registrationId][u32 bodyLen][body][newRecord]`
//! - `sessionDecryptWhisperPacked`: `[u32 plaintextLen][plaintext][newRecord]`
//! - `groupEncryptPacked`: `[u32 ciphertextLen][ciphertext][newRecord]`
//! - `groupDecryptPacked`: `[u32 plaintextLen][plaintext][newRecord]`
//! - `SessionCache.encrypt`: `[u8 msgType][u32 registrationId][body]`
//!
//! Errors throw, and a failed decrypt leaves the record as it was.

use std::collections::HashMap;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use signal_proto::signal::session::SessionRecord;

use crate::group;
use crate::session_cipher::{self, EncryptOut};
use crate::session_record::SessionRecordExt;

fn js_err<E: std::fmt::Display>(e: E) -> napi::Error {
  napi::Error::from_reason(e.to_string())
}

// A JS-owned copy is cheaper than an external buffer in Bun: no finalizer to
// register (one 1:1 encrypt: 5.2 µs with `Buffer::from(Vec)`, 4.2 µs with this).
fn js_buf<'env>(env: &'env Env, data: &[u8]) -> napi::Result<BufferSlice<'env>> {
  BufferSlice::copy_from(env, data)
}

fn len_prefixed<'env>(env: &'env Env, a: &[u8], rest: &[u8]) -> napi::Result<BufferSlice<'env>> {
  let mut out = Vec::with_capacity(4 + a.len() + rest.len());
  out.extend_from_slice(&(a.len() as u32).to_le_bytes());
  out.extend_from_slice(a);
  out.extend_from_slice(rest);
  js_buf(env, &out)
}

fn encrypt_head(o: &EncryptOut, extra: usize) -> Vec<u8> {
  let mut out = Vec::with_capacity(9 + o.body.len() + extra);
  out.push(o.msg_type);
  out.extend_from_slice(&o.registration_id.to_le_bytes());
  out
}

/// Encrypt one 1:1 message. Same result as `sessionEncryptMany` with one item,
/// packed as `[u8 msgType][u32 registrationId][u32 bodyLen][body][newRecord]`.
#[napi]
pub fn session_encrypt_packed<'env>(
  env: &'env Env,
  record: &[u8],
  plaintext: &[u8],
  our_identity_pub: &[u8],
  our_registration_id: u32,
) -> napi::Result<BufferSlice<'env>> {
  let mut rec = SessionRecord::deserialize(record).map_err(js_err)?;
  let o = session_cipher::encrypt(&mut rec, our_identity_pub, our_registration_id, plaintext)
    .map_err(js_err)?;
  let new_record = rec.serialize();
  let mut out = encrypt_head(&o, 4 + new_record.len());
  out.extend_from_slice(&(o.body.len() as u32).to_le_bytes());
  out.extend_from_slice(&o.body);
  out.extend_from_slice(&new_record);
  js_buf(env, &out)
}

/// Decrypt one `msg` (WhisperMessage). Same result as
/// `sessionDecryptWhisperBatch` with one message, packed as
/// `[u32 plaintextLen][plaintext][newRecord]`.
#[napi]
pub fn session_decrypt_whisper_packed<'env>(
  env: &'env Env,
  record: &[u8],
  msg: &[u8],
  our_identity_pub: &[u8],
) -> napi::Result<BufferSlice<'env>> {
  let mut rec = SessionRecord::deserialize(record).map_err(js_err)?;
  let plaintext =
    session_cipher::decrypt_whisper_message(&mut rec, our_identity_pub, msg).map_err(js_err)?;
  len_prefixed(env, &plaintext, &rec.serialize())
}

/// Encrypt with a sender key, without building a new SKDM. Packed as
/// `[u32 ciphertextLen][ciphertext][newRecord]`.
#[napi]
pub fn group_encrypt_packed<'env>(
  env: &'env Env,
  record: &[u8],
  plaintext: &[u8],
  legacy_iterations: Option<bool>,
) -> napi::Result<BufferSlice<'env>> {
  let mut rec = group::deserialize_record(record).map_err(js_err)?;
  let ciphertext =
    group::encrypt(&mut rec, plaintext, legacy_iterations.unwrap_or(false)).map_err(js_err)?;
  len_prefixed(env, &ciphertext, &group::serialize_record(&rec))
}

/// Decrypt one `skmsg`. Same result as `groupDecryptBatch` with one message,
/// packed as `[u32 plaintextLen][plaintext][newRecord]`.
#[napi]
pub fn group_decrypt_packed<'env>(
  env: &'env Env,
  record: &[u8],
  msg: &[u8],
) -> napi::Result<BufferSlice<'env>> {
  let mut rec = group::deserialize_record(record).map_err(js_err)?;
  let plaintext = group::decrypt(&mut rec, msg).map_err(js_err)?;
  len_prefixed(env, &plaintext, &group::serialize_record(&rec))
}

struct Cached {
  rec: SessionRecord,
  dirty: bool,
}

#[napi(object)]
pub struct DirtyRecord {
  pub address: String,
  pub record: Buffer,
}

/// 1:1 session records kept deserialized on the Rust side, keyed by the
/// signal address the caller already uses for its store.
///
/// Encrypting and decrypting change the record in the cache and mark it
/// dirty; nothing is serialized per message. The caller must write the dirty
/// records back to its store with `takeDirty()` (for example after each burst
/// of messages and before closing). A record that is never flushed is lost
/// on a crash, and the next message from that contact will not decrypt.
#[napi]
pub struct SessionCache {
  map: HashMap<String, Cached>,
  max_entries: usize,
}

#[napi]
impl SessionCache {
  /// `maxEntries` (default 4096) caps how many records stay in memory. When
  /// full, `load` drops a record that has no pending changes; dirty records
  /// are never dropped.
  #[napi(constructor)]
  pub fn new(max_entries: Option<u32>) -> Self {
    Self {
      map: HashMap::new(),
      max_entries: max_entries.unwrap_or(4096).max(1) as usize,
    }
  }

  #[napi(getter)]
  pub fn size(&self) -> u32 {
    self.map.len() as u32
  }

  #[napi]
  pub fn has(&self, address: String) -> bool {
    self.map.contains_key(&address)
  }

  /// Put a stored record in the cache, replacing any cached one. Not dirty.
  #[napi]
  pub fn load(&mut self, address: String, record: &[u8]) -> napi::Result<()> {
    let rec = SessionRecord::deserialize(record).map_err(js_err)?;
    if self.map.len() >= self.max_entries && !self.map.contains_key(&address) {
      let clean = self
        .map
        .iter()
        .find(|(_, c)| !c.dirty)
        .map(|(k, _)| k.clone());
      if let Some(k) = clean {
        self.map.remove(&k);
      }
    }
    self.map.insert(address, Cached { rec, dirty: false });
    Ok(())
  }

  /// Encrypt against the cached record. Packed as
  /// `[u8 msgType][u32 registrationId][body]`. Throws if the address is not
  /// loaded.
  #[napi]
  pub fn encrypt<'env>(
    &mut self,
    env: &'env Env,
    address: String,
    plaintext: &[u8],
    our_identity_pub: &[u8],
    our_registration_id: u32,
  ) -> napi::Result<BufferSlice<'env>> {
    let c = self
      .map
      .get_mut(&address)
      .ok_or_else(|| js_err("No session in cache"))?;
    let o = session_cipher::encrypt(&mut c.rec, our_identity_pub, our_registration_id, plaintext)
      .map_err(js_err)?;
    c.dirty = true;
    let mut out = encrypt_head(&o, 0);
    out.extend_from_slice(&o.body);
    js_buf(env, &out)
  }

  /// Decrypt a `msg` against the cached record and return the plaintext.
  /// A bad message throws and leaves the record as it was.
  #[napi]
  pub fn decrypt_whisper<'env>(
    &mut self,
    env: &'env Env,
    address: String,
    msg: &[u8],
    our_identity_pub: &[u8],
  ) -> napi::Result<BufferSlice<'env>> {
    let c = self
      .map
      .get_mut(&address)
      .ok_or_else(|| js_err("No session in cache"))?;
    let plaintext =
      session_cipher::decrypt_whisper_message(&mut c.rec, our_identity_pub, msg).map_err(js_err)?;
    c.dirty = true;
    js_buf(env, &plaintext)
  }

  /// Serialize every record changed since the last call, and mark them clean.
  #[napi]
  pub fn take_dirty(&mut self) -> Vec<DirtyRecord> {
    self
      .map
      .iter_mut()
      .filter(|(_, c)| c.dirty)
      .map(|(k, c)| {
        c.dirty = false;
        DirtyRecord {
          address: k.clone(),
          record: c.rec.serialize().into(),
        }
      })
      .collect()
  }

  /// The cached record, serialized, or `null`. Does not change dirty state.
  #[napi]
  pub fn get(&self, address: String) -> Option<Buffer> {
    self.map.get(&address).map(|c| c.rec.serialize().into())
  }

  /// Drop one record (pending changes included). Returns whether it was there.
  #[napi]
  pub fn delete(&mut self, address: String) -> bool {
    self.map.remove(&address).is_some()
  }

  /// Drop every record (pending changes included).
  #[napi]
  pub fn clear(&mut self) {
    self.map.clear();
  }
}
