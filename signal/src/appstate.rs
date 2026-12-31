use napi::bindgen_prelude::*;
use napi_derive::napi;
use rayon::prelude::*;
use subtle::ConstantTimeEq;
use wacore_appstate::hash::{generate_content_mac, generate_index_mac, validate_index_mac};

use crate::crypto::aes_cbc_decrypt;
use wacore_appstate::keys::expand_app_state_keys;
use wacore_appstate::lthash::WAPATCH_INTEGRITY;
use waproto::whatsapp as wa;

fn js_err(error: impl std::fmt::Display) -> napi::Error {
  napi::Error::from_reason(error.to_string())
}

#[napi(object)]
pub struct ExpandedAppStateKeys {
  pub index: Buffer,
  pub value_encryption: Buffer,
  pub value_mac: Buffer,
  pub snapshot_mac: Buffer,
  pub patch_mac: Buffer,
}

#[napi]
pub fn app_state_expand_keys(master_key: Buffer) -> napi::Result<ExpandedAppStateKeys> {
  if master_key.len() != 32 {
    return Err(js_err("masterKey must be 32 bytes"));
  }
  let keys = expand_app_state_keys(&master_key);
  Ok(ExpandedAppStateKeys {
    index: Buffer::from(keys.index.to_vec()),
    value_encryption: Buffer::from(keys.value_encryption.to_vec()),
    value_mac: Buffer::from(keys.value_mac.to_vec()),
    snapshot_mac: Buffer::from(keys.snapshot_mac.to_vec()),
    patch_mac: Buffer::from(keys.patch_mac.to_vec()),
  })
}

#[napi]
pub fn app_state_lthash(
  base: Buffer,
  subtract: Vec<Buffer>,
  add: Vec<Buffer>,
) -> napi::Result<Buffer> {
  // The items are value MACs (32 bytes); each one is expanded to 128 bytes with HKDF inside
  // the hash, so only the base has to be 128 bytes. Requiring 128-byte items made every
  // real call fail.
  if base.len() != 128 {
    return Err(js_err("LTHash base must be 128 bytes"));
  }
  let mut output = base.to_vec();
  WAPATCH_INTEGRITY.subtract_then_add_in_place(&mut output, &subtract, &add);
  Ok(Buffer::from(output))
}

#[napi]
pub fn app_state_index_mac(index: Buffer, key: Buffer) -> napi::Result<Buffer> {
  let key: [u8; 32] = key
    .as_ref()
    .try_into()
    .map_err(|_| js_err("index MAC key must be 32 bytes"))?;
  Ok(Buffer::from(generate_index_mac(&index, &key)))
}

#[napi]
pub fn app_state_content_mac(
  operation: u32,
  data: Buffer,
  key_id: Buffer,
  key: Buffer,
) -> napi::Result<Buffer> {
  let operation = match operation {
    0 => wa::syncd_mutation::SyncdOperation::SET,
    1 => wa::syncd_mutation::SyncdOperation::REMOVE,
    _ => return Err(js_err("operation must be 0 (SET) or 1 (REMOVE)")),
  };
  if key.is_empty() {
    return Err(js_err("content MAC key must not be empty"));
  }
  Ok(Buffer::from(
    generate_content_mac(operation, &data, &key_id, &key).to_vec(),
  ))
}

/// The `index` field (1) of a `SyncActionData`, read straight from its bytes.
fn sync_action_index(mut data: &[u8]) -> Option<&[u8]> {
  fn varint(buf: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
      let (&byte, rest) = buf.split_first()?;
      *buf = rest;
      value |= u64::from(byte & 0x7f) << shift;
      if byte < 0x80 {
        return Some(value);
      }
    }
    None
  }
  while !data.is_empty() {
    let tag = varint(&mut data)?;
    let len = match tag & 7 {
      0 => {
        varint(&mut data)?;
        0
      }
      1 => 8,
      2 => usize::try_from(varint(&mut data)?).ok()?,
      5 => 4,
      _ => return None,
    };
    let field = data.get(..len)?;
    data = &data[len..];
    if tag == (1 << 3 | 2) {
      return Some(field);
    }
  }
  None
}

const MUTATION_OK: u8 = 0;
const MUTATION_BAD_VALUE_MAC: u8 = 1;
const MUTATION_BAD_INDEX_MAC: u8 = 2;
const MUTATION_INCOMPLETE: u8 = 3;

/// Past this many mutations the work is spread over the rayon pool.
const PARALLEL_FROM: usize = 32;

struct Keys<'a> {
  key_id: &'a [u8],
  value_encryption: &'a [u8],
  value_mac: &'a [u8],
  index: &'a [u8; 32],
}

fn decrypt_one(
  keys: &Keys<'_>,
  op: u8,
  blob: &[u8],
  index_mac: &[u8],
) -> std::result::Result<Vec<u8>, u8> {
  let operation = match op {
    0 => wa::syncd_mutation::SyncdOperation::SET,
    1 => wa::syncd_mutation::SyncdOperation::REMOVE,
    _ => return Err(MUTATION_INCOMPLETE),
  };
  if blob.len() <= 16 + 32 {
    return Err(MUTATION_INCOMPLETE);
  }
  let (content, value_mac) = blob.split_at(blob.len() - 32);
  let expected = generate_content_mac(operation, content, keys.key_id, keys.value_mac);
  if !bool::from(expected.ct_eq(value_mac)) {
    return Err(MUTATION_BAD_VALUE_MAC);
  }
  let (iv, ciphertext) = content.split_at(16);
  let data =
    aes_cbc_decrypt(keys.value_encryption, iv, ciphertext).map_err(|_| MUTATION_INCOMPLETE)?;
  match sync_action_index(&data) {
    Some(index) if validate_index_mac(index, index_mac, keys.index).is_ok() => Ok(data),
    _ => Err(MUTATION_BAD_INDEX_MAC),
  }
}

/// Check and decrypt many app-state mutations in one call, instead of two
/// HMACs and an AES decipher per mutation from JS. Past 32 mutations they
/// are spread over the rayon pool.
///
/// `blobs` holds each mutation's `value.blob` (IV, ciphertext, 32-byte value
/// MAC) back to back, with their lengths in `blobLengths`; `indexMacs` holds
/// each `index.blob` (32 bytes) back to back; `operations` has one byte per
/// mutation, 0 for SET and 1 for REMOVE. All use one key.
///
/// Returns, for each mutation in order, `[u8 status][u32 LE length][data]`:
/// status 0 with the decrypted `SyncActionData` bytes, or 1 (value MAC
/// mismatch), 2 (index MAC mismatch) or 3 (incomplete or undecryptable record)
/// with no data.
#[napi]
pub fn app_state_decrypt_mutations(
  key_id: &[u8],
  value_encryption_key: &[u8],
  value_mac_key: &[u8],
  index_key: &[u8],
  operations: &[u8],
  blobs: &[u8],
  blob_lengths: &[u32],
  index_macs: &[u8],
) -> napi::Result<Buffer> {
  let keys = Keys {
    key_id,
    value_encryption: value_encryption_key,
    value_mac: value_mac_key,
    index: index_key
      .try_into()
      .map_err(|_| js_err("index key must be 32 bytes"))?,
  };
  if value_mac_key.is_empty() || value_encryption_key.len() != 32 {
    return Err(js_err("value keys are missing or the wrong size"));
  }
  let n = operations.len();
  if blob_lengths.len() != n || index_macs.len() != n * 32 {
    return Err(js_err("operations, blobLengths and indexMacs disagree"));
  }
  let mut starts = Vec::with_capacity(n);
  let mut at = 0usize;
  for &len in blob_lengths {
    starts.push(at);
    at += len as usize;
  }
  if at > blobs.len() {
    return Err(js_err("blobLengths run past blobs"));
  }

  let one = |i: usize| {
    let blob = &blobs[starts[i]..starts[i] + blob_lengths[i] as usize];
    decrypt_one(&keys, operations[i], blob, &index_macs[i * 32..i * 32 + 32])
  };
  let results: Vec<std::result::Result<Vec<u8>, u8>> = if n >= PARALLEL_FROM {
    (0..n).into_par_iter().map(one).collect()
  } else {
    (0..n).map(one).collect()
  };

  let total: usize = results
    .iter()
    .map(|r| 5 + r.as_ref().map_or(0, Vec::len))
    .sum();
  let mut out = Vec::with_capacity(total);
  for r in &results {
    match r {
      Ok(data) => {
        out.push(MUTATION_OK);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
      }
      Err(status) => {
        out.push(*status);
        out.extend_from_slice(&0u32.to_le_bytes());
      }
    }
  }
  Ok(Buffer::from(out))
}

#[cfg(test)]
mod tests {
  use super::sync_action_index;

  #[test]
  fn reads_the_index_field_whatever_comes_before_it() {
    // version (4, varint), value (2, bytes), index (1, bytes)
    let data = [
      0x20, 0x96, 0x01, 0x12, 0x02, 0xaa, 0xbb, 0x0a, 0x03, b'[', b'1', b']',
    ];
    assert_eq!(sync_action_index(&data), Some(&b"[1]"[..]));
    assert_eq!(sync_action_index(&[0x12, 0x01, 0x00]), None);
    // truncated length, unknown wire type, runaway varint
    assert_eq!(sync_action_index(&[0x0a, 0x05, b'x']), None);
    assert_eq!(sync_action_index(&[0x0b]), None);
    assert_eq!(
      sync_action_index(&[0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]),
      None
    );
  }
}
