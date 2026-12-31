use super::*;
use napi::Task;
use rayon::prelude::*;
use zeroize::Zeroize;

fn rec_from(bytes: Option<&[u8]>) -> napi::Result<SessionRecord> {
  match bytes {
    Some(b) => SessionRecord::deserialize(b).map_err(js_err),
    None => Ok(SessionRecord::new()),
  }
}

struct OwnedKp {
  pub_key: Vec<u8>,
  priv_key: Vec<u8>,
}

impl OwnedKp {
  fn new(k: &KeyPairIn) -> Self {
    Self {
      pub_key: k.pub_key.to_vec(),
      priv_key: k.priv_key.to_vec(),
    }
  }
}

impl Drop for OwnedKp {
  fn drop(&mut self) {
    self.priv_key.zeroize();
  }
}

pub struct GenKeyPairsTask {
  count: usize,
}

impl Task for GenKeyPairsTask {
  type Output = Vec<(Vec<u8>, Vec<u8>)>;
  type JsValue = Vec<CreateKeyPair>;

  fn compute(&mut self) -> napi::Result<Self::Output> {
    Ok(
      curve::generate_key_pairs_int(self.count)
        .into_iter()
        .map(|(p, s)| (Vec::from(p), Vec::from(s)))
        .collect(),
    )
  }

  fn resolve(&mut self, _env: Env, out: Self::Output) -> napi::Result<Self::JsValue> {
    Ok(
      out
        .into_iter()
        .map(|(p, s)| CreateKeyPair {
          pub_key: p.into(),
          priv_key: s.into(),
        })
        .collect(),
    )
  }
}

#[napi(ts_return_type = "Promise<Array<CreateKeyPair>>")]
pub fn generate_key_pairs_async(
  count: u32,
  signal: Option<AbortSignal>,
) -> AsyncTask<GenKeyPairsTask> {
  AsyncTask::with_optional_signal(
    GenKeyPairsTask {
      count: count as usize,
    },
    signal,
  )
}

pub struct SessionEncryptOut {
  msg_type: u32,
  body: Vec<u8>,
  registration_id: u32,
  new_record: Vec<u8>,
}

pub struct ProcessBundleTask {
  record: Option<Vec<u8>>,
  our_identity: OwnedKp,
  registration_id: u32,
  identity_key: Vec<u8>,
  signed_pre_key_id: u32,
  signed_pre_key: Vec<u8>,
  signed_pre_key_signature: Vec<u8>,
  pre_key: Option<(u32, Vec<u8>)>,
}

impl Task for ProcessBundleTask {
  type Output = Vec<u8>;
  type JsValue = Buffer;

  fn compute(&mut self) -> napi::Result<Self::Output> {
    let mut rec = rec_from(self.record.as_deref())?;
    let remote = RemoteBundle {
      registration_id: self.registration_id,
      identity_key: &self.identity_key,
      signed_pre_key_id: self.signed_pre_key_id,
      signed_pre_key: &self.signed_pre_key,
      signed_pre_key_signature: &self.signed_pre_key_signature,
      pre_key: self.pre_key.as_ref().map(|(id, k)| (*id, k.as_slice())),
    };
    let ours = LocalIdentity {
      priv_key: &self.our_identity.priv_key,
      pub_key: &self.our_identity.pub_key,
    };
    x3dhra::process_prekey_bundle(&mut rec, &ours, &remote).map_err(js_err)?;
    Ok(rec.serialize().into())
  }

  fn resolve(&mut self, _env: Env, o: Self::Output) -> napi::Result<Self::JsValue> {
    Ok(o.into())
  }
}

#[napi(ts_return_type = "Promise<Buffer>")]
pub fn session_process_prekey_bundle_async(
  record: Option<Buffer>,
  our_identity: KeyPairIn,
  bundle: PreKeyBundleIn,
) -> napi::Result<AsyncTask<ProcessBundleTask>> {
  let pre_key = match (bundle.pre_key_id, bundle.pre_key.as_ref()) {
    (Some(id), Some(k)) => Some((id, k.to_vec())),
    (None, None) => None,
    _ => return Err(js_err("preKeyId and preKey must be provided together")),
  };
  Ok(AsyncTask::new(ProcessBundleTask {
    record: record.map(|b| b.to_vec()),
    our_identity: OwnedKp::new(&our_identity),
    registration_id: bundle.registration_id,
    identity_key: bundle.identity_key.to_vec(),
    signed_pre_key_id: bundle.signed_pre_key_id,
    signed_pre_key: bundle.signed_pre_key.to_vec(),
    signed_pre_key_signature: bundle.signed_pre_key_signature.to_vec(),
    pre_key,
  }))
}

pub struct SessionDecryptPreKeyTask {
  record: Option<Vec<u8>>,
  identity: OwnedKp,
  signed_pre_key: OwnedKp,
  pre_key: Option<OwnedKp>,
  msg: Vec<u8>,
}

pub struct PreKeyOut {
  plaintext: Vec<u8>,
  new_record: Vec<u8>,
  used_pre_key_id: Option<u32>,
}

impl Task for SessionDecryptPreKeyTask {
  type Output = PreKeyOut;
  type JsValue = PreKeyDecryptResult;

  fn compute(&mut self) -> napi::Result<Self::Output> {
    let mut rec = rec_from(self.record.as_deref())?;
    let keys = IncomingKeys {
      identity: LocalIdentity {
        priv_key: &self.identity.priv_key,
        pub_key: &self.identity.pub_key,
      },
      signed_pre_key: KeyPairRef {
        pub_key: &self.signed_pre_key.pub_key,
        priv_key: &self.signed_pre_key.priv_key,
      },
      pre_key: self.pre_key.as_ref().map(|k| KeyPairRef {
        pub_key: &k.pub_key,
        priv_key: &k.priv_key,
      }),
    };
    let out = x3dhra::decrypt_prekey_message(&mut rec, &keys, &self.msg).map_err(js_err)?;
    Ok(PreKeyOut {
      plaintext: out.plaintext.into(),
      new_record: rec.serialize().into(),
      used_pre_key_id: out.used_pre_key_id,
    })
  }

  fn resolve(&mut self, _env: Env, o: Self::Output) -> napi::Result<Self::JsValue> {
    Ok(PreKeyDecryptResult {
      plaintext: o.plaintext.into(),
      new_record: o.new_record.into(),
      used_pre_key_id: o.used_pre_key_id,
    })
  }
}

#[napi(ts_return_type = "Promise<PreKeyDecryptResult>")]
pub fn session_decrypt_prekey_async(
  record: Option<Buffer>,
  our_identity: KeyPairIn,
  signed_pre_key: KeyPairIn,
  pre_key: Option<KeyPairIn>,
  msg: Buffer,
) -> AsyncTask<SessionDecryptPreKeyTask> {
  AsyncTask::new(SessionDecryptPreKeyTask {
    record: record.map(|b| b.to_vec()),
    identity: OwnedKp::new(&our_identity),
    signed_pre_key: OwnedKp::new(&signed_pre_key),
    pre_key: pre_key.as_ref().map(OwnedKp::new),
    msg: msg.to_vec(),
  })
}

#[napi(object)]
pub struct EncryptItemIn {
  pub record: Buffer,
  pub plaintext: Buffer,
}

/// One result of `sessionEncryptManyAsync`. On success `body` and `newRecord`
/// are set and `error` is absent; on failure only `error` is set (and
/// `msgType`/`registrationId` are 0), so no empty buffers are allocated.
#[napi(object)]
pub struct EncryptManyItem {
  /// 1 = WhisperMessage (`msg`), 3 = PreKeyWhisperMessage (`pkmsg`)
  pub msg_type: u32,
  pub body: Option<Buffer>,
  pub registration_id: u32,
  pub new_record: Option<Buffer>,
  pub error: Option<String>,
}

pub struct SessionEncryptManyTask {
  items: Vec<(Vec<u8>, Vec<u8>)>,
  our_identity_pub: Vec<u8>,
  our_registration_id: u32,
}

impl Task for SessionEncryptManyTask {
  type Output = Vec<std::result::Result<SessionEncryptOut, String>>;
  type JsValue = Vec<EncryptManyItem>;

  fn compute(&mut self) -> napi::Result<Self::Output> {
    let ident = &self.our_identity_pub;
    let reg = self.our_registration_id;
    Ok(
      self
        .items
        .par_iter()
        .map(|(record, plaintext)| encrypt_one(record, plaintext, ident, reg))
        .collect(),
    )
  }

  fn resolve(&mut self, _env: Env, outs: Self::Output) -> napi::Result<Self::JsValue> {
    Ok(encrypt_items_to_js(outs))
  }
}

fn encrypt_one(
  record: &[u8],
  plaintext: &[u8],
  ident: &[u8],
  reg: u32,
) -> std::result::Result<SessionEncryptOut, String> {
  let mut rec = SessionRecord::deserialize(record).map_err(|e| e.to_string())?;
  let out = session_cipher::encrypt(&mut rec, ident, reg, plaintext).map_err(|e| e.to_string())?;
  Ok(SessionEncryptOut {
    msg_type: u32::from(out.msg_type),
    body: out.body.into(),
    registration_id: out.registration_id,
    new_record: rec.serialize().into(),
  })
}

fn encrypt_items_to_js(
  outs: Vec<std::result::Result<SessionEncryptOut, String>>,
) -> Vec<EncryptManyItem> {
  outs
    .into_iter()
    .map(|r| match r {
      Ok(o) => EncryptManyItem {
        msg_type: o.msg_type,
        body: Some(o.body.into()),
        registration_id: o.registration_id,
        new_record: Some(o.new_record.into()),
        error: None,
      },
      Err(e) => EncryptManyItem {
        msg_type: 0,
        body: None,
        registration_id: 0,
        new_record: None,
        error: Some(e),
      },
    })
    .collect()
}

/// `sessionEncryptManyAsync` without the async round trip. Encrypting one
/// message is a few microseconds of work, while handing it to the thread pool
/// and back costs several times that. The calling thread waits for the result:
/// one item is encrypted right there, several are spread over the rayon pool.
/// Reads the buffers in place instead of copying them. Keep very large
/// fan-outs on the async version, since this one holds the event loop.
#[napi]
pub fn session_encrypt_many(
  items: Vec<EncryptItemIn>,
  our_identity_pub: Buffer,
  our_registration_id: u32,
) -> Vec<EncryptManyItem> {
  let ident: &[u8] = &our_identity_pub;
  let one = |i: &EncryptItemIn| encrypt_one(&i.record, &i.plaintext, ident, our_registration_id);
  encrypt_items_to_js(if items.len() > 1 {
    items.par_iter().map(one).collect()
  } else {
    items.iter().map(one).collect()
  })
}

#[napi(ts_return_type = "Promise<Array<EncryptManyItem>>")]
pub fn session_encrypt_many_async(
  items: Vec<EncryptItemIn>,
  our_identity_pub: Buffer,
  our_registration_id: u32,
) -> AsyncTask<SessionEncryptManyTask> {
  AsyncTask::new(SessionEncryptManyTask {
    items: items
      .iter()
      .map(|i| (i.record.to_vec(), i.plaintext.to_vec()))
      .collect(),
    our_identity_pub: our_identity_pub.to_vec(),
    our_registration_id,
  })
}
