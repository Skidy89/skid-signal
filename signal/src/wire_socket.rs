//! One native call per WebSocket message.
//!
//! Before this module a received WhatsApp frame crossed from JavaScript into
//! native code once per step: `FrameDecoder.feed`, `nextFrame` (once per frame
//! plus a final call that returns `null`), the Noise decrypt (`node:crypto` in
//! the Baileys fork, or `NoiseTransport.decrypt` here), the inflate of
//! compressed stanzas (`node:zlib`) and, when the node codec ran natively,
//! `binaryUnmarshalNode` plus a msgpack decode in JS. Sending did the same in
//! reverse.
//!
//! `WireSocket` keeps the frame buffer and both Noise ciphers on the Rust side
//! and runs the whole chain inside a single call:
//!
//! * `receive(chunk)`: frame split → AES-GCM decrypt in place → unpack
//!   (inflate) → node decode → JS objects shaped like Baileys' `BinaryNode`
//!   (`{ tag, attrs, content }`). Every frame in the chunk comes back in one
//!   array, so a burst of offline messages is still one crossing.
//! * `send(node)`: JS `BinaryNode` → node encode → AES-GCM encrypt in place →
//!   length prefix. The returned `Buffer` goes straight to `ws.send`.
//!
//! The bytes are copied exactly once in each direction: the chunk into the
//! frame buffer on receive (everything after that happens in place on that
//! buffer), and the finished frame out to JS on send. `Buffer` contents in
//! received nodes are copied out once because JS owns them afterwards.

use std::borrow::Cow;

use bytes::BytesMut;
use napi::bindgen_prelude::*;
use napi::{Env, JsValue, ValueType};
use napi_derive::napi;
use wacore_binary::marshal::{marshal_to_vec, unmarshal_ref};
use wacore_binary::node::{Attrs, Node, NodeContent, NodeContentRef, NodeRef, NodeValue, ValueRef};
use wacore_binary::util::unpack;
use wacore_noise::framing::{append_frame_header_into, FrameDecoder as CoreFrameDecoder};
use wacore_noise::NoiseCipher;

/// AES-GCM tag appended by the Noise transport.
const TAG_LEN: usize = 16;
/// Length prefix of every frame on the wire.
const FRAME_HEADER_LEN: usize = 3;
/// Same depth limit the JS decoder lives with implicitly; keeps a hostile
/// stanza from exhausting the native stack while converting.
const MAX_DEPTH: usize = 64;

fn js_err(error: impl std::fmt::Display) -> napi::Error {
  napi::Error::from_reason(error.to_string())
}

fn key32(key: &[u8], name: &str) -> napi::Result<[u8; 32]> {
  key
    .try_into()
    .map_err(|_| js_err(format!("{name} must be 32 bytes")))
}

/// Post-handshake WhatsApp transport: frame buffer plus both Noise ciphers.
///
/// Create it with `WireSocket.fromKeys(encKey, decKey)` when the handshake ran
/// in JS (as in Baileys' `noise-handler.ts`, after `finishInit`), or with
/// `NoiseXxHandshake.finishSocket()` when the handshake ran here.
#[napi]
pub struct WireSocket {
  frames: CoreFrameDecoder,
  write: NoiseCipher,
  read: NoiseCipher,
  write_counter: u32,
  read_counter: u32,
  /// Set after a failed decrypt or decode: the Noise counters are out of step
  /// with the server from then on, so every later call fails instead of
  /// decrypting garbage.
  broken: bool,
}

impl WireSocket {
  pub(crate) fn from_ciphers(write: NoiseCipher, read: NoiseCipher) -> Self {
    Self {
      frames: CoreFrameDecoder::new(),
      write,
      read,
      write_counter: 0,
      read_counter: 0,
      broken: false,
    }
  }

  fn check(&self) -> napi::Result<()> {
    if self.broken {
      Err(js_err("WireSocket is broken after an earlier error; reconnect"))
    } else {
      Ok(())
    }
  }

  /// Decrypt one frame in place and return its node bytes.
  fn open_frame(&mut self, frame: &mut BytesMut) -> napi::Result<()> {
    self
      .read
      .decrypt_in_place_with_counter(self.read_counter, frame)
      .map_err(js_err)?;
    self.read_counter = self
      .read_counter
      .checked_add(1)
      .ok_or_else(|| js_err("read counter exhausted"))?;
    Ok(())
  }

  /// Encrypt `packed` (format byte + node bytes) into a finished wire frame.
  fn seal(&mut self, mut packed: Vec<u8>) -> napi::Result<Vec<u8>> {
    // Encrypt in place, then put the 3-byte length in front. Reserving the
    // tag up front keeps the in-place encrypt from reallocating.
    packed.reserve(TAG_LEN);
    self
      .write
      .encrypt_in_place_with_counter(self.write_counter, &mut packed)
      .map_err(js_err)?;
    self.write_counter = self
      .write_counter
      .checked_add(1)
      .ok_or_else(|| js_err("write counter exhausted"))?;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + packed.len());
    append_frame_header_into(packed.len(), None, &mut out).map_err(js_err)?;
    out.extend_from_slice(&packed);
    Ok(out)
  }

  fn poison<T>(&mut self, result: napi::Result<T>) -> napi::Result<T> {
    if result.is_err() {
      self.broken = true;
    }
    result
  }
}

#[napi]
impl WireSocket {
  /// Build the transport from the two 32-byte keys a finished Noise handshake
  /// yields. Both counters start at 0, as after Baileys' `finishInit`.
  #[napi(factory)]
  pub fn from_keys(enc_key: Buffer, dec_key: Buffer) -> napi::Result<Self> {
    let write = NoiseCipher::new(&key32(&enc_key, "encKey")?).map_err(js_err)?;
    let read = NoiseCipher::new(&key32(&dec_key, "decKey")?).map_err(js_err)?;
    Ok(Self::from_ciphers(write, read))
  }

  /// Feed raw bytes from the WebSocket and get back every complete stanza
  /// they finish, decoded, as `{ tag, attrs, content }` objects. Bytes of a
  /// frame that is still incomplete stay buffered for the next call.
  ///
  /// Throws if a frame fails to decrypt or decode; the socket is unusable
  /// after that (the read counter no longer matches the server's).
  #[napi(ts_return_type = "Array<BinaryNode>")]
  pub fn receive<'env>(&mut self, env: &'env Env, chunk: &[u8]) -> napi::Result<Array<'env>> {
    self.check()?;
    let result = self.receive_inner(env, chunk);
    self.poison(result)
  }

  /// Like `receive`, but returns the decrypted, decompressed node bytes of
  /// each frame instead of objects, for a caller with its own node decoder.
  #[napi]
  pub fn receive_raw(&mut self, chunk: &[u8]) -> napi::Result<Vec<Buffer>> {
    self.check()?;
    let result = self.receive_raw_inner(chunk);
    self.poison(result)
  }

  /// Encode, encrypt and frame one stanza. `node` is a Baileys-style
  /// `BinaryNode`: `tag` string, `attrs` object of strings (undefined/null
  /// values are skipped, like Baileys' encoder does), `content` either an
  /// array of child nodes, a `Buffer`/`Uint8Array`, a string, or absent.
  /// The result is ready for `ws.send`.
  #[napi(ts_args_type = "node: BinaryNode")]
  pub fn send(&mut self, node: Object) -> napi::Result<Buffer> {
    self.check()?;
    let result = (|| {
      let node = node_from_js(&node, 0)?;
      let mut packed = Vec::with_capacity(256);
      marshal_to_vec(&node, &mut packed).map_err(js_err)?;
      self.seal(packed).map(Buffer::from)
    })();
    self.poison(result)
  }

  /// Encrypt and frame bytes that are already a packed node (format byte +
  /// node bytes, what `binaryMarshalNode`/Baileys' `encodeBinaryNode` return).
  #[napi]
  pub fn send_raw(&mut self, packed: &[u8]) -> napi::Result<Buffer> {
    self.check()?;
    let result = self.seal(packed.to_vec()).map(Buffer::from);
    self.poison(result)
  }

  /// Bytes of an incomplete frame still waiting for the rest.
  #[napi(getter)]
  pub fn buffered(&self) -> u32 {
    self.frames.buffered_len() as u32
  }
}

impl WireSocket {
  fn receive_inner<'env>(&mut self, env: &'env Env, chunk: &[u8]) -> napi::Result<Array<'env>> {
    self.frames.feed(chunk);
    let mut out = env.create_array(0)?;
    let mut index = 0u32;
    while let Some(mut frame) = self.frames.decode_frame() {
      self.open_frame(&mut frame)?;
      let payload: Cow<'_, [u8]> = unpack(&frame).map_err(js_err)?;
      let node = unmarshal_ref(&payload).map_err(js_err)?;
      out.set(index, node_to_js(env, &node, 0)?)?;
      index += 1;
    }
    Ok(out)
  }

  fn receive_raw_inner(&mut self, chunk: &[u8]) -> napi::Result<Vec<Buffer>> {
    self.frames.feed(chunk);
    let mut out = Vec::new();
    while let Some(mut frame) = self.frames.decode_frame() {
      self.open_frame(&mut frame)?;
      let bytes = match unpack(&frame).map_err(js_err)? {
        Cow::Owned(inflated) => inflated,
        Cow::Borrowed(plain) => plain.to_vec(),
      };
      out.push(Buffer::from(bytes));
    }
    Ok(out)
  }
}

/// Build `{ tag, attrs, content }` for one decoded node. Attribute values
/// that were encoded as JIDs come back as their string form, which is what
/// Baileys' JS decoder produces.
fn node_to_js<'env>(env: &'env Env, node: &NodeRef<'_>, depth: usize) -> napi::Result<Object<'env>> {
  if depth > MAX_DEPTH {
    return Err(js_err("node nesting too deep"));
  }
  let mut obj = Object::new(env)?;
  obj.set_named_property("tag", &*node.tag)?;

  let mut attrs = Object::new(env)?;
  for (key, value) in node.attrs.iter() {
    match value {
      ValueRef::String(s) => attrs.set_named_property(key, &**s)?,
      ValueRef::Jid(_) => attrs.set_named_property(key, value.as_str().as_ref())?,
    }
  }
  obj.set_named_property("attrs", attrs)?;

  match &node.content {
    None => {}
    Some(NodeContentRef::Bytes(bytes)) => {
      obj.set_named_property("content", BufferSlice::copy_from(env, bytes.as_ref())?)?;
    }
    Some(NodeContentRef::String(s)) => {
      obj.set_named_property("content", &**s)?;
    }
    Some(NodeContentRef::Nodes(children)) => {
      let mut list = env.create_array(children.len() as u32)?;
      for (i, child) in children.iter().enumerate() {
        list.set(i as u32, node_to_js(env, child, depth + 1)?)?;
      }
      obj.set_named_property("content", list)?;
    }
  }
  Ok(obj)
}

fn node_from_js(obj: &Object, depth: usize) -> napi::Result<Node> {
  if depth > MAX_DEPTH {
    return Err(js_err("node nesting too deep"));
  }
  let tag: String = obj
    .get::<String>("tag")?
    .ok_or_else(|| js_err("node.tag must be a string"))?;

  let mut attrs = Attrs::new();
  if let Some(js_attrs) = obj.get::<Unknown>("attrs")? {
    if matches!(js_attrs.get_type()?, ValueType::Object) {
      let js_attrs: Object = unsafe { js_attrs.cast()? };
      for key in Object::keys(&js_attrs)? {
        // `get` reports an undefined property as `None`: skip it, as Baileys does.
        let Some(value) = js_attrs.get::<Unknown>(&key)? else {
          continue;
        };
        match value.get_type()? {
          ValueType::Undefined | ValueType::Null => {}
          ValueType::String => {
            let s: String = unsafe { value.cast()? };
            attrs.insert(key, NodeValue::String(s.into()));
          }
          // Baileys' encoder stringifies numbers and booleans implicitly.
          _ => {
            let s = value.coerce_to_string()?.into_utf8()?.into_owned()?;
            attrs.insert(key, NodeValue::String(s.into()));
          }
        }
      }
    }
  }

  let content = match obj.get::<Unknown>("content")? {
    None => None,
    Some(value) => match value.get_type()? {
      ValueType::Undefined | ValueType::Null => None,
      ValueType::String => {
        let s: String = unsafe { value.cast()? };
        Some(NodeContent::String(s.into()))
      }
      ValueType::Object => {
        if value.is_array()? {
          let list: Array = unsafe { value.cast()? };
          let mut children = Vec::with_capacity(list.len() as usize);
          for i in 0..list.len() {
            let child: Object = list
              .get(i)?
              .ok_or_else(|| js_err("missing child node"))?;
            children.push(node_from_js(&child, depth + 1)?);
          }
          Some(NodeContent::Nodes(children))
        } else if value.is_buffer()? || value.is_typedarray()? {
          let bytes: Uint8Array = unsafe { value.cast()? };
          Some(NodeContent::Bytes(bytes.to_vec()))
        } else {
          return Err(js_err("node.content must be an array, Uint8Array or string"));
        }
      }
      _ => return Err(js_err("node.content must be an array, Uint8Array or string")),
    },
  };

  Ok(Node::new(tag, attrs, content))
}
