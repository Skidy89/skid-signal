//! The post-handshake WhatsApp transport, one native call per WebSocket message.
//!
//! `WireSocket` keeps the frame buffer and both Noise ciphers on the Rust side
//! and runs the whole chain inside a single call:
//!
//! * `receive(chunk)`: split frames, AES-GCM decrypt in place, inflate
//!   compressed stanzas, decode the node and build `{ tag, attrs, content }`
//!   objects. Every frame the chunk completes comes back in one array, so a
//!   burst of offline messages is still one crossing.
//! * `send(node)`: encode the node, AES-GCM encrypt in place and prefix the
//!   3-byte length. The returned `Buffer` goes straight to `ws.send`.
//!
//! Copies: on receive the chunk is copied once into the frame buffer and
//! everything after that happens in place; byte contents of decoded nodes are
//! copied once into JS-owned buffers. On send the node is encoded straight
//! after a reserved 3-byte header and encrypted in place, so the frame is
//! built in one allocation and handed to JS without another copy.
//!
//! There is no `unsafe` here: values coming from JS are dispatched on their
//! `typeof` and read through napi-rs' checked `from_unknown` conversions.

use std::borrow::Cow;

use bytes::BytesMut;
use napi::bindgen_prelude::*;
use napi::{Env, JsString, JsValue};
use napi_derive::napi;
use wacore_binary::marshal::{marshal_append_to_vec, unmarshal_ref};
use wacore_binary::node::{Attrs, Node, NodeContent, NodeContentRef, NodeRef, NodeValue, ValueRef};
use wacore_binary::util::unpack;
use wacore_libsignal::crypto::GcmInPlaceBuffer;
use wacore_noise::framing::FrameDecoder as CoreFrameDecoder;
use wacore_noise::NoiseCipher;

/// AES-GCM tag appended by the Noise transport.
const TAG_LEN: usize = 16;
/// Length prefix of every frame on the wire.
const FRAME_HEADER_LEN: usize = 3;
/// Largest payload the 3-byte length prefix can describe.
const FRAME_MAX_PAYLOAD: usize = (1 << 24) - 1;
/// Starting capacity for an outgoing frame; most stanzas fit.
const SEND_CAPACITY: usize = 512;
/// Same depth limit the JS decoder lives with implicitly; keeps a hostile
/// stanza from exhausting the native stack while converting.
pub(crate) const MAX_DEPTH: usize = 64;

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

  /// Encrypt the packed node that follows the reserved header in `frame`
  /// and fill in the header. `frame` comes back as the finished wire frame.
  fn seal(&mut self, frame: &mut Vec<u8>) -> napi::Result<()> {
    frame.reserve(TAG_LEN);
    self
      .write
      .encrypt_in_place_with_counter(
        self.write_counter,
        &mut AfterHeader {
          frame: &mut *frame,
        },
      )
      .map_err(js_err)?;
    self.write_counter = self
      .write_counter
      .checked_add(1)
      .ok_or_else(|| js_err("write counter exhausted"))?;
    let len = frame.len() - FRAME_HEADER_LEN;
    if len > FRAME_MAX_PAYLOAD {
      return Err(js_err(format!("frame is too large ({len} bytes)")));
    }
    frame[..FRAME_HEADER_LEN].copy_from_slice(&(len as u32).to_be_bytes()[1..]);
    Ok(())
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

  /// Encode, encrypt and frame one stanza. `node` is a Baileys-style
  /// `BinaryNode`: `tag` string, `attrs` object of strings (undefined/null
  /// values are skipped, like Baileys' encoder does), `content` either an
  /// array of child nodes, a `Buffer`/`Uint8Array`, a string, or absent.
  /// The result is ready for `ws.send`.
  #[napi(ts_args_type = "node: BinaryNode")]
  pub fn send(&mut self, node: Object) -> napi::Result<Buffer> {
    self.check()?;
    // A node that fails to convert or encode has not touched the cipher, so
    // only a failed encrypt marks the socket broken.
    let node = node_from_js(&node, 0)?;
    let mut frame = Vec::with_capacity(SEND_CAPACITY);
    frame.resize(FRAME_HEADER_LEN, 0);
    marshal_append_to_vec(&node, &mut frame).map_err(js_err)?;
    let result = self.seal(&mut frame);
    self.poison(result)?;
    Ok(Buffer::from(frame))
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
    let mut keys: Option<Keys<'env>> = None;
    let mut index = 0u32;
    while let Some(mut frame) = self.frames.decode_frame() {
      self.open_frame(&mut frame)?;
      let payload: Cow<'_, [u8]> = unpack(&frame).map_err(js_err)?;
      let node = unmarshal_ref(&payload).map_err(js_err)?;
      // A lone frame (the common case) sets properties by name, which V8
      // handles well for one object tree. When a chunk finishes several
      // frames, the key strings are created once and reused for the rest.
      if index == 1 {
        keys = Some(Keys::new(env)?);
      }
      out.set(index, node_to_js(env, &mut keys, &node, 0)?)?;
      index += 1;
    }
    Ok(out)
  }
}

/// Lets the Noise cipher encrypt the part of an outgoing frame that follows
/// the reserved length prefix, in place.
struct AfterHeader<'a> {
  frame: &'a mut Vec<u8>,
}

impl GcmInPlaceBuffer for AfterHeader<'_> {
  fn as_mut_slice(&mut self) -> &mut [u8] {
    &mut self.frame[FRAME_HEADER_LEN..]
  }
  fn as_slice(&self) -> &[u8] {
    &self.frame[FRAME_HEADER_LEN..]
  }
  fn resize(&mut self, new_len: usize, value: u8) {
    self.frame.resize(FRAME_HEADER_LEN + new_len, value);
  }
  fn truncate(&mut self, len: usize) {
    self.frame.truncate(FRAME_HEADER_LEN + len);
  }
}

/// Property names created once per `receive` call and reused for every
/// object it builds, instead of creating the same key string per property.
struct Keys<'env> {
  tag: JsString<'env>,
  attrs: JsString<'env>,
  content: JsString<'env>,
  /// Attribute names seen so far in this call (`id`, `type`, `from`, ...).
  attr_names: Vec<(Box<str>, JsString<'env>)>,
}

impl<'env> Keys<'env> {
  fn new(env: &'env Env) -> napi::Result<Self> {
    Ok(Self {
      tag: env.create_string("tag")?,
      attrs: env.create_string("attrs")?,
      content: env.create_string("content")?,
      attr_names: Vec::new(),
    })
  }

  fn attr_name(&mut self, env: &'env Env, name: &str) -> napi::Result<JsString<'env>> {
    if let Some((_, key)) = self.attr_names.iter().find(|(n, _)| &**n == name) {
      return Ok(*key);
    }
    let key = env.create_string(name)?;
    // Stanzas use a few dozen distinct attribute names; stop caching past
    // that so a hostile stanza cannot make the lookup quadratic.
    if self.attr_names.len() < 64 {
      self.attr_names.push((name.into(), key));
    }
    Ok(key)
  }
}

/// Build `{ tag, attrs, content }` for one decoded node. Attribute values
/// that were encoded as JIDs come back as their string form, which is what
/// Baileys' JS decoder produces.
fn node_to_js<'env>(
  env: &'env Env,
  keys: &mut Option<Keys<'env>>,
  node: &NodeRef<'_>,
  depth: usize,
) -> napi::Result<Object<'env>> {
  if depth > MAX_DEPTH {
    return Err(js_err("node nesting too deep"));
  }
  let mut obj = Object::new(env)?;
  let mut attrs = Object::new(env)?;
  for (key, value) in node.attrs.iter() {
    let value = match value {
      ValueRef::String(s) => env.create_string(&**s)?,
      ValueRef::Jid(_) => env.create_string(value.as_str())?,
    };
    match keys {
      Some(keys) => attrs.set_property(keys.attr_name(env, key)?, value)?,
      None => attrs.set_named_property(key, value)?,
    }
  }
  let content: Option<Unknown<'env>> = match &node.content {
    None => None,
    Some(NodeContentRef::Bytes(bytes)) => {
      Some(BufferSlice::copy_from(env, bytes.as_ref())?.to_unknown())
    }
    Some(NodeContentRef::String(s)) => Some(env.create_string(&**s)?.to_unknown()),
    Some(NodeContentRef::Nodes(children)) => {
      let mut list = env.create_array(children.len() as u32)?;
      for (i, child) in children.iter().enumerate() {
        list.set(i as u32, node_to_js(env, keys, child, depth + 1)?)?;
      }
      Some(list.to_unknown())
    }
  };
  let tag = env.create_string(&node.tag)?;
  match keys {
    Some(keys) => {
      obj.set_property(keys.tag, tag)?;
      obj.set_property(keys.attrs, attrs)?;
      if let Some(content) = content {
        obj.set_property(keys.content, content)?;
      }
    }
    None => {
      obj.set_named_property("tag", tag)?;
      obj.set_named_property("attrs", attrs)?;
      if let Some(content) = content {
        obj.set_named_property("content", content)?;
      }
    }
  }
  Ok(obj)
}

/// Read a Baileys-style `BinaryNode` from JS into an owned node.
///
/// Each property is read once as an untyped value and dispatched on its JS
/// type (`typeof`, then `Array.isArray` / typed-array checks for objects).
/// The typed conversions (`from_unknown`) are napi-rs's checked ones: N-API
/// itself rejects a value of the wrong type, so no `unsafe` cast is needed,
/// and no conversion is attempted and thrown away the way `Either` would.
pub(crate) fn node_from_js(obj: &Object, depth: usize) -> napi::Result<Node> {
  if depth > MAX_DEPTH {
    return Err(js_err("node nesting too deep"));
  }
  let tag = match obj.get::<Unknown>("tag")? {
    Some(value) if value.get_type()? == ValueType::String => String::from_unknown(value)?,
    _ => return Err(js_err("node.tag must be a string")),
  };

  let mut attrs = Attrs::new();
  if let Some(value) = obj.get::<Unknown>("attrs")? {
    if value.get_type()? == ValueType::Object {
      let js_attrs = Object::from_unknown(value)?;
      for key in Object::keys(&js_attrs)? {
        // `get` reports an undefined property as `None`: skip it, as Baileys does.
        let Some(value) = js_attrs.get::<Unknown>(&key)? else {
          continue;
        };
        let text = match value.get_type()? {
          ValueType::Undefined | ValueType::Null => continue,
          ValueType::String => String::from_unknown(value)?,
          // Baileys' encoder stringifies numbers and booleans implicitly.
          _ => value.coerce_to_string()?.into_utf8()?.into_owned()?,
        };
        attrs.insert(key, NodeValue::String(text.into()));
      }
    }
  }

  let content = match obj.get::<Unknown>("content")? {
    None => None,
    Some(value) => match value.get_type()? {
      ValueType::Undefined | ValueType::Null => None,
      ValueType::String => Some(NodeContent::String(String::from_unknown(value)?.into())),
      ValueType::Object if value.is_array()? => {
        let list = Array::from_unknown(value)?;
        let mut children = Vec::with_capacity(list.len() as usize);
        for i in 0..list.len() {
          let child: Object = list
            .get(i)?
            .ok_or_else(|| js_err("missing child node"))?;
          children.push(node_from_js(&child, depth + 1)?);
        }
        Some(NodeContent::Nodes(children))
      }
      ValueType::Object if value.is_typedarray()? => {
        // Rejects typed arrays other than Uint8Array (a Buffer is one).
        let bytes = Uint8ArraySlice::from_unknown(value)
          .map_err(|_| js_err("node.content must be an array, Uint8Array or string"))?;
        Some(NodeContent::Bytes(bytes.to_vec()))
      }
      _ => return Err(js_err("node.content must be an array, Uint8Array or string")),
    },
  };

  Ok(Node::new(tag, attrs, content))
}

#[cfg(test)]
mod tests {
  use super::*;
  use wacore_binary::marshal::marshal_to_vec;

  fn sample_node() -> Node {
    let mut attrs = Attrs::new();
    attrs.insert("id".to_owned(), NodeValue::String("3EB0ABCDEF".into()));
    attrs.insert(
      "to".to_owned(),
      NodeValue::String("5215512345678@s.whatsapp.net".into()),
    );
    Node::new(
      "message",
      attrs,
      Some(NodeContent::Nodes(vec![Node::new(
        "enc",
        Attrs::new(),
        Some(NodeContent::Bytes(vec![0xa5; 300])),
      )])),
    )
  }

  #[test]
  fn sealed_frame_matches_encrypt_then_prefix() {
    let key = [7u8; 32];
    let node = sample_node();

    let mut packed = Vec::new();
    marshal_to_vec(&node, &mut packed).unwrap();
    let reference = NoiseCipher::new(&key)
      .unwrap()
      .encrypt_with_counter(0, &packed)
      .unwrap();

    let mut socket = WireSocket::from_ciphers(
      NoiseCipher::new(&key).unwrap(),
      NoiseCipher::new(&[9u8; 32]).unwrap(),
    );
    let mut frame = vec![0u8; FRAME_HEADER_LEN];
    marshal_append_to_vec(&node, &mut frame).unwrap();
    socket.seal(&mut frame).unwrap();

    let len = reference.len();
    assert_eq!(&frame[..3], &(len as u32).to_be_bytes()[1..]);
    assert_eq!(&frame[3..], &reference[..]);
    assert_eq!(socket.write_counter, 1);
  }

  #[test]
  fn sealed_frame_round_trips_through_receive_path() {
    let key = [3u8; 32];
    let node = sample_node();
    let mut sender = WireSocket::from_ciphers(
      NoiseCipher::new(&key).unwrap(),
      NoiseCipher::new(&[1u8; 32]).unwrap(),
    );
    let mut receiver = WireSocket::from_ciphers(
      NoiseCipher::new(&[1u8; 32]).unwrap(),
      NoiseCipher::new(&key).unwrap(),
    );
    for _ in 0..3 {
      let mut frame = vec![0u8; FRAME_HEADER_LEN];
      marshal_append_to_vec(&node, &mut frame).unwrap();
      sender.seal(&mut frame).unwrap();
      receiver.frames.feed(&frame);
      let mut got = receiver.frames.decode_frame().unwrap();
      receiver.open_frame(&mut got).unwrap();
      let payload = unpack(&got).unwrap();
      let decoded = unmarshal_ref(&payload).unwrap();
      assert_eq!(&*decoded.tag, "message");
      assert_eq!(decoded.attrs.len(), 2);
    }
  }
}
