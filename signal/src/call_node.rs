//! Stanza encoding for the group-call code in Baileys.
//!
//! `GroupSession.applyAck`, `applyInvite` and `applyUpdate` take a stanza
//! already encoded in WhatsApp's binary format. Baileys builds those bytes
//! with `binaryMarshalPackedNode` (`packGroupCallNode` in its call feature),
//! which an earlier cleanup removed together with the serde feature it used.
//! This brings back both calls without serde on `wacore-binary`:
//!
//! - a Baileys `BinaryNode` object is encoded directly, with no JSON at all;
//! - the JSON string Baileys builds today keeps working:
//!   `{"tag", "attrs": [[key, {"String": value}]], "content": null |
//!   {"Nodes": [...]} | {"Bytes": [...]} | {"String": "..."}}`.

use napi::bindgen_prelude::*;
use napi_derive::napi;
use serde_json::{Map, Value};
use wacore_binary::marshal::{marshal, unmarshal_packed_ref};
use wacore_binary::node::{Attrs, Node, NodeContent, NodeContentRef, NodeRef, NodeValue};

use crate::wire_socket::{node_from_js, MAX_DEPTH};

fn err(e: impl std::fmt::Display) -> napi::Error {
  napi::Error::from_reason(e.to_string())
}

fn node_from_json(v: &Value, depth: usize) -> napi::Result<Node> {
  if depth > MAX_DEPTH {
    return Err(err("node nesting too deep"));
  }
  let obj = v.as_object().ok_or_else(|| err("node must be an object"))?;
  let tag = obj
    .get("tag")
    .and_then(Value::as_str)
    .ok_or_else(|| err("node.tag must be a string"))?;

  let mut attrs = Attrs::new();
  match obj.get("attrs") {
    None | Some(Value::Null) => {}
    // serde's shape: [[key, {"String": value}], ...]
    Some(Value::Array(pairs)) => {
      for pair in pairs {
        let (key, value) = match pair.as_array().map(Vec::as_slice) {
          Some([Value::String(k), v]) => (k, v),
          _ => return Err(err("node.attrs entries must be [key, value]")),
        };
        let text = match value {
          Value::String(s) => s.as_str(),
          Value::Object(o) => o
            .get("String")
            .and_then(Value::as_str)
            .ok_or_else(|| err("only String attribute values are supported"))?,
          _ => return Err(err("attribute value must be a string")),
        };
        attrs.insert(key.clone(), NodeValue::String(text.into()));
      }
    }
    // Baileys' own shape: {key: value}
    Some(Value::Object(map)) => {
      for (key, value) in map {
        match value {
          Value::Null => {}
          Value::String(s) => attrs.insert(key.clone(), NodeValue::String(s.as_str().into())),
          other => attrs.insert(key.clone(), NodeValue::String(other.to_string().into())),
        }
      }
    }
    Some(_) => return Err(err("node.attrs must be an array or an object")),
  }

  let content = match obj.get("content") {
    None | Some(Value::Null) => None,
    Some(Value::Object(c)) => Some(content_from_json(c, depth)?),
    Some(Value::String(s)) => Some(NodeContent::String(s.as_str().into())),
    Some(Value::Array(children)) => Some(NodeContent::Nodes(
      children
        .iter()
        .map(|c| node_from_json(c, depth + 1))
        .collect::<napi::Result<_>>()?,
    )),
    Some(_) => return Err(err("node.content has an unknown shape")),
  };
  Ok(Node::new(tag.to_owned(), attrs, content))
}

fn content_from_json(c: &Map<String, Value>, depth: usize) -> napi::Result<NodeContent> {
  if let Some(Value::Array(children)) = c.get("Nodes") {
    return Ok(NodeContent::Nodes(
      children
        .iter()
        .map(|n| node_from_json(n, depth + 1))
        .collect::<napi::Result<_>>()?,
    ));
  }
  if let Some(Value::Array(bytes)) = c.get("Bytes") {
    return bytes
      .iter()
      .map(|b| {
        b.as_u64()
          .and_then(|n| u8::try_from(n).ok())
          .ok_or_else(|| err("Bytes must hold numbers from 0 to 255"))
      })
      .collect::<napi::Result<Vec<u8>>>()
      .map(NodeContent::Bytes);
  }
  if let Some(Value::String(s)) = c.get("String") {
    return Ok(NodeContent::String(s.as_str().into()));
  }
  Err(err("node.content must be Nodes, Bytes or String"))
}

fn node_to_json(node: &NodeRef<'_>) -> Value {
  let attrs = node
    .attrs
    .as_slice()
    .iter()
    .map(|(k, v)| {
      let mut val = Map::with_capacity(1);
      val.insert("String".into(), Value::String(v.as_str().into_owned()));
      Value::Array(vec![Value::String((**k).to_owned()), Value::Object(val)])
    })
    .collect();
  let content = match &node.content {
    None => Value::Null,
    Some(c) => {
      let (key, value) = match c {
        NodeContentRef::Nodes(children) => (
          "Nodes",
          Value::Array(children.iter().map(node_to_json).collect()),
        ),
        NodeContentRef::Bytes(b) => (
          "Bytes",
          Value::Array(b.iter().map(|&x| Value::from(x)).collect()),
        ),
        NodeContentRef::String(s) => ("String", Value::String((**s).to_owned())),
      };
      let mut m = Map::with_capacity(1);
      m.insert(key.into(), value);
      Value::Object(m)
    }
  };
  let mut out = Map::with_capacity(3);
  out.insert("tag".into(), Value::String((*node.tag).to_owned()));
  out.insert("attrs".into(), Value::Array(attrs));
  out.insert("content".into(), content);
  Value::Object(out)
}

/// Encode a stanza into the bytes `GroupSession.applyAck`, `applyInvite` and
/// `applyUpdate` read. Takes a Baileys `BinaryNode` (fastest, no JSON) or the
/// JSON string Baileys' `packGroupCallNode` builds.
#[napi(ts_args_type = "node: BinaryNode | string")]
pub fn binary_marshal_packed_node(node: Either<String, Object>) -> napi::Result<Buffer> {
  let node = match node {
    Either::A(json) => {
      let v: Value = serde_json::from_str(&json).map_err(err)?;
      node_from_json(&v, 0)?
    }
    Either::B(obj) => node_from_js(&obj, 0)?,
  };
  marshal(&node).map(Buffer::from).map_err(err)
}

/// Decode packed stanza bytes into the JSON shape `binaryMarshalPackedNode`
/// accepts. Used by Baileys' group-call tests to read back what it encoded.
#[napi]
pub fn binary_unmarshal_packed_node(data: &[u8]) -> napi::Result<String> {
  let node = unmarshal_packed_ref(data).map_err(err)?;
  serde_json::to_string(&node_to_json(&node)).map_err(err)
}
