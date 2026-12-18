//! JID parsing for JavaScript.

use napi_derive::napi;
use wacore_binary::jid::parse_jid_fast;

/// The parts of a WhatsApp JID such as `5215512345678:3@s.whatsapp.net`.
#[napi(object)]
pub struct ParsedJid {
  pub user: String,
  pub server: String,
  pub agent: u8,
  pub device: u16,
  pub integrator: u16,
}

/// Splits a JID string into its parts. Throws `Invalid JID` on malformed input.
#[napi]
pub fn parse_jid(value: String) -> napi::Result<ParsedJid> {
  let parts =
    parse_jid_fast(&value).ok_or_else(|| napi::Error::from_reason("Invalid JID"))?;
  Ok(ParsedJid {
    user: parts.user.to_owned(),
    server: parts.server.to_owned(),
    agent: parts.agent,
    device: parts.device,
    integrator: parts.integrator,
  })
}
