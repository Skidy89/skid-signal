use napi::bindgen_prelude::*;
use napi_derive::napi;
use wacore_voip::voip::{
  AudioConfig, AudioFormat, CallConfig, CallDirection, CallEngine as CoreCallEngine, CallEvent,
  Input, Output, TxIdSource, NEVER,
};

fn js_err(error: impl std::fmt::Display) -> napi::Error {
  napi::Error::from_reason(error.to_string())
}

pub(crate) struct RandomTxIds;

impl TxIdSource for RandomTxIds {
  fn next_tx_id(&mut self) -> [u8; 12] {
    rand::random()
  }
}

#[napi(object)]
pub struct VoipConfig {
  pub call_id: String,
  pub direction: String,
  pub self_lid: String,
  pub peer_lid: String,
  pub call_key: Buffer,
  pub ssrc: u32,
  pub relay_token: Buffer,
  pub auth_token: Option<Buffer>,
  pub relay_ip: String,
  pub relay_port: u16,
  pub integrity_key: Buffer,
  pub warp_mi_tag_len: u32,
  pub enable_media: bool,
  pub enable_video: bool,
  pub enable_sframe: bool,
  pub audio: Option<String>,
}

#[napi(object)]
pub struct VoipOutput {
  pub kind: i32,
  pub data: Option<Buffer>,
  pub pcm: Option<Int16Array>,
  pub address: Option<String>,
  pub event: Option<String>,
  pub timeout: Option<f64>,
}

const OUT_TIMEOUT: i32 = 0;
const OUT_TRANSMIT: i32 = 1;
const OUT_PLAYOUT: i32 = 2;
const OUT_EVENT: i32 = 3;
const OUT_VIDEO: i32 = 4;
const OUT_OTHER: i32 = 5;
const OUT_ENCODED: i32 = 6;
const OUT_RECONNECT: i32 = 7;

#[napi]
pub struct CallEngine {
  inner: CoreCallEngine,
  last_timeout: Option<f64>,
  last_event_code: i32,
}

#[napi]
impl CallEngine {
  pub(crate) fn from_core(inner: CoreCallEngine) -> Self {
    Self {
      inner,
      last_timeout: None,
      last_event_code: -1,
    }
  }

  pub(crate) fn core_mut(&mut self) -> &mut CoreCallEngine {
    &mut self.inner
  }
  #[napi(factory)]
  pub fn create(config: VoipConfig) -> napi::Result<Self> {
    let direction = match config.direction.as_str() {
      "incoming" => CallDirection::Incoming,
      "outgoing" => CallDirection::Outgoing,
      value => {
        return Err(js_err(format!(
          "direction must be incoming|outgoing, got {value:?}"
        )))
      }
    };
    let audio = match config.audio.as_deref() {
      Some("opus") => AudioConfig::encoded(AudioFormat::OPUS_16KHZ_60MS),
      Some("mlow") | None => AudioConfig::MLOW_PCM,
      Some(value) => return Err(js_err(format!("audio must be mlow|opus, got {value:?}"))),
    };
    let core_config = CallConfig {
      call_id: config.call_id,
      direction,
      self_lid: config.self_lid,
      peer_lid: config.peer_lid,
      call_key: config.call_key.to_vec(),
      ssrc: config.ssrc,
      audio,
      relay_token: config.relay_token.to_vec(),
      auth_token: config
        .auth_token
        .map(|token| token.to_vec())
        .unwrap_or_default(),
      relay_ip: config.relay_ip,
      relay_port: config.relay_port,
      integrity_key: config.integrity_key.to_vec(),
      warp_mi_tag_len: usize::try_from(config.warp_mi_tag_len)
        .map_err(|_| js_err("warpMiTagLen is out of range"))?,
      enable_media: config.enable_media,
      enable_video: config.enable_video,
      enable_sframe: config.enable_sframe,
    };
    CoreCallEngine::new(core_config, Box::new(RandomTxIds))
      .map(|inner| Self {
        inner,
        last_timeout: None,
        last_event_code: -1,
      })
      .map_err(js_err)
  }

  #[napi]
  pub fn start(&mut self, now: f64, wallclock_ms: f64) -> napi::Result<()> {
    self.inner.start(
      as_millis(now, "now")?,
      as_millis(wallclock_ms, "wallclockMs")?,
    );
    Ok(())
  }

  #[napi]
  pub fn handle_relay_packet(&mut self, now: f64, packet: Buffer) -> napi::Result<()> {
    self
      .inner
      .handle_input(as_millis(now, "now")?, Input::RelayPacket(&packet));
    Ok(())
  }

  #[napi]
  pub fn handle_mic_frame(&mut self, now: f64, pcm: Int16Array) -> napi::Result<()> {
    self
      .inner
      .handle_input(as_millis(now, "now")?, Input::MicFrame(&pcm));
    Ok(())
  }

  #[napi]
  pub fn handle_encoded_audio(&mut self, now: f64, payload: Buffer) -> napi::Result<()> {
    self
      .inner
      .handle_input(as_millis(now, "now")?, Input::EncodedAudio(&payload));
    Ok(())
  }

  #[napi]
  pub fn handle_video_frame(&mut self, now: f64, frame: Buffer) -> napi::Result<()> {
    self
      .inner
      .handle_input(as_millis(now, "now")?, Input::VideoFrame(&frame));
    Ok(())
  }

  #[napi]
  pub fn handle_timeout(&mut self, now: f64) -> napi::Result<()> {
    self
      .inner
      .handle_input(as_millis(now, "now")?, Input::Timeout);
    Ok(())
  }

  #[napi]
  pub fn relay_reconnected(&mut self, now: f64) -> napi::Result<()> {
    self.inner.relay_reconnected(as_millis(now, "now")?);
    Ok(())
  }

  #[napi]
  pub fn poll_output(&mut self) -> VoipOutput {
    let output = self.inner.poll_output();
    self.convert_output(output)
  }

  pub(crate) fn convert_output(&mut self, output: Output) -> VoipOutput {
    let result = match output {
      Output::Timeout(deadline) => {
        self.last_timeout = (deadline != NEVER).then_some(deadline as f64);
        self.last_event_code = -1;
        VoipOutput {
          kind: OUT_TIMEOUT,
          data: None,
          pcm: None,
          address: None,
          event: None,
          timeout: self.last_timeout,
        }
      }
      Output::Transmit(data) | Output::RetransmitVideo(data) => {
        self.last_timeout = None;
        self.last_event_code = -1;
        VoipOutput {
          kind: OUT_TRANSMIT,
          data: Some(Buffer::from(match data.try_into_mut() {
            Ok(data) => data.into(),
            Err(data) => data.to_vec(),
          })),
          pcm: None,
          address: None,
          event: None,
          timeout: None,
        }
      }
      Output::Playout(pcm) => {
        self.last_timeout = None;
        self.last_event_code = -1;
        VoipOutput {
          kind: OUT_PLAYOUT,
          data: None,
          pcm: Some(pcm.into()),
          address: None,
          event: None,
          timeout: None,
        }
      }
      Output::EncodedAudio(frame) => {
        self.last_timeout = None;
        self.last_event_code = -1;
        VoipOutput {
          kind: OUT_ENCODED,
          data: Some(Buffer::from(match frame.data.try_into_mut() {
            Ok(data) => data.into(),
            Err(data) => data.to_vec(),
          })),
          pcm: None,
          address: None,
          event: None,
          timeout: None,
        }
      }
      Output::VideoPlayout(frame) => {
        self.last_timeout = None;
        self.last_event_code = -1;
        VoipOutput {
          kind: OUT_VIDEO,
          data: Some(Buffer::from(frame.data)),
          pcm: None,
          address: None,
          event: None,
          timeout: None,
        }
      }
      Output::Event(event) => {
        self.last_timeout = None;
        self.last_event_code = match &event {
          CallEvent::RelayAllocateFailed(code) => *code as i32,
          _ => -1,
        };
        VoipOutput {
          kind: OUT_EVENT,
          data: None,
          pcm: None,
          address: None,
          event: Some(format!("{event:?}")),
          timeout: None,
        }
      }
      Output::ReconnectRelay(address) => {
        self.last_timeout = None;
        self.last_event_code = -1;
        VoipOutput {
          kind: OUT_RECONNECT,
          data: None,
          pcm: None,
          address: Some(address.to_string()),
          event: None,
          timeout: None,
        }
      }
      _ => {
        self.last_timeout = None;
        self.last_event_code = -1;
        VoipOutput {
          kind: OUT_OTHER,
          data: None,
          pcm: None,
          address: None,
          event: None,
          timeout: None,
        }
      }
    };
    result
  }

  #[napi]
  pub fn poll_outputs(&mut self, max: u32) -> Vec<VoipOutput> {
    let mut outputs = Vec::new();
    for _ in 0..max.min(64) {
      let output = self.poll_output();
      let drained = output.kind == OUT_TIMEOUT;
      outputs.push(output);
      if drained {
        break;
      }
    }
    outputs
  }

  #[napi]
  pub fn media_stats(&self) -> String {
    format!("{:?}", self.inner.media_stats())
  }

  #[napi]
  pub fn poll_timeout(&self) -> Option<f64> {
    self
      .inner
      .poll_timeout()
      .filter(|value| *value != NEVER)
      .map(|value| value as f64)
  }

  #[napi]
  pub fn enable_video(&mut self, gated: bool) -> bool {
    if gated {
      self.inner.enable_video_gated()
    } else {
      self.inner.enable_video()
    }
  }

  #[napi]
  pub fn disable_video(&mut self) {
    self.inner.disable_video();
  }

  #[napi]
  pub fn is_video_enabled(&self) -> bool {
    self.inner.is_video_enabled()
  }

  #[napi]
  pub fn rekey_recv(&mut self, answering_peer_lid: String) -> bool {
    self.inner.rekey_recv(&answering_peer_lid)
  }

  #[napi(js_name = applyGroupEpoch)]
  pub fn apply_group_epoch(
    &mut self,
    transaction_id: u32,
    epoch_key: &[u8],
  ) -> napi::Result<String> {
    // Borrowed, not copied: a Rust-side copy of the epoch key would be one more secret to wipe.
    self
      .inner
      .apply_group_raw_epoch(transaction_id, epoch_key)
      .map(|result| format!("{result:?}"))
      .map_err(js_err)
  }

  #[napi]
  pub fn is_allocated(&self) -> bool {
    self.inner.is_allocated()
  }

  #[napi]
  pub fn is_terminated(&self) -> bool {
    self.inner.is_terminated()
  }

  #[napi]
  pub fn last_timeout(&self) -> Option<f64> {
    self.last_timeout
  }

  #[napi]
  pub fn event_code(&self) -> i32 {
    self.last_event_code
  }
}

fn as_millis(value: f64, name: &str) -> napi::Result<u64> {
  if !value.is_finite() || value < 0.0 || value > u64::MAX as f64 {
    return Err(js_err(format!(
      "{name} must be a finite non-negative millisecond value"
    )));
  }
  Ok(value as u64)
}

#[cfg(test)]
mod tests {
  use wacore_voip::voip::mlow::{MlowDecoder, MlowEncoder};

  /// FNV-1a over every encoded byte and every decoded sample of a deterministic 60-frame stream.
  /// The MLow codec is a bit-exact port, so any speed change must leave this value untouched.
  fn mlow_stream_digest() -> u64 {
    let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |value: u64| digest = (digest ^ value).wrapping_mul(0x0100_0000_01b3);
    let mut encoder = MlowEncoder::new();
    let mut decoder = MlowDecoder::new();
    let mut packet = Vec::new();
    let mut seed: u32 = 12_345;
    for frame in 0..60 {
      let pcm: Vec<i16> = (0..960)
        .map(|i| {
          seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
          let noise = i32::from((seed >> 16) as i16) / 16;
          let t = (frame * 960 + i) as f32;
          let tone = (8000.0 * (t * 0.07).sin() * (1.0 + 0.5 * (t * 0.0013).sin())) as i32;
          (tone + noise).clamp(-32_768, 32_767) as i16
        })
        .collect();
      encoder
        .encode_i16_into(&pcm, &mut packet)
        .expect("one 60 ms frame");
      packet.iter().for_each(|&byte| mix(u64::from(byte)));
      decoder
        .decode(&packet)
        .iter()
        .for_each(|sample| mix(u64::from(sample.to_bits())));
    }
    digest
  }

  #[test]
  fn mlow_stream_is_bit_exact() {
    assert_eq!(mlow_stream_digest(), 0x3a81_dfd9_24f8_b8bf);
  }
}
