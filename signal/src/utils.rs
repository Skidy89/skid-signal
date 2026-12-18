use curve25519_dalek::{EdwardsPoint, MontgomeryPoint, Scalar};
use sha2::{Digest, Sha512};

pub fn nonce_rnd(sk: &[u8; 32], msg: &[u8], rnd: &[u8]) -> Scalar {
  let mut h = Sha512::new();
  h.update([0xfeu8]);
  h.update([0xffu8; 31]);
  h.update(sk);
  h.update(msg);
  h.update(rnd);
  let digest: [u8; 64] = h.finalize().into();
  Scalar::from_bytes_mod_order_wide(&digest)
}
pub fn challenge(r: &[u8; 32], a: &[u8; 32], msg: &[u8]) -> Scalar {
  let mut h = Sha512::new();
  h.update(r);
  h.update(a);
  h.update(msg);
  let digest: [u8; 64] = h.finalize().into();
  Scalar::from_bytes_mod_order_wide(&digest)
}

#[inline(always)]
pub fn clamp_priv_key(priv_key: &mut [u8; 32]) -> [u8; 32] {
  priv_key[0] &= 248;
  priv_key[31] &= 127;
  priv_key[31] |= 64;
  *priv_key
}
pub fn unclamp_priv_key(priv_key: &mut [u8; 32]) -> [u8; 32] {
  priv_key[0] |= 7;
  priv_key[31] &= 127;
  priv_key[31] |= 64;
  *priv_key
}

pub fn scrub_pub_key(pub_key: &[u8]) -> Result<[u8; 32], &'static str> {
  if pub_key.len() != 32 && pub_key.len() != 33 {
    return Err("Invalid public key length");
  }
  let slice = match pub_key {
    key if key.len() == 32 => key,
    [5, key @ ..] if key.len() == 32 => {
      return Ok(key.try_into().unwrap());
    }
    _ => return Err("Invalid public key length or version byte"),
  };

  Ok(slice.try_into().unwrap())
}
pub fn check_len(key: &[u8], expected_len: usize, name: &'static str) -> Result<(), String> {
  let len = key.len();

  if len != expected_len {
    return Err(format!(
      "Invalid length for {name}: expected {expected_len}, got {len}"
    ));
  }

  Ok(())
}
pub fn pubkey_montgomery_to_edwards(pk: &[u8; 32], sign_bit: u8) -> Option<EdwardsPoint> {
  let mp = MontgomeryPoint(*pk);
  mp.to_edwards(sign_bit)
}
/// `a * B` on Ed25519, compressed. Uses the precomputed basepoint table,
/// several times faster than a generic point multiplication.
pub fn base_mult_scalar(a: &Scalar) -> [u8; 32] {
  let p = EdwardsPoint::mul_base(a);
  p.compress().to_bytes()
}
