#![no_std]

pub const SLACK: usize = 0;

#[inline]
pub fn from_utf8(bytes: &[u8]) -> Option<&str> {
    core::str::from_utf8(bytes).ok()
}

#[inline]
pub fn verify(bytes: &[u8]) -> bool {
    core::str::from_utf8(bytes).is_ok()
}

/// Same as [`verify`] on `bytes[range]`, with bounds checking.
///
/// The `unsafe fn` signature is kept only because the upstream `buffa` crate
/// calls this function inside an `unsafe` block. The body does nothing unsafe:
/// it slices with bounds checks and validates with `core::str::from_utf8`.
#[inline]
pub unsafe fn verify_with_slack(bytes: &[u8], range: core::ops::Range<usize>) -> bool {
    verify(&bytes[range])
}
