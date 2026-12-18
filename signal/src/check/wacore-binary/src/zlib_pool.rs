use std::cell::RefCell;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use zlib_rs::{Inflate, InflateError, InflateFlush, Status};

/// zlib inflate wants a zlib header and the 32 KB LZ77 window.
const ZLIB_HEADER: bool = true;
const WINDOW_BITS: u8 = 15;

thread_local! {
    // Free-list of inflate state for [`decompress_zlib_pooled`]. zlib-rs
    // allocates the state and its 32 KB window as one block of roughly 47.5 KB.
    //
    // The output window is deliberately not part of the entry. It is the larger
    // allocation of the two and costs one malloc to recreate, where zlib state
    // costs an order of magnitude more, so retaining it bought little and left
    // 64 KB alive per thread for the process's lifetime after a single sync.
    static INFLATE_POOL: RefCell<Vec<Inflate>> = const { RefCell::new(Vec::new()) };
}

/// How many inflate states a thread parks between uses; see [`set_pool_retention`].
static POOL_RETENTION: AtomicUsize = AtomicUsize::new(DEFAULT_POOL_RETENTION);

/// One parked state per thread. Sequential inflates are the norm (a bootstrap
/// history sync inflates its blobs one after another, a connection its
/// compressed frames one at a time) and one parked entry is all that case ever
/// checks out, so a deeper pool only retains another ~47.5 KB per slot, per
/// thread that ever inflated anything, for the life of the process. Nested
/// readers still work; they just build their state instead of finding it parked.
const DEFAULT_POOL_RETENTION: usize = 1;

/// Set how many inflate states each thread keeps parked between uses.
///
/// Every inflate on a thread first checks its pool and, finding it empty,
/// builds a fresh state: one allocation of roughly 47.5 KB (zlib-rs allocates
/// the state and its 32 KB window together). The default of one keeps that
/// allocation resident on every thread that ever inflated anything, which is
/// what a host with memory to spare wants. A client whose whole heap is a few
/// hundred KB may prefer `0`: every inflate then pays the allocation and
/// releases it, so the ~47.5 KB is only ever held while something is actually
/// being inflated, at the cost of one large malloc per compressed frame.
///
/// Process-wide; takes effect on the next park. Lowering it does not evict
/// states already parked, see [`drain_pool`].
pub fn set_pool_retention(states_per_thread: usize) {
  POOL_RETENTION.store(states_per_thread, Ordering::Relaxed);
}

/// Build this thread's inflate state ahead of its first compressed payload.
///
/// The state is one ~47.5 KB allocation, and a heap that fragments as a
/// connection comes up may no longer have a hole that size by the time the
/// first large compressed frame is already sitting in it. Calling this on the
/// thread that will run the read loop, while the heap is still fresh, moves
/// that allocation to a moment it is known to succeed; the pool then hands the
/// same state to every inflate on this thread. A no-op when a state is already
/// parked, or when [`set_pool_retention`] is zero, since nothing would keep it.
pub fn warm_pool() {
  if POOL_RETENTION.load(Ordering::Relaxed) == 0 {
    return;
  }
  let parked = INFLATE_POOL.with(|p| !p.borrow().is_empty());
  if !parked {
    park(Inflate::new(ZLIB_HEADER, WINDOW_BITS));
  }
}

/// Release the inflate states this thread has parked, returning their memory.
///
/// The pool refills on the next inflate; this only matters on a target that
/// needs the ~47.5 KB back between connections.
pub fn drain_pool() {
  INFLATE_POOL.with(|p| p.borrow_mut().clear());
}

/// Number of inflate states this thread currently keeps parked.
pub fn parked_states() -> usize {
  INFLATE_POOL.with(|p| p.borrow().len())
}

/// A reset inflate state: the thread's parked one when there is one, built
/// otherwise. `reset` on checkout makes any prior stream state (including an
/// error the last user hit) moot.
fn checkout() -> Inflate {
  INFLATE_POOL.with(|p| p.borrow_mut().pop()).map_or_else(
    || Inflate::new(ZLIB_HEADER, WINDOW_BITS),
    |mut decomp| {
      decomp.reset(ZLIB_HEADER);
      decomp
    },
  )
}

/// Return a state to this thread's pool, or drop it once the pool is full.
fn park(decomp: Inflate) {
  INFLATE_POOL.with(|p| {
    let mut pool = p.borrow_mut();
    if pool.len() < POOL_RETENTION.load(Ordering::Relaxed) {
      pool.push(decomp);
    }
  });
}

/// Inflate into the vector's spare capacity, then keep only the bytes the
/// inflate produced. The spare region is zero-filled first so the inflate can
/// write into an initialized slice without `unsafe`; for protocol-sized frames
/// that fill is a few hundred nanoseconds.
fn inflate_into_spare(
  inflate: &mut Inflate,
  input: &[u8],
  out: &mut Vec<u8>,
  flush: InflateFlush,
) -> Result<Status, InflateError> {
  let len = out.len();
  out.resize(out.capacity(), 0);
  let before = inflate.total_out();
  let status = inflate.decompress(input, &mut out[len..], flush);
  let produced = (inflate.total_out() - before) as usize;
  out.truncate(len + produced);
  status
}

/// Grow the output buffer by projecting the decompressed size from the
/// expansion ratio observed so far, instead of blind capacity doubling. A
/// high-ratio stream (the up-front `2x compressed` guess undershot) then
/// converges in one or two reallocations sized near the real total, rather
/// than a doubling chain whose copies and final overshoot dominate both the
/// allocated-bytes count and the peak.
fn grow_by_observed_ratio(
  scratch: &mut Vec<u8>,
  decompressor: &Inflate,
  compressed_len: usize,
  cap: usize,
) {
  let consumed = decompressor.total_in() as usize;
  let produced = decompressor.total_out() as usize;
  let remaining_in = compressed_len.saturating_sub(consumed) as u64;
  let projected = if consumed > 0 && produced > 0 {
    // 9/8 margin: early bytes compress worse than the warmed-up tail, so
    // the observed ratio slightly underestimates the remainder.
    ((produced as u64).saturating_mul(remaining_in) / consumed as u64).saturating_mul(9) / 8
  } else {
    0
  };
  // Floor at the doubling step: small payloads (protocol nodes) keep their
  // old growth exactly; the projection only ever grows MORE, for the
  // high-ratio multi-MB streams it exists for.
  let min_grow = scratch.capacity().max(4096);
  let want = (projected.min(usize::MAX as u64) as usize)
    .max(min_grow)
    .min(cap - scratch.len());
  scratch.reserve(want);
}

/// Decompress zlib data using a pooled decompressor.
///
/// Reuses the per-thread `zlib_rs::Inflate` state (~47.5 KB) across calls; see
/// [`set_pool_retention`]. The output buffer is returned to the caller
/// (zero-copy), so it is sized up-front from the compressed length to avoid
/// repeated doubling reallocations while it grows to the decompressed size.
pub fn decompress_zlib_pooled(compressed: &[u8], max_size: u64) -> io::Result<Vec<u8>> {
  let mut decompressor = checkout();
  let result = decompress_with(&mut decompressor, compressed, max_size);
  park(decompressor);
  result
}

fn decompress_with(
  decompressor: &mut Inflate,
  compressed: &[u8],
  max_size: u64,
) -> io::Result<Vec<u8>> {
  // Cap output growth to max_size + 1 so we detect oversized payloads
  // without allocating unbounded memory from a compressed bomb.
  let cap = (max_size as usize).saturating_add(1);

  // Pre-size the output near the likely decompressed size to avoid the
  // repeated doubling reallocations the old 64 KB upper clamp forced for
  // every multi-MB history-sync chunk. 2x the compressed length is a
  // conservative first guess (zlib here compresses ~2-5x): it rarely
  // overshoots the real size, so it cuts reallocations without inflating
  // peak memory. Bounded by `cap` so a bad guess can't exceed the limit;
  // the floor also bows to `cap` because callers now pass exact (possibly
  // tiny) decompressed sizes as the limit, where a fixed 4096 floor would
  // invert the clamp and panic.
  let floor = 4096.min(cap);
  let estimated = compressed.len().saturating_mul(2).clamp(floor, cap);
  let mut scratch = Vec::with_capacity(estimated);

  let mut input_offset = 0;
  loop {
    // Enforce cap before we grow the buffer for the next inflate call
    if scratch.len() >= cap {
      return Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("decompressed payload exceeds {max_size} bytes"),
      ));
    }

    let prev_in = decompressor.total_in();
    let prev_out = decompressor.total_out();

    let status = inflate_into_spare(
      decompressor,
      &compressed[input_offset..],
      &mut scratch,
      InflateFlush::Finish,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.as_str()))?;

    input_offset = decompressor.total_in() as usize;

    if scratch.len() as u64 > max_size {
      return Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("decompressed payload exceeds {max_size} bytes"),
      ));
    }

    match status {
      Status::StreamEnd => break,
      Status::Ok => {
        grow_by_observed_ratio(&mut scratch, decompressor, compressed.len(), cap);
      }
      Status::BufError => {
        if decompressor.total_in() == prev_in && decompressor.total_out() == prev_out {
          return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zlib stream truncated (no progress)",
          ));
        }
        grow_by_observed_ratio(&mut scratch, decompressor, compressed.len(), cap);
      }
    }
  }

  Ok(scratch)
}

/// Fixture support shared by this crate's test modules.
#[cfg(test)]
pub(crate) mod test_support {
  /// A zlib stream carrying `data` verbatim in stored (uncompressed) deflate
  /// blocks, hand-built so the fixture costs no compressor.
  ///
  /// A real compressor cannot be used under Miri: zlib-rs's *deflate* state
  /// frees its buffers from `deflate::end` while a `&mut` into them is still
  /// protected, which Miri rejects. That is the compression half, which this
  /// crate never runs (inflate is the whole production path), so the fixture
  /// side steps around it rather than the tests being dropped from the
  /// Miri gate. Blocks are 64 KB at most, so longer data spans several.
  pub(crate) fn stored_zlib(data: &[u8]) -> Vec<u8> {
    // 0x78 0x01: deflate, 32 KB window, and (0x78 << 8 | 0x01) % 31 == 0 as
    // the header check requires.
    let mut out = vec![0x78, 0x01];
    let mut blocks = data.chunks(u16::MAX as usize).peekable();
    if blocks.peek().is_none() {
      out.extend_from_slice(&[0x01, 0, 0, 0xff, 0xff]);
    }
    while let Some(block) = blocks.next() {
      let len = block.len() as u16;
      // BFINAL on the last block, BTYPE=00 (stored), then the
      // byte-aligned LEN/!LEN pair.
      out.push(u8::from(blocks.peek().is_none()));
      out.extend_from_slice(&len.to_le_bytes());
      out.extend_from_slice(&(!len).to_le_bytes());
      out.extend_from_slice(block);
    }

    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
      a = (a + byte as u32) % 65521;
      b = (b + a) % 65521;
    }
    out.extend_from_slice(&(((b << 16) | a).to_be_bytes()));
    out
  }
}

#[cfg(test)]
mod tests {
  use super::test_support::stored_zlib;
  use super::*;
  use flate2::Compression;
  use flate2::write::ZlibEncoder;
  use std::io::Write;

  fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
  }

  fn varied(n: usize) -> Vec<u8> {
    let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..n)
      .map(|_| {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s >> 24) as u8
      })
      .collect()
  }

  #[test]
  #[cfg_attr(miri, ignore)]
  fn pooled_high_ratio_stream_roundtrips() {
    // ~50x expansion: the 2x up-front guess undershoots badly, so this
    // exercises the ratio-projected growth path end to end.
    let original: Vec<u8> = (0..4_000_000u32).map(|i| ((i / 1024) % 7) as u8).collect();
    let compressed = zlib(&original);
    assert!(
      compressed.len() < original.len() / 20,
      "fixture not high-ratio"
    );
    let out = decompress_zlib_pooled(&compressed, 64 * 1024 * 1024).unwrap();
    assert_eq!(out, original);
    // The projection should land near the real size, not at a doubling
    // overshoot far past it.
    assert!(
      out.capacity() < original.len() * 2,
      "capacity {} vs data {}",
      out.capacity(),
      original.len()
    );
  }

  #[test]
  #[cfg_attr(miri, ignore)]
  fn pooled_roundtrip_large_input() {
    let original = varied(100_000);
    let compressed = zlib(&original);
    let one_shot = decompress_zlib_pooled(&compressed, 64 * 1024 * 1024).unwrap();
    assert_eq!(one_shot, original);
  }

  #[test]
  fn pooled_roundtrip_small_input() {
    let original = varied(1024);
    let compressed = stored_zlib(&original);
    assert_eq!(
      decompress_zlib_pooled(&compressed, 64 * 1024).unwrap(),
      original
    );
  }

  #[test]
  fn truncated_or_corrupt_stream_errors_and_the_pool_still_works() {
    let original = varied(1024);
    let compressed = stored_zlib(&original);
    assert!(decompress_zlib_pooled(&compressed[..compressed.len() - 300], 64 * 1024).is_err());

    let mut corrupt = compressed.clone();
    corrupt[2] = 0x07; // reserved block type
    assert!(decompress_zlib_pooled(&corrupt, 64 * 1024).is_err());

    // The state parked after the failures is reset on the next checkout.
    assert_eq!(
      decompress_zlib_pooled(&compressed, 64 * 1024).unwrap(),
      original
    );
  }

  #[test]
  fn pooled_enforces_max() {
    let compressed = stored_zlib(&vec![0u8; 100_000]);
    assert!(decompress_zlib_pooled(&compressed, 4096).is_err());
  }
}
