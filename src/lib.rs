//! A Rust implementation of Abacus, a SHA-3 candidate hash function designed
//! by Neil Sholer (WaveStrong, Inc.). Abacus is a byte-oriented cryptographic
//! sponge: it absorbs a message one byte at a time into a 1056-bit internal
//! state, then squeezes out a digest of any byte-aligned length. The full
//! specification is in `docs/Abacus.pdf`.
//!
//! ```
//! use abacus::Abacus;
//!
//! let mut hasher = Abacus::new(256).unwrap();
//! hasher.update(b"hello world");
//! let digest = hasher.finalize();
//! assert_eq!(digest.len(), 32);
//! ```

mod state;
mod tables;

use state::AbacusState;

/// Passes over each input byte during the absorb phase. Fixed at 1 — the
/// value that produces digests matching the published test vectors. See
/// the crate README for why this isn't exposed as a runtime option.
const NUM_ABSORB_CLOCKS: usize = 1;

/// Passes over each output byte during the squeeze phase. Fixed at 1, for
/// the same reason as [`NUM_ABSORB_CLOCKS`].
const NUM_SQUEEZE_CLOCKS: usize = 1;

/// Null-byte absorb clocks run between the absorb and squeeze phases.
/// Fixed at 135, the value the published test vectors were generated with.
const NUM_BLANK_ROUNDS: usize = 135;

/// Errors that can occur when constructing an [`Abacus`] hasher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbacusError {
    /// `hash_bit_len` was zero or not a multiple of 8. Carries the
    /// rejected value.
    InvalidHashLength(usize),
}

impl std::fmt::Display for AbacusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AbacusError::InvalidHashLength(bits) => write!(
                f,
                "invalid Abacus hash length: {bits} bits (must be greater than zero and a multiple of 8)"
            ),
        }
    }
}

impl std::error::Error for AbacusError {}

/// A streaming Abacus hasher. Construct with [`Abacus::new`], feed data with
/// [`Abacus::update`] — any number of times, in any chunk sizes, since the
/// digest depends only on the concatenation of everything absorbed — then
/// consume it with [`Abacus::finalize`] to obtain the digest. The shape
/// mirrors `sha2::Sha256`.
pub struct Abacus {
    state: AbacusState,
    hash_byte_len: usize,
    total_msg_len_bits: u128,
    train: [u8; 20],
}

impl Abacus {
    /// Creates a hasher that produces `hash_bit_len`-bit digests.
    /// `hash_bit_len` must be greater than zero and a multiple of 8 — Abacus
    /// itself is length-agnostic, but the four SHA-2-comparable lengths it
    /// targets are 224, 256, 384, and 512.
    ///
    /// Initializes the internal state, then builds and absorbs the initial
    /// 20-byte "train": `HASH_LEN_BITS` (4 bytes, big-endian) followed by 16
    /// zero bytes standing in for `MSG_LEN_BITS`, which isn't known until
    /// `finalize` fills it in later. This prefix doesn't count toward the
    /// tracked message length.
    pub fn new(hash_bit_len: usize) -> Result<Self, AbacusError> {
        if hash_bit_len == 0 || hash_bit_len % 8 != 0 {
            return Err(AbacusError::InvalidHashLength(hash_bit_len));
        }

        let mut train = [0u8; 20];
        train[0..4].copy_from_slice(&(hash_bit_len as u32).to_be_bytes());
        // train[4..20] (MSG_LEN_BITS) stays zero here; finalize() rebuilds
        // it with the real total once the message has been seen.

        let mut hasher = Abacus {
            state: AbacusState::new(),
            hash_byte_len: hash_bit_len / 8,
            total_msg_len_bits: 0,
            train,
        };

        let prepend_train = hasher.train;
        hasher.absorb_bytes(&prepend_train, prepend_train.len() * 8, false);

        Ok(hasher)
    }

    /// Absorbs more message data. Can be called any number of times with any
    /// chunk sizes — splitting a message across calls produces the same
    /// digest as passing it all at once.
    pub fn update(&mut self, data: &[u8]) {
        let bit_len = data.len() * 8;
        self.absorb_bytes(data, bit_len, true);
    }

    /// Consumes the hasher and returns the digest (`hash_bit_len / 8` bytes).
    ///
    /// Rebuilds the 20-byte train with the now-known `MSG_LEN_BITS` filled
    /// in and absorbs it as a suffix, runs [`NUM_BLANK_ROUNDS`] null-byte
    /// absorb clocks, then squeezes one output byte at a time until the
    /// digest is full.
    pub fn finalize(mut self) -> Vec<u8> {
        let mut append_train = self.train;
        append_train[4..20].copy_from_slice(&self.total_msg_len_bits.to_be_bytes());
        self.absorb_bytes(&append_train, append_train.len() * 8, false);

        let blank_rounds = [0u8; NUM_BLANK_ROUNDS];
        self.absorb_bytes(&blank_rounds, blank_rounds.len() * 8, false);

        let mut digest = Vec::with_capacity(self.hash_byte_len);
        for _ in 0..self.hash_byte_len {
            let mut byte = 0u8;
            for _ in 0..NUM_SQUEEZE_CLOCKS {
                byte = self.state.squeeze();
            }
            digest.push(byte);
        }
        digest
    }

    /// Absorbs `data`, treating it as exactly `bit_len` bits rather than
    /// `data.len() * 8` — Abacus's interface is specified down to the bit,
    /// so a message can end partway through its final byte. When
    /// `track_length` is set, `bit_len` folds into the running total used
    /// to build the trailing train; it's skipped for the train and
    /// blank-round bytes, which aren't message content.
    fn absorb_bytes(&mut self, data: &[u8], bit_len: usize, track_length: bool) {
        if track_length {
            self.total_msg_len_bits = self.total_msg_len_bits.wrapping_add(bit_len as u128);
        }
        let byte_len = (bit_len + 7) / 8;
        for &byte in &data[..byte_len] {
            for _ in 0..NUM_ABSORB_CLOCKS {
                self.state.absorb(byte);
            }
        }
    }

    /// Absorbs `data` as exactly `bit_len` bits of message, counting toward
    /// the tracked total — the bit-granular counterpart to `update`, for
    /// callers that need to end a message partway through a byte. Marked
    /// `pub` and `#[doc(hidden)]` — kept out of the rendered docs but still
    /// reachable — because `tests/` compiles against this crate as an
    /// external dependency and can't otherwise see past `pub(crate)`.
    #[doc(hidden)]
    pub fn update_with_bit_len(&mut self, data: &[u8], bit_len: usize) {
        self.absorb_bytes(data, bit_len, true);
    }
}

/// Computes the Abacus digest of `data` in one call — equivalent to
/// `Abacus::new(hash_bit_len)?.update(data)` followed by `.finalize()`.
pub fn hash(hash_bit_len: usize, data: &[u8]) -> Result<Vec<u8>, AbacusError> {
    let mut hasher = Abacus::new(hash_bit_len)?;
    hasher.update(data);
    Ok(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_hash_length() {
        assert!(matches!(Abacus::new(0), Err(AbacusError::InvalidHashLength(0))));
    }

    #[test]
    fn rejects_non_byte_aligned_hash_length() {
        assert!(matches!(Abacus::new(255), Err(AbacusError::InvalidHashLength(255))));
    }
}
