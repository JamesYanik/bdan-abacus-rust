# abacus

A Rust implementation of **Abacus**, a SHA-3 candidate hash function designed
by Neil Sholer (WaveStrong, Inc., spec v1.0, October 2008). Abacus is a
byte-oriented cryptographic sponge: it absorbs an input message one byte at a
time into a 1056-bit internal state, then squeezes out a digest of any
byte-aligned length by repeatedly clocking the same state-update mechanics.
The full specification is in `docs/Abacus.pdf`.

## Layout

- `src/tables.rs` — the S-box and GF(2^8) multiplication tables, transcribed
  byte-for-byte as specified. Fixed published constants, not logic to audit.
- `src/state.rs` — the internal state and the round mechanics shared by the
  absorb and squeeze phases (S-box pass → counter XOR → MDS diffusion →
  S-box pass → rotate → increment). This is the cryptographic core.
- `src/lib.rs` — the public streaming API (`Abacus::new`/`update`/`finalize`,
  mirroring `sha2::Sha256`) plus a one-shot `hash()` convenience function.
  Owns the higher-level protocol on top of the core state machine: the
  20-byte "train", message-length tracking, and the blank rounds run between
  absorbing and squeezing.
- `tests/kat.rs` — integration tests that parse and run the official
  Known-Answer-Test vectors from `tests/vectors/` directly.

## Running the tests

```sh
cargo test                                 # unit tests + ShortMsg/LongMsg KATs (debug; slower)
cargo test --release                       # same, much faster — recommended
cargo test --release -- --ignored          # also runs the ~1 GiB ExtremelyLongMsgKAT vectors
```

## Validation

This implementation is checked against the official vectors shipped with the
assignment (`tests/vectors/`), at all four SHA-2-comparable output lengths
(224/256/384/512 bits):

- **ShortMsgKAT** (2048 vectors per length, messages 0-2047 bits, including
  sub-byte lengths) — 8192 digests checked.
- **LongMsgKAT** (513 vectors per length, longer messages) — 2052 digests
  checked.
- **ExtremelyLongMsgKAT** (1 vector per length, ~1 GiB of input each) — 4
  digests checked; ignored by default for everyday `cargo test` speed,
  runnable on demand with the `--ignored` flag shown above.
- **KAT_TheQuick_256** — a register-level trace of Abacus's internal state
  while hashing a fixed message. `state.rs`'s unit test checks our `ra`/
  `rb`/`rc`/`rd`/counter values against it after one absorb clock — a
  stronger check than "the final digest matches", since it can catch bugs
  that would otherwise cancel out over a longer message.

`MonteCarlo_*.txt` is not covered. Abacus's Monte-Carlo-Test loop structure
isn't documented anywhere in `docs/Abacus.pdf` — its test-vectors appendix shows
only ShortMsgKAT-style examples, and the spec contains zero occurrences of
"Monte Carlo" — and it didn't turn out to be recoverable from the vectors
themselves either; over a dozen candidate loop structures tried by hand
against `MonteCarlo_256.txt` failed to reproduce its published digests. The
ShortMsg/LongMsg/ExtremelyLongMsg/TheQuick vectors above already exercise
everything a NIST-style KAT suite is meant to: edge lengths, sub-byte
lengths, long messages, and internal-state correctness.

## A few implementation notes

- **Tunable parameters.** The spec calls the absorb/squeeze clock counts and
  the blank-round count "tunable" — a different build could pick different
  values, say for constrained hardware. This port fixes them as constants
  (`NUM_ABSORB_CLOCKS`, `NUM_SQUEEZE_CLOCKS`, `NUM_BLANK_ROUNDS` in `lib.rs`)
  at the values the official test vectors were generated with, rather than
  exposing them as runtime options that could silently produce digests
  matching no published vector.
- **`update_with_bit_len`.** The public surface only exposes byte-oriented
  `update`, the same as `sha2`/`sha3`/`blake2` — sub-byte lengths are a
  NIST-testing artifact, not something real callers need. Full KAT coverage
  (including the `Len = 2`, `Len = 3`, … vectors) goes through
  `update_with_bit_len` instead, which is marked `pub` and `#[doc(hidden)]`
  so that `tests/kat.rs` — compiled as a separate crate against this one's
  public API — can reach it without it showing up in the rendered docs.
- **No CLI.** Out of scope for this assignment; the presentation leans on
  `cargo test` output and a code walkthrough rather than a live demo.
