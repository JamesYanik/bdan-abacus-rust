//! Abacus's internal state and the round logic shared by the absorb and
//! squeeze phases. Message framing (length tracking, padding, and the rest
//! of the streaming protocol) lives one level up in `Abacus` — see
//! `lib.rs`. This module is just the cryptographic core underneath it.

use crate::tables::{GF_MULT2, GF_MULT3, SBOX};

/// The 1056-bit state Abacus carries between clocks: a one-byte chaining
/// variable, three rolling registers of different lengths, four counters
/// with pairwise-coprime moduli, and an output-feedback byte.
pub(crate) struct AbacusState {
    ra: u8,
    rb: [u8; 5],
    rc: [u8; 37],
    rd: [u8; 89],
    c1: u8,
    c2: u8,
    c3: u8,
    c4: u8,
    out: u8,
}

impl AbacusState {
    /// Seeds the registers from the first 132 S-box entries, split across
    /// `ra`, `rb`, `rc`, and `rd`, and zeroes the counters and `out`.
    pub(crate) fn new() -> Self {
        let mut rc = [0u8; 37];
        rc.copy_from_slice(&SBOX[6..43]);
        let mut rd = [0u8; 89];
        rd.copy_from_slice(&SBOX[43..132]);

        AbacusState {
            ra: SBOX[0],
            rb: [SBOX[1], SBOX[2], SBOX[3], SBOX[4], SBOX[5]],
            rc,
            rd,
            c1: 0,
            c2: 0,
            c3: 0,
            c4: 0,
            out: 0,
        }
    }

    /// One round of the update shared by absorb and squeeze: mix each
    /// register tap with `input_byte` (the message byte while absorbing,
    /// `out` while squeezing) and a counter, run it through the S-box,
    /// diffuse through the MDS matrix, then substitute again. Rotation and
    /// counter increments are left to the caller, since `squeeze` needs the
    /// post-round register values before they rotate.
    fn round(&mut self, input_byte: u8) {
        let ra = SBOX[(self.ra ^ self.rd[58]) as usize] ^ self.c1;
        let rb0 = SBOX[(self.rb[0] ^ self.rc[24]) as usize] ^ self.c2;
        let rc0 = SBOX[(self.rc[0] ^ self.rb[3]) as usize] ^ self.c3;
        let rd0 = SBOX[(self.rd[0] ^ input_byte) as usize] ^ self.c4;

        let mds0 = ra ^ rb0 ^ GF_MULT3[rc0 as usize] ^ GF_MULT2[rd0 as usize];
        let mds1 = rb0 ^ rc0 ^ GF_MULT3[rd0 as usize] ^ GF_MULT2[ra as usize];
        let mds2 = rc0 ^ rd0 ^ GF_MULT3[ra as usize] ^ GF_MULT2[rb0 as usize];
        let mds3 = rd0 ^ ra ^ GF_MULT3[rb0 as usize] ^ GF_MULT2[rc0 as usize];

        self.ra = SBOX[mds0 as usize];
        self.rb[0] = SBOX[mds1 as usize];
        self.rc[0] = SBOX[mds2 as usize];
        self.rd[0] = SBOX[mds3 as usize];
    }

    /// Rotates `rb`, `rc`, and `rd` left by one position and advances the
    /// four counters modulo 233, 239, 241, and 251. `ra` is just a single
    /// byte, so there's nothing there to rotate.
    fn rotate_and_increment(&mut self) {
        rotate_left(&mut self.rb);
        rotate_left(&mut self.rc);
        rotate_left(&mut self.rd);

        self.c1 = (self.c1 + 1) % 233;
        self.c2 = (self.c2 + 1) % 239;
        self.c3 = (self.c3 + 1) % 241;
        self.c4 = (self.c4 + 1) % 251;
    }

    /// Runs one absorb clock on a message byte: a round, then rotation and
    /// counter increment.
    pub(crate) fn absorb(&mut self, input_byte: u8) {
        self.round(input_byte);
        self.rotate_and_increment();
    }

    /// Runs one squeeze clock: a round on the current `out` byte, then
    /// derives the next `out` from the post-round registers as
    /// `S(ra ^ rb[0]) ^ S(rc[0] ^ rd[0])`, rotates, increments the counters,
    /// and returns the byte it produced.
    pub(crate) fn squeeze(&mut self) -> u8 {
        self.round(self.out);
        self.out = SBOX[(self.ra ^ self.rb[0]) as usize] ^ SBOX[(self.rc[0] ^ self.rd[0]) as usize];
        let byte = self.out;
        self.rotate_and_increment();
        byte
    }
}

/// Shifts every element of `arr` one index down and moves `arr[0]` to the end.
fn rotate_left<const N: usize>(arr: &mut [u8; N]) {
    let first = arr[0];
    arr.copy_within(1..N, 0);
    arr[N - 1] = first;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks the initial state, and the state after one absorb clock,
    /// against the first two register snapshots in `KAT_TheQuick_256.txt` —
    /// an official trace of Abacus's registers while hashing
    /// "TheQuickBrownFox" at 256 bits. Round 0 is the freshly initialized
    /// state; round 1 follows absorbing the first train byte, `0x00` (the
    /// high byte of `HASH_LEN_BITS = 256`).
    #[test]
    fn first_round_matches_the_quick_kat_trace() {
        let mut state = AbacusState::new();

        // Round 0: registers seeded straight from the S-box, counters at zero.
        assert_eq!(state.ra, 0xe3);
        assert_eq!(state.rb, [0x84, 0xf0, 0xd6, 0xf9, 0xf6]);
        assert_eq!(&state.rc[..6], &[0xbe, 0x90, 0x85, 0x7d, 0x28, 0x43]);
        assert_eq!(&state.rd[..6], &[0x3e, 0x32, 0xd1, 0x56, 0xc6, 0x35]);
        assert_eq!((state.c1, state.c2, state.c3, state.c4), (0, 0, 0, 0));

        state.absorb(0x00);

        // Round 1: registers updated and rotated, counters at one.
        assert_eq!(state.ra, 0xfd);
        assert_eq!(state.rb, [0xf0, 0xd6, 0xf9, 0xf6, 0x9d]);
        assert_eq!(&state.rc[..6], &[0x90, 0x85, 0x7d, 0x28, 0x43, 0x12]);
        assert_eq!(&state.rd[..6], &[0x32, 0xd1, 0x56, 0xc6, 0x35, 0x73]);
        assert_eq!((state.c1, state.c2, state.c3, state.c4), (1, 1, 1, 1));
    }
}
