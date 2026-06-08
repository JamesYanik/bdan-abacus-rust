//! Integration tests that check the `abacus` crate against the official
//! Known-Answer-Test vectors in `tests/vectors/`. The files are parsed
//! directly, rather than embedding a curated subset, so the pass counts
//! reported here reflect the full official corpus.
//!
//! `MonteCarlo_*.txt` is not covered — see the crate README for why.

use std::fs;
use std::path::PathBuf;

use abacus::Abacus;

/// Path to the vector directory, alongside this test file.
fn kat_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("vectors")
}

/// Decodes a hex string (case-insensitive) into bytes; an empty string
/// decodes to an empty vector.
fn decode_hex(hex: &str) -> Vec<u8> {
    if hex.is_empty() {
        return Vec::new();
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

/// One `Len = .. / Msg = .. / MD = ..` entry from a ShortMsgKAT or
/// LongMsgKAT file. `msg` is the decoded message bytes; `bit_len` is its
/// true length in bits, which can be smaller than `msg.len() * 8` for the
/// sub-byte vectors.
struct KatEntry {
    bit_len: usize,
    msg: Vec<u8>,
    digest: Vec<u8>,
}

/// Parses every `Len = N` / `Msg = HEX` / `MD = HEX` triple out of a
/// ShortMsgKAT or LongMsgKAT file's contents.
fn parse_kat_entries(contents: &str) -> Vec<KatEntry> {
    let mut entries = Vec::new();
    let mut lines = contents.lines();
    while let Some(line) = lines.next() {
        let Some(len_str) = line.strip_prefix("Len = ") else {
            continue;
        };
        let bit_len: usize = len_str.trim().parse().expect("Len value is a number");

        let msg_line = lines.next().expect("Msg line follows Len line");
        let msg_hex = msg_line.strip_prefix("Msg = ").expect("expected a Msg line");
        let msg = decode_hex(msg_hex.trim());

        let md_line = lines.next().expect("MD line follows Msg line");
        let md_hex = md_line.strip_prefix("MD = ").expect("expected an MD line");
        let digest = decode_hex(md_hex.trim());

        entries.push(KatEntry { bit_len, msg, digest });
    }
    entries
}

/// Hashes `entry.msg` truncated to `entry.bit_len` bits at `hash_bit_len`
/// bits of output, and checks the result against `entry.digest`.
fn check_entry(hash_bit_len: usize, entry: &KatEntry, label: &str) {
    let mut hasher = Abacus::new(hash_bit_len).expect("224/256/384/512 are valid hash lengths");
    hasher.update_with_bit_len(&entry.msg, entry.bit_len);
    let digest = hasher.finalize();
    assert_eq!(
        digest, entry.digest,
        "{label}: digest mismatch for Len = {}",
        entry.bit_len
    );
}

/// Parses and checks every vector in `KAT_MCT/{prefix}_{bits}.txt`.
fn run_kat_file(prefix: &str, bits: usize) {
    let path = kat_dir().join(format!("{prefix}_{bits}.txt"));
    let contents =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let entries = parse_kat_entries(&contents);
    assert!(!entries.is_empty(), "{}: parsed zero vectors", path.display());

    let label = format!("{prefix}_{bits}");
    for entry in &entries {
        check_entry(bits, entry, &label);
    }
    println!("{label}: {} / {} vectors passed", entries.len(), entries.len());
}

#[test]
fn short_message_kats() {
    for bits in [224, 256, 384, 512] {
        run_kat_file("ShortMsgKAT", bits);
    }
}

#[test]
fn long_message_kats() {
    for bits in [224, 256, 384, 512] {
        run_kat_file("LongMsgKAT", bits);
    }
}

/// One `Repeat = N / Text = .. / MD = ..` entry from an ExtremelyLongMsgKAT
/// file: the hashed message is `text` repeated `repeat` times.
struct ExtremelyLongEntry {
    repeat: usize,
    text: String,
    digest: Vec<u8>,
}

/// Parses the single `Repeat = N / Text = .. / MD = ..` entry out of an
/// ExtremelyLongMsgKAT file's contents.
fn parse_extremely_long_entry(contents: &str) -> ExtremelyLongEntry {
    let mut lines = contents.lines();
    let repeat = loop {
        let line = lines.next().expect("a Repeat line is present in the file");
        if let Some(rest) = line.strip_prefix("Repeat = ") {
            break rest.trim().parse().expect("Repeat value is a number");
        }
    };
    let text = lines
        .next()
        .expect("a Text line follows the Repeat line")
        .strip_prefix("Text = ")
        .expect("expected a Text line")
        .to_string();
    let md_hex = lines
        .next()
        .expect("an MD line follows the Text line")
        .strip_prefix("MD = ")
        .expect("expected an MD line");
    ExtremelyLongEntry {
        repeat,
        text,
        digest: decode_hex(md_hex.trim()),
    }
}

/// Hashes `Text` repeated `Repeat` times — roughly 1 GiB of input for the
/// official vectors — and checks the digest. Ignored by default since it
/// takes real wall-clock minutes even in `--release`; run it explicitly
/// with `cargo test --release --test kat -- --ignored`.
#[test]
#[ignore = "hashes ~1 GiB of input; run explicitly with `cargo test --release --test kat -- --ignored`"]
fn extremely_long_message_kats() {
    for bits in [224, 256, 384, 512] {
        let path = kat_dir().join(format!("ExtremelyLongMsgKAT_{bits}.txt"));
        let contents = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let entry = parse_extremely_long_entry(&contents);

        let mut hasher = Abacus::new(bits).expect("224/256/384/512 are valid hash lengths");
        for _ in 0..entry.repeat {
            hasher.update(entry.text.as_bytes());
        }
        let digest = hasher.finalize();
        assert_eq!(
            digest, entry.digest,
            "ExtremelyLongMsgKAT_{bits}: digest mismatch ({} repeats of a {}-byte string)",
            entry.repeat,
            entry.text.len()
        );
        println!(
            "ExtremelyLongMsgKAT_{bits}: passed ({} repeats of \"{}\" = {} bytes)",
            entry.repeat,
            entry.text,
            entry.repeat * entry.text.len()
        );
    }
}
