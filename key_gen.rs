use std::io::{self, Write};

const GOLDEN32: u32 = 0x61C8_8647;
const GOLDEN64: u64 = 0x61C8_8646_80B5_83EB;
const DEADBEEF32: u32 = 0xDEAD_BEEF;
const DEADBEEF64: u64 = 0xDEAD_BEEF_CAFE_BABE;

/// Reconstructs: (ROR32(x, 31) ^ constant) - 0x61C88647,
/// with 32-bit wrapping arithmetic.
#[inline]
fn mix32(x: u32, constant: u32) -> u32 {
    (x.rotate_right(31) ^ constant).wrapping_sub(GOLDEN32)
}

/// Reconstructs x ^ (x >> 16), where the shift is unsigned.
#[inline]
fn fold32(x: u32) -> u32 {
    x ^ (x >> 16)
}

/// Reconstructs one input/output iteration of sub_7ff69ce31a50.
/// The function stores the folded value to its output buffer; its raw
/// return value is not used by derive_expected_key.
fn transform_word(word: u32) -> u32 {
    let mut x = mix32(word, 0x73);
    x = mix32(fold32(x), 0x6F);
    x = mix32(fold32(x), 0x6D);

    x = fold32(x); // rax_13

    // Each decompiled stage performs two mixes and then folds the result.
    let stages: [(u32, u32); 8] = [
        (0x65, 0x72), // rax_21
        (0x61, 0x6E), // rax_29
        (0x64, 0x6F), // rax_37
        (0x6D, 0x6B), // rax_45
        (0x65, 0x79), // rax_53
        (0x64, 0x61), // rax_61
        (0x74, 0x61), // rax_69
        (0x7A, 0x7A), // rax_77
    ];

    for (first, second) in stages {
        x = mix32(x, first);
        x = mix32(fold32(x), second);
        x = fold32(x);
    }

    // Native function computes this raw value, stores raw ^ (raw >> 16),
    // and returns raw. The caller consumes the stored 32-bit word.
    let raw_result = mix32(x, 0x7A);
    fold32(raw_result)
}

/// Builds the 256-byte lookup table from the literal in the decompilation.
fn build_lookup_table() -> [u8; 256] {
    let source: &[u8] = b"somerandomkeydatazzzzzzzAMOTHERK@";
    assert!(source.len() >= 32, "lookup source must contain at least 32 bytes");

    let mut table = [0u8; 256];
    for i in 0usize..256 {
        // Native expression: (i ^ source[i & 0x1f]) * -0x77, assigned to a byte.
        // -0x77 modulo 256 is 0x89, so wrapping u8 multiplication is equivalent.
        let value = (i as u8) ^ source[i & 0x1F];
        table[i] = value.wrapping_mul(0x89);
    }
    table
}

/// Substitutes the four bytes in the same high-byte-to-low-byte order
/// as the decompiled expression.
fn substitute_word(word: u32, table: &[u8; 256]) -> u32 {
    let b0 = u32::from(table[((word >> 24) & 0xFF) as usize]);
    let b1 = u32::from(table[((word >> 16) & 0xFF) as usize]);
    let b2 = u32::from(table[((word >> 8) & 0xFF) as usize]);
    let b3 = u32::from(table[(word & 0xFF) as usize]);

    (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
}

/// Derives the four expected 32-bit key segments from the supplied username.
fn derive_expected_key(username: &str) -> [u32; 4] {
    // The native routine treats username as a NUL-terminated byte string.
    // The loop below operates over UTF-8 bytes, so ASCII usernames map directly.
    let mut state = 0u64.wrapping_sub(0x0123_4567_89AB_CDF0);

    for &byte in username.as_bytes() {
        if byte == 0 {
            break;
        }

        let rcx3 = (state >> 57) ^ state.wrapping_shl(7) ^ u64::from(byte);
        let mixed = ((rcx3 >> 53) ^ rcx3.wrapping_shl(11)).wrapping_sub(GOLDEN64);
        let rcx7 = mixed ^ (mixed >> 33);
        state = rcx7.wrapping_mul(0x85EB_CA6B) ^ (rcx7 >> 32);
    }

    let state = state ^ DEADBEEF64;
    let low = state as u32;
    let high = (state >> 32) as u32;

    // These four words are passed to sub_7ff69ce31a50 in this order.
    let initial_words = [
        (((low ^ 0x73).rotate_right(19)) ^ 0x6F).rotate_right(25),
        (((low ^ 0x61).rotate_right(19)) ^ 0x6B).rotate_right(25),
        (((high ^ 0x41).rotate_right(19)) ^ 0x65).rotate_right(25),
        (((high ^ 0x6F).rotate_right(19)) ^ 0x6D).rotate_right(25),
    ];

    // sub_7ff69ce31a50 writes four folded transformed words to its output array.
    let transformed = initial_words.map(transform_word);

    // The caller then substitutes every transformed word through the table.
    let table = build_lookup_table();
    let substituted = transformed.map(|word| substitute_word(word, &table));

    // Stack/data-flow interpretation from the caller:
    // the first substitution overwrites var_38; the other operands remain
    // available in their original register values (r8_8, rcx_14, rax_16).
    let rdx5 = substituted[0];
    let r8_8 = substituted[1];
    let rcx14 = substituted[2];
    let rax16 = substituted[3];

    let k0 = (((rcx14 << 16)
        ^ rax16.wrapping_mul(DEADBEEF32)
        ^ rdx5)
        .wrapping_add(0x0073_0000))
        ^ 0xAA;

    let k1 = (((rdx5 << 16)
        ^ r8_8.wrapping_mul(DEADBEEF32)
        ^ rax16)
        .wrapping_add(0x006F_0000))
        ^ 0xEE;

    let result = rdx5.wrapping_mul(DEADBEEF32);

    let k2 = (((rax16 << 16)
        ^ rcx14.wrapping_mul(DEADBEEF32)
        ^ r8_8)
        .wrapping_add(0x0061_0000))
        ^ 0x22;

    let k3 = (((r8_8 << 16) ^ result ^ rcx14)
        .wrapping_add(0x0041_0000))
        ^ 0x66;

    [k0, k1, k2, k3]
}

fn format_key(segments: [u32; 4]) -> String {
    // Eight-digit uppercase segments are accepted by the native %X parser.
    format!("{:08X}-{:08X}-{:08X}-{:08X}",
        segments[0], segments[1], segments[2], segments[3])
}

fn main() -> io::Result<()> {
    print!("Username: ");
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let username = input.trim_end_matches(|c| c == '\r' || c == '\n');

    let username_bytes = username.as_bytes();
    if username_bytes.is_empty() || username_bytes.len() >= 256 {
        eprintln!("Username must be between 1 and 255 bytes.");
        std::process::exit(1);
    }

    let segments = derive_expected_key(username);
    println!("Candidate key: {}", format_key(segments));
    Ok(())
}

