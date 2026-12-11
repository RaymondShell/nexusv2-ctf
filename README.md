# NexusCore v2 — Username-Based Key Generator

A static reverse-engineering project for **`nexusv2.exe`**, a Windows crackme hosted on [crackmes.one](https://crackmes.one/crackme/694a6c2a0c16072f40f5a346). The username-based licence-key algorithm was analysed in Binary Ninja and reconstructed in Rust.

The aim is to understand the key-generation and validation paths from the decompiled code, including fixed-width arithmetic, table substitution, and decoy/anti-crack branch behaviour.

## Challenge details

| Property | Value |
|---|---|
| Executable | `nexusv2.exe` |
| Challenge page | [crackmes.one — Nexus v2](https://crackmes.one/crackme/694a6c2a0c16072f40f5a346) |
| Analysis tool | Binary Ninja |
| Preferred image base | `0x140000000` |
| Current Binary Ninja base in the analysis session | `0x7FF69CE30000` |
| Entry point (preferred VA) | `0x1400025E0` |
| Entry point (current VA) | `0x7FF69CE325E0` |

Addresses below use **preferred virtual addresses** as the primary reference, with current-session addresses included where useful. For the image shown in Binary Ninja:

```text
RVA = current VA - 0x7FF69CE30000
preferred VA = 0x140000000 + RVA
```

## Function map

| Preferred VA | Current VA | Function / location | Responsibility |
|---:|---:|---|---|
| `0x1400017E0` | `0x7FF69CE317E0` | `derive_expected_key` | Processes the username, derives initial words, applies word transformation and byte substitution, then assembles four expected 32-bit key segments. |
| `0x140001A50` | `0x7FF69CE31A50` | `sub_7FF69CE31A50` | Transforms four 32-bit words with rotations, XORs, folds, and wrapping subtraction. The native routine stores a folded result for each word. |
| `0x140001E89` | `0x7FF69CE31E89` | Key-validation branch | Checks whether all four parsed key segments match the expected segments and whether the combined XOR is zero. This is an instruction location inside the validation flow, not a separate function entry. |
| `0x1400025E0` | `0x7FF69CE325E0` | Program entry point | Entry point reported by Binary Ninja for this image. |

The preferred addresses are calculated from the image base and RVAs; they are not separate function instances.

## Key format and username handling

The key parser uses the format string:

```c
"%X-%X-%X-%X"
```

It parses four hexadecimal values separated by hyphens. The generator emits each segment as eight uppercase hexadecimal digits:

```text
XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX
```

The visible username checks reject an empty username and enforce a length below 256 bytes. The native code treats the username as a NUL-terminated byte string; consequently, a NUL byte terminates the input processed by the generation routine.

## Reconstructed key-generation pipeline

### 1. Username state mixing — `derive_expected_key`

The function at `0x1400017E0` starts with a 64-bit state derived from `-0x123456789ABCDF0`. It processes each username byte through a sequence of shifts, XORs, a subtraction by `0x61C8864680B583EB`, and multiplication by `0x85EBCA6B`. Arithmetic is kept at 64 bits to mirror the native operations.

After processing the username, the state is XORed with `0xDEADBEEFCAFEBABE`. Its low and high 32-bit halves are then used to derive four initial 32-bit words through additional XORs and rotations.

### 2. Four-word transformation — `sub_7FF69CE31A50`

The four initial words are passed to the helper at `0x140001A50`. Each word goes through a fixed sequence of 32-bit transformations, including:

- rotate-right operations (including `ROR32(x, 31)`, equivalent to rotate-left by one bit);
- XORs with constant byte-sized values;
- subtraction by `0x61C88647` with 32-bit wraparound; and
- folds of the form `x ^ (x >> 16)`.

The helper contains multiple stages with two mixing operations per stage. The folded values written to its output array are the values consumed by the next stage of the caller.

### 3. Lookup-table construction and byte substitution

The caller constructs a 256-byte table using the 32-byte repeating prefix indexed by `i & 0x1F` from the literal:

```text
somerandomkeydatazzzzzzzAMOTHERK@
```

For each table index `i`, the decompiled expression is equivalent to:

```rust
let input = (i as u8) ^ source[i & 0x1F];
let table_entry = input.wrapping_mul(0x89);
```

Here `0x89` is the low-byte representation of multiplying by `-0x77`; the final mask retains the low byte. Each transformed 32-bit word is then treated as four bytes. Each byte indexes the lookup table, and the four substituted bytes are assembled back into a 32-bit word in the same high-byte-to-low-byte order shown by the decompilation.

### 4. Final key assembly

The four substituted words feed the final arithmetic expressions. These combine shifts, multiplication by `0xDEADBEEF`, additions, and XOR constants to produce four 32-bit segments. The constants used to finish the segments include `0x73`, `0x6F`, `0x61`, and `0x41` in the additions, followed by XORs with `0xAA`, `0xEE`, `0x22`, and `0x66`, respectively.

The implementation uses Rust's fixed-width `u32` and `u64` types and explicit wrapping operations to preserve the native arithmetic behaviour.

## Key parsing, validation flow, and anti-crack behaviour

The `check_key_format` wrapper parses the supplied key using the format string `"%X-%X-%X-%X"`. It expects four hexadecimal components separated by hyphens and stores the parsed 32-bit values for the validation routine. An exact address for this parser was not recorded in the current function map.

The main validation logic compares the four supplied segments with the four expected segments. The branch at preferred VA `0x140001E89` takes the failure path if either:

- the number of matching segments is not four; or
- the accumulated XOR is nonzero.

The invalid-key path contains an additional conditional branch into honeypot logic. During analysis, the program was observed to emit the message:

```text
[!] ANTI-CRACK TRAP #1 TRIGGERED!
[!] This is a honeypot message designed to fool crackers.
[!] The real success message uses a different algorithm.
[!] Try harder - you're close but not quite there yet.
```

This means the failure path should not be interpreted as a single ordinary rejection message: some invalid inputs can reach a separate decoy branch. The branch's conditions refer to decompiler-generated variables and reused stack locations, so their exact meaning should be established by tracing the underlying stack offsets rather than relying on the temporary names alone.

## Successful validation example

The following successful run was observed during analysis. It uses username `1` and the four-part key shown below:

```text
========================================
  ||  N E X U S C O R E  ||
  ========================================
  Ultimate Protection | CTF Elite
  ====================================================================

  [*] Enter username: 1
  [*] Enter license key (format: XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX): E17BD4EF-89869BC7-3BD7C09C-5714B146

  ??????????????????????????????????????????
  ?  LICENSE VALIDATION SUCCESSFUL!        ?
  ?  Status: VERIFIED [ELITE]              ?
  ?  User: 1                               ?
  ?  Access Level: UNRESTRICTED           ?
  ?  Challenge Completed: YES [6/6]        ?
  ??????????????????????????????????????????

  [+] NexusCore OMEGA activated!
  [+] All protection layers verified.
  [+] CTF Challenge solved successfully!

  [*] Initializing quantum encryption...
  [+] All systems operational.
```

This observed run demonstrates the accepted-key path for username `1` in the original executable.

## Build and run

Requirements: a Rust toolchain providing `rustc`.

### Windows (PowerShell)

```powershell
rustc --edition=2021 key_gen.rs -o key_gen.exe
.\key_gen.exe
```

### Linux / macOS

```bash
rustc --edition=2021 key_gen.rs -o key_gen
./key_gen
```

Enter a username when prompted. The program prints a candidate key in the four-segment format.

## Repository files

- `key_gen.rs` — Rust implementation using fixed-width integer types, built-in rotations, and explicit wrapping arithmetic.
- `README.md` — project notes, address map, pipeline, and build instructions.

## Notes and limitations

This reconstruction is based on the Binary Ninja decompilation rather than the original source code. Stack-slot reuse and pointer arithmetic make it important to distinguish decompiler-assigned variable names from the actual memory locations. Addresses are documented relative to the image base shown above.

## Disclaimer

This project is intended for educational reverse engineering and analysis of a crackme challenge. Use it only with software you are authorised to analyse.
