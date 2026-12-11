# Username-Based Key Generator — Reverse Engineering Project

A static reverse-engineering project that reconstructs a username-based licence-key algorithm from a Windows crackme. The algorithm was analysed in Binary Ninja and implemented in Rust.

## Crackme source

The crackme analysed for this project is hosted on [crackmes.one](https://crackmes.one/crackme/694a6c2a0c16072f40f5a346).

## Features

- Processes a username as a NUL-terminated byte string.
- Reproduces the algorithm's 64-bit state mixing and 32-bit transformations.
- Uses fixed-width arithmetic, bit rotations, XOR operations, and a 256-byte lookup table.
- Produces four 32-bit segments formatted as uppercase, eight-digit hexadecimal values.
- Rust implementation (`key_gen.rs`).

## How it works

The reconstructed pipeline has five main stages:

1. **Username state mixing** — processes each username byte to update a 64-bit state.
2. **Initial words** — derives four 32-bit values from the final state.
3. **Word transformation** — applies the sequence of rotations, XORs, folds, and wrapping subtractions recovered from the decompiled subroutine.
4. **Byte substitution** — builds a 256-byte lookup table and substitutes each byte of the transformed words.
5. **Key assembly** — combines the four substituted values using 32-bit arithmetic and formats the result as four hexadecimal segments.

The final output has the form:

```text
XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX
```

Each `X` represents an uppercase hexadecimal digit.

## Requirements

- **Rust:** a Rust toolchain with `rustc`.

## Build and run the Rust version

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

Enter the username when prompted. The program prints a candidate key in the four-segment format.

Use the same username in both programs to compare their output. This is a useful regression check when changing the Rust implementation.

## Reverse-engineering notes

The implementation was reconstructed from decompiler output rather than from the original source code. Care was needed to preserve:

- 32-bit and 64-bit arithmetic widths;
- wrapping subtraction and multiplication;
- rotation direction and shift order;
- the order of the mixing stages;
- lookup-table expression precedence; and
- the values used by the final key formulas.

## Repository files

- `key_gen.rs` — Rust implementation.
- `README.md` — project overview and instructions.

## Disclaimer

This project is intended for educational reverse engineering and analysis of a crackme challenge. Use it only with software you are authorised to analyse.
