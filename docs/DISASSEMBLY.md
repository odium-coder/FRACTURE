# FRACTURE: bounded machine-code inspection (0.6.0)

## What is actually decoded

FRACTURE uses the Rust **iced-x86 1.21.0** decoder, not byte-pattern guesses
for instruction names. The analysis is read-only and receives the bounded
prefix already collected while hashing the chosen file. It never loads an
executable module and never invokes the selected file.

- Supported formats: parsed PE files for which the machine identifier and PE
  optional-header bitness agree (x86/I386 + 32-bit, AMD64 + 64-bit).
- Entry-point decoding requires a nonzero declared entry RVA that the PE
  parser classified as unambiguously mapped, executable, and backed by actual
  raw file data. We independently validate the mapping against section bounds
  and the recorded raw offset.
- Separately, sample the starts of at most **eight** declared executable
  sections with nonempty raw data, in section-table order. Validate the same
  mapping constraints independently; report omitted count and invalid or
  unavailable windows. An entry located exactly at a sampled section start
  reuses that entry observation rather than decoding it again.
- For each eligible window, read at most **256 contiguous bytes**, and decode
  at most **64 valid instructions**. The window cannot cross the declared
  image end, the selected section's raw data end, its nonzero declared virtual
  extent (avoids interpreting raw alignment padding), the available prefix,
  or an intervening ambiguous virtual mapping. A zero virtual size leaves the
  raw-data bound in force. No extra file read is performed for
  this feature. Across entry and section-start sampling, the upper bound is
  nine windows (2304 requested bytes, 576 valid instructions), often less.
  Distinct starts can overlap within the entry section, so never add window
  lengths as unique file coverage.
- Each observation contains the **RVA**, instruction length, decoder mnemonic,
  and broad decoder control-flow class. The decoder uses normal (not
  relaxed-validity) options. Operands, branch-target values, raw bytes,
  source-code reconstruction, and pseudocode are not emitted.
- Stop at the first invalid or truncated instruction, unconditional branch,
  indirect unconditional branch, return, interrupt, or exception-class
  instruction; otherwise stop at the byte-window or instruction-count limit.
  Calls and conditional branches are observed only as categories: the cursor
  continues through contiguous bytes without following targets or claiming
  runtime reachability.
- **available** means an eligible byte window was handed to the decoder; it
  does not mean any *valid* instruction was found. **window_bytes** is the
  number of bytes presented to the decoder, not the number interpreted.
  **decoded_bytes** counts only the successfully decoded instruction lengths.
  If the declared entry offset is outside the collected prefix, report
  **outside_prefix**, not a zero-risk conclusion. Unsupported machine/bitness,
  unavailable entry point, inconsistent mapping, and invalid/truncated
  encodings are separately represented.

## What this is not

This is a small, static entry and section-start preview, not decompilation, a whole-file
disassembly, a control-flow graph, signature verification, sandboxing,
behavioral telemetry, API-call interception, unpacking, decryption, or a
malware-family verdict. Sequences of data may decode to plausible x86/x64
instructions. A PE section marked executable and a valid static instruction
decode do not prove the Windows loader will accept or execute the bytes. The
declared entry can point to startup code rather than application logic;
packed or encrypted payloads may not be visible there. No valid or suspicious
instruction result establishes file safety or malicious behavior.

The code inspection is not used to raise or reduce the antivirus or
malicious-sample evidence level.

## Dependencies and reproducibility

iced-x86 is pinned at =1.21.0, default features disabled. Only std,
decoder, and instr_info are enabled: the assembler, encoder, formatting
and other not-needed features are omitted. The crate and its sole transitive
dependency were fetched via Cargo from the official crates.io registry; the
registry archive SHA-256 values were verified against the Cargo lockfile.

| Registry package | SHA-256 archive checksum |
| --- | --- |
| iced-x86 1.21.0 | 7c447cff8c7f384a7d4f741cfcff32f75f3ad02b406432e8d6c878d56b1edf6b |
| lazy_static 1.5.1 | 20870f649af7073d53e38067b2a84312175d56ea15217e1b15bc83506ec50afb |

Primary references:

- [iced-x86 Rust project README and feature list](https://github.com/icedland/iced/tree/master/src/rust/iced-x86).
- [Decoder API, version 1.21.0](https://docs.rs/iced-x86/1.21.0/iced_x86/struct.Decoder.html).
- [Instruction metadata API, version 1.21.0](https://docs.rs/iced-x86/1.21.0/iced_x86/struct.Instruction.html).
- [Control flow categories, version 1.21.0](https://docs.rs/iced-x86/1.21.0/iced_x86/enum.FlowControl.html).
- [Official iced project license](https://github.com/icedland/iced/blob/master/LICENSE.txt).
- [RustSec RUSTSEC-2021-0068](https://rustsec.org/advisories/RUSTSEC-2021-0068.html): the reported issue affects old versions through 1.10.3, not the pinned 1.21.0 version. This check is not a certification of dependency safety.
- [lazy_static registry package and licensing](https://crates.io/crates/lazy_static/1.5.1).

Tests in src/disasm.rs use only synthetic byte arrays and synthetic
PE metadata in memory. They check genuine instruction lengths in x86/x64,
branch classes, conservative stopping, bounds, invalid/truncated encodings,
unsupported architecture, ambiguous mappings, section-start reuse, nonzero
virtual-extent bounds and the section cap.
No real malware sample was
opened or executed in these tests.

## Third-party notices (include with binary distributions)

iced-x86 1.21.0 — MIT

Copyright (C) 2018-present iced project and contributors

lazy_static 1.5.1 — MIT OR Apache-2.0 (MIT option used here)

Copyright 2016 lazy-static.rs Developers

Both components are distributed under the following MIT permission terms.

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
