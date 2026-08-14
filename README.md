# binprotect-devirt

static x86-64 PE devirtualizer and deobfuscator for
[noahware/binprotect](https://github.com/noahware/binprotect). zero execution.

the decoder follows the protector's implementation instead of guessing from one
fixed binary. it recovers randomized VM register layouts, handler semantics,
virtual control flow, and the native obfuscation passes currently emitted by
binprotect.

## download

grab `binprotect-devirt.exe` from the
[latest release](https://github.com/xqzme69/BinProtect-Devirtualizer/releases/latest).
the release is a standalone Windows x86-64 executable. Z3 and the C/C++ runtime are
linked statically, so a separate solver install is not needed.

## build

building from source needs Rust 1.88 or newer, the MSVC C++ build tools, and CMake.
the first build compiles the bundled Z3 source and takes longer than later builds.

```powershell
git clone https://github.com/xqzme69/BinProtect-Devirtualizer.git
cd BinProtect-Devirtualizer
cargo build --release --locked
```

the executable is written to `target\release\binprotect-devirt.exe`.

## drag and drop

double-click `binprotect-devirt.exe` to choose a protected executable with the native
Windows file picker, or drop the protected executable directly onto it. the tool runs
every analysis pass, keeps the console open, and writes `<name>-devirt` beside the
input file.

## features

- VM entry and terminal unload detection
- randomized 14-register VM stack mapping recovery
- handler, register, immediate, and memory operand recovery
- virtual CFG reconstruction and readable pseudo lift
- control flow flattening state and edge recovery
- opaque predicate and linear substitution recovery
- source-pattern MBA recovery with a bounded Z3 fallback
- JSON, JSONL, and plain text reports
- strict diagnostics for structures that do not validate

## usage

run the complete analysis:

```powershell
binprotect-devirt.exe protected.exe
```

print only the summary while keeping every report on disk:

```powershell
binprotect-devirt.exe protected.exe --summary-only
```

choose an output directory:

```powershell
binprotect-devirt.exe protected.exe --output analysis
```

`--no-pause` disables the Explorer drag-and-drop pause.

## sample output

```text
[*] Loaded: fixture-all.exe
[+] ImageBase: 0x140000000
[+] VM: segments=26 operations=62 handlers=62/62 lifted=62/62
[+] CFF: dispatchers=2 states=7 recovered_edges=1
[+] Native cleanup: opaque=10 linear=30 mba=63
[+] Diagnostics: 1
[+] Runtime: 0.015s
[+] Output: fixture-all-devirt
[!] ignored runtime function 0x4fda..0x51f6: invalid protected image: range 0x4fda..0x51f6 exceeds its executable section
```

the normal console output continues with the recovered VM lift, CFF states, opaque
predicates, linear substitutions, and MBA expressions. use `--summary-only` when
that listing is too large for the terminal.

## output

- `analysis.json`: complete versioned report
- `segments.json` / `segments.txt`: VM entries, register maps, handlers, and operands
- `cfg.json`: virtual control flow graph
- `lift.jsonl` / `lift.txt`: one recovered operation per record and readable pseudo IR
- `cff.json` / `cff.txt`: flattened dispatcher states and recovered edges
- `opaque.json` / `opaque.txt`: opaque predicate matches
- `linear.json` / `linear.txt`: linear substitution recoveries
- `mba.json` / `mba.txt`: MBA expressions and simplification method

## language support

binprotect rewrites compiled PE64 machine code, not source code. input produced from
C, C++, or Rust is handled the same way once the protector has accepted and rewritten
the executable.

## support boundary

this release is source-matched against binprotect commit
[`437c5810`](https://github.com/noahware/binprotect/commit/437c5810dbebc766bd64fb4a12b66653855bdd57).
it supports the x86-64 PE output and the VM, CFF, opaque predicate, linear
substitution, and MBA implementations present at that revision.

unknown handlers stay unknown and failed structural checks are written as diagnostics;
the tool does not invent a clean lift when the evidence is incomplete. x86 PE, ELF,
other protectors, and arbitrary future binprotect layouts are outside this release's
contract.

## validation

the normal test suite contains 20 source-level tests. three additional ignored tests
exercise a local authorized corpus: a complete pass fixture, five independently
randomized VM builds, and protected real-world programs. no test executables are kept
in this repository.

```powershell
cargo test --release --locked
$env:BINPROTECT_CORPUS = "C:\path\to\corpus"
cargo test --release --locked -- --include-ignored
```

exact counts, hashes, and upstream runtime failures are recorded in
[`TEST_RESULTS.md`](TEST_RESULTS.md).

use this tool only on software you own or have permission to analyze.
