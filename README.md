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
- contiguous and pass-split control flow flattening recovery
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
[*] Loaded: freestanding-all.exe
[+] ImageBase: 0x140000000
[+] VM: segments=75 operations=93 handlers=93/93 lifted=93/93
[+] CFF: dispatchers=2 states=16 recovered_edges=16
[+] Native cleanup: opaque=0 linear=297 mba=648
[+] Diagnostics: 1
[+] Runtime: 0.026s
[+] Output: freestanding-all-devirt
[!] ignored runtime function 0x1194f..0x10d9: invalid protected image: runtime function 0x1194f has an invalid end RVA 0x10d9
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
[`067c2db7`](https://github.com/noahware/binprotect/commit/067c2db79196e4809685e9af1862fd3222a41d80).
it also keeps the earlier `437c5810` layout covered. the current protector moved
CFF comparison blocks behind independently rewritten opaque/VM paths and may leave
a non-empty base relocation directory at RVA zero; both outputs are handled without
relaxing the VM, handler, or exception-range checks.

unknown handlers stay unknown and failed structural checks are written as diagnostics;
the tool does not invent a clean lift when the evidence is incomplete. x86 PE, ELF,
other protectors, and arbitrary future binprotect layouts are outside this release's
contract.

## validation

the normal test suite contains 21 source-level tests. four ignored tests use local
authorized corpora: the original fixture set, five randomized VM builds, protected
real-world programs, and three samples generated from current binprotect main. no
test executable is kept in this repository.

```powershell
cargo test --release --locked
$env:BINPROTECT_CORPUS = "C:\path\to\corpus"
cargo test --release --locked -- --include-ignored

$env:BINPROTECT_CURRENT_CORPUS = "C:\path\to\current-corpus"
cargo test --release --locked current_upstream_samples_match_golden_counts -- --ignored
```

exact counts, hashes, and upstream runtime failures are recorded in
[`TEST_RESULTS.md`](TEST_RESULTS.md).

use this tool only on software you own or have permission to analyze.
