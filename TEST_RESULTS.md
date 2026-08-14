# Test results

Snapshot date: 2026-08-14. Protector source: `noahware/binprotect` main commit
`437c5810dbebc766bd64fb4a12b66653855bdd57`. The test machine was Windows x86-64.
Timings are useful for regression comparisons, not as general benchmarks.

## Local gate

The release build passed:

```text
cargo fmt --all -- --check
cargo +1.88.0 check --release --locked
cargo test --release --locked                     20 passed, 3 ignored
cargo clippy --release --all-targets --locked -- -D warnings
cargo test --release --locked -- --include-ignored 23 passed
```

The three ignored tests use a locally generated authorized corpus. Set
`BINPROTECT_CORPUS` to its root, or place it beside the repository as `../corpus`.
They cover the complete pass set, five independently randomized VM outputs, and the
real-world samples below. No corpus binary is tracked in the repository.

## Desktop launch

The `v0.1.1` release build was started without arguments in a fresh Windows console.
It remained active in the native file picker with the window title
`Select a protected PE executable` instead of exiting with code 2. `--version`, direct
CLI input, and drag-and-drop argument handling use the same executable entry point.

The five randomized VM outputs each contain 19 VM segments and 55 operations. Every
handler and source operand was recovered. After removing carrier RVAs, all five lifts
had the same SHA-256:
`A8B5AA32DBDED4AA4E55B8CE9B65E1FA3178FF5298E1BB32824A959555C5CC2D`.

## Real-world corpus

`whoami.exe` is the Windows system utility, protected with the VM pass and no symbol
file. `xxhsum.exe` is the unmodified xxHash CLI built from commit
`c0b5ea995d66691734b1a79ad89e73a0d2fd5a53` with clang-cl, static xxHash, and matching
PDB data.

| Sample | Protected size | VM segments | VM operations | Handler/source recovery | CFF | Native recovery | Analysis |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `whoami-vm-only.exe` | 778,240 | 3,554 | 5,443 | 5,443 / 5,443 | 0 | 0 | 0.393 s |
| `xxhsum-vm.exe` | 425,984 | 1,132 | 2,312 | 2,312 / 2,312 | 0 | 0 | 0.149 s |
| `xxhsum-all.exe` | 1,568,768 | 3,494 | 4,674 | 4,674 / 4,674 | 172 dispatchers, 1,577 states, 1,904 edges | 862 opaque, 2,089 linear, 4,490 MBA | 2.632 s |

The fully protected `xxhsum` used the upstream defaults: CFF on, VM on, opaque
predicates on, linear substitution on, and two MBA passes.

## Runtime status

These tests keep protector behavior separate from devirtualizer behavior. The
protector returned success and wrote both `xxhsum` outputs, but the resulting programs
terminated with `0xC0000005` before producing a checksum. Windows rejected the
protected `whoami` image before startup. Protecting `binprotect.exe` with itself also
ended in `0xC0000005` and produced no output file.

Those are upstream rewriting failures, not successful runtime tests. The malformed
outputs remain useful authorized stress inputs: VM discovery, handler recovery, source
recovery, CFG reconstruction, and native pass recovery completed with the counts shown
above. Diagnostics from malformed `.pdata` entries are retained in `analysis.json`.

## Artifact hashes

```text
binprotect.exe       623B908F21CB2F75644856354C9289CFC74F88C3DA7B20CC5C72E740F6B5CE28
whoami.exe           23240EF9F8B0A9A324110B1C2331DE31DC1B0E08F5359CB707E51A939AF56CD3
whoami-vm-only.exe   87B9F467AEE3D24DD2B511AA3C4A13074D0DA9C5FC9A3348C95BFAAE9F814106
xxhsum.exe           F42C66F7401D98D25A932259FDDFBDCBCFA8CD009461925037DD4BBF4F65AF4F
xxhsum.pdb           CD930005641810D990FE6F5B5A040B9CD79590E146E190428FA549637561AEB3
xxhsum-vm.exe        5ADA6DAA988DF684F0F68DD9137E27A80FF5E28CFBB387CA1F9983C8488E4CA6
xxhsum-vm-nosym.exe  EF90E00562BD88827A85D30FA158B9D8D03FBED57BA70B22ECEB1C3D6349F1F2
xxhsum-all.exe       FA2E60ED6FCA65D0224F9AFB30CE3A294D0D2A3D11387B493BD1D4A22D89A536
```

The tested portable `binprotect-devirt.exe` is 16,614,400 bytes with SHA-256
`950AC4739F1DC9330D9BFE5A05E9F92B9EF82D062349169F6D70818B0C881571`.
Z3 and the C/C++ runtime are linked statically; its import table contains only Windows
system DLLs, including `COMDLG32.dll` for the native file picker.
