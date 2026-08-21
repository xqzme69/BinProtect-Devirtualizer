# Test results

Snapshot date: 2026-08-21. Protector source: `noahware/binprotect` main commit
`067c2db79196e4809685e9af1862fd3222a41d80`. The test machine was Windows x86-64.
Timings are useful for regression comparisons, not as general benchmarks. Results
from the earlier `437c5810` corpus are kept below as a compatibility record.

## Local gate

The release build passed:

```text
cargo fmt --all -- --check
cargo check --release --locked
cargo test --release --locked                     21 passed, 4 ignored
cargo clippy --release --all-targets --locked -- -D warnings
cargo test --release --locked current_upstream_samples_match_golden_counts -- --ignored
                                                    1 passed
```

`BINPROTECT_CURRENT_CORPUS` selects the current-main corpus. The three older ignored
tests still use `BINPROTECT_CORPUS`. That older corpus was not present during this
refresh, so its 2026-08-14 results are reported separately rather than presented as a
new run. No corpus binary is tracked in the repository.

## Current upstream corpus

The current samples were built from source with MSVC 19.51 and protected by the
locally built `067c2db7` executable. `freestanding-vm.exe` enables VM and opaque
predicates with CFF, linear substitution, and MBA disabled. The other two use every
default pass. `current-all.exe` is a larger CRT-linked stress input.

| Sample | Protected size | VM segments | VM operations | Handler/source recovery | CFF | Native recovery | Analysis |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `freestanding-vm.exe` | 28,672 | 31 | 44 | 44 / 44 | 0 | 15 opaque | 0.009 s |
| `freestanding-all.exe` | 106,496 | 75 | 93 | 93 / 93 | 2 dispatchers, 16 states, 16 edges | 297 linear, 648 MBA | 0.026 s |
| `current-all.exe` | 20,865,024 | 16,047 | 18,313 | 18,313 / 18,313 | 3 dispatchers, 83 states, 82 edges | 1,422 linear, 3,101 MBA | 0.668 s |

The small outputs have a base relocation directory with a nonzero size and RVA zero.
Windows accepts them, while strict `goblin` parsing rejects the directory. The tool
now skips unused PE directories but still requires a declared exception directory to
parse and validates every runtime-function range it consumes.

The original freestanding fixture and both protected copies returned the same code,
`0xAD91D57A`. The CRT stress output did not finish within 120 seconds, so it is only
counted as a static-analysis stress case. The protector also emitted one invalid
`.pdata` range in each small sample and 15 in the stress sample. They remain explicit
diagnostics in `analysis.json`.

## Earlier baseline corpus

Everything in this section was generated from binprotect commit `437c5810` on
2026-08-14.

The `v0.1.1` build was started without arguments in a fresh Windows console.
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

## Current artifact hashes

```text
binprotect.exe             A42D2A094A49628653F3AB28916DCED28C58FF2FE009D8D16340E9C44C8BFCC7
freestanding-fixture.exe   A231360D9EED1017FDD3D2CF5492F80E7950E394D1DD0E6DDB438DD78A9D3EC8
freestanding-vm.exe        5A612F8B929A9B11AD616CAC0FD5B67B7F24FE47DF136501F225610DE8DC660D
freestanding-all.exe       05BDD744214EE0ECAD485B52FD955ACC02D564B426B67AB6983782700CD509CA
current-fixture.exe        028E2770B6EDB2E49CFDA767FF920B83D9D2992977466C0F06422D297EC8DEF6
current-all.exe            E0224608A8B143CEEAB6735770C994B36C7D79F8885B213E705E6F7799020879
binprotect-devirt.exe      0FAFFB9CE102B52E19828D8202111B3159EAFDBE3B97E7C28067602467850432
```

The tested `v0.2.0` executable is 25,120,768 bytes. Z3 and the C/C++ runtime are
linked statically. Its import table contains only Windows system DLLs:
`KERNEL32.dll`, `comdlg32.dll`, `ntdll.dll`, and
`api-ms-win-core-synch-l1-2-0.dll`.

## Earlier baseline artifact hashes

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

The earlier `v0.1.1` `binprotect-devirt.exe` is 16,614,400 bytes with SHA-256
`950AC4739F1DC9330D9BFE5A05E9F92B9EF82D062349169F6D70818B0C881571`.
Z3 and the C/C++ runtime are linked statically; its import table contains only Windows
system DLLs, including `COMDLG32.dll` for the native file picker.
