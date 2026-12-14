# Headless engine progress

Loop status: M3 is the current milestone. Its RVA comparison does not pass yet. Later milestones already have code on this branch, and this loop does not treat them as finished until M3 passes.

Checked on the oracle PE (`src/tests/analysis_oracle/target.cpp`, no CRT, kernel32 only) with `headless.exe` under Wine.

## M0 — verified

Acceptance: `headless.exe` runs, and one non-packed x64 image captured at the system breakpoint is the RVA oracle.

- `x64dbg-headless analyze --help` exits 0.
- `analyze --mode suspended --file oracle.exe` exits 0. The report is mode `suspended`, base `0x140000000`.
- Imports by DLL and symbol: `kernel32.dll` `ExitProcess`, `GetCurrentProcessId`, `OutputDebugStringA`.
- Exports `OracleLeaf` RVA `0x1000`, `OracleCaller` RVA `0x1010`, entry RVA `0x1040`.
- Code-to-code xrefs: `0x1014 -> 0x1000` (call), `0x1051 -> 0x1010` (call).
- The session inventory is `docs/developers/headless-session-inventory.md`.

## M1 — verified

Acceptance: an empty range is rejected. The range arguments themselves landed in pull request 2.

- `analyze --mode static --script` containing `analyse 0, 0` exits 2.
- GUI selection remains the default when a command is given no range. `cfanal` still takes the exception-directory switch as its own argument.

## M2 — verified

Acceptance: static `cfanal` runs with no process, and the live path still produces the M0 oracle.

- `ProcessMemoryProvider` is what a live debuggee uses. The suspended oracle above is that path.
- `analyze --mode static` on the same PE exits 0 with `"mode": "static"` and does not create a process.

## M3 — in progress, check failing

Acceptance: static functions, blocks, edges, and code-to-code xrefs match the suspended oracle on RVAs. Import edges match by DLL and symbol.

What matches:

- Import edges, including DLL, symbol, and IAT RVA.
- Code-to-code xrefs listed above.
- The three real functions: `0x1000-0x1005`, `0x1010-0x102f`, `0x1040-0x1063`.

What does not:

- Suspended mode has one extra function and block, RVA `0x1064-0x1ffe`, and one edge to `0x2000`. `.text` `VirtualSize` is `0x64`, so `0x1064` is the first byte past the section. The loader still commits that page, and `cfanal` walks it.
- Rounding the static section up to the next section made that padding executable. `cfanal` then decoded into the following sections and the sets diverged further. That change was reverted.

## Still later

M4 through M7 are implemented on this branch and were exercised under Wine earlier (`analyze`, `export`, `script`, `sha256`, static execution errors, `packed_hint`). M8's Wine build is how these checks ran; it is not a checked-in CI job. M9 has not been started. This loop stays on M3 until the RVA sets match.
