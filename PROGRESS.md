# Headless engine progress

All milestones M0–M9 passed their checks under the MSVC-under-Wine build of the Windows headless binary. A native Linux port is not part of this plan.

The oracle PE is `src/tests/analysis_oracle/target.cpp`.

## M0 — done

`x64dbg-headless analyze --help` exits 0. `analyze --mode suspended` on the oracle exits 0 at the loader base `0x140000000`. The report has `kernel32.dll` imports `ExitProcess`, `GetCurrentProcessId`, and `OutputDebugStringA`, and code-to-code xrefs `0x1014 -> 0x1000` and `0x1051 -> 0x1010`. The coupling inventory is `docs/developers/headless-session-inventory.md`.

## M1 — done

Range arguments are on `development` (pull request 2). A static script containing `analyse 0, 0` exits 2. With no range, the command still uses the GUI selection. `cfanal` keeps the exception-directory switch.

## M2 — done

`ProcessMemoryProvider` serves the live debuggee. The suspended oracle is that path. `analyze --mode static` exits 0 with `"mode": "static"` and does not create a process.

## M3 — done

Static and suspended reports match on RVAs: four functions, four blocks, the edge `0x1064 -> 0x2000`, the code-to-code xrefs, and the three kernel32 imports by DLL and symbol.

The match required the static page map to follow the loader. Each section's committed size is rounded up to a page and stops at the next section, so the bytes past `VirtualSize` stay zero. The static memory map does not merge adjacent regions, so `cfanal` stays inside the executable page instead of decoding the next section.

## M4 — done

`analyze`, `export`, and `script` run in `headless.exe`. The oracle report uses schema `x64dbg-headless/1` and includes blocks and edges. `packed_hint` is false and the mode stays `static`. `export --db` of that database exits 0 with the same base and function count. A missing file with `--mode auto` exits 3. A script that steps exits 2.

## M5 — done

The saved `.dd` keeps `hashAlgorithm` `murmurhash` and adds a 64-character `sha256`. The module-name lookup key is unchanged. `path` and `base` are sibling fields so `export` can reopen the image.

## M6 — done

A script of `sti` in static mode exits 2. The command refuses with "Static mode does not execute the target."

## M7 — done

`--mode suspended` is the loader image: the process is created and stopped at the initial breakpoint, and user code is not run. `docs/developers/headless-engine.md` records that, and that `packed_hint` does not select a mode or unpack the file.

## M8 — done

This tree builds with the Wine toolchain in `docs/COMPILE-linux.md` (`cmake/msvc-wine.cmake`, `MSVC_BIN_DIR`, `QT_BIN_DIR`). The checks above ran on that `headless.exe`. A native Linux port of `src/dbg` is still later.

## M9 — done

`src/tests/decompiler_slot` is an optional plugin. On `CB_SAVEDB` it writes `plugins.decompiler_slot.engine = null`. It does not name or run a decompiler. With the DLL in the headless plugins directory, `analyze --db` stored that object and still exited 0. The DLL is not installed by the build, so the batch path does not depend on it.
