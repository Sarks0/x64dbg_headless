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

## Review fixes

After the M0–M9 checks, a review of pull requests 2 and 4 found the issues below. They are fixed in source. This environment has no MSVC toolchain, so the fixes have not been built or rerun against the oracle yet.

- `analyse`, `cfanal`, and the other range commands reject a `start, size` range that leaves the memory region holding `start`. Before, a size such as `-1` wrapped the analysis buffer allocation.
- Live sessions use the original `ReadProcessMemory` / `VirtualQueryEx` code with the caller's process handle. Only static mode goes through the provider.
- `packed_hint` is also set for an executable section with no raw bytes (UPX0-style).
- `path`, `base`, and `sha256` are written to the `.dd` only by the headless batch commands, not by every GUI save.
- `script` reruns `cfanal` and `analxrefs`, then saves the database back unless `--read-only` is passed.
- `--mode auto` creates a process only for a PE the Windows loader accepts for this build's architecture.
- `--mode suspended` forces the system breakpoint for the launch and restores the stored setting.
- `export` from a database without the image keeps only the saved module's functions and xrefs.
- `--base` must be nonzero and 64 KiB aligned, and the mapper rejects an image that would wrap the address space.

Still open: `initstatic` in the GUI build (no thread or register state behind a static session, and no lock between `stop` and GUI readers), and the `analyze` / `export` / `script` argument check also running in the GUI executable.

## Next: dynamic analysis

The goal is dynamic malware analysis driven by an external application, with no GUI, in a container. The plan is in the Dynamic analysis section of `docs/developers/headless-engine.md`: D1 JSON protocol and events, D2 `run` batch command, D3 collection, D4 hardening, D5 network transports, client library, and container image. The container environment is not chosen yet; the engine and protocol do not depend on it.

## D1 — implemented, not yet run on Windows

`headless.exe -json` speaks the line protocol in `docs/developers/headless-protocol.md`: `ping`, `cmd`, `eval`, `state`, `read_memory`, `wait`, and `shutdown`, with pushed events for process, thread, module, debug-string, exception, and breakpoint callbacks, state changes, and log output. Without `-json` the text protocol is unchanged.

Checked here: `src/headless/tests/json_test.cpp` passes under GCC with AddressSanitizer and UndefinedBehaviorSanitizer and under clang; a 300,000-input mutation fuzz of the parser is clean; the changed headless and core sources type-check with MinGW-w64; `json_smoke.py` passes against a stand-in server. Not checked: an MSVC build and `json_smoke.py` against a real `headless.exe` and the analysis oracle.

## D2 — implemented, not yet run on Windows

`headless.exe run --file <sample>` launches the sample at the system breakpoint. The process is assigned to a kill-on-close job on the `CreateProcess` handle, before the debug loop continues it, so static-import `DllMain` cannot spawn children outside the job. It runs an optional pre-script, lets the sample run to exit or `--timeout`, runs an optional post-script on a timeout, and writes a `x64dbg-headless/run-1` report with the event log (`--out`). It exits with 0 when the sample exited, 4 on a timeout, 5 if the process was lost, 2 on a script failure, and 3 when it cannot start. Details are in the "What D2 implements" part of `docs/developers/headless-engine.md`.

Checked here: `src/dbg/tests/runpolicy_test.cpp` passes under GCC with AddressSanitizer and UndefinedBehaviorSanitizer; `dynamicrun.cpp`, `analyze.cpp` and `database.cpp` type-check with MinGW-w64 in C++14 mode. Not checked: an MSVC build and `src/headless/tests/run_smoke.py` against a real `headless.exe`.


## D3 — implemented, not yet run on Windows

`run` collects with `--dump-dir` (executable or PE-bearing regions outside images, the main module, and modules from outside the Windows directory), `--analysis-out` (schema `x64dbg-headless/1`, `mode: dynamic`, from the live image), and `--trace-api`/`--trace-api-file` (non-pausing breakpoints that record each call's arguments, with string and structure decoding; `@common` is a preset). Collection happens at a hook on `ntdll!NtTerminateProcess` and at the timeout. Details are in "What D3 implements" in `docs/developers/headless-engine.md`.

Checked here: `src/dbg/tests/runcollect_test.cpp` passes under GCC with AddressSanitizer and UndefinedBehaviorSanitizer and under clang; `dynamiccollect.cpp`, `dynamicrun.cpp`, `analyze.cpp` and `database.cpp` type-check with MinGW-w64 for both x64 and x86 in C++14 mode. Not checked: an MSVC build and `run_smoke.py` against a real `headless.exe`.

Known limits: a crash is not a collection point; direct system calls bypass the exit hook and the traces; int3 breakpoints are visible to a sample that looks for them.

## D4 — implemented, not yet run on Windows

`run` now ends a crashing sample instead of spinning on its last-chance exception (`result: crashed`, with a crash collection point), bounds the whole run with `--watchdog` (exit status 6, a minimal report if the run stays stuck), answers the elevation prompt with no in headless mode, and hides the debugger with `--hide` (PEB flags, `_NO_DEBUG_HEAP`, the `NtQueryInformationProcess` debug classes, `ThreadHideFromDebugger`, and invalid-handle exceptions). Details are in "What D4 implements" in `docs/developers/headless-engine.md`.

Checked here: `src/dbg/tests/runhide_test.cpp` passes under GCC with AddressSanitizer and UndefinedBehaviorSanitizer and under clang; `dynamichide.cpp`, `dynamicrun.cpp`, `dynamiccollect.cpp` and `debugger.cpp` type-check with MinGW-w64 for x64 and x86 in C++14 mode. Not checked: an MSVC build, the `antidebug_probe` test target (it uses MSVC-only `__try`), and `run_smoke.py` against a real `headless.exe`. Changing the instruction pointer from a breakpoint callback, which the `--hide` answers rely on, is what breakpoint commands such as `rip=[rsp]` already do, but it has not been exercised here.

Not hidden: int3 hooks, timing, the parent process, `NtQueryObject` debug object counts, direct system calls. The JSON server's crash handling is client-driven (`con 1`, then `erun`), as documented in `headless-protocol.md`.

## D5 — implemented; live-tested in the Windows VM

`headless.exe serve` runs the debugger in the background, hosting plugins (a bridge plugin with its own listener works with no GUI) and serving the JSON protocol over TCP and named pipes. It adds a token handshake, work-directory files, `run` in a child process with a kill-on-close job, and `references`. Batch commands skip plugins unless given `--load-plugins`. Also added:

- a Python client (`clients/python`);
- an installer for a bare machine (`deploy/windows/install-headless.ps1`);
- a Windows-VM container recipe for platforms that run in Docker (`deploy/windows-vm`).

Details are in `docs/developers/headless-serve.md`.

Checked here:

- `src/headless/tests/servecore_test.cpp` passes under GCC with AddressSanitizer and UndefinedBehaviorSanitizer.
- The client tests pass against a stand-in server.
- The headless sources, the core change and the `plugin_compat` test plugin type-check with MinGW-w64 for x64 and x86.

Checked in a live Windows VM (2026-12-24, Docker/KVM host, external sandbox gateway):

- both `x64\headless.exe serve` (7700) and `x32\headless.exe serve` (7701) started and authenticated;
- the JSON protocol served `ping`, `cmd`, `eval`, `state`, `read_memory`, `disassemble`, `wait`, and `shutdown`, and the work directory accepted uploaded samples;
- an x64 sample completed an interactive session (start, registers, disassembly, modules, breakpoints, continue, stack, memory read and end);
- an x86 sample stopped at the system breakpoint and disassembled;
- reset mode powered the VM off and restored the golden disk, and a client-side marker detected a VM that had not been reset.

Still not checked:

- an MSVC build;
- `serve_smoke.py`, `run_smoke.py` and `json_smoke.py` on Windows;
- a third-party bridge plugin loaded under serve;
- the manual `snapshot.sh` path.

