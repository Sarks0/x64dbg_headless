# Headless JSON protocol

`headless.exe -json` replaces the text command loop with a line protocol that another program can drive: requests on stdin, responses and events on stdout, one JSON object per line. This is milestone D1 of `headless-engine.md`. Without `-json`, `headless.exe` keeps its text protocol, which the test runner uses.

`headless.exe serve` (D5) speaks the same protocol over TCP and named pipes, one client at a time, and adds a token `hello`, work-directory files and sample runs. That side is described in `headless-serve.md`; this page covers what both share.

Protocol name: `x64dbg-headless/rpc-1`.

## Streams

- **stdin:** UTF-8 requests, one per line, each at most 1 MiB. Blank lines are ignored. End of input shuts the debugger down.
- **stdout:** responses and events, one JSON object per line, UTF-8. Nothing else is written there. Text that is not valid UTF-8 (a debuggee's ANSI debug string, for example) has the invalid bytes replaced with U+FFFD.
- **stderr:** stray output from the core or plugins. A client must read or redirect it; an unread stderr pipe can fill and stall the debugger.

In JSON mode the process's standard output handle points at stderr and its standard input at `NUL`. A debuggee that inherits standard handles therefore cannot write into the protocol stream or read requests.

## Messages

Request:

```json
{"id": 1, "method": "cmd", "params": {"text": "bp kernel32.CreateFileW"}}
```

`id` is a number, a string, or null, and is echoed unchanged. `params` is an object and may be omitted.

Success and failure:

```json
{"id": 1, "ok": true, "result": {"log": "Breakpoint at 00007FF8A1B2C3D0 set!\n"}}
{"id": 2, "ok": false, "error": {"code": "invalid_expression", "message": "..."}}
```

Event (no `id`):

```json
{"event": "breakpoint", "type": "software", "address": "0x7ff8a1b2c3d0", "hit_count": 1, "module": "kernel32.dll"}
```

Addresses and other machine-word values are hex strings (`"0x..."`), so 64-bit values are not rounded by a client's floating-point numbers. Sizes, counts, ids, and exit codes are JSON integers.

### Ordering

Requests run one at a time in the order received, on the thread that owns command execution. Responses to well-formed requests therefore leave in request order, except `wait` and `run`, which answer when their condition is met while later requests keep running. A line that cannot be parsed is answered at once with `"id": null`. Match responses by `id`.

Events are written as they happen, interleaved with responses. An event caused by a request (a `log` line from `run`, for example) can arrive before or after that request's response.

`wait` reports that the debuggee stopped, not why. The core marks the debuggee paused before it runs the breakpoint and exception callbacks, so a `breakpoint` or `exception` event can arrive just after the `wait` response for that stop. The `state` event is delivered through the GUI thread and can also trail it. `create_process`, `load_dll`, and `system_breakpoint` are written before the debuggee pauses at the system breakpoint, and `exit_process` before the session ends. A client that needs the reason for a stop reads events until the one it expects arrives.

## Methods

### `ping`

Result: `{"protocol": "x64dbg-headless/rpc-1", "arch": "x64"}`.

### `cmd`

Params: `text`, any debugger command (`init "C:\samples\a.exe"`, `bp ...`, `run`, `sti`, `cfanal module`, `analyze`, and so on).

Result: `{"log": "..."}`, the log text the command produced while it ran. Log text produced afterwards, such as output from the debug loop once `run` returns, arrives as `log` events.

Errors: `invalid_params`; `command_failed` when the command returns false, with `log` in the error object.

`run` and the step commands return as soon as the debuggee resumes. Use `wait` to find out when it stops.

### `eval`

Params: `expr`, an x64dbg expression (`cip`, `[rsp+8]`, `kernel32.CreateFileW`, `$result`).

Result: `{"value": "0x..."}`. Errors: `invalid_params`, `invalid_expression`.

### `state`

Result: `{"state": "stopped" | "running" | "paused", "debugging": bool, "running": bool}`. `stopped` means no session is open.

### `read_memory`

Params: `address`, an expression string; `size`, 1 to 1048576.

Result: `{"address": "0x...", "size": n, "data": "<lowercase hex, two digits per byte>"}`. Errors: `invalid_params`, `not_debugging`, `read_failed` when any byte of the range cannot be read.

### `disassemble`

Params: `address` (an expression string; omitted uses the current instruction pointer), `count` (1 to 256, default 10). An open session is required.

Result: `{"instructions": [{"address": "0x...", "size": n, "text": "...", "call": bool, "branch": bool}, ...]}`. Disassembly stops at the first instruction the debugger cannot read. Errors: `invalid_params`, `not_debugging`.

### `wait`

Params: `timeout_ms`, 0 to 86400000, default 30000.

Waits until the session is not running, after every earlier request has run. Result: `{"state": "paused"}` or `{"state": "stopped"}`. If no session is open, it answers `stopped` at once. Error: `timeout`, with `"state": "running"`.

`init` returns once the debug loop has started, and the debuggee counts as running until it stops at the system breakpoint, so `cmd init` followed by `wait` returns at the system breakpoint.

### `shutdown`

Answers after every earlier request has run, then closes the session and exits. The last line written is the `shutdown` event. Under `serve` it stops the server; a client that only wants to leave closes its connection.

### `references`

`params`: `offset` (default 0), `limit` (default 1000, at most 10000). Result: `name`, `columns` (titles), `total` (rows), `offset`, `rows` (arrays of cell strings). The reference view as the last command or plugin filled it: `findall`, `findallmem`, `strref`, `modcallfind` and plugins' `GuiReference*` calls. The `ref.count()` and `ref.addr(row)` expressions read the same table, as they do in the GUI.

### `serve` only

`hello`, `put_file`, `get_file`, `list_files`, `run` and `run_cancel` are described in `headless-serve.md`. Over `-json` the file and run methods answer `no_workdir`; `hello` answers `{"auth": "none"}`.

## Events

| event | members | source |
|---|---|---|
| `ready` | `protocol`, `arch`, `pid` (of headless.exe) | the core finished initializing; send requests after this |
| `state` | `state`: `initialized`, `paused`, `running`, `stopped` | the debugger's state changes, as the GUI would show them |
| `log` | `text` | debugger log output not captured by a `cmd` |
| `notice` | `kind`, `text` | host messages: `symbol` (symbol log), `prompt` (a question or input request nobody can answer; answered "no"), `status` (status-bar text), `unhandled_gui_message`, `shutdown` (console control reason or `serve --stop`), `client` (serve: connects and disconnects), `serve`, `fatal`, `error` |
| `create_process` | `pid`, `tid`, `base`, `entry`, `path` | process created |
| `exit_process` | `code`, `code_hex` | process exited |
| `create_thread` | `tid`, `start` | |
| `exit_thread` | `tid`, `code` | |
| `system_breakpoint` | | stopped at the loader's initial breakpoint |
| `load_dll` | `name`, `base`, `size`, `path` | `size` and `path` when known |
| `unload_dll` | `base` | |
| `debug_string` | `text` | `OutputDebugString`; at most 4096 characters |
| `exception` | `code`, `address`, `first_chance`, `flags`, `parameters` | `parameters` is the exception record's information array |
| `breakpoint` | `type` (`software`, `hardware`, `memory`, `dll`, `exception`), `address`, `hit_count`, `name`, `module` | a breakpoint was hit |
| `run_started` | `run_id`, `run_dir`, `pid` | serve: a `run` request started its child |
| `run_finished` | `run_id`, `exit_code`, `cancelled` | serve: just before the `run` response |
| `shutdown` | `reason` | the last line |

A sample that crashes stops at an `exception` event with `first_chance: false`. Continuing with `run` or `erun` from there re-runs the faulting instruction and stops again. To let the sample end as it would without a debugger, send `cmd` with `con 1` (pass the exception to the sample), then `cmd` with `erun`; `exit_process` follows with the exception code, the session ends, and the server is ready for the next `init`.

Process, thread, module, exception, and breakpoint events come from the core's plugin callbacks, so they fire in the GUI build too once the same server is offered as a plugin.

## Error codes

`parse_error`, `invalid_request`, `request_too_large`, `unknown_method`, `invalid_params`, `invalid_expression`, `command_failed`, `not_debugging`, `read_failed`, `timeout`.

Serve adds `unauthorized`, `busy` (with `"id": null`, to a second client), `no_workdir`, `not_found`, `io_error`, `too_large` and `run_failed`.

## Example session

```text
> (start) headless.exe -json
< {"event":"ready","protocol":"x64dbg-headless/rpc-1","arch":"x64","pid":5120}
> {"id":1,"method":"cmd","params":{"text":"init \"C:\\samples\\a.exe\""}}
< {"event":"create_process","pid":6044,"tid":6048,"base":"0x140000000","entry":"0x140001000","path":"C:\\samples\\a.exe"}
< {"id":1,"ok":true,"result":{"log":"Debugging: C:\\samples\\a.exe\n"}}
> {"id":2,"method":"wait"}
< {"event":"load_dll","name":"kernel32.dll","base":"0x7ff8a0000000","size":"0xc2000","path":"C:\\Windows\\System32\\kernel32.dll"}
< {"event":"system_breakpoint"}
< {"event":"state","state":"paused"}
< {"id":2,"ok":true,"result":{"state":"paused"}}
> {"id":3,"method":"cmd","params":{"text":"run"}}
< {"id":3,"ok":true,"result":{"log":""}}
> {"id":4,"method":"wait","params":{"timeout_ms":60000}}
< {"event":"debug_string","text":"oracle"}
< {"event":"exit_process","code":0,"code_hex":"0x0"}
< {"id":4,"ok":true,"result":{"state":"stopped"}}
> {"id":5,"method":"shutdown"}
< {"id":5,"ok":true,"result":{}}
< {"event":"shutdown","reason":"exit"}
```

The exact log text and event mix depend on settings (an entry breakpoint, for example, adds a stop after the system breakpoint).

## Tests

- `src/headless/tests/json_test.cpp` covers the JSON parser, encoder, and request handling. It builds on any host: `c++ -std=c++14 -I src/headless src/headless/json.cpp src/headless/tests/json_test.cpp -o json_test`.
- `src/headless/tests/json_smoke.py` drives a real `headless.exe -json` through init, the system breakpoint, memory reads, run to exit, and shutdown. It is also a minimal reference client.
- `clients/python` is the client library (standard library only) for both `-json` and `serve`.

## Not yet

Typed methods for registers, memory writes, the memory map, modules and dumps. Until then `cmd`, `eval` and `disassemble` reach most of them (`mov`, `savedata`, `$result`, the `mod.*` and `mem.*` expressions, `dis.text`). The batch side of D2–D4 (`run`, collection, hiding, the watchdog) is in `headless-engine.md`.
