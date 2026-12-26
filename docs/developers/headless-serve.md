# Headless serve

`headless.exe serve` keeps the debugger running in the background with no GUI and no console input. It is milestone D5 of `headless-engine.md`. It covers two deployments:

1. **A bare Windows machine or VM** with x64dbg installed. Plugins load as they do in the GUI, so a plugin that bridges the debugger to another tool (an MCP server, for example) works with no window open. `deploy/windows/install-headless.ps1` installs the build and can start serve at logon.
2. **A Windows VM in a Linux container**, driven over the network by an analysis platform that runs in Docker. `deploy/windows-vm/` is the recipe.

Serve speaks the protocol of `headless-protocol.md` (`x64dbg-headless/rpc-1`) over TCP and named pipes. It adds a token handshake, files in a work directory, and sample runs in child processes. `clients/python` is a client library for it.

## Command line

```text
headless serve [--listen tcp:ADDRESS:PORT|pipe:NAME]... [--token-file <file>] [--allow-remote]
               [--workdir <dir>] [--log <file>] [--name <instance>] [--no-plugins]
headless serve --stop [--name <instance>]
```

| option | meaning |
|---|---|
| `--listen tcp:127.0.0.1:7700` | a TCP listener. IPv6 in brackets: `tcp:[::1]:7700`. Repeatable. |
| `--listen pipe:x64dbg-headless` | a named pipe, `\\.\pipe\x64dbg-headless`. Local clients only. |
| `--token-file <file>` | the first line is the token (16 to 256 printable characters, no spaces). Or set `X64DBG_HEADLESS_TOKEN`. Serve removes that variable from its environment either way, so debuggees and runs do not inherit it. |
| `--allow-remote` | required for any address that is not loopback |
| `--workdir <dir>` | enables `put_file`, `get_file`, `list_files` and `run`. Created if missing. |
| `--log <file>` | appends the debugger log, notices and state changes |
| `--name <instance>` | the instance name (default `default`). One instance per name. |
| `--no-plugins` | do not load the plugins folder |
| `--stop` | ask the named instance to exit, then return |

With no `--listen`, serve only hosts plugins. That is enough for a bridge plugin that brings its own listener.

**Exit status:**

| status | meaning |
|---|---|
| 0 | stopped normally |
| 1 | could not start, such as a port already in use |
| 2 | bad options or a refused listen address |
| 3 | an instance with that name is already running; with `--stop`, none is running |

**Stopping:** `headless serve --stop --name <instance>`, the protocol's `shutdown`, or Ctrl+C or closing the console. The stop signal is a named event. It is `Global\x64dbg-headless-serve-<name>` when the account may create global objects, which lets `--stop` reach an instance in another session (a service or scheduled task). Otherwise it is `Local\...`.

### Listen policy

Serve refuses to start when:

- the address is every interface (`0.0.0.0`, `::`, `::0`, `0::` or `*`). Name the interface's address instead.
- the address is TCP, including loopback, and no token is set. Any local account can connect to `127.0.0.1`. A named pipe does not need a token: its access list is the current user, SYSTEM and Administrators.
- the address is not loopback, and `--allow-remote` is missing.

Pipes are created with access for the current user, SYSTEM and Administrators, and refuse remote clients. Serve fails if another process already owns the pipe name. While serving, it always keeps the next pipe instance waiting, so no other process can take the name over between clients. TCP listeners use exclusive address use. Neither listening sockets nor pipe handles are inherited by debuggees.

The protocol is not encrypted. Anyone with the token can run code on the machine: `cmd` reaches every debugger command, and `run` starts programs. Treat the token as an administrator password. Use loopback, a pipe, or an isolated network such as the internal Docker network in `deploy/windows-vm`.

The VM recipe keeps the token readable by SYSTEM and Administrators, and starts each sample as the standard user `x64dbg-sample`. `headless run` does that when `X64DBG_HEADLESS_SAMPLE_USER` and `X64DBG_HEADLESS_SAMPLE_PASSWORD` are set: it logs the account on as a batch job and launches the sample with `CreateProcessAsUser` and a fresh environment, so the sample does not inherit those variables. In serve, interactive `cmd init` launches use the same sample account (armed once and kept for later sessions); `serve run` uses it in the child `headless run` process. A sample that requires administrator rights will not start. Without the variables, launches use the account that started headless.

## Clients

**One client at a time.** A second client gets one line, `{"id":null,"ok":false,"error":{"code":"busy",...}}`, and is disconnected.

**The session outlives the client.** A client can disconnect while the debuggee is paused or running, and the next client continues from there. `shutdown` stops the server; closing the connection does not.

**Connecting:** each connection starts with a `ready` event:

```json
{"event":"ready","protocol":"x64dbg-headless/rpc-1","arch":"x64","pid":4120,"auth":"token","serve":true,"workdir":true}
```

With `auth: "token"`, the client must send `hello` within 10 seconds. Until then only `ping` is answered, other requests get `unauthorized`, and no events are sent. That connection does not hold the single client slot. At most 8 connections may be waiting to send `hello`. A newer connection displaces the oldest of those, so unauthenticated connections cannot fill the cap and refuse the client that has the token. Three wrong tokens, or no successful `hello` within 10 seconds, closes the connection.

**Writes:** a client that does not read for 30 seconds is disconnected, so a stalled client cannot stall the debug loop that writes events.

## Methods added by serve

### `hello`

`params`: `token`. Result: `{"auth": "token"}`, or `{"auth": "none"}` when no token is configured. After it, events flow to this client.

### `put_file`

`params`:

- `path`: relative to the work directory, `/` or `\` separated.
- `data`: base64.
- `offset`: 0 creates or truncates the file. The file's current size appends to it.

Result: `path`, `size`. Requests are limited to 1 MiB per line, so send about 512 KiB of data per request (the client library does). Files are limited to 1 GiB. Missing folders are created.

Paths cannot be absolute. They cannot contain empty, `.` or `..` components, drive letters, `:` (streams), device names such as `NUL` or `COM1`, or components ending in a dot or a space. A junction or symbolic link in the path is refused, so these calls cannot follow a link out of the work directory. `list_files` does not return links. The run's report, database, dump directory, and analysis file are created the same way: a link in that path is not followed.

### `get_file`

`params`: `path`, `offset` (default 0), `size` (default and maximum 786432). Result:

- `path`, `offset`;
- `size`: the file's total size;
- `eof`: true when this chunk reaches the end of the file;
- `data`: base64.

### `list_files`

`params`: `path` (default: the work directory). Result:

- `path`;
- `entries`: each with `name`, `type` (`file` or `dir`), and `size` for files;
- `truncated`: true after 10000 entries.

### `run`

Runs a sample with `headless run` (D2–D4) in a child process, and answers when it ends. Other requests keep working meanwhile; only one run is active at a time (`busy`). `params`:

| param | `run` option |
|---|---|
| `file` (required) | `--file`: relative to the work directory, or an absolute path on the server |
| `args` | `--args` |
| `timeout` (1–604800) | `--timeout` |
| `hide` (bool) | `--hide` |
| `dump` (bool), `dump_limit` (MiB) | `--dump-dir <run>/dumps`, `--dump-limit` |
| `analysis` (bool) | `--analysis-out <run>/analysis.json` |
| `trace_api` (string or array) | `--trace-api`, once per item |
| `trace_max_hits`, `watchdog` | `--trace-max-hits`, `--watchdog` |

**Where output goes:** each run gets a directory, `runs/<run_id>` in the work directory. It holds `report.json`, `session.dd`, `console.log`, `dumps/` and `analysis.json`. The child runs with that directory as its working directory.

**Events:** `run_started` (`run_id`, `run_dir`, `pid`) and `run_finished`.

**The response:**

| member | meaning |
|---|---|
| `run_id`, `run_dir` | the run's directory, relative to the work directory |
| `exit_code` | the run command's exit status (0 exited, 2 script failure, 3 could not start, 4 timeout, 5 lost, 6 watchdog) |
| `cancelled` | true after `run_cancel` or a server shutdown |
| `server_timeout` | true when the server's hard cap ended the run: its timeout plus watchdog plus 300 s |
| `report` | the `x64dbg-headless/run-1` report, or null |
| `files` | `[{path, size}]` under the run directory |
| `console_tail` | the last 4 KiB of the run's console output |

**Job object:** the child is in a kill-on-close job. `run_cancel`, the hard cap, and shutdown all end the child, the sample, and everything the sample started. The run command creates its own job for the sample inside that one, which needs Windows 8 or later.

Runs do not load plugins. Batch commands (`analyze`, `export`, `script`, `run`) skip the plugins folder unless given `--load-plugins`. A plugin that owns a port or a pipe belongs to the serving instance.

### `run_cancel`

Result: `{"cancelled": true}` if a run was active. The `run` response follows, with `cancelled: true`.

## Plugins under headless

Headless loads the plugins folder (`<exe dir>\plugins`, shared with `x64dbg.exe`) at start-up, as the GUI does. Plugin callbacks, commands, expression functions and the `Script::` and `Dbg*` APIs are the core's and work unchanged. Requests that would go to the GUI are answered as follows:

| GUI request | headless answer |
|---|---|
| plugin menus, sub-menus, menu entries | a distinct id per menu and entry, as the GUI gives (never `-1`, which the loader treats as failure); entries are never clicked |
| menu icons, names, visibility, hotkeys; favourites; Qt widget tabs; graph, trace, struct and symbol views | ignored |
| reference view (`GuiReference*`) | kept as a table: `ref.count()`, `ref.addr()`, and the protocol's `references` method read it |
| `GuiScriptMsgyn`, `GuiGetLineWindow`, script messages and errors, warnings, status-bar text | a `prompt` or `status` notice with the text, then "no" or no input |
| `GuiIsLogEnabled` | true |
| `GuiGetWindowHandle` | the console window, or null when serve runs without one |

**A plugin that calls `MessageBox` itself blocks.** With no window, nobody can answer the dialog, and in session 0 (a service) it is never shown at all. Prefer starting serve in an interactive session, as the scheduled task in `install-headless.ps1` does.

`src/tests/plugin_compat` is a test plugin that checks these answers from the plugin side. `src/headless/tests/serve_smoke.py` loads it.

### Bridge plugins with their own listener

Plugins that expose the debugger to another tool (an HTTP or MCP bridge, for example) work under serve as they do under the GUI:

1. Install this build with `deploy/windows/install-headless.ps1 -Source <build>\bin -Destination C:\Tools\x64dbg`.
2. Put the plugin (`.dp64`, plus any helper programs it ships) in `C:\Tools\x64dbg\x64\plugins`. Installers that ask for the x64dbg directory take `C:\Tools\x64dbg\x64`.
3. Start headless as the user the bridge's client runs as: `headless.exe serve`, or `install-headless.ps1 ... -AutoStart` for every logon. The plugin opens its listener as it does under the GUI.
4. The client connects to the plugin as usual.

**Per-user state:** a plugin that keeps a token or other state in `%TEMP%` or the user profile writes it under the account that runs headless. A client running as another user has to be given that state another way.

**Mixing with the GUI:** do not run `x64dbg.exe` and `headless serve` with the same listening plugin at the same time. Both would load the plugin, and the second could not take the pipe or the port. `headless run` and the other batch commands skip plugins, so running them alongside is fine.

## Installing on a bare machine

```powershell
.\deploy\windows\install-headless.ps1 -Source C:\src\x64dbg_headless\bin -Destination C:\Tools\x64dbg -AutoStart -Listen pipe:x64dbg-headless
```

The script:

- copies `x64` and `x32`, keeping an existing `plugins` folder and settings;
- checks that `headless.exe serve --help` works;
- with `-AutoStart`, registers a logon task that runs serve hidden through `conhost --headless`.

Add `-Elevated` to debug elevated samples, `-TokenFile` for a token, and `-NoPlugins` to keep plugins out.

## Tests

- `src/headless/tests/servecore_test.cpp`: options, listen policy, tokens, base64, work-directory paths, argument quoting, run arguments, menu ids and the reference table. It builds on any host:

  ```bash
  c++ -std=c++14 -I src/headless src/headless/servecore.cpp src/headless/tests/servecore_test.cpp -o servecore_test
  ```

- `clients/python/tests/test_client.py`: the client against a stand-in server (`python -m unittest discover -s clients/python/tests`).
- `src/headless/tests/serve_smoke.py` (Windows):
  - the listen policy;
  - tokens and busy clients;
  - file round trips;
  - a run of the analysis oracle;
  - reconnecting, and the pipe listener;
  - `--stop`;
  - the plugin_compat plugin.

  Run it with `python src/headless/tests/serve_smoke.py --headless bin/x64/headless.exe --tests bin/x64/tests`.
