#!/usr/bin/env python3
"""End-to-end check of headless.exe -json. Windows only.

    python src/headless/tests/json_smoke.py --headless bin/x64/headless.exe --target path/to/analysis_oracle.exe

The target should call OutputDebugStringA("oracle") and exit with code 0, as
src/tests/analysis_oracle/target.cpp does. Exit status is 0 when every check
passes. This file is also a minimal reference client for the protocol in
docs/developers/headless-protocol.md.
"""

import argparse
import itertools
import json
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path


class Client:
    def __init__(self, headless: Path, stderr_path: Path):
        self._stderr = open(stderr_path, "wb")
        self.proc = subprocess.Popen(
            [str(headless), "-json"],
            cwd=str(headless.parent),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,  # must be drained or redirected, never left as an unread pipe
        )
        self._ids = itertools.count(1)
        self._responses = {}
        self._cond = threading.Condition()
        self.events = queue.Queue()
        self.all_events = []
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for raw in self.proc.stdout:
            line = raw.decode("utf-8").rstrip("\r\n")
            if not line:
                continue
            message = json.loads(line)  # every stdout line must be one JSON object
            if "event" in message:
                self.all_events.append(message)
                self.events.put(message)
            else:
                with self._cond:
                    self._responses[message.get("id")] = message
                    self._cond.notify_all()
        with self._cond:
            self._cond.notify_all()

    def send_raw(self, line: str):
        self.proc.stdin.write(line.encode("utf-8") + b"\n")
        self.proc.stdin.flush()

    def request(self, method: str, timeout: float = 60, **params):
        request_id = next(self._ids)
        self.send_raw(json.dumps({"id": request_id, "method": method, "params": params}))
        return self.response(request_id, timeout)

    def response(self, request_id, timeout: float = 60):
        deadline = time.monotonic() + timeout
        with self._cond:
            while request_id not in self._responses:
                left = deadline - time.monotonic()
                if left <= 0 or self.proc.poll() is not None:
                    raise TimeoutError(f"no response to request {request_id!r}")
                self._cond.wait(left)
            return self._responses.pop(request_id)

    def wait_event(self, name: str, timeout: float = 30):
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"no {name} event")
            event = self.events.get(timeout=left)
            if event["event"] == name:
                return event

    def close(self):
        try:
            self.proc.wait(timeout=30)
        finally:
            self._stderr.close()


failures = 0


def check(condition: bool, what: str, detail=None):
    global failures
    if condition:
        print(f"ok   {what}")
    else:
        failures += 1
        print(f"FAIL {what}: {detail!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--headless", required=True, type=Path)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--stderr", type=Path, default=Path("headless-stderr.log"))
    args = parser.parse_args()

    client = Client(args.headless.resolve(), args.stderr)
    ready = client.wait_event("ready")
    check(ready.get("protocol") == "x64dbg-headless/rpc-1", "ready event", ready)

    pong = client.request("ping")
    check(pong["ok"] and pong["result"]["protocol"] == "x64dbg-headless/rpc-1", "ping", pong)

    client.send_raw("{not json")
    bad = client.response(None)
    check(not bad["ok"] and bad["error"]["code"] == "parse_error", "parse error answers with id null", bad)

    unknown = client.request("no_such_method")
    check(unknown["error"]["code"] == "unknown_method", "unknown method", unknown)

    missing = client.request("cmd")
    check(missing["error"]["code"] == "invalid_params", "cmd without text", missing)

    failed = client.request("cmd", text="this_is_not_a_command")
    check(not failed["ok"] and failed["error"]["code"] == "command_failed", "failing command", failed)

    state = client.request("state")
    check(state["result"]["state"] == "stopped", "state before init", state)

    init = client.request("cmd", text=f'init "{args.target.resolve()}"')
    check(init["ok"], "init", init)

    waited = client.request("wait", timeout_ms=30000)
    check(waited["ok"] and waited["result"]["state"] == "paused", "wait reaches the system breakpoint", waited)
    names = [e["event"] for e in client.all_events]
    check("create_process" in names, "create_process event", names)
    check("system_breakpoint" in names, "system_breakpoint event", names)

    cip = client.request("eval", expr="cip")
    check(cip["ok"] and int(cip["result"]["value"], 16) != 0, "eval cip", cip)

    memory = client.request("read_memory", address="cip", size=16)
    check(memory["ok"] and len(memory["result"]["data"]) == 32, "read_memory at cip", memory)

    unreadable = client.request("read_memory", address="0", size=16)
    check(unreadable["error"]["code"] == "read_failed", "read_memory at 0", unreadable)

    # Continue past the entry breakpoint (if enabled) until the process exits.
    final = None
    for _ in range(10):
        run = client.request("cmd", text="run")
        if not run["ok"]:
            break
        final = client.request("wait", timeout_ms=30000)
        if final["ok"] and final["result"]["state"] == "stopped":
            break
    check(final is not None and final["ok"] and final["result"]["state"] == "stopped", "run to exit", final)

    strings = [e.get("text") for e in client.all_events if e["event"] == "debug_string"]
    check(any(s and s.startswith("oracle") for s in strings), "debug_string event", strings)
    exits = [e for e in client.all_events if e["event"] == "exit_process"]
    check(len(exits) == 1 and exits[0].get("code") == 0, "exit_process code 0", exits)
    loads = [e.get("name", "").lower() for e in client.all_events if e["event"] == "load_dll"]
    check(any("kernel32" in n for n in loads), "load_dll kernel32", loads)

    timeout = client.request("wait", timeout_ms=0)
    check(timeout["ok"] and timeout["result"]["state"] == "stopped", "wait with nothing running", timeout)

    bye = client.request("shutdown")
    check(bye["ok"], "shutdown", bye)
    client.close()
    check(client.proc.returncode == 0, "headless exit code", client.proc.returncode)
    check(client.all_events and client.all_events[-1].get("event") == "shutdown", "shutdown event is the last line", [e["event"] for e in client.all_events][-5:])

    print(f"{failures} failure(s)" if failures else "json_smoke: all passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
