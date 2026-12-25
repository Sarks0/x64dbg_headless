#!/usr/bin/env python3
"""End-to-end check of `headless.exe run`. Windows only.

    python src/headless/tests/run_smoke.py --headless bin/x64/headless.exe --target path/to/analysis_oracle.exe

Three runs:
  1. The analysis oracle runs to exit: exit status 0, result "exited", the
     "oracle" debug string and the process exit in the event log. With
     collection on: dumps and a live analysis export taken at the exit hook,
     and the OutputDebugStringA call traced with its "oracle" argument.
  2. ping.exe outlives a 3-second timeout: exit status 4, result "timeout",
     and a dump of the main module taken at the timeout.
  3. cmd.exe starts ping.exe and outlives the timeout: the child is listed in
     children_terminated and is gone after the run.
  4. antidebug_probe.exe (built next to the oracle) sees the debugger
     without --hide and sees nothing with it, while the exit hook still works.
  5. antidebug_probe.exe crash: result "crashed" well before the timeout,
     with the access violation in the report.

Use the headless.exe whose architecture matches the target. Runs 2 and 3 take
the system's ping.exe and cmd.exe for that architecture.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

failures = []


def check(condition, message):
    print(("ok   " if condition else "FAIL ") + message)
    if not condition:
        failures.append(message)


def system_dir(headless):
    windows = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    # A 32-bit headless.exe needs 32-bit samples. From a 64-bit Python,
    # System32 holds 64-bit binaries and SysWOW64 the 32-bit ones.
    if "x32" in str(headless).lower() and (windows / "SysWOW64").exists():
        return windows / "SysWOW64"
    return windows / "System32"


def run(headless, workdir, name, args, expect_status):
    report = workdir / (name + ".json")
    command = [str(headless), "run", "--out", str(report)] + args
    completed = subprocess.run(command, cwd=str(headless.parent), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    check(completed.returncode == expect_status,
          "%s: exit status %d (expected %d)" % (name, completed.returncode, expect_status))
    if completed.returncode != expect_status:
        print(completed.stdout.decode("utf-8", "replace")[-4000:])
    if not report.exists():
        check(False, "%s: report written" % name)
        return {}
    with open(report, encoding="utf-8") as f:
        data = json.load(f)
    check(data.get("schema") == "x64dbg-headless/run-1", "%s: report schema" % name)
    return data


def events(data, name):
    return [e for e in data.get("events", []) if e.get("event") == name]


def pid_alive(pid):
    out = subprocess.run(["tasklist", "/FI", "PID eq %d" % pid, "/NH"],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode("utf-8", "replace")
    return str(pid) in out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--probe", type=Path, help="antidebug_probe.exe (default: next to --target)")
    options = parser.parse_args()
    headless = options.headless.resolve()
    target = options.target.resolve()
    probe = (options.probe or target.parent / "antidebug_probe.exe").resolve()
    sysdir = system_dir(headless)

    with tempfile.TemporaryDirectory() as temp:
        workdir = Path(temp)

        exit_dumps = workdir / "exit_dumps"
        analysis = workdir / "exit_analysis.json"
        data = run(headless, workdir, "exits",
                   ["--file", str(target), "--timeout", "60", "--dump-dir", str(exit_dumps),
                    "--analysis-out", str(analysis), "--trace-api", "kernel32!OutputDebugStringA,@common"], 0)
        check(data.get("result") == "exited", "exits: result is exited")
        check(data.get("exit_code") == 0, "exits: sample exit code 0")
        names = [e.get("event") for e in data.get("events", [])]
        check(names[:1] == ["create_process"], "exits: first event is create_process")
        check("system_breakpoint" in names, "exits: system_breakpoint recorded")
        check(any("oracle" in e.get("text", "") for e in events(data, "debug_string")), "exits: oracle debug string recorded")
        check(names[-1:] == ["exit_process"], "exits: last event is exit_process")
        check(data.get("sample", {}).get("sha256", "") != "", "exits: sample hash present")
        check(not data.get("events_truncated", True), "exits: events not truncated")
        check(any(m.get("main") for m in data.get("modules", [])), "exits: main module in modules")

        collection = data.get("collection", {})
        check(collection.get("exit_hook") is True, "exits: exit hook set")
        check(collection.get("collected_at_exit") is True, "exits: collected at the exit hook")
        dumps = collection.get("dumps", [])
        main_dumps = [d for d in dumps if d.get("kind") == "module" and d.get("main")]
        check(len(main_dumps) == 1 and main_dumps[0].get("reason") == "exit", "exits: main module dumped at exit")
        for dump in dumps:
            if "file" in dump:
                path = exit_dumps / dump["file"]
                check(path.exists() and path.stat().st_size == int(dump["size"], 16), "exits: %s has the listed size" % dump["file"])
        if main_dumps and "file" in main_dumps[0]:
            check((exit_dumps / main_dumps[0]["file"]).read_bytes()[:2] == b"MZ", "exits: main module dump starts with MZ")
        check(collection.get("analysis", {}).get("status") == "ok", "exits: analysis export ok")
        if analysis.exists():
            with open(analysis, encoding="utf-8") as f:
                exported = json.load(f)
            check(exported.get("schema") == "x64dbg-headless/1", "exits: analysis schema")
            check(exported.get("module", {}).get("mode") == "dynamic", "exits: analysis mode is dynamic")
            check(len(exported.get("functions", [])) > 0, "exits: analysis found functions")
        else:
            check(False, "exits: analysis file written")

        trace = data.get("api_trace", {})
        apis = {a.get("api"): a for a in trace.get("apis", [])}
        check(apis.get("kernel32!OutputDebugStringA", {}).get("status") == "set", "exits: OutputDebugStringA traced")
        check(apis.get("ntdll!LdrLoadDll", {}).get("status") == "set", "exits: @common expanded and set")
        calls = [c for c in trace.get("calls", []) if c.get("api") == "kernel32!OutputDebugStringA"]
        check(any(c.get("args", [{}])[0].get("text") == "oracle" for c in calls), "exits: traced call has the oracle argument")
        check(not any(e.get("name", "").startswith("headless:") for e in events(data, "breakpoint")),
              "exits: internal breakpoints kept out of events")

        timeout_dumps = workdir / "timeout_dumps"
        data = run(headless, workdir, "timeout",
                   ["--file", str(sysdir / "PING.EXE"), "--args", "-n 60 127.0.0.1", "--timeout", "3",
                    "--dump-dir", str(timeout_dumps)], 4)
        check(data.get("result") == "timeout", "timeout: result is timeout")
        check(data.get("paused_at_end") is True, "timeout: the sample was paused")
        check(data.get("duration_ms", 0) < 30000, "timeout: finished promptly")
        check(not events(data, "exit_process"), "timeout: the sample did not exit by itself")
        dumps = data.get("collection", {}).get("dumps", [])
        check(any(d.get("main") and d.get("reason") == "timeout" and "file" in d for d in dumps),
              "timeout: main module dumped at the timeout")

        data = run(headless, workdir, "children",
                   ["--file", str(sysdir / "cmd.exe"), "--args", "/c ping -n 60 127.0.0.1", "--timeout", "5"], 4)
        children = data.get("children_terminated", [])
        pings = [c for c in children if c.get("image", "").lower().endswith("ping.exe")]
        check(len(pings) == 1, "children: ping.exe listed in children_terminated")
        for child in children:
            check(not pid_alive(child["pid"]), "children: pid %d is gone" % child["pid"])

        if probe.exists():
            data = run(headless, workdir, "visible", ["--file", str(probe), "--timeout", "60"], 0)
            check(data.get("result") == "exited", "visible: result is exited")
            check(data.get("exit_code", 0) != 0, "visible: the probe sees the debugger without --hide (bits %s)" % data.get("exit_code"))
            check("hide" not in data, "visible: no hide section")

            hidden_dumps = workdir / "hidden_dumps"
            data = run(headless, workdir, "hidden",
                       ["--file", str(probe), "--timeout", "60", "--hide", "--dump-dir", str(hidden_dumps)], 0)
            check(data.get("result") == "exited", "hidden: result is exited")
            check(data.get("exit_code") == 0, "hidden: the probe sees no debugger (bits %s)" % data.get("exit_code"))
            hide = data.get("hide", {})
            check(hide.get("peb") is True, "hidden: PEB flags cleared")
            hooks = {h.get("api"): h for h in hide.get("hooks", [])}
            for api in ("ntdll!NtQueryInformationProcess", "ntdll!NtSetInformationThread", "ntdll!NtQueryInformationThread"):
                check(hooks.get(api, {}).get("status") == "set", "hidden: %s hook set" % api)
            check(hooks.get("ntdll!NtQueryInformationProcess", {}).get("answered", 0) >= 3, "hidden: process queries answered")
            check(hide.get("threads_hide_skipped", 0) >= 1, "hidden: thread hide skipped")
            check(data.get("collection", {}).get("collected_at_exit") is True, "hidden: exit hook still fires on the hidden thread")

            data = run(headless, workdir, "crash", ["--file", str(probe), "--args", "crash", "--timeout", "60"], 0)
            check(data.get("result") == "crashed", "crash: result is crashed")
            check(data.get("crash", {}).get("code") == "0xc0000005", "crash: access violation recorded")
            check(data.get("duration_ms", 60000) < 30000, "crash: ended without waiting for the timeout")
        else:
            check(False, "antidebug_probe.exe found at %s" % probe)

        status = subprocess.run([str(headless), "run", "--file", str(target), "--watchdog", "5"], cwd=str(headless.parent),
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        check(status == 3, "bad --watchdog: exit status 3")

        status = subprocess.run([str(headless), "run", "--file", str(workdir / "missing.exe")], cwd=str(headless.parent),
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        check(status == 3, "missing file: exit status 3")
        status = subprocess.run([str(headless), "run", "--file", str(target), "--trace-api", "nomodule"], cwd=str(headless.parent),
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        check(status == 3, "bad --trace-api: exit status 3")

    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
