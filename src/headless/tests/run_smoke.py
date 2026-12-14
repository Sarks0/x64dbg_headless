#!/usr/bin/env python3
"""End-to-end check of `headless.exe run`. Windows only.

    python src/headless/tests/run_smoke.py --headless bin/x64/headless.exe --target path/to/analysis_oracle.exe

Three runs:
  1. The analysis oracle runs to exit: exit status 0, result "exited", the
     "oracle" debug string and the process exit in the event log.
  2. ping.exe outlives a 3-second timeout: exit status 4, result "timeout".
  3. cmd.exe starts ping.exe and outlives the timeout: the child is listed in
     children_terminated and is gone after the run.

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
    options = parser.parse_args()
    headless = options.headless.resolve()
    target = options.target.resolve()
    sysdir = system_dir(headless)

    with tempfile.TemporaryDirectory() as temp:
        workdir = Path(temp)

        data = run(headless, workdir, "exits", ["--file", str(target), "--timeout", "60"], 0)
        check(data.get("result") == "exited", "exits: result is exited")
        check(data.get("exit_code") == 0, "exits: sample exit code 0")
        names = [e.get("event") for e in data.get("events", [])]
        check(names[:1] == ["create_process"], "exits: first event is create_process")
        check("system_breakpoint" in names, "exits: system_breakpoint recorded")
        check(any("oracle" in e.get("text", "") for e in events(data, "debug_string")), "exits: oracle debug string recorded")
        check(names[-1:] == ["exit_process"], "exits: last event is exit_process")
        check(data.get("sample", {}).get("sha256", "") != "", "exits: sample hash present")
        check(not data.get("events_truncated", True), "exits: events not truncated")

        data = run(headless, workdir, "timeout",
                   ["--file", str(sysdir / "PING.EXE"), "--args", "-n 60 127.0.0.1", "--timeout", "3"], 4)
        check(data.get("result") == "timeout", "timeout: result is timeout")
        check(data.get("paused_at_end") is True, "timeout: the sample was paused")
        check(data.get("duration_ms", 0) < 30000, "timeout: finished promptly")
        check(not events(data, "exit_process"), "timeout: the sample did not exit by itself")

        data = run(headless, workdir, "children",
                   ["--file", str(sysdir / "cmd.exe"), "--args", "/c ping -n 60 127.0.0.1", "--timeout", "5"], 4)
        children = data.get("children_terminated", [])
        pings = [c for c in children if c.get("image", "").lower().endswith("ping.exe")]
        check(len(pings) == 1, "children: ping.exe listed in children_terminated")
        for child in children:
            check(not pid_alive(child["pid"]), "children: pid %d is gone" % child["pid"])

        status = subprocess.run([str(headless), "run", "--file", str(workdir / "missing.exe")], cwd=str(headless.parent),
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        check(status == 3, "missing file: exit status 3")

    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
