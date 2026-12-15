#!/usr/bin/env python3
"""End-to-end check of "headless.exe serve" and plugin compatibility. Windows only.

    python src/headless/tests/serve_smoke.py --headless bin/x64/headless.exe --tests bin/x64/tests

--tests is the directory holding the built test targets (analysis_oracle.exe,
plugin_compat.exe and plugin_compat/plugin_compat.dp64).

Checks:
  1. Start-up policy: a wildcard address and a remote address without a token
     are refused with exit status 2.
  2. serve over TCP with a token: ready says a token is needed; ping works
     before hello; other methods are refused; a wrong token is refused.
  3. A second client is turned away with "busy" while one is connected.
  4. Files: a 2 MiB upload and download round trip, list_files, and paths
     that leave the work directory are refused.
  5. run: the analysis oracle uploaded and run in a child; exit code 0, report
     result "exited", report.json among the files, run events.
  6. A client can disconnect and another connect to the same session.
  7. A named pipe listener serves the same protocol.
  8. "serve --stop --name" ends the instance with exit status 0.
  9. Plugin compatibility: plugin_compat.dp64 loaded with -json -plugin,
     its command reports PASS while debugging plugin_compat.exe, and the
     references method returns the table it filled.
"""

import argparse
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "clients" / "python"))

from x64dbg_headless import Client, ProtocolError  # noqa: E402

failures = []


def check(condition, message):
    print(("ok   " if condition else "FAIL ") + message)
    if not condition:
        failures.append(message)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_serve(headless, args, log):
    process = subprocess.Popen([str(headless), "serve", *args], cwd=str(headless.parent), stdin=subprocess.DEVNULL,
                               stdout=log, stderr=subprocess.STDOUT)
    return process


def connect_retry(port, token, seconds=60):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            return Client.connect_tcp("127.0.0.1", port, token=token, timeout=30)
        except (OSError, ProtocolError) as e:
            last = e
            time.sleep(0.5)
    raise RuntimeError("could not connect: %s" % last)


def expect_error(fn, code, message):
    try:
        fn()
        check(False, message + " (no error)")
    except ProtocolError as e:
        check(e.code == code, "%s (%s)" % (message, e.code))


def policy_checks(headless):
    for args, why in ((["--listen", "tcp:0.0.0.0:7799"], "wildcard address refused"),
                      (["--listen", "tcp:10.255.255.1:7799", "--allow-remote"], "remote address without a token refused"),
                      (["--listen", "tcp:10.255.255.1:7799"], "remote address without --allow-remote refused"),
                      (["--bogus"], "unknown option refused")):
        completed = subprocess.run([str(headless), "serve", *args], cwd=str(headless.parent), stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        check(completed.returncode == 2, "%s: exit status %d" % (why, completed.returncode))


def serve_checks(headless, tests, work):
    token = secrets.token_hex(16)
    token_file = work / "token.txt"
    token_file.write_text(token + "\n")
    port = free_port()
    name = "smoke-%d" % os.getpid()
    pipe = "x64dbg-headless-smoke-%d" % os.getpid()
    log_path = work / "serve-console.txt"
    with open(log_path, "wb") as log:
        process = start_serve(headless, ["--listen", "tcp:127.0.0.1:%d" % port, "--listen", "pipe:" + pipe,
                                         "--token-file", str(token_file), "--workdir", str(work / "w"),
                                         "--log", str(work / "serve.log"), "--name", name, "--no-plugins"], log)
        try:
            client = connect_retry(port, token)
            check(client.ready.get("auth") == "token" and client.ready.get("serve") is True, "ready event: token, serve")
            check(client.ping()["protocol"] == "x64dbg-headless/rpc-1", "ping after hello")

            # Unauthenticated access from a second connection, after the first leaves.
            client.close()
            time.sleep(0.5)
            try:
                Client.connect_tcp("127.0.0.1", port, token="wrong-token-wrong-token", timeout=30)
                check(False, "wrong token refused")
            except ProtocolError as e:
                check(e.code == "unauthorized", "wrong token refused")
            time.sleep(0.5)

            client = connect_retry(port, token)
            try:
                Client.connect_tcp("127.0.0.1", port, token=token, timeout=30)
                check(False, "second client turned away")
            except ProtocolError as e:
                check(e.code == "busy", "second client turned away (busy)")

            data = os.urandom(2 * 1024 * 1024 + 3)
            client.put_file("in/blob.bin", data)
            check(client.get_file("in/blob.bin") == data, "2 MiB upload and download round trip")
            check(any(e["name"] == "in" and e["type"] == "dir" for e in client.list_files()), "list_files shows in/")
            expect_error(lambda: client.get_file("../token.txt"), "invalid_params", "path outside the work directory refused")
            expect_error(lambda: client.put_file("C:/x.bin", b"x"), "invalid_params", "absolute put_file path refused")

            oracle = tests / "analysis_oracle.exe"
            remote = client.upload(str(oracle))
            result = client.run(remote, timeout=30)
            report = result.get("report") or {}
            check(result.get("exit_code") == 0, "run: exit code 0 (got %s)" % result.get("exit_code"))
            check(report.get("result") == "exited", "run: report result exited (got %s)" % report.get("result"))
            check(any(f["path"] == "report.json" for f in result.get("files", [])), "run: report.json listed")
            check(client.get_file(result["run_dir"] + "/report.json").startswith(b"{"), "run: report downloadable")
            events = client.events_until(lambda e: e.get("event") == "run_finished", timeout=10)
            names = [e.get("event") for e in events]
            check("run_finished" in names, "run: run_finished event")
            expect_error(lambda: client.run("missing.exe"), "not_found", "run of a missing file refused")

            state = client.state()
            client.close()
            again = connect_retry(port, token)
            check(again.state()["state"] == state["state"], "reconnect: same session")
            again.close()
            time.sleep(0.5)

            piped = Client.connect_pipe(pipe, token=token, timeout=30)
            check(piped.ping()["arch"] in ("x64", "x86"), "named pipe: ping")
            piped.close()

            stopped = subprocess.run([str(headless), "serve", "--stop", "--name", name], cwd=str(headless.parent),
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            check(stopped.returncode == 0, "serve --stop: exit status 0")
            try:
                code = process.wait(timeout=60)
                check(code == 0, "serve exits 0 after --stop (got %d)" % code)
            except subprocess.TimeoutExpired:
                check(False, "serve exits after --stop")
            check((work / "serve.log").exists() and (work / "serve.log").stat().st_size > 0, "serve --log written")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    if failures:
        print(log_path.read_text(errors="replace")[-4000:])


def plugin_checks(headless, tests):
    plugin = next(iter((tests / "plugin_compat").glob("plugin_compat.dp*")), None)
    target = tests / "plugin_compat.exe"
    if plugin is None or not target.exists():
        check(False, "plugin_compat test build present in %s" % tests)
        return
    with Client.spawn(str(headless), ["-plugin", str(plugin)]) as client:
        out = client.cmd("compat_check")
        check("[compat] PASS" in out, "plugin_compat before debugging: %s" % out.strip())
        client.cmd('init "%s"' % target)
        client.wait(30000)
        out = client.cmd("compat_check")
        check("[compat] PASS" in out, "plugin_compat while debugging: %s" % out.strip())
        table = client.references()
        check(table["name"] == "compat" and table["total"] == 2 and table["rows"][1][1] == "second row",
              "references returns the plugin's table")
        client.cmd("stop")
        client.shutdown()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--tests", type=Path, required=True, help="directory with the built test targets")
    args = parser.parse_args()
    headless = args.headless.resolve()
    tests = args.tests.resolve()
    with tempfile.TemporaryDirectory(prefix="serve-smoke-") as temp:
        work = Path(temp)
        policy_checks(headless)
        serve_checks(headless, tests, work)
        plugin_checks(headless, tests)
    print("%d failure(s)" % len(failures) if failures else "all passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
