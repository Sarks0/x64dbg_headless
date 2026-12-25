"""Tests for the client against an in-process stand-in for "headless serve".

    python -m unittest discover -s clients/python/tests

The stand-in follows docs/developers/headless-serve.md: token hello, one client
at a time, put_file offsets, chunked get_file, and a run answered after the
run_started and run_finished events. It checks the client, not headless.
"""

import base64
import json
import os
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from x64dbg_headless.client import Client, ConnectionClosed, ProtocolError, contained_download_path  # noqa: E402

TOKEN = "0123456789abcdef-token"


class FakeServe:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.port = self.listener.getsockname()[1]
        self.files = {}
        self.busy = threading.Lock()
        self.running = True
        threading.Thread(target=self.accept_loop, daemon=True).start()

    def accept_loop(self):
        while self.running:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            if not self.busy.acquire(blocking=False):
                conn.sendall(b'{"id":null,"ok":false,"error":{"code":"busy","message":"one client at a time"}}\n')
                conn.close()
                continue
            threading.Thread(target=self.session, args=(conn,), daemon=True).start()

    def session(self, conn):
        lock = threading.Lock()

        def send(obj):
            with lock:
                conn.sendall((json.dumps(obj) + "\n").encode())

        send({"event": "ready", "protocol": "x64dbg-headless/rpc-1", "arch": "x64", "pid": 1, "auth": "token",
              "serve": True, "workdir": True})
        authed = False
        buffer = b""
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    req = json.loads(line)
                    rid, method, params = req["id"], req["method"], req.get("params", {})

                    def ok(result):
                        send({"id": rid, "ok": True, "result": result})

                    def err(code, message):
                        send({"id": rid, "ok": False, "error": {"code": code, "message": message}})

                    if method == "hello":
                        if params.get("token") == TOKEN:
                            authed = True
                            ok({"auth": "token"})
                        else:
                            err("unauthorized", "wrong token")
                    elif not authed and method != "ping":
                        err("unauthorized", "send hello first")
                    elif method == "ping":
                        ok({"protocol": "x64dbg-headless/rpc-1", "arch": "x64"})
                    elif method == "put_file":
                        data = base64.b64decode(params["data"])
                        offset = params.get("offset", 0)
                        current = self.files.get(params["path"], b"")
                        if offset == 0:
                            current = b""
                        elif offset != len(current):
                            err("invalid_params", "bad offset")
                            continue
                        self.files[params["path"]] = current + data
                        ok({"path": params["path"], "size": len(current) + len(data)})
                    elif method == "get_file":
                        data = self.files.get(params["path"])
                        if data is None:
                            err("not_found", "no such file")
                            continue
                        offset, size = params.get("offset", 0), params.get("size", 786432)
                        part = data[offset:offset + size]
                        ok({"path": params["path"], "offset": offset, "size": len(data),
                            "eof": offset + len(part) >= len(data), "data": base64.b64encode(part).decode()})
                    elif method == "list_files":
                        ok({"path": params.get("path", ""), "truncated": False,
                            "entries": [{"name": k, "type": "file", "size": len(v)} for k, v in self.files.items()]})
                    elif method == "run":
                        def finish(rid=rid, params=params):
                            send({"event": "run_started", "run_id": "r1", "run_dir": "runs/r1", "pid": 42})
                            time.sleep(0.2)
                            self.files["runs/r1/report.json"] = b'{"result":"exited"}'
                            send({"event": "run_finished", "run_id": "r1", "exit_code": 0, "cancelled": False})
                            send({"id": rid, "ok": True, "result": {
                                "run_id": "r1", "run_dir": "runs/r1", "exit_code": 0, "cancelled": False,
                                "server_timeout": False, "report": {"result": "exited", "file": params["file"]},
                                "files": [{"path": "report.json", "size": 19}], "console_tail": ""}})
                        threading.Thread(target=finish, daemon=True).start()
                    elif method == "shutdown":
                        ok({})
                    else:
                        err("unknown_method", method)
        finally:
            conn.close()
            self.busy.release()

    def stop(self):
        self.running = False
        self.listener.close()


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeServe()

    def tearDown(self):
        self.server.stop()

    def connect(self, token=TOKEN):
        return Client.connect_tcp("127.0.0.1", self.server.port, token=token, timeout=5)

    def test_token_required(self):
        with self.assertRaises(ProtocolError) as caught:
            self.connect(token=None)
        self.assertEqual(caught.exception.code, "unauthorized")
        time.sleep(0.1)
        with self.assertRaises(ProtocolError) as caught:
            self.connect(token="wrong-token-wrong-token")
        self.assertEqual(caught.exception.code, "unauthorized")

    def test_files_round_trip_in_chunks(self):
        data = os.urandom(2 * 1024 * 1024 + 17)
        with self.connect() as client:
            self.assertEqual(client.put_file("samples/a.bin", data), len(data))
            self.assertEqual(client.get_file("samples/a.bin"), data)
            self.assertEqual(client.put_file("empty.bin", b""), 0)
            self.assertEqual(client.get_file("empty.bin"), b"")
            names = [e["name"] for e in client.list_files()]
            self.assertIn("samples/a.bin", names)
            with self.assertRaises(ProtocolError) as caught:
                client.get_file("missing")
            self.assertEqual(caught.exception.code, "not_found")

    def test_run_and_events(self):
        with self.connect() as client:
            result = client.run("samples/a.exe", timeout=5, hide=True)
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(result["report"]["file"], "samples/a.exe")
            events = client.events_until(lambda e: e.get("event") == "run_finished", timeout=5)
            self.assertIn("run_started", [e["event"] for e in events])
            self.assertEqual(events[-1]["event"], "run_finished")
            # Requests still work while nothing is pending, and ping is answered.
            self.assertEqual(client.ping()["arch"], "x64")
            with self.assertRaises(ProtocolError) as caught:
                client.request("bogus")
            self.assertEqual(caught.exception.code, "unknown_method")

    def test_one_client_at_a_time(self):
        with self.connect() as first:
            with self.assertRaises(ProtocolError) as caught:
                self.connect()
            self.assertEqual(caught.exception.code, "busy")
            self.assertEqual(first.ping()["protocol"], "x64dbg-headless/rpc-1")
        time.sleep(0.1)
        with self.connect() as again:
            self.assertEqual(again.ping()["arch"], "x64")

    def test_download_paths_stay_inside_the_directory(self):
        base = Path("/tmp/x64dbg-download-test").resolve()
        base.mkdir(parents=True, exist_ok=True)
        run_dir = contained_download_path(base, "run-1")
        self.assertEqual(run_dir.parent, base)
        nested = contained_download_path(run_dir, "dumps/a.bin")
        self.assertEqual(nested.parent.parent, run_dir)
        for bad in ("../outside", "/etc/passwd", "C:/Windows/note.txt", "dumps/../../etc/passwd", "..", ""):
            with self.assertRaises(ValueError):
                contained_download_path(base, bad)
        self.assertNotEqual(contained_download_path(base, "nested/run").parent, base)

    def test_closed_connection_fails_pending(self):
        client = self.connect()
        client._stream.close()
        time.sleep(0.1)
        with self.assertRaises(ConnectionClosed):
            client.ping()
        client.close()


if __name__ == "__main__":
    unittest.main()
