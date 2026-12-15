"""Client for the x64dbg headless JSON-lines protocol (x64dbg-headless/rpc-1).

Standard library only. Works with every transport headless offers:

    Client.connect_tcp("127.0.0.1", 7700, token="...")   # headless serve --listen tcp:...
    Client.connect_pipe("x64dbg-headless")              # headless serve --listen pipe:... (Windows)
    Client.spawn(r"C:\\x64dbg\\x64\\headless.exe")       # headless -json over stdin/stdout

Requests are matched to responses by id, so slow requests ("wait", "run") do
not block others. Events arrive on a queue (next_event / events_until).
Protocol reference: docs/developers/headless-protocol.md and headless-serve.md.
"""

from __future__ import annotations

import base64
import itertools
import json
import os
import queue
import socket
import subprocess
import threading
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

PROTOCOL = "x64dbg-headless/rpc-1"
FILE_CHUNK = 768 * 1024  # get_file's largest chunk
PUT_CHUNK = 512 * 1024   # raw bytes per put_file request (base64 stays under 1 MiB)


class ProtocolError(Exception):
    """A request failed. code is the protocol's error code (e.g. "busy")."""

    def __init__(self, method: str, code: str, message: str, error: dict):
        super().__init__("%s: %s: %s" % (method, code, message))
        self.method = method
        self.code = code
        self.message = message
        self.error = error


class ConnectionClosed(Exception):
    """The server closed the connection, or it was closed locally."""


# A connection refused because another client is connected raises
# ProtocolError with code "busy".


class _Stream:
    """A byte stream with blocking read and write."""

    def __init__(self, read: Callable[[int], bytes], write: Callable[[bytes], None], close: Callable[[], None]):
        self.read = read
        self.write = write
        self.close = close


def contained_download_path(root: Path, relative: str) -> Path:
    """A path under root. Server-supplied names cannot be absolute or contain '..'."""
    if not isinstance(relative, str) or not relative:
        raise ValueError("refusing an empty download path")
    normalized = relative.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise ValueError("refusing an absolute download path: " + relative)
    parts = []
    for part in normalized.split("/"):
        if part in ("", "."):
            continue
        if part == ".." or "\x00" in part:
            raise ValueError("refusing a download path that leaves the destination: " + relative)
        parts.append(part)
    if not parts:
        raise ValueError("refusing an empty download path")
    root_resolved = root.resolve()
    destination = root_resolved.joinpath(*parts).resolve()
    if os.path.commonpath([str(root_resolved), str(destination)]) != str(root_resolved):
        raise ValueError("refusing a download path that leaves the destination: " + relative)
    return destination


class Client:
    def __init__(self, stream: _Stream, process: Optional[subprocess.Popen] = None):
        self._stream = stream
        self._process = process
        self._ids = itertools.count(1)
        self._pending: dict = {}
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._events: "queue.Queue[dict]" = queue.Queue()
        self._closed = threading.Event()
        self.ready: Optional[dict] = None
        self._rejection: Optional[dict] = None
        self._ready_seen = threading.Event()
        self._reader = threading.Thread(target=self._read_loop, name="x64dbg-headless-reader", daemon=True)
        self._reader.start()

    # Construction

    @classmethod
    def connect_tcp(cls, host: str, port: int, token: Optional[str] = None, timeout: float = 30.0) -> "Client":
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(None)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        def close():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

        client = cls(_Stream(lambda n: sock.recv(n), sock.sendall, close))
        client._handshake(token, timeout)
        return client

    @classmethod
    def connect_pipe(cls, name: str, token: Optional[str] = None, timeout: float = 30.0) -> "Client":
        path = name if name.startswith("\\\\") else "\\\\.\\pipe\\" + name
        handle = open(path, "r+b", buffering=0)

        def write(data: bytes):
            view = memoryview(data)
            while view:
                written = handle.write(view)
                view = view[written:]

        client = cls(_Stream(lambda n: handle.read(n) or b"", write, handle.close))
        client._handshake(token, timeout)
        return client

    @classmethod
    def spawn(cls, headless: str, args: Iterable[str] = (), timeout: float = 60.0, **popen) -> "Client":
        """Start "headless -json" and talk to it over its stdin and stdout.

        stderr goes to the parent's stderr unless popen sets it: never leave it
        an unread pipe, which can stall the debugger.
        """
        popen.setdefault("stderr", None)
        process = subprocess.Popen([str(headless), "-json", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   cwd=popen.pop("cwd", str(Path(headless).parent)), **popen)

        def write(data: bytes):
            process.stdin.write(data)
            process.stdin.flush()

        def close():
            try:
                process.stdin.close()
            except OSError:
                pass

        client = cls(_Stream(lambda n: process.stdout.read1(n), write, close), process)
        client._handshake(None, timeout)
        return client

    def _handshake(self, token: Optional[str], timeout: float):
        try:
            if not self._ready_seen.wait(timeout):
                raise ConnectionClosed("no ready event within %.0f s" % timeout)
            if self.ready is None:
                if self._rejection is not None:
                    raise ProtocolError("connect", self._rejection.get("code", "?"), self._rejection.get("message", ""),
                                        self._rejection)
                raise ConnectionClosed("the server closed the connection before it was ready")
            if self.ready.get("protocol") != PROTOCOL:
                raise ProtocolError("ready", "unsupported_protocol", str(self.ready.get("protocol")), {})
            if self.ready.get("auth") == "token":
                if not token:
                    raise ProtocolError("hello", "unauthorized", "the server requires a token", {})
                self.request("hello", {"token": token}, timeout=timeout)
        except BaseException:
            self.close()
            raise

    # Plumbing

    def _read_loop(self):
        buffer = b""
        try:
            while True:
                chunk = self._stream.read(65536)
                if not chunk:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if line.strip():
                        self._dispatch(json.loads(line.decode("utf-8")))
        except (OSError, ValueError):
            pass
        finally:
            self._closed.set()
            self._ready_seen.set()
            with self._lock:
                pending, self._pending = self._pending, {}
            for slot in pending.values():
                slot.put(None)
            self._events.put({"event": "_closed"})

    def _dispatch(self, message: dict):
        if "event" in message:
            if message["event"] == "ready" and self.ready is None:
                self.ready = message
                self._ready_seen.set()
            self._events.put(message)
            return
        if message.get("id") is None and not message.get("ok", True):
            # A rejection not tied to a request, such as "busy".
            self._events.put({"event": "_error", "error": message.get("error", {})})
            if self.ready is None:
                self._rejection = message.get("error", {})
                self._ready_seen.set()
            return
        with self._lock:
            slot = self._pending.pop(message.get("id"), None)
        if slot is not None:
            slot.put(message)

    def request(self, method: str, params: Optional[dict] = None, timeout: Optional[float] = 120.0) -> Any:
        """Send one request and return its result, or raise ProtocolError."""
        if self._closed.is_set():
            raise ConnectionClosed("the connection is closed")
        request_id = next(self._ids)
        slot: "queue.Queue[Optional[dict]]" = queue.Queue(maxsize=1)
        with self._lock:
            self._pending[request_id] = slot
        line = json.dumps({"id": request_id, "method": method, "params": params or {}}, separators=(",", ":"))
        try:
            with self._write_lock:
                self._stream.write(line.encode("utf-8") + b"\n")
        except OSError as e:
            with self._lock:
                self._pending.pop(request_id, None)
            raise ConnectionClosed(str(e))
        try:
            message = slot.get(timeout=timeout)
        except queue.Empty:
            with self._lock:
                self._pending.pop(request_id, None)
            raise TimeoutError("%s: no response within %s s" % (method, timeout))
        if message is None:
            raise ConnectionClosed("%s: the connection closed before the response" % method)
        if not message.get("ok"):
            error = message.get("error", {})
            raise ProtocolError(method, error.get("code", "?"), error.get("message", ""), error)
        return message.get("result")

    def next_event(self, timeout: Optional[float] = None) -> Optional[dict]:
        """The next event, or None after timeout. "_closed" marks the end."""
        try:
            return self._events.get(timeout=timeout)
        except queue.Empty:
            return None

    def events_until(self, predicate: Callable[[dict], bool], timeout: float) -> list:
        """Collect events until one matches predicate (included) or timeout."""
        import time
        deadline = time.monotonic() + timeout
        seen = []
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return seen
            event = self.next_event(left)
            if event is None:
                return seen
            seen.append(event)
            if predicate(event) or event.get("event") == "_closed":
                return seen

    def close(self):
        if not self._closed.is_set():
            try:
                self._stream.close()
            except OSError:
                pass
        self._reader.join(timeout=5)
        if self._process is not None:
            try:
                self._process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self._process.kill()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # Debugger methods

    def ping(self) -> dict:
        return self.request("ping")

    def cmd(self, text: str, timeout: float = 120.0) -> str:
        """Run an x64dbg command; returns the log text it produced."""
        return self.request("cmd", {"text": text}, timeout=timeout).get("log", "")

    def eval(self, expression: str) -> int:
        return int(self.request("eval", {"expr": expression})["value"], 16)

    def state(self) -> dict:
        return self.request("state")

    def read_memory(self, address: Any, size: int) -> bytes:
        address = address if isinstance(address, str) else hex(address)
        return bytes.fromhex(self.request("read_memory", {"address": address, "size": size})["data"])

    def wait(self, timeout_ms: int = 30000) -> str:
        """Wait until the debuggee is not running; returns "paused" or "stopped"."""
        return self.request("wait", {"timeout_ms": timeout_ms}, timeout=timeout_ms / 1000.0 + 30)["state"]

    def references(self, offset: int = 0, limit: int = 1000) -> dict:
        return self.request("references", {"offset": offset, "limit": limit})

    def shutdown(self):
        try:
            self.request("shutdown", timeout=60)
        except ConnectionClosed:
            pass

    # Work-directory files (serve --workdir)

    def put_file(self, remote_path: str, data: bytes) -> int:
        offset = 0
        if not data:
            return self.request("put_file", {"path": remote_path, "data": ""})["size"]
        while offset < len(data):
            chunk = data[offset:offset + PUT_CHUNK]
            result = self.request("put_file", {"path": remote_path, "offset": offset,
                                               "data": base64.b64encode(chunk).decode("ascii")})
            offset = result["size"]
        return offset

    def upload(self, local_path: str, remote_path: Optional[str] = None) -> str:
        remote_path = remote_path or "samples/" + os.path.basename(local_path)
        with open(local_path, "rb") as f:
            self.put_file(remote_path, f.read())
        return remote_path

    def get_file(self, remote_path: str) -> bytes:
        parts = []
        offset = 0
        while True:
            result = self.request("get_file", {"path": remote_path, "offset": offset, "size": FILE_CHUNK})
            data = base64.b64decode(result["data"])
            parts.append(data)
            offset += len(data)
            if result["eof"] or not data:
                return b"".join(parts)

    def list_files(self, remote_path: str = "") -> list:
        return self.request("list_files", {"path": remote_path})["entries"]

    def download_run(self, result: dict, local_dir: str) -> Path:
        """Copy every file of a finished run into local_dir/<run_id>.

        run_id and each file path must stay inside that directory. A path from
        the server that is absolute or contains ".." is refused before any
        directory is created.
        """
        root = Path(local_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        target = contained_download_path(root, str(result.get("run_id", "")))
        if target.parent != root:
            raise ValueError("run_id must be a single path segment")
        for item in result.get("files", []):
            relative = str(item.get("path", ""))
            destination = contained_download_path(target, relative)
            data = self.get_file(str(result.get("run_dir", "")).replace("\\", "/") + "/" + relative.replace("\\", "/"))
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        return target

    # Runs (serve --workdir)

    def run(self, file: str, timeout: Optional[int] = None, wait: Optional[float] = None, **options) -> dict:
        """Run a sample with "headless run" in a child process and return its result.

        file is relative to the work directory (see upload) or absolute on the
        server. options: args, hide, dump, dump_limit, analysis, trace_api,
        trace_max_hits, watchdog. The result holds exit_code, report (the run-1
        report), files and console_tail.
        """
        params = {"file": file}
        if timeout is not None:
            params["timeout"] = timeout
        params.update({k: v for k, v in options.items() if v is not None})
        if wait is None:
            wait = (timeout or 60) + (options.get("watchdog") or 300) + 600
        return self.request("run", params, timeout=wait)

    def run_cancel(self) -> bool:
        return self.request("run_cancel")["cancelled"]
