"""Outbound sharing.

The home panel never listens publicly. A relay runs on a VPS the operator
controls; the home machine dials out. cloudflared, when the admin installed
it themselves, can also publish the panel through an outbound quick tunnel.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import queue
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
from pathlib import Path

from .errors import PanelError, SecurityError

MAGIC = b"EMB1"
HEADER = struct.Struct("!BII")
MAX_FRAME = 256 * 1024
HELLO = 1
HELLO_OK = 2
PING = 3
PONG = 4
HTTP_REQ = 10
HTTP_HEAD = 11
HTTP_BODY = 12
HTTP_END = 13
TCP_OPEN = 20
TCP_DATA = 21
TCP_CLOSE = 22

_FORWARD_REQUEST_HEADERS = {
    "accept",
    "accept-language",
    "content-type",
    "cookie",
    "x-csrf-token",
    "last-event-id",
    "cache-control",
}
_FORWARD_RESPONSE_HEADERS = {"content-type", "set-cookie", "cache-control", "x-content-type-options"}


def send_frame(sock: socket.socket, kind: int, stream: int, payload: bytes = b"") -> None:
    if len(payload) > MAX_FRAME:
        raise SecurityError("frame_too_large")
    sock.sendall(MAGIC + HEADER.pack(kind, stream, len(payload)) + payload)


def _read_exact(sock: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def read_frame(sock: socket.socket) -> tuple[int, int, bytes]:
    if _read_exact(sock, 4) != MAGIC:
        raise ConnectionError("bad magic")
    kind, stream, length = HEADER.unpack(_read_exact(sock, HEADER.size))
    if length > MAX_FRAME:
        raise ConnectionError("frame too large")
    payload = _read_exact(sock, length) if length else b""
    return kind, stream, payload


def safe_forward_path(raw: str) -> str:
    if not raw.startswith("/") or raw.startswith("//") or "\\" in raw or "://" in raw:
        raise SecurityError("bad_forward_path")
    return raw[:2048]


class FrameWriter:
    def __init__(self, sock: socket.socket):
        self._sock = sock
        self._lock = threading.Lock()

    def send(self, kind: int, stream: int, payload: bytes = b"") -> None:
        with self._lock:
            send_frame(self._sock, kind, stream, payload)


def _pin_ok(ssock: ssl.SSLSocket, fingerprint: str) -> bool:
    der = ssock.getpeercert(binary_form=True)
    if not der:
        return False
    actual = hashlib.sha256(der).hexdigest()
    return hmac.compare_digest(actual, fingerprint)


def connect_control(host: str, port: int, token: str, fingerprint: str, insecure_loopback: bool = False) -> socket.socket:
    if insecure_loopback and host not in {"127.0.0.1", "::1"}:
        raise SecurityError("insecure relay is only allowed to loopback")
    raw = socket.create_connection((host, port), timeout=15)
    if insecure_loopback:
        sock: socket.socket = raw
    else:
        if not fingerprint:
            raw.close()
            raise SecurityError("relay fingerprint required")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        ssock = context.wrap_socket(raw, server_hostname=host)
        if not _pin_ok(ssock, fingerprint):
            ssock.close()
            raise SecurityError("relay fingerprint mismatch")
        sock = ssock
    writer = FrameWriter(sock)
    writer.send(HELLO, 0, json.dumps({"token": token}).encode("utf-8"))
    kind, _stream, payload = read_frame(sock)
    if kind != HELLO_OK:
        sock.close()
        raise SecurityError("relay rejected the connection")
    body = json.loads(payload.decode("utf-8"))
    if not body.get("ok"):
        sock.close()
        raise SecurityError("relay rejected the token")
    sock.settimeout(None)
    return sock


class RelayClient:
    """Dials the VPS and forwards panel HTTP plus Minecraft TCP to localhost only."""

    def __init__(self, host: str, port: int, token: str, fingerprint: str, panel_port: int, mc_port: int, insecure_loopback: bool = False):
        self.host = host
        self.port = port
        self.token = token
        self.fingerprint = fingerprint
        self.panel_port = panel_port
        self.mc_port = mc_port
        self.insecure_loopback = insecure_loopback
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self.connected = False
        self.last_error = ""

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="emb-relay-client", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _loop(self) -> None:
        while not self._stop.is_set():
            sock = None
            try:
                sock = connect_control(
                    self.host,
                    self.port,
                    self.token,
                    self.fingerprint,
                    insecure_loopback=self.insecure_loopback,
                )
                self._sock = sock
                self.connected = True
                self.last_error = ""
                self._serve(sock)
            except Exception as exc:  # noqa: BLE001 - surface a short message, keep retrying
                self.connected = False
                self.last_error = exc.__class__.__name__
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                self.connected = False
            self._stop.wait(5)

    def _serve(self, sock: socket.socket) -> None:
        writer = FrameWriter(sock)
        while not self._stop.is_set():
            kind, stream, payload = read_frame(sock)
            if kind == PING:
                writer.send(PONG, 0, payload)
            elif kind == HTTP_REQ:
                threading.Thread(
                    target=self._http, args=(writer, stream, payload), daemon=True
                ).start()
            elif kind == TCP_OPEN:
                threading.Thread(target=self._tcp, args=(writer, stream), daemon=True).start()
            elif kind in {TCP_DATA, TCP_CLOSE}:
                # TCP bytes from the relay are delivered on the stream queue created in _tcp.
                # Until the local socket exists, stash them.
                self._push_tcp(stream, kind, payload)

    def __init_tcp(self) -> None:
        if not hasattr(self, "_tcp_queues"):
            self._tcp_queues = {}
            self._tcp_lock = threading.Lock()

    def _push_tcp(self, stream: int, kind: int, payload: bytes) -> None:
        self.__init_tcp()
        with self._tcp_lock:
            bucket = self._tcp_queues.setdefault(stream, queue.Queue(maxsize=64))
        try:
            bucket.put_nowait((kind, payload))
        except queue.Full:
            pass

    def _http(self, writer: FrameWriter, stream: int, payload: bytes) -> None:
        try:
            message = json.loads(payload.decode("utf-8"))
            path = safe_forward_path(message.get("path", "/"))
            method = message.get("method", "GET").upper()
            if method not in {"GET", "POST", "PUT", "DELETE", "HEAD"}:
                raise SecurityError("bad method")
            body = b""
            if message.get("body_b64"):
                import base64

                body = base64.b64decode(message["body_b64"])
                if len(body) > 1_000_000:
                    raise SecurityError("body too large")
            headers = {}
            for key, value in (message.get("headers") or {}).items():
                if key.lower() in _FORWARD_REQUEST_HEADERS and isinstance(value, str):
                    headers[key] = value[:4000]
            if message.get("client_ip"):
                headers["X-EMB-Client"] = str(message["client_ip"])[:64]
            connection = http.client.HTTPConnection("127.0.0.1", self.panel_port, timeout=60)
            connection.request(method, path, body=body or None, headers=headers)
            response = connection.getresponse()
            forwarded = []
            for key, value in response.getheaders():
                if key.lower() in _FORWARD_RESPONSE_HEADERS:
                    forwarded.append([key, value[:4000]])
            writer.send(HTTP_HEAD, stream, json.dumps({"status": response.status, "headers": forwarded}).encode())
            streaming = response.getheader("Content-Type", "").startswith("text/event-stream")
            if streaming:
                while not self._stop.is_set():
                    chunk = response.read(4096)
                    if not chunk:
                        break
                    writer.send(HTTP_BODY, stream, chunk)
            else:
                data = response.read(2_000_000)
                if data:
                    writer.send(HTTP_BODY, stream, data)
            writer.send(HTTP_END, stream, b"")
            connection.close()
        except Exception:
            try:
                writer.send(HTTP_HEAD, stream, json.dumps({"status": 502, "headers": [["content-type", "application/json"]]}).encode())
                writer.send(HTTP_BODY, stream, b'{"error":"relay_forward_failed"}')
                writer.send(HTTP_END, stream, b"")
            except OSError:
                return

    def _tcp(self, writer: FrameWriter, stream: int) -> None:
        self.__init_tcp()
        self._push_tcp(stream, TCP_OPEN, b"")
        try:
            local = socket.create_connection(("127.0.0.1", self.mc_port), timeout=10)
        except OSError:
            writer.send(TCP_CLOSE, stream, b"")
            return
        local.settimeout(1.0)

        def pump_out() -> None:
            try:
                while not self._stop.is_set():
                    try:
                        data = local.recv(32 * 1024)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    writer.send(TCP_DATA, stream, data)
            except OSError:
                pass
            finally:
                writer.send(TCP_CLOSE, stream, b"")
                try:
                    local.close()
                except OSError:
                    pass

        threading.Thread(target=pump_out, daemon=True).start()
        bucket = self._tcp_queues[stream]
        while not self._stop.is_set():
            try:
                kind, payload = bucket.get(timeout=1)
            except queue.Empty:
                continue
            if kind == TCP_OPEN:
                continue
            if kind == TCP_CLOSE:
                break
            if kind == TCP_DATA:
                try:
                    local.sendall(payload)
                except OSError:
                    break
        try:
            local.close()
        except OSError:
            pass
        with self._tcp_lock:
            self._tcp_queues.pop(stream, None)


class RelayServer:
    """Public side, meant to run on a VPS. The home router is not involved."""

    def __init__(
        self,
        token: str,
        data_dir: Path,
        control_host: str = "0.0.0.0",
        control_port: int = 7000,
        https_host: str = "0.0.0.0",
        https_port: int = 8443,
        mc_host: str = "0.0.0.0",
        mc_port: int = 25565,
        insecure_loopback: bool = False,
    ):
        self.token = token
        self.data_dir = data_dir
        self.control_host = control_host
        self.control_port = control_port
        self.https_host = https_host
        self.https_port = https_port
        self.mc_host = mc_host
        self.mc_port = mc_port
        self.insecure_loopback = insecure_loopback
        self.agent: socket.socket | None = None
        self.writer: FrameWriter | None = None
        self._lock = threading.Lock()
        self._streams: dict[int, queue.Queue] = {}
        self._next_stream = 1
        self._reader: threading.Thread | None = None

    def serve_forever(self) -> None:
        if self.insecure_loopback and self.control_host not in {"127.0.0.1", "::1"}:
            raise SecurityError("insecure relay is only allowed to loopback")
        cert = key = None
        if not self.insecure_loopback:
            cert, key = ensure_cert(self.data_dir)
            print(f"Relay certificate fingerprint: {cert_fingerprint(cert)}")
        control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        control.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        control.bind((self.control_host, self.control_port))
        control.listen(8)
        threading.Thread(target=self._http_server, daemon=True).start()
        threading.Thread(target=self._mc_server, daemon=True).start()
        print(
            f"Relay control on {self.control_port}, panel on {self.https_port}, "
            f"Minecraft on {self.mc_port}. Home should dial out; do not port-forward the home router."
        )
        while True:
            client, _addr = control.accept()
            threading.Thread(target=self._accept_agent, args=(client, cert, key), daemon=True).start()

    def _accept_agent(self, client: socket.socket, cert: Path | None, key: Path | None) -> None:
        try:
            sock: socket.socket = client
            if not self.insecure_loopback and cert and key:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(cert, key)
                sock = context.wrap_socket(client, server_side=True)
            kind, _stream, payload = read_frame(sock)
            if kind != HELLO:
                sock.close()
                return
            body = json.loads(payload.decode("utf-8"))
            offered = str(body.get("token", ""))
            if not hmac.compare_digest(hashlib.sha256(offered.encode()).digest(), hashlib.sha256(self.token.encode()).digest()):
                send_frame(sock, HELLO_OK, 0, json.dumps({"ok": False}).encode())
                sock.close()
                return
            send_frame(sock, HELLO_OK, 0, json.dumps({"ok": True}).encode())
            with self._lock:
                if self.agent is not None:
                    try:
                        self.agent.close()
                    except OSError:
                        pass
                self.agent = sock
                self.writer = FrameWriter(sock)
            self._read_agent(sock)
        except (OSError, ConnectionError, json.JSONDecodeError, ValueError):
            try:
                client.close()
            except OSError:
                pass

    def _read_agent(self, sock: socket.socket) -> None:
        try:
            while True:
                kind, stream, payload = read_frame(sock)
                if kind == PONG:
                    continue
                with self._lock:
                    bucket = self._streams.get(stream)
                if bucket is not None:
                    bucket.put((kind, payload))
        except (OSError, ConnectionError):
            pass
        finally:
            with self._lock:
                if self.agent is sock:
                    self.agent = None
                    self.writer = None

    def _open_stream(self) -> tuple[int, queue.Queue, FrameWriter]:
        with self._lock:
            if self.writer is None:
                raise PanelError("relay_offline", status=503)
            stream = self._next_stream
            self._next_stream += 1
            bucket: queue.Queue = queue.Queue()
            self._streams[stream] = bucket
            writer = self.writer
        return stream, bucket, writer

    def _close_stream(self, stream: int) -> None:
        with self._lock:
            self._streams.pop(stream, None)

    def proxy_http(self, method: str, path: str, headers: dict[str, str], body: bytes, client_ip: str):
        import base64

        stream, bucket, writer = self._open_stream()
        try:
            message = {
                "method": method,
                "path": safe_forward_path(path),
                "headers": {key: value for key, value in headers.items() if key.lower() in _FORWARD_REQUEST_HEADERS},
                "body_b64": base64.b64encode(body).decode("ascii") if body else "",
                "client_ip": client_ip,
            }
            writer.send(HTTP_REQ, stream, json.dumps(message).encode())
            status = 502
            resp_headers = []
            while True:
                kind, payload = bucket.get(timeout=60)
                if kind == HTTP_HEAD:
                    meta = json.loads(payload.decode("utf-8"))
                    status = int(meta.get("status", 502))
                    resp_headers = meta.get("headers") or []
                    yield status, resp_headers
                elif kind == HTTP_BODY:
                    yield payload
                elif kind == HTTP_END:
                    break
        finally:
            self._close_stream(stream)

    def _http_server(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        relay = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _proxy(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                if length > 1_000_000:
                    self.send_error(413)
                    return
                body = self.rfile.read(length) if length else b""
                headers = {key: value for key, value in self.headers.items()}
                client_ip = self.client_address[0]
                try:
                    chunks = relay.proxy_http(self.command, self.path, headers, body, client_ip)
                    status, resp_headers = next(chunks)
                except (PanelError, TimeoutError, queue.Empty, OSError):
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Connection", "close")
                    payload = b'{"error":"relay_offline"}'
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.send_response(status)
                streaming = False
                for key, value in resp_headers:
                    self.send_header(key, value)
                    if key.lower() == "content-type" and str(value).startswith("text/event-stream"):
                        streaming = True
                self.send_header("Connection", "close")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                if not streaming:
                    # Buffer a normal API response so we can set Content-Length.
                    blobs = [chunk for chunk in chunks if isinstance(chunk, (bytes, bytearray))]
                    data = b"".join(blobs)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.end_headers()
                for chunk in chunks:
                    if isinstance(chunk, (bytes, bytearray)):
                        self.wfile.write(chunk)
                        self.wfile.flush()

            def do_GET(self):
                self._proxy()

            def do_POST(self):
                self._proxy()

            def do_PUT(self):
                self._proxy()

            def do_DELETE(self):
                self._proxy()

            def log_message(self, fmt, *args):
                return

        httpd = ThreadingHTTPServer((self.https_host, self.https_port), Handler)
        if not self.insecure_loopback:
            cert, key = ensure_cert(self.data_dir)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        httpd.serve_forever()

    def _mc_server(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.mc_host, self.mc_port))
        listener.listen(20)
        while True:
            client, _addr = listener.accept()
            threading.Thread(target=self._bridge_mc, args=(client,), daemon=True).start()

    def _bridge_mc(self, client: socket.socket) -> None:
        try:
            stream, bucket, writer = self._open_stream()
        except PanelError:
            client.close()
            return
        writer.send(TCP_OPEN, stream, b"")
        client.settimeout(1.0)

        def from_player() -> None:
            try:
                while True:
                    try:
                        data = client.recv(32 * 1024)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    writer.send(TCP_DATA, stream, data)
            except OSError:
                pass
            finally:
                try:
                    writer.send(TCP_CLOSE, stream, b"")
                except OSError:
                    pass
                client.close()

        threading.Thread(target=from_player, daemon=True).start()
        try:
            while True:
                try:
                    kind, payload = bucket.get(timeout=1)
                except queue.Empty:
                    continue
                if kind == TCP_CLOSE:
                    break
                if kind == TCP_DATA:
                    client.sendall(payload)
        except OSError:
            pass
        finally:
            self._close_stream(stream)
            try:
                client.close()
            except OSError:
                pass


def ensure_cert(data_dir: Path) -> tuple[Path, Path]:
    cert = data_dir / "relay-cert.pem"
    key = data_dir / "relay-key.pem"
    if cert.is_file() and key.is_file():
        return cert, key
    openssl = shutil.which("openssl")
    if not openssl:
        raise PanelError("openssl_missing", status=500)
    data_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "825",
            "-nodes",
            "-subj",
            "/CN=easy-mine-relay",
        ],
        check=True,
        capture_output=True,
    )
    if os.name == "posix":
        os.chmod(key, 0o600)
    return cert, key


def cert_fingerprint(cert: Path) -> str:
    openssl = shutil.which("openssl")
    if not openssl:
        raise PanelError("openssl_missing", status=500)
    der = subprocess.check_output([openssl, "x509", "-in", str(cert), "-outform", "der"])
    return hashlib.sha256(der).hexdigest()


def cloudflared_path() -> Path | None:
    found = shutil.which("cloudflared")
    if not found:
        return None
    path = Path(found)
    if path.name.lower() not in {"cloudflared", "cloudflared.exe"}:
        return None
    return path


class Cloudflared:
    """Uses a cloudflared binary the admin installed. This program does not download it."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen | None = None
        self.url = ""
        self._lock = threading.Lock()

    def installed(self) -> bool:
        return cloudflared_path() is not None

    def _binary(self) -> Path | None:
        return cloudflared_path()

    def running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def start(self, panel_port: int) -> str:
        binary = self._binary()
        if binary is None:
            raise PanelError("cloudflared_missing")
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self.url
            self._proc = subprocess.Popen(
                [str(binary), "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{panel_port}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            assert self._proc.stdout is not None
            deadline = time.time() + 25
            url = ""
            while time.time() < deadline:
                line = self._proc.stdout.readline()
                if not line:
                    if self._proc.poll() is not None:
                        break
                    continue
                match = _TUNNEL_URL.search(line)
                if match:
                    url = match.group(0)
                    break
            if not url:
                self._proc.terminate()
                self._proc = None
                raise PanelError("cloudflared_failed")
            self.url = url
            threading.Thread(target=self._drain, args=(self._proc,), daemon=True).start()
            return url

    def stop(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                self._proc.terminate()
            self._proc = None
            self.url = ""

    def _drain(self, proc: subprocess.Popen) -> None:
        if proc.stdout is None:
            return
        for _line in proc.stdout:
            if proc.poll() is not None:
                break


import re

_TUNNEL_URL = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")


class CloudflaredGame:
    """Named tunnel for Minecraft TCP. The token stays in the process environment."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen | None = None
        self.hostname = ""
        self._lock = threading.Lock()

    def running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def start(self, token: str, hostname: str) -> None:
        binary = cloudflared_path()
        if binary is None:
            raise PanelError("cloudflared_missing")
        with self._lock:
            if self._proc is not None and self._proc.poll() is None and self.hostname == hostname:
                return
            self._stop_locked()
            env = os.environ.copy()
            env["TUNNEL_TOKEN"] = token
            proc = subprocess.Popen(
                [str(binary), "tunnel", "--no-autoupdate", "run"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=env,
            )
            assert proc.stdout is not None
            deadline = time.time() + 30
            ready = False
            while time.time() < deadline:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    continue
                if "Registered tunnel connection" in line:
                    ready = True
                    break
            if not ready:
                proc.terminate()
                raise PanelError("cloudflared_failed")
            self._proc = proc
            self.hostname = hostname
            threading.Thread(target=self._drain, args=(proc,), daemon=True).start()

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()

    def _stop_locked(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
        self._proc = None
        self.hostname = ""

    def _drain(self, proc: subprocess.Popen) -> None:
        if proc.stdout is None:
            return
        for _line in proc.stdout:
            if proc.poll() is not None:
                break
