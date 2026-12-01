"""Local HTTP panel. LAN clients can connect. Public addresses are refused."""

from __future__ import annotations

import ipaddress
import json
import logging
import mimetypes
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .errors import PanelError
from .security import is_local_address
from .service import Panel

WEB_ROOT = Path(__file__).resolve().parent / "web"
STATIC = {
    "/": "index.html",
    "/index.html": "index.html",
    "/assets/app.css": "app.css",
    "/assets/app.js": "app.js",
    "/assets/i18n.js": "i18n.js",
    "/favicon.svg": "favicon.svg",
}
PASSWORD_ONLY = {"/api/me/password", "/api/logout", "/api/me"}


def hmac_compare(left: str, right: str) -> bool:
    import hmac

    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


class PanelServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, panel: Panel):
        self.panel = panel
        super().__init__(address, Handler)

    def handle_error(self, request, client_address):
        # Browsers close the console stream without a clean shutdown.
        logging.getLogger("easy_mine_board").debug("client closed", exc_info=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "EASY-Mine-Board"
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()

    def log_message(self, fmt, *args):
        return

    def _dispatch(self) -> None:
        try:
            if not is_local_address(self.client_address[0]):
                raise PanelError("local_only", status=403)
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            if self.command == "GET" and path in STATIC:
                self._static(path)
                return
            if self.command in {"POST", "PUT", "DELETE"}:
                ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ctype != "application/json":
                    raise PanelError("bad_content_type")
            if path == "/api/health" and self.command == "GET":
                self._json(200, {"ok": True})
                return
            if path == "/api/login" and self.command == "POST":
                body = self._body()
                result = self.server.panel.login(body.get("username", ""), body.get("password", ""), self._ip())
                self._json(200, result["user"], cookies=self._session_cookies(result["token"]))
                return
            if path == "/api/register" and self.command == "POST":
                body = self._body()
                self.server.panel.register_invite(body.get("code", ""), body.get("username", ""), body.get("password", ""))
                self._json(201, {"ok": True})
                return
            user = self._user()
            if path == "/api/logout" and self.command == "POST":
                token = self._cookies().get("emb_session", "")
                if token:
                    self.server.panel.logout(token)
                self._json(200, {"ok": True}, cookies=self._clear_cookie())
                return
            if user is None:
                raise PanelError("unauthorized", status=401)
            if user["must_change_password"] and path not in PASSWORD_ONLY:
                raise PanelError("password_change_required", status=403)
            self._check_csrf(user)
            self._route(path, user)
        except PanelError as exc:
            self._json(exc.status, {"error": exc.code, **exc.extra})
        except Exception:
            logging.getLogger("easy_mine_board").exception("request failed")
            self._json(500, {"error": "internal"})

    def _route(self, path: str, user) -> None:
        panel = self.server.panel
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if path == "/api/me" and self.command == "GET":
            self._json(200, panel.public_user(user, user["csrf"]))
            return
        if path == "/api/me" and self.command == "PUT":
            body = self._body()
            panel.set_prefs(user, body.get("lang"), body.get("theme"))
            fresh = panel.db.get_user(user["id"])
            self._json(200, panel.public_user(fresh, user["csrf"]))
            return
        if path == "/api/me/password" and self.command == "POST":
            body = self._body()
            panel.change_password(user, body.get("current", ""), body.get("password", ""))
            self._json(200, {"ok": True}, cookies=self._clear_cookie())
            return
        if path == "/api/java" and self.command == "GET":
            version = (query.get("mc") or ["1.21.1"])[0]
            self._json(200, panel.java_info(version))
            return
        if path == "/api/network" and self.command == "GET":
            self._json(200, panel.network(user))
            return
        if path == "/api/loaders" and self.command == "GET":
            from .installers import LOADERS

            self._json(200, {"loaders": [{"id": key, "content": value["content"]} for key, value in LOADERS.items()]})
            return
        if path == "/api/versions" and self.command == "GET":
            from .installers import list_game_versions

            loader = (query.get("loader") or [""])[0]
            snapshots = (query.get("snapshots") or ["0"])[0] == "1"
            self._json(200, {"versions": list_game_versions(loader, snapshots)})
            return
        if path == "/api/loader-versions" and self.command == "GET":
            from .installers import list_loader_versions

            loader = (query.get("loader") or [""])[0]
            mc = (query.get("mc") or [""])[0]
            snapshots = (query.get("snapshots") or ["0"])[0] == "1"
            self._json(200, {"versions": list_loader_versions(loader, mc, snapshots)})
            return
        if path == "/api/servers" and self.command == "GET":
            self._json(200, {"servers": panel.list_servers()})
            return
        if path == "/api/servers" and self.command == "POST":
            self._json(201, panel.create_server(user, self._body()))
            return
        match = re.fullmatch(r"/api/servers/([a-f0-9]{32})(.*)", path)
        if match:
            self._server_route(match.group(1), match.group(2), user, query)
            return
        if path == "/api/users" and self.command == "GET":
            self._json(200, {"users": panel.list_users(user)})
            return
        user_match = re.fullmatch(r"/api/users/(\d+)", path)
        if user_match and self.command == "DELETE":
            panel.delete_user(user, int(user_match.group(1)))
            self._json(200, {"ok": True})
            return
        if path == "/api/invites" and self.command == "GET":
            self._json(200, {"invites": panel.list_invites(user)})
            return
        if path == "/api/invites" and self.command == "POST":
            body = self._body()
            code = panel.create_invite(user, body.get("role", ""), int(body.get("hours", 24)), int(body.get("max_uses") or 1))
            self._json(201, {"code": code})
            return
        invite_match = re.fullmatch(r"/api/invites/(\d+)", path)
        if invite_match and self.command == "PUT":
            body = self._body()
            panel.set_invite_enabled(user, int(invite_match.group(1)), body.get("enabled"))
            self._json(200, {"ok": True})
            return
        if invite_match and self.command == "DELETE":
            panel.delete_invite(user, int(invite_match.group(1)))
            self._json(200, {"ok": True})
            return
        if path == "/api/audit" and self.command == "GET":
            self._json(200, {"audit": panel.list_audit(user)})
            return
        if path == "/api/share" and self.command == "GET":
            self._json(200, panel.share_status(user))
            return
        if path == "/api/share/token" and self.command == "POST":
            self._json(200, {"token": panel.relay_token(user)})
            return
        if path == "/api/share/relay" and self.command == "POST":
            body = self._body()
            panel.configure_relay(
                user,
                body.get("host", ""),
                int(body.get("port") or 7000),
                body.get("fingerprint", ""),
                int(body.get("minecraft_port") or 25565),
            )
            self._json(200, panel.share_status(user))
            return
        if path == "/api/share/relay" and self.command == "DELETE":
            panel.stop_relay(user)
            self._json(200, panel.share_status(user))
            return
        if path == "/api/share/cloudflared" and self.command == "POST":
            self._json(200, {"url": panel.start_cloud(user)})
            return
        if path == "/api/share/cloudflared" and self.command == "DELETE":
            panel.stop_cloud(user)
            self._json(200, {"ok": True})
            return
        if path == "/api/share/minecraft-tunnel" and self.command == "POST":
            body = self._body()
            self._json(200, panel.start_game_tunnel(user, body.get("token", ""), body.get("hostname", "")))
            return
        if path == "/api/share/minecraft-tunnel" and self.command == "DELETE":
            self._json(200, panel.stop_game_tunnel(user))
            return
        raise PanelError("not_found", status=404)

    def _server_route(self, server_id: str, rest: str, user, query) -> None:
        panel = self.server.panel
        if rest == "" and self.command == "GET":
            self._json(200, panel.server_view(panel.get_server(user, server_id)))
            return
        if rest == "" and self.command == "DELETE":
            panel.delete_server(user, server_id, self._body().get("confirm_name", ""))
            self._json(200, {"ok": True})
            return
        if rest == "/install" and self.command == "POST":
            self._json(200, panel.reinstall(user, server_id, self._body()))
            return
        if rest == "/install" and self.command == "GET":
            self._json(200, panel.install_status(server_id))
            return
        if rest == "/start" and self.command == "POST":
            panel.start(user, server_id)
            self._json(200, {"ok": True})
            return
        if rest == "/stop" and self.command == "POST":
            panel.stop(user, server_id)
            self._json(200, {"ok": True})
            return
        if rest == "/restart" and self.command == "POST":
            panel.restart(user, server_id)
            self._json(200, {"ok": True})
            return
        if rest == "/command" and self.command == "POST":
            panel.command(user, server_id, self._body().get("command", ""))
            self._json(200, {"ok": True})
            return
        if rest == "/console" and self.command == "GET":
            self._console(server_id)
            return
        if rest == "/analyze" and self.command == "GET":
            self._json(200, {"suggestions": panel.analyze(user, server_id)})
            return
        if rest == "/assistant" and self.command == "POST":
            self._json(200, panel.apply_suggestion(user, server_id, self._body().get("action") or {}))
            return
        if rest == "/content" and self.command == "GET":
            if "q" in query:
                self._json(200, {"hits": panel.search_content(user, server_id, query.get("q", [""])[0])})
            else:
                self._json(200, {"installed": panel.list_content(user, server_id)})
            return
        if rest == "/content" and self.command == "POST":
            self._json(201, panel.install_content(user, server_id, self._body().get("slug", "")))
            return
        content_match = re.fullmatch(r"/content/([^/]+)", rest)
        if content_match and self.command == "DELETE":
            panel.delete_content(user, server_id, urllib.parse.unquote(content_match.group(1)))
            self._json(200, {"ok": True})
            return
        if rest == "/properties" and self.command == "GET":
            self._json(200, {"properties": panel.properties(user, server_id)})
            return
        if rest == "/properties" and self.command == "PUT":
            body = self._body()
            self._json(
                200,
                {"properties": panel.update_properties(user, server_id, body.get("values") or {}, bool(body.get("confirm_offline")))},
            )
            return
        if rest == "/backups" and self.command == "GET":
            self._json(200, {"backups": panel.list_backups(user, server_id)})
            return
        if rest == "/backups" and self.command == "POST":
            self._json(201, {"file": panel.backup(user, server_id)})
            return
        backup_match = re.fullmatch(r"/backups/([^/]+)", rest)
        if backup_match and self.command == "GET":
            path = panel.backup_path(user, server_id, backup_match.group(1))
            if not path.is_file():
                raise PanelError("not_found", status=404)
            data = path.read_bytes()
            self._bytes(200, data, "application/zip", extra={"Content-Disposition": f'attachment; filename="{path.name}"'})
            return
        raise PanelError("not_found", status=404)

    def _console(self, server_id: str) -> None:
        path = self.server.panel.log_file(server_id)
        header = self.headers.get("Last-Event-ID")
        try:
            offset = int(header) if header else max(0, path.stat().st_size - 65536) if path.exists() else 0
        except (OSError, ValueError):
            offset = 0
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self._security_headers()
        self.end_headers()
        import time

        deadline = time.time() + 300
        while time.time() < deadline:
            try:
                if path.is_file() and not path.is_symlink():
                    with path.open("rb") as handle:
                        handle.seek(offset)
                        chunk = handle.read()
                        offset = handle.tell()
                    for line in chunk.decode("utf-8", errors="replace").splitlines():
                        safe = line.replace("\r", "")[:4000]
                        self.wfile.write(f"id: {offset}\ndata: {safe}\n\n".encode("utf-8"))
                    self.wfile.flush()
                else:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except (OSError, ConnectionError, BrokenPipeError):
                return
            time.sleep(0.7)

    def _user(self):
        token = self._cookies().get("emb_session", "")
        row = self.server.panel.user_from_token(token)
        return row

    def _check_csrf(self, user) -> None:
        if self.command == "GET":
            return
        sent = self.headers.get("X-CSRF-Token", "")
        if not sent or not hmac_compare(sent, user["csrf"]):
            raise PanelError("bad_csrf", status=403)

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError as exc:
            raise PanelError("bad_body") from exc
        if length < 0 or length > 65536:
            raise PanelError("bad_body")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise PanelError("bad_body") from exc
        if not isinstance(data, dict):
            raise PanelError("bad_body")
        return data

    def _cookies(self) -> dict[str, str]:
        found = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                key, value = part.split("=", 1)
                found[key.strip()] = value.strip()
        return found

    def _ip(self) -> str:
        peer = self.client_address[0]
        forwarded = self.headers.get("X-EMB-Client", "")
        if peer in {"127.0.0.1", "::1"} and forwarded:
            try:
                ipaddress.ip_address(forwarded.split("%", 1)[0])
                return forwarded.split("%", 1)[0]
            except ValueError:
                pass
        return peer

    def _session_cookies(self, token: str) -> list[str]:
        secure = "; Secure" if self._https() else ""
        return [f"emb_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200{secure}"]

    def _clear_cookie(self) -> list[str]:
        return ["emb_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"]

    def _https(self) -> bool:
        peer = self.client_address[0]
        proto = self.headers.get("X-Forwarded-Proto", "")
        return peer in {"127.0.0.1", "::1"} and proto == "https"

    def _static(self, path: str) -> None:
        target = WEB_ROOT / STATIC[path]
        if not target.is_file() or target.is_symlink():
            self._json(404, {"error": "not_found"})
            return
        mime = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if target.suffix == ".svg":
            mime = "image/svg+xml"
        self._bytes(200, target.read_bytes(), mime)

    def _json(self, status: int, payload: dict, cookies: list[str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for cookie in cookies or []:
            self.send_header("Set-Cookie", cookie)
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _bytes(self, status: int, data: bytes, mime: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self._security_headers()
        self.end_headers()
        self.wfile.write(data)

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
