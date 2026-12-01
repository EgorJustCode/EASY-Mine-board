"""Safety and behavior tests for the local panel."""

from __future__ import annotations

import json
import re
import tempfile
import threading
import time
import unittest
import urllib.request
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from easy_mine_board.analyze import analyze_log
from easy_mine_board.app import PanelServer
from easy_mine_board.authz import can_grant, require
from easy_mine_board.config import load_config
from easy_mine_board.errors import PanelError, SecurityError
from easy_mine_board.installers import neoforge_game_version
from easy_mine_board.properties import apply_updates
from easy_mine_board.security import (
    assert_panel_bind,
    check_url,
    contained,
    generate_invite_token,
    validate_hostname,
    validate_tunnel_token,
    hash_password,
    is_local_address,
    validate_invite_token,
    verify_password,
)
from easy_mine_board.service import Panel
from easy_mine_board.tunnel import RelayClient, RelayServer, safe_forward_path

ROOT = Path(__file__).resolve().parents[1]


class SecurityTests(unittest.TestCase):
    def test_lan_bind_refuses_public_addresses(self):
        self.assertEqual(assert_panel_bind("localhost"), "127.0.0.1")
        self.assertEqual(assert_panel_bind("::1"), "::1")
        self.assertEqual(assert_panel_bind("0.0.0.0"), "0.0.0.0")
        self.assertEqual(assert_panel_bind("192.168.1.10"), "192.168.1.10")
        self.assertEqual(assert_panel_bind("::"), "::")
        with self.assertRaises(PanelError):
            assert_panel_bind("8.8.8.8")
        self.assertTrue(is_local_address("10.0.0.8"))
        self.assertTrue(is_local_address("127.0.0.1"))
        self.assertTrue(is_local_address("::ffff:192.168.1.20"))
        self.assertFalse(is_local_address("8.8.8.8"))
        token = generate_invite_token()
        self.assertEqual(len(token), 30)
        self.assertEqual(validate_invite_token("  " + token), token)
        with self.assertRaises(PanelError):
            validate_invite_token("short-token")
        self.assertEqual(validate_hostname("MC.Example.com"), "mc.example.com")
        for bad in ("localhost", "http://mc.example.com", "127.0.0.1", "mc.example.com/path"):
            with self.assertRaises(PanelError):
                validate_hostname(bad)
        self.assertEqual(validate_tunnel_token("A" * 40), "A" * 40)
        with self.assertRaises(PanelError):
            validate_tunnel_token("short token")

    def test_config_refuses_public_bind(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({"bind": "8.8.8.8", "data_dir": str(Path(tmp) / "data")}), encoding="utf-8")
            with self.assertRaises(SystemExit):
                load_config(path)

    def test_config_allows_lan_bind(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({"bind": "0.0.0.0", "data_dir": str(data)}), encoding="utf-8")
            cfg = load_config(path)
            self.assertEqual(cfg.bind, "0.0.0.0")

    def test_download_hosts(self):
        check_url("https://piston-meta.mojang.com/mc/game/version_manifest_v2.json")
        check_url("https://cdn.modrinth.com/data/abc/versions/file.jar")
        for bad in (
            "http://piston-meta.mojang.com/mc/game/version_manifest_v2.json",
            "https://evil.example/server.jar",
            "https://user:pass@cdn.modrinth.com/file.jar",
            "https://cdn.modrinth.com.evil.example/file.jar",
            "https://cdn.modrinth.com:8443/file.jar",
        ):
            with self.assertRaises(SecurityError):
                check_url(bad)

    def test_path_jail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inside = contained(root, "mods/example.jar")
            self.assertEqual(inside, (root / "mods" / "example.jar").resolve())
            with self.assertRaises(SecurityError):
                contained(root, "../outside.txt")
            with self.assertRaises(SecurityError):
                contained(root, "/etc/passwd")

    def test_passwords(self):
        stored = hash_password("correct horse battery")
        self.assertTrue(verify_password("correct horse battery", stored))
        self.assertFalse(verify_password("wrong password!!", stored))
        with self.assertRaises(PanelError):
            hash_password("short")

    def test_roles(self):
        self.assertTrue(can_grant("owner", "admin"))
        self.assertTrue(can_grant("admin", "viewer"))
        self.assertFalse(can_grant("admin", "admin"))
        self.assertFalse(can_grant("viewer", "operator"))
        with self.assertRaises(PanelError):
            require("viewer", "install")

    def test_neoforge_labels(self):
        self.assertEqual(neoforge_game_version("21.1.265"), "1.21.1")
        self.assertEqual(neoforge_game_version("21.0.40"), "1.21")
        self.assertEqual(neoforge_game_version("26.3.0.100"), "26.3")
        self.assertEqual(neoforge_game_version("26.1.2.125"), "26.1.2")

    def test_forward_path(self):
        self.assertEqual(safe_forward_path("/api/health"), "/api/health")
        with self.assertRaises(SecurityError):
            safe_forward_path("http://127.0.0.1/admin")
        with self.assertRaises(SecurityError):
            safe_forward_path("//evil")


class AnalyzerTests(unittest.TestCase):
    def test_geckolib_suggestion(self):
        log = (
            "[main/ERROR]: Mod 'Create' (create) 6.0.0 requires version 4.4 or later "
            "of mod 'GeckoLib 4' (geckolib), which is missing!\n"
        )
        found = analyze_log(log)
        self.assertEqual(found[0]["id"], "missing_mod")
        self.assertEqual(found[0]["action"], {"type": "install_project", "slug": "geckolib"})
        self.assertIn("GeckoLib", found[0]["params"]["name"])

    def test_other_failures(self):
        text = "\n".join(
            [
                "You need to agree to the EULA",
                "java.lang.OutOfMemoryError: Java heap space",
                "Address already in use",
                "java.lang.UnsupportedClassVersionError: class file version 65.0",
                "Error: Invalid or corrupt jarfile server.jar",
            ]
        )
        ids = {item["id"] for item in analyze_log(text, memory_mb=1024)}
        self.assertTrue({"eula", "out_of_memory", "port_in_use", "java_too_old", "corrupt_jar"} <= ids)

    def test_offline_mode_needs_confirmation(self):
        with self.assertRaises(PanelError) as raised:
            apply_updates({"online-mode": "true"}, {"online-mode": False}, confirm_offline=False, panel_port=8790)
        self.assertEqual(raised.exception.code, "offline_mode_confirm")
        merged = apply_updates({}, {"motd": "hi", "online-mode": True}, confirm_offline=False, panel_port=8790)
        self.assertEqual(merged["enable-rcon"], "false")
        self.assertEqual(merged["motd"], "hi")


class PanelFlowTests(unittest.TestCase):
    def test_install_and_http_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(data=Path(tmp), port=8790, bind="127.0.0.1")
            panel = Panel(cfg)
            password = (Path(tmp) / "initial-password").read_text(encoding="utf-8").split("password=", 1)[1].strip()
            user = panel.db.get_user_by_name("owner")

            def fake_install(loader, mc, loader_version, server_dir, java, note):
                note("downloading server")
                (server_dir / "server.jar").write_bytes(b"not-a-real-jar")
                return {"launch": "jar", "jar_name": "server.jar", "argfile": None, "loader_version": loader_version or mc}

            with patch("easy_mine_board.service.select_java", return_value=(Path("java"), 21)), patch(
                "easy_mine_board.service.installers.install", side_effect=fake_install
            ):
                created = panel.create_server(
                    user,
                    {
                        "name": "Home",
                        "loader": "paper",
                        "mc_version": "1.21.1",
                        "loader_version": "99",
                        "memory_mb": 2048,
                        "game_port": 25565,
                        "eula": True,
                        "operator": "Steve",
                    },
                )
                deadline = time.time() + 5
                job = {"state": "running"}
                while time.time() < deadline and job.get("state") == "running":
                    job = panel.install_status(created["id"])
                    time.sleep(0.02)
            self.assertEqual(job["state"], "done", job)
            props = (panel._dir(created["id"]) / "server.properties").read_text(encoding="utf-8")
            self.assertIn("enable-rcon=false", props)
            self.assertIn("online-mode=true", props)
            self.assertTrue((panel._dir(created["id"]) / "eula.txt").read_text(encoding="utf-8").endswith("eula=true\n"))

            httpd = PanelServer(("127.0.0.1", 0), panel)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(httpd.shutdown)
            status, payload, headers = request(port, "GET", "/api/health")
            self.assertEqual(status, 200)
            self.assertEqual(payload["ok"], True)
            self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))

            status, payload, headers = request(
                port,
                "POST",
                "/api/login",
                {"username": "owner", "password": password},
            )
            self.assertEqual(status, 200, payload)
            cookie = headers["Set-Cookie"].split(";", 1)[0]
            self.assertIn("HttpOnly", headers["Set-Cookie"])
            status, blocked, _headers = request(port, "GET", "/api/servers", cookie=cookie)
            self.assertEqual(blocked["error"], "password_change_required")

            status, _changed, _headers = request(
                port,
                "POST",
                "/api/me/password",
                {"current": password, "password": "a-new-secret"},
                cookie=cookie,
                csrf=payload["csrf"],
            )
            self.assertEqual(status, 200)
            status, session, headers = request(
                port,
                "POST",
                "/api/login",
                {"username": "owner", "password": "a-new-secret"},
            )
            cookie = headers["Set-Cookie"].split(";", 1)[0]
            status, denied, _headers = request(
                port,
                "POST",
                "/api/servers/" + created["id"] + "/command",
                {"command": "list"},
                cookie=cookie,
            )
            self.assertEqual(denied["error"], "bad_csrf")
            status, servers, _headers = request(port, "GET", "/api/servers", cookie=cookie, csrf=session["csrf"])
            self.assertEqual(servers["servers"][0]["name"], "Home")
            page, raw = raw_request(port, "GET", "/")
            self.assertEqual(page, 200)
            self.assertIn(b"EASY Mine Board", raw)
            httpd.shutdown()
            panel.db.conn.close()

    def test_guest_needs_thirty_character_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(data=Path(tmp) / "data", port=8790, bind="127.0.0.1")
            panel = Panel(cfg)
            owner = panel.db.get_user_by_name("owner")
            code = panel.create_invite(owner, "viewer", 0, 1)
            self.assertEqual(len(code), 30)
            saved = panel.list_invites(owner)[0]
            self.assertTrue(saved["forever"])
            panel.set_invite_enabled(owner, saved["id"], False)
            with self.assertRaises(PanelError):
                panel.register_invite(code, "blocked", "guest-password")
            panel.set_invite_enabled(owner, saved["id"], True)
            with self.assertRaises(PanelError):
                panel.register_invite("short", "guest", "guest-password")
            panel.register_invite(code, "guest", "guest-password")
            guest = panel.db.get_user_by_name("guest")
            self.assertEqual(guest["role"], "viewer")
            with self.assertRaises(PanelError):
                panel.register_invite(code, "second", "guest-password")
            panel.db.conn.close()


class RelayTests(unittest.TestCase):
    def test_outbound_http_proxy(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(data=Path(tmp) / "panel", port=8791, bind="127.0.0.1")
            panel = Panel(cfg)
            httpd = PanelServer(("127.0.0.1", 0), panel)
            panel.config.port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            self.addCleanup(httpd.shutdown)
            control = free_port()
            public = free_port()
            game = free_port()
            token = "t" * 32
            relay = RelayServer(
                token=token,
                data_dir=Path(tmp) / "relay",
                control_host="127.0.0.1",
                control_port=control,
                https_host="127.0.0.1",
                https_port=public,
                mc_host="127.0.0.1",
                mc_port=game,
                insecure_loopback=True,
            )
            threading.Thread(target=relay.serve_forever, daemon=True).start()
            time.sleep(0.4)
            client = RelayClient(
                "127.0.0.1",
                control,
                token,
                "",
                panel.config.port,
                25565,
                insecure_loopback=True,
            )
            client.start()
            self.addCleanup(client.stop)
            deadline = time.time() + 5
            while time.time() < deadline and not client.connected:
                time.sleep(0.05)
            self.assertTrue(client.connected, client.last_error)
            status, payload, _headers = request(public, "GET", "/api/health")
            self.assertEqual(status, 200)
            self.assertTrue(payload["ok"])
            client.stop()
            httpd.shutdown()
            panel.db.conn.close()


class I18nTests(unittest.TestCase):
    def test_keys_match(self):
        text = (ROOT / "src" / "easy_mine_board" / "web" / "i18n.js").read_text(encoding="utf-8")
        en, ru = text.split("ru: {", 1)
        en_keys = set(re.findall(r"^    ([a-z0-9_]+):", en, re.M))
        ru_keys = set(re.findall(r"^    ([a-z0-9_]+):", ru, re.M))
        self.assertEqual(en_keys, ru_keys)
        js = (ROOT / "src" / "easy_mine_board" / "web" / "app.js").read_text(encoding="utf-8")
        used = set(re.findall(r'\bt\(\s*"([a-z0-9_]+)"', js))
        static = {key for key in used if not key.endswith("_")}
        self.assertEqual(sorted(static - en_keys), [])
        for key in (
            "theme_lamp",
            "theme_daylight",
            "theme_deepslate",
            "theme_contrast",
            "hours_1",
            "hours_24",
            "hours_168",
            "role_owner",
            "role_admin",
            "role_operator",
            "role_viewer",
            "suggestion_missing_mod",
            "suggestion_eula",
            "suggestion_out_of_memory",
            "suggestion_port_in_use",
            "suggestion_java_too_old",
            "suggestion_corrupt_jar",
            "err_invalid_credentials",
            "err_java_too_old",
        ):
            self.assertIn(key, en_keys)


def request(port, method, path, body=None, cookie="", csrf=""):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    data = json.dumps(body).encode() if body is not None else b""
    headers = {}
    if body is not None or method in {"POST", "PUT", "DELETE"}:
        headers["Content-Type"] = "application/json"
        if body is None:
            data = b"{}"
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-CSRF-Token"] = csrf
    connection.request(method, path, body=data or None, headers=headers)
    response = connection.getresponse()
    raw = response.read()
    headers = {key: value for key, value in response.getheaders()}
    payload = json.loads(raw.decode()) if raw else {}
    connection.close()
    return response.status, payload, headers


def raw_request(port, method, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
        return response.status, response.read()


def free_port() -> int:
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


if __name__ == "__main__":
    unittest.main()
