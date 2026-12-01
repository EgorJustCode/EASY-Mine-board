"""Panel operations shared by the HTTP server and the tests."""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
import zipfile
from collections import deque
from pathlib import Path

from . import content, installers
from .analyze import analyze_log
from .authz import can_grant, caps_for, require
from .config import Config
from .db import DB
from .errors import PanelError
from .properties import apply_updates, public_properties, read_properties, write_properties, FORCED
from .runtime import ServerProcess, required_java, select_java
from .security import (
    contained,
    generate_invite_token,
    generate_password,
    hash_password,
    new_token,
    safe_rmtree,
    sha256_text,
    validate_fingerprint,
    validate_mc_name,
    validate_server_id,
    validate_hostname,
    validate_server_name,
    validate_tunnel_token,
    validate_invite_token,
    validate_username,
    validate_version,
    verify_password,
    write_private,
    local_panel_urls,
)
from .tunnel import Cloudflared, CloudflaredGame, RelayClient

log = logging.getLogger("easy_mine_board")
SESSION_TTL = 12 * 60 * 60


class Panel:
    def __init__(self, config: Config):
        self.config = config
        self.db = DB(config.data_dir / "panel.sqlite")
        self.processes: dict[str, ServerProcess] = {}
        self.jobs: dict[str, dict] = {}
        self.cloud = Cloudflared()
        self.game_cloud = CloudflaredGame()
        self.relay: RelayClient | None = None
        self._lock = threading.RLock()
        self._login_hits: dict[str, deque] = {}
        self._cmd_hits: dict[int, deque] = {}
        self.ensure_owner()
        self._restore_relay()
        self._restore_game_tunnel()
        for row in self.db.list_servers():
            if int(row["desired_running"]):
                threading.Thread(target=self._safe_start, args=(row["id"],), daemon=True).start()

    def ensure_owner(self) -> None:
        if self.db.user_count():
            return
        password = generate_password()
        self.db.create_user("owner", hash_password(password), "owner", must_change=True)
        path = self.config.data_dir / "initial-password"
        write_private(path, f"username=owner\npassword={password}\n")
        log.warning("Owner account created. Password file: %s", path)

    def reset_password(self, username: str) -> Path:
        user = self.db.get_user_by_name(validate_username(username))
        if user is None:
            raise PanelError("not_found", status=404)
        password = generate_password()
        self.db.set_password(user["id"], hash_password(password), must_change=True)
        path = self.config.data_dir / "initial-password"
        write_private(path, f"username={username}\npassword={password}\n")
        self.db.audit(user["id"], "password_reset", username)
        return path

    def login(self, username: str, password: str, ip: str) -> dict:
        self._check_limit(self._login_hits, ip, limit=10, window=600)
        user = self.db.get_user_by_name(str(username or ""))
        if user is None or not verify_password(password or "", user["password_hash"]):
            self._mark(self._login_hits, ip)
            self.db.audit(None, "login_failed", ip)
            raise PanelError("invalid_credentials", status=401)
        token = new_token()
        csrf = new_token()
        self.db.create_session(sha256_text(token), user["id"], csrf, SESSION_TTL)
        self.db.audit(user["id"], "login", user["username"])
        return {"token": token, "csrf": csrf, "user": self.public_user(user, csrf)}

    def logout(self, token: str) -> None:
        self.db.drop_session(sha256_text(token))

    def user_from_token(self, token: str):
        if not token:
            return None
        return self.db.session(sha256_text(token))

    def public_user(self, user, csrf: str | None = None) -> dict:
        payload = {
            "username": user["username"],
            "role": user["role"],
            "lang": user["lang"],
            "theme": user["theme"],
            "must_change_password": bool(user["must_change_password"]),
            "caps": caps_for(user["role"]),
        }
        if csrf:
            payload["csrf"] = csrf
        return payload

    def change_password(self, user, current: str, new_password: str) -> None:
        if not verify_password(current or "", user["password_hash"]):
            raise PanelError("invalid_credentials", status=401)
        self.db.set_password(user["id"], hash_password(new_password), must_change=False)
        self.db.audit(user["id"], "password_changed", user["username"])

    def set_prefs(self, user, lang: str | None, theme: str | None) -> None:
        if lang is not None and lang not in {"en", "ru"}:
            raise PanelError("bad_pref")
        if theme is not None and theme not in {"lamp", "daylight", "deepslate", "contrast"}:
            raise PanelError("bad_pref")
        self.db.set_prefs(user["id"], lang, theme)

    def register_invite(self, code: str, username: str, password: str) -> None:
        username = validate_username(username)
        if self.db.get_user_by_name(username):
            raise PanelError("user_exists", status=409)
        invite = self.db.consume_invite(sha256_text(validate_invite_token(code)))
        if invite is None:
            raise PanelError("bad_invite", status=403)
        self.db.create_user(username, hash_password(password), invite["role"], must_change=False)
        self.db.audit(None, "invite_used", username)

    def create_invite(self, user, role: str, hours: int, max_uses: int) -> str:
        require(user["role"], "invite")
        if not can_grant(user["role"], role):
            raise PanelError("forbidden", status=403)
        if hours not in {0, 1, 24, 168} or not 1 <= int(max_uses) <= 10:
            raise PanelError("bad_invite")
        code = generate_invite_token()
        expires = 0 if hours == 0 else int(time.time()) + hours * 3600
        self.db.create_invite(
            sha256_text(code),
            role,
            int(max_uses),
            expires,
            user["id"],
        )
        self.db.audit(user["id"], "invite_created", role)
        return code

    def list_invites(self, user):
        require(user["role"], "invite")
        now = int(time.time())
        rows = []
        for item in self.db.list_invites():
            rows.append(
                {
                    "id": item["id"],
                    "role": item["role"],
                    "uses": item["uses"],
                    "max_uses": item["max_uses"],
                    "expires_at": item["expires_at"],
                    "forever": int(item["expires_at"]) == 0,
                    "disabled": bool(item["disabled"]),
                    "active": not int(item["disabled"])
                    and (int(item["expires_at"]) == 0 or int(item["expires_at"]) >= now)
                    and int(item["uses"]) < int(item["max_uses"]),
                }
            )
        return rows

    def set_invite_enabled(self, user, invite_id: int, enabled: bool) -> None:
        require(user["role"], "invite")
        if not isinstance(enabled, bool):
            raise PanelError("bad_invite")
        self.db.set_invite_disabled(invite_id, not enabled)
        self.db.audit(user["id"], "invite_enabled" if enabled else "invite_disabled", str(invite_id))

    def delete_invite(self, user, invite_id: int) -> None:
        require(user["role"], "invite")
        self.db.delete_invite(invite_id)
        self.db.audit(user["id"], "invite_revoked", str(invite_id))

    def list_users(self, user):
        require(user["role"], "users")
        return [dict(row) for row in self.db.list_users()]

    def delete_user(self, user, user_id: int) -> None:
        require(user["role"], "users")
        target = self.db.get_user(user_id)
        if target is None:
            raise PanelError("not_found", status=404)
        if target["id"] == user["id"] or not can_grant(user["role"], target["role"]):
            raise PanelError("forbidden", status=403)
        self.db.delete_user(user_id)
        self.db.audit(user["id"], "user_deleted", target["username"])

    def list_audit(self, user):
        require(user["role"], "users")
        return [dict(row) for row in self.db.list_audit()]

    def java_info(self, mc_version: str = "1.21.1") -> dict:
        need = required_java(mc_version)
        try:
            path, major = select_java(mc_version, self.config.java_bin)
            return {"ok": True, "path": path.name, "major": major, "required": need}
        except PanelError as exc:
            return {"ok": False, "required": exc.extra.get("required", need), "found": exc.extra.get("found", 0)}

    def list_servers(self) -> list[dict]:
        return [self.server_view(row) for row in self.db.list_servers()]

    def server_view(self, row) -> dict:
        proc = self.processes.get(row["id"])
        return {
            "id": row["id"],
            "name": row["name"],
            "loader": row["loader"],
            "mc_version": row["mc_version"],
            "loader_version": row["loader_version"],
            "memory_mb": row["memory_mb"],
            "game_port": row["game_port"],
            "localhost_only": bool(row["localhost_only"]),
            "eula_accepted": bool(row["eula_accepted"]),
            "installed": bool(row["launch"]),
            "running": bool(proc and proc.running()),
            "operator_name": row["operator_name"] or "",
            "content": installers.content_kind(row["loader"]) if row["loader"] in installers.LOADERS else None,
            "job": self.jobs.get(row["id"], {"state": "idle", "lines": [], "error": None}),
        }

    def get_server(self, user, server_id: str):
        require(user["role"], "read")
        return self._row(server_id)

    def create_server(self, user, body: dict) -> dict:
        require(user["role"], "install")
        if len(self.db.list_servers()) >= self.config.max_servers:
            raise PanelError("too_many_servers")
        name = validate_server_name(body.get("name", ""))
        loader = body.get("loader")
        if loader not in installers.LOADERS:
            raise PanelError("bad_loader")
        if not body.get("eula"):
            raise PanelError("eula_required")
        mc_version = validate_version(body.get("mc_version", ""))
        loader_version = body.get("loader_version") or None
        if loader != "vanilla":
            loader_version = validate_version(loader_version or "")
        memory = self._memory(body.get("memory_mb", 2048))
        port = self._port(int(body.get("game_port") or 25565))
        operator = body.get("operator") or ""
        if operator:
            operator = validate_mc_name(operator)
        server_id = uuid.uuid4().hex
        server_dir = self._dir(server_id)
        server_dir.mkdir(parents=True, exist_ok=True)
        now = int(time.time())
        self.db.create_server(
            {
                "id": server_id,
                "name": name,
                "loader": loader,
                "mc_version": mc_version,
                "loader_version": loader_version,
                "memory_mb": memory,
                "game_port": port,
                "localhost_only": 1 if body.get("localhost_only") else 0,
                "eula_accepted": 1,
                "launch": None,
                "jar_name": None,
                "argfile": None,
                "operator_name": operator or None,
                "created_at": now,
            }
        )
        self._write_runtime_files(server_id)
        self.db.audit(user["id"], "server_created", f"{name} {loader} {mc_version}")
        self._start_install(server_id, loader, mc_version, loader_version)
        return self.server_view(self._row(server_id))

    def reinstall(self, user, server_id: str, body: dict) -> dict:
        require(user["role"], "install")
        row = self._row(server_id)
        self.stop(user, server_id)
        loader = body.get("loader") or row["loader"]
        if loader not in installers.LOADERS:
            raise PanelError("bad_loader")
        mc_version = validate_version(body.get("mc_version") or row["mc_version"])
        loader_version = body.get("loader_version") or row["loader_version"]
        if loader != "vanilla":
            loader_version = validate_version(loader_version or "")
        memory = self._memory(body.get("memory_mb", row["memory_mb"]))
        port = self._port(int(body.get("game_port") or row["game_port"]), ignore=server_id)
        if not body.get("eula", True):
            raise PanelError("eula_required")
        self.db.update_server(
            server_id,
            loader=loader,
            mc_version=mc_version,
            loader_version=loader_version,
            memory_mb=memory,
            game_port=port,
            localhost_only=1 if body.get("localhost_only", row["localhost_only"]) else 0,
            eula_accepted=1,
        )
        self._write_runtime_files(server_id)
        self.db.audit(user["id"], "reinstall", f"{loader} {mc_version}")
        self._start_install(server_id, loader, mc_version, loader_version)
        return self.server_view(self._row(server_id))

    def delete_server(self, user, server_id: str, confirm_name: str) -> None:
        require(user["role"], "destroy")
        row = self._row(server_id)
        if confirm_name != row["name"]:
            raise PanelError("confirm_name")
        proc = self.processes.get(server_id)
        if proc and proc.running():
            raise PanelError("already_running", status=409)
        self.db.delete_server(server_id)
        directory = self._dir(server_id)
        if directory.is_dir():
            safe_rmtree(directory)
        self.db.audit(user["id"], "server_deleted", row["name"])

    def install_status(self, server_id: str) -> dict:
        self._row(server_id)
        return self.jobs.get(server_id, {"state": "idle", "lines": [], "error": None})

    def start(self, user, server_id: str) -> None:
        require(user["role"], "power")
        self._start(server_id)
        self.db.audit(user["id"], "start", server_id)

    def stop(self, user, server_id: str) -> None:
        require(user["role"], "power")
        row = self._row(server_id)
        self.db.update_server(server_id, desired_running=0)
        proc = self.processes.get(server_id)
        if proc:
            proc.stop()
        self.db.audit(user["id"], "stop", row["name"])

    def restart(self, user, server_id: str) -> None:
        self.stop(user, server_id)
        self.start(user, server_id)

    def command(self, user, server_id: str, command: str) -> None:
        require(user["role"], "console")
        self._check_limit(self._cmd_hits, user["id"], limit=4, window=1)
        self._mark(self._cmd_hits, user["id"])
        self._row(server_id)
        proc = self.processes.get(server_id)
        if proc is None:
            raise PanelError("not_running", status=409)
        proc.send(command.strip())

    def log_file(self, server_id: str) -> Path:
        self._row(server_id)
        return self._dir(server_id) / "console.log"

    def analyze(self, user, server_id: str) -> list[dict]:
        require(user["role"], "read")
        row = self._row(server_id)
        return analyze_log(self._log_text(server_id), memory_mb=int(row["memory_mb"]))

    def apply_suggestion(self, user, server_id: str, action: dict) -> dict:
        kind = (action or {}).get("type")
        if kind == "accept_eula":
            require(user["role"], "install")
            self.db.update_server(server_id, eula_accepted=1)
            self._write_eula(server_id)
            return {"ok": True}
        if kind == "increase_ram":
            require(user["role"], "install")
            memory = self._memory(int(action.get("memory_mb") or 4096))
            self.db.update_server(server_id, memory_mb=memory)
            proc = self.processes.get(server_id)
            return {"ok": True, "restart_required": bool(proc and proc.running())}
        if kind == "install_project":
            require(user["role"], "content")
            row = self._row(server_id)
            if not row["mc_version"]:
                raise PanelError("not_installed")
            result = content.install_project(action.get("slug", ""), row["loader"], row["mc_version"], self._dir(server_id))
            self.db.audit(user["id"], "mod_installed", result["file"])
            running = bool(self.processes.get(server_id) and self.processes[server_id].running())
            return {"ok": True, "file": result["file"], "restart_required": running}
        if kind == "reinstall":
            return {"ok": True, "hint": "reinstall"}
        if kind in {"change_port", "hint_java"}:
            return {"ok": True, "hint": kind}
        raise PanelError("bad_action")

    def search_content(self, user, server_id: str, query: str) -> list[dict]:
        require(user["role"], "read")
        row = self._row(server_id)
        if not row["mc_version"]:
            raise PanelError("not_installed")
        return content.search(query, row["loader"], row["mc_version"])

    def install_content(self, user, server_id: str, slug: str) -> dict:
        require(user["role"], "content")
        row = self._row(server_id)
        result = content.install_project(slug, row["loader"], row["mc_version"], self._dir(server_id))
        self.db.audit(user["id"], "mod_installed", result["file"])
        return result

    def list_content(self, user, server_id: str):
        require(user["role"], "read")
        row = self._row(server_id)
        return content.list_installed(self._dir(server_id), row["loader"])

    def delete_content(self, user, server_id: str, filename: str) -> None:
        require(user["role"], "content")
        row = self._row(server_id)
        content.delete_installed(self._dir(server_id), row["loader"], filename)
        self.db.audit(user["id"], "mod_deleted", filename)

    def properties(self, user, server_id: str) -> dict:
        require(user["role"], "read")
        self._row(server_id)
        return public_properties(read_properties(self._dir(server_id) / "server.properties"))

    def update_properties(self, user, server_id: str, updates: dict, confirm_offline: bool) -> dict:
        require(user["role"], "settings")
        self._row(server_id)
        path = self._dir(server_id) / "server.properties"
        current = read_properties(path)
        merged = apply_updates(current, updates, confirm_offline=confirm_offline, panel_port=self.config.port)
        if "server-port" in updates:
            self._port(int(merged["server-port"]), ignore=server_id)
            self.db.update_server(server_id, game_port=int(merged["server-port"]))
        if "online-mode" in merged and merged["online-mode"] == "false":
            self.db.audit(user["id"], "offline_mode", server_id)
        write_properties(path, self._with_bind(server_id, merged))
        proc = self.processes.get(server_id)
        if proc and proc.running():
            if "difficulty" in updates:
                proc.send(f"difficulty {merged['difficulty']}")
            if "gamemode" in updates:
                proc.send(f"defaultgamemode {merged['gamemode']}")
        return public_properties(merged)

    def backup(self, user, server_id: str) -> str:
        require(user["role"], "backup")
        row = self._row(server_id)
        proc = self.processes.get(server_id)
        if proc and proc.running():
            raise PanelError("stop_first", status=409)
        props = read_properties(self._dir(server_id) / "server.properties")
        level = props.get("level-name") or "world"
        if "/" in level or "\\" in level or level in {".", ".."}:
            level = "world"
        world = contained(self._dir(server_id), level)
        if not world.is_dir():
            raise PanelError("world_missing", status=404)
        folder = contained(self._dir(server_id), "backups")
        folder.mkdir(parents=True, exist_ok=True)
        name = time.strftime("world-%Y%m%d-%H%M%S.zip")
        dest = contained(folder, name)
        with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in world.rglob("*"):
                if path.is_symlink() or not path.is_file():
                    continue
                if path.name in {"session.lock"}:
                    continue
                archive.write(path, Path(level) / path.relative_to(world))
        self._trim_backups(folder)
        self.db.audit(user["id"], "backup", row["name"])
        return name

    def list_backups(self, user, server_id: str) -> list[str]:
        require(user["role"], "read")
        self._row(server_id)
        folder = self._dir(server_id) / "backups"
        if not folder.is_dir():
            return []
        return sorted((path.name for path in folder.glob("world-*.zip") if path.is_file()), reverse=True)

    def backup_path(self, user, server_id: str, name: str) -> Path:
        require(user["role"], "backup")
        from .security import validate_backup_name

        self._row(server_id)
        return contained(self._dir(server_id), Path("backups") / validate_backup_name(name))

    def network(self, user) -> dict:
        require(user["role"], "read")
        return {"urls": local_panel_urls(self.config.port)}

    def share_status(self, user) -> dict:
        require(user["role"], "share")
        saved = self._share()
        relay = self.relay
        return {
            "bind": self.config.bind,
            "port": self.config.port,
            "cloudflared_installed": self.cloud.installed(),
            "cloudflared_running": self.cloud.running(),
            "cloudflared_url": self.cloud.url if self.cloud.running() else "",
            "game_tunnel_host": saved.get("game_tunnel_host", ""),
            "game_tunnel_running": self.game_cloud.running(),
            "game_tunnel_token_set": bool(saved.get("game_tunnel_token")),
            "game_port": self._primary_mc_port(),
            "relay_host": saved.get("relay_host", ""),
            "relay_port": saved.get("relay_port", 7000),
            "relay_mc_port": saved.get("relay_mc_port", 25565),
            "play_address": self._play_address(saved),
            "relay_fingerprint": saved.get("relay_fingerprint", ""),
            "relay_token_set": bool(saved.get("relay_token")),
            "relay_connected": bool(relay and relay.connected),
            "relay_error": relay.last_error if relay else "",
        }

    def relay_token(self, user) -> str:
        require(user["role"], "share")
        saved = self._share()
        if not saved.get("relay_token"):
            saved["relay_token"] = new_token()
            self._write_share(saved)
        return saved["relay_token"]

    def configure_relay(self, user, host: str, port: int, fingerprint: str, minecraft_port: int = 25565) -> None:
        require(user["role"], "share")
        if not isinstance(host, str) or not host or len(host) > 253 or any(ch.isspace() for ch in host):
            raise PanelError("bad_relay")
        if not 1 <= int(port) <= 65535 or not 1 <= int(minecraft_port) <= 65535:
            raise PanelError("bad_port")
        saved = self._share()
        saved["relay_host"] = host.strip()
        saved["relay_port"] = int(port)
        saved["relay_mc_port"] = int(minecraft_port)
        saved["relay_fingerprint"] = validate_fingerprint(fingerprint)
        if not saved.get("relay_token"):
            saved["relay_token"] = new_token()
        self._write_share(saved)
        self._start_relay(saved)
        self.db.audit(user["id"], "relay_configured", host)

    def stop_relay(self, user) -> None:
        require(user["role"], "share")
        if self.relay:
            self.relay.stop()
            self.relay = None
        saved = self._share()
        saved["relay_enabled"] = False
        self._write_share(saved)

    def start_cloud(self, user) -> str:
        require(user["role"], "share")
        url = self.cloud.start(self.config.port)
        self.db.audit(user["id"], "cloudflared_started", "quick-tunnel")
        return url

    def stop_cloud(self, user) -> None:
        require(user["role"], "share")
        self.cloud.stop()
        self.db.audit(user["id"], "cloudflared_stopped", "")

    def start_game_tunnel(self, user, token: str, hostname: str) -> dict:
        require(user["role"], "share")
        saved = self._share()
        chosen = validate_tunnel_token(token) if str(token or "").strip() else validate_tunnel_token(saved.get("game_tunnel_token") or "")
        host = validate_hostname(hostname or saved.get("game_tunnel_host") or "")
        self.game_cloud.start(chosen, host)
        saved["game_tunnel_token"] = chosen
        saved["game_tunnel_host"] = host
        saved["game_tunnel_enabled"] = True
        self._write_share(saved)
        self.db.audit(user["id"], "game_tunnel_started", host)
        return self.share_status(user)

    def stop_game_tunnel(self, user) -> dict:
        require(user["role"], "share")
        self.game_cloud.stop()
        saved = self._share()
        saved["game_tunnel_enabled"] = False
        self._write_share(saved)
        self.db.audit(user["id"], "game_tunnel_stopped", "")
        return self.share_status(user)

    def _safe_start(self, server_id: str) -> None:
        try:
            self._start(server_id)
        except PanelError as exc:
            log.warning("Could not resume server %s: %s", server_id, exc.code)

    def _start(self, server_id: str) -> None:
        row = self._row(server_id)
        if not row["launch"] or not row["mc_version"]:
            raise PanelError("not_installed")
        if not row["eula_accepted"]:
            raise PanelError("eula_required")
        java, _major = select_java(row["mc_version"], self.config.java_bin)
        self._write_runtime_files(server_id)
        cmd = self._command(server_id, java)
        proc = self.processes.setdefault(server_id, ServerProcess())
        proc.start(cmd, self._dir(server_id), self.log_file(server_id))
        self.db.update_server(server_id, desired_running=1)
        if row["operator_name"]:
            threading.Thread(target=self._op_when_ready, args=(server_id, row["operator_name"]), daemon=True).start()

    def _op_when_ready(self, server_id: str, name: str) -> None:
        path = self.log_file(server_id)
        for _ in range(180):
            proc = self.processes.get(server_id)
            if proc is None or not proc.running():
                return
            if path.is_file() and "Done" in _tail(path, 8000):
                try:
                    proc.send(f"op {validate_mc_name(name)}")
                except PanelError:
                    return
                return
            time.sleep(1)

    def _command(self, server_id: str, java) -> list[str]:
        row = self._row(server_id)
        memory = int(row["memory_mb"])
        flags = [f"-Xms{max(memory // 2, 512)}M", f"-Xmx{memory}M", "-Djava.awt.headless=true"]
        if row["launch"] == "jar":
            jar = row["jar_name"] or "server.jar"
            contained(self._dir(server_id), jar)
            return [str(java), *flags, "-jar", jar, "nogui"]
        relative = row["argfile"]
        if not relative:
            raise PanelError("not_installed")
        arg_path = contained(self._dir(server_id), relative)
        text = arg_path.read_text(encoding="utf-8", errors="replace")
        write_private(self._dir(server_id) / "user_jvm_args.txt", "\n".join(flags) + "\n", mode=0o640)
        if "user_jvm_args.txt" in text:
            return [str(java), f"@{relative}", "nogui"]
        return [str(java), *flags, f"@{relative}", "nogui"]

    def _start_install(self, server_id: str, loader: str, mc_version: str, loader_version: str | None) -> None:
        with self._lock:
            current = self.jobs.get(server_id)
            if current and current.get("state") == "running":
                raise PanelError("install_running", status=409)
            self.jobs[server_id] = {"state": "running", "lines": [], "error": None}

        def run() -> None:
            def note(line: str) -> None:
                job = self.jobs[server_id]
                job["lines"] = (job["lines"] + [line[:300]])[-200:]

            try:
                free = __import__("shutil").disk_usage(self._dir(server_id)).free
                if free < 512 * 1024 * 1024:
                    raise PanelError("disk_full")
                java, _major = select_java(mc_version, self.config.java_bin)
                result = installers.install(loader, mc_version, loader_version, self._dir(server_id), java, note)
                self.db.update_server(
                    server_id,
                    launch=result["launch"],
                    jar_name=result.get("jar_name"),
                    argfile=result.get("argfile"),
                    loader_version=result.get("loader_version") or loader_version,
                )
                self._write_runtime_files(server_id)
                kind = installers.content_kind(loader)
                if kind:
                    (self._dir(server_id) / kind).mkdir(parents=True, exist_ok=True)
                self.jobs[server_id] = {"state": "done", "lines": self.jobs[server_id]["lines"] + ["done"], "error": None}
            except PanelError as exc:
                self.jobs[server_id] = {
                    "state": "error",
                    "lines": self.jobs[server_id]["lines"],
                    "error": exc.code,
                }
            except Exception:
                log.exception("install failed")
                self.jobs[server_id] = {"state": "error", "lines": self.jobs[server_id]["lines"], "error": "install_failed"}

        threading.Thread(target=run, daemon=True).start()

    def _write_runtime_files(self, server_id: str) -> None:
        self._write_eula(server_id)
        row = self._row(server_id)
        path = self._dir(server_id) / "server.properties"
        current = read_properties(path)
        current.setdefault("motd", row["name"])
        current.setdefault("max-players", "20")
        current.setdefault("difficulty", "easy")
        current.setdefault("gamemode", "survival")
        current.setdefault("online-mode", "true")
        current.setdefault("pvp", "true")
        current.setdefault("level-name", "world")
        current["server-port"] = str(row["game_port"])
        current.update(FORCED)
        write_properties(path, self._with_bind(server_id, current))

    def _with_bind(self, server_id: str, values: dict[str, str]) -> dict[str, str]:
        row = self._row(server_id)
        merged = dict(values)
        merged["server-ip"] = "127.0.0.1" if int(row["localhost_only"]) else ""
        merged.update(FORCED)
        return merged

    def _write_eula(self, server_id: str) -> None:
        row = self._row(server_id)
        agreed = "true" if int(row["eula_accepted"]) else "false"
        write_private(
            self._dir(server_id) / "eula.txt",
            "# https://aka.ms/MinecraftEULA\n" + f"eula={agreed}\n",
            mode=0o640,
        )

    def _log_text(self, server_id: str) -> str:
        parts = []
        for relative in ("console.log", "logs/latest.log"):
            path = self._dir(server_id) / relative
            if path.is_file() and not path.is_symlink():
                parts.append(_tail(path, 400_000))
        return "\n".join(parts)

    def _dir(self, server_id: str) -> Path:
        validate_server_id(server_id)
        return contained(self.config.servers_dir, server_id)

    def _row(self, server_id: str):
        validate_server_id(server_id)
        row = self.db.get_server(server_id)
        if row is None:
            raise PanelError("not_found", status=404)
        return row

    def _memory(self, value) -> int:
        number = int(value)
        if number < 512 or number > self.config.max_memory_mb:
            raise PanelError("bad_memory")
        return number

    def _port(self, number: int, ignore: str | None = None) -> int:
        if not 1024 <= number <= 65535 or number == self.config.port:
            raise PanelError("bad_port")
        for row in self.db.list_servers():
            if row["id"] != ignore and int(row["game_port"]) == number:
                raise PanelError("port_taken")
        return number

    def _check_limit(self, table: dict, key, limit: int, window: int) -> None:
        now = time.time()
        with self._lock:
            bucket = table.setdefault(key, deque())
            while bucket and now - bucket[0] > window:
                bucket.popleft()
            if len(bucket) >= limit:
                raise PanelError("rate_limited", status=429)

    def _mark(self, table: dict, key) -> None:
        with self._lock:
            table.setdefault(key, deque()).append(time.time())

    def _share(self) -> dict:
        path = self.config.data_dir / "share.json"
        if not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write_share(self, data: dict) -> None:
        write_private(self.config.data_dir / "share.json", json.dumps(data), mode=0o600)

    def _restore_game_tunnel(self) -> None:
        saved = self._share()
        if not saved.get("game_tunnel_enabled") or not saved.get("game_tunnel_token") or not saved.get("game_tunnel_host"):
            return
        try:
            host = validate_hostname(saved["game_tunnel_host"])
            token = validate_tunnel_token(saved["game_tunnel_token"])
            self.game_cloud.start(token, host)
        except PanelError as exc:
            log.warning("Minecraft tunnel not started: %s", exc.code)

    def _restore_relay(self) -> None:
        saved = self._share()
        if saved.get("relay_enabled") and saved.get("relay_host") and saved.get("relay_token"):
            try:
                self._start_relay(saved)
            except PanelError as exc:
                log.warning("Relay not started: %s", exc.code)

    def _start_relay(self, saved: dict) -> None:
        if self.relay:
            self.relay.stop()
        client = RelayClient(
            saved["relay_host"],
            int(saved.get("relay_port") or 7000),
            saved["relay_token"],
            saved.get("relay_fingerprint", ""),
            self.config.port,
            self._primary_mc_port(),
        )
        self.relay = client
        saved["relay_enabled"] = True
        self._write_share(saved)
        client.start()

    def _play_address(self, saved: dict) -> str:
        host = str(saved.get("relay_host") or "").strip()
        if not host:
            return ""
        port = int(saved.get("relay_mc_port") or 25565)
        return host if port == 25565 else f"{host}:{port}"

    def _primary_mc_port(self) -> int:
        rows = self.db.list_servers()
        if not rows:
            return 25565
        return int(rows[0]["game_port"])

    def _trim_backups(self, folder: Path) -> None:
        files = sorted(folder.glob("world-*.zip"), key=lambda item: item.name)
        while len(files) > 5:
            files.pop(0).unlink()


def _tail(path: Path, max_bytes: int) -> str:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
            data = handle.read(max_bytes)
        return data.decode("utf-8", errors="replace")
    except OSError:
        return ""
