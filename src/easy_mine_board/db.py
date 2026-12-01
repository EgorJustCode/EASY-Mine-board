"""SQLite storage. Tokens and invite codes are stored only as hashes."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

from .security import file_mode_private


class DB:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=3000")
        self._migrate()
        file_mode_private(path)

    def _migrate(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                lang TEXT NOT NULL DEFAULT 'en',
                theme TEXT NOT NULL DEFAULT 'lamp',
                must_change_password INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                csrf TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS invites (
                id INTEGER PRIMARY KEY,
                code_hash TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL,
                max_uses INTEGER NOT NULL,
                uses INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER NOT NULL,
                created_by INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS servers (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                loader TEXT NOT NULL,
                mc_version TEXT,
                loader_version TEXT,
                memory_mb INTEGER NOT NULL,
                game_port INTEGER NOT NULL,
                localhost_only INTEGER NOT NULL DEFAULT 0,
                eula_accepted INTEGER NOT NULL DEFAULT 0,
                desired_running INTEGER NOT NULL DEFAULT 0,
                launch TEXT,
                jar_name TEXT,
                argfile TEXT,
                operator_name TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY,
                ts INTEGER NOT NULL,
                user_id INTEGER,
                action TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            """
        )
        self.conn.commit()
        columns = {row[1] for row in self.conn.execute("PRAGMA table_info(invites)")}
        if "disabled" not in columns:
            self.conn.execute("ALTER TABLE invites ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")
            self.conn.commit()

    def user_count(self) -> int:
        with self._lock:
            return int(self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def create_user(self, username, password_hash, role, must_change=False, lang="en", theme="lamp"):
        now = int(time.time())
        with self._lock:
            cur = self.conn.execute(
                """INSERT INTO users
                   (username, password_hash, role, lang, theme, must_change_password, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (username, password_hash, role, lang, theme, 1 if must_change else 0, now),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def get_user_by_name(self, username: str):
        with self._lock:
            return self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def get_user(self, user_id: int):
        with self._lock:
            return self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def list_users(self):
        with self._lock:
            return self.conn.execute(
                "SELECT id, username, role, created_at FROM users ORDER BY id"
            ).fetchall()

    def set_password(self, user_id: int, password_hash: str, must_change: bool) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE users SET password_hash = ?, must_change_password = ? WHERE id = ?",
                (password_hash, 1 if must_change else 0, user_id),
            )
            self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            self.conn.commit()

    def set_prefs(self, user_id: int, lang: str | None, theme: str | None) -> None:
        with self._lock:
            row = self.get_user(user_id)
            self.conn.execute(
                "UPDATE users SET lang = ?, theme = ? WHERE id = ?",
                (lang or row["lang"], theme or row["theme"], user_id),
            )
            self.conn.commit()

    def delete_user(self, user_id: int) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            self.conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            self.conn.commit()

    def create_session(self, token_hash: str, user_id: int, csrf: str, ttl: int) -> None:
        expires = int(time.time()) + ttl
        with self._lock:
            self.conn.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))
            self.conn.execute(
                "INSERT INTO sessions (token_hash, user_id, csrf, expires_at) VALUES (?, ?, ?, ?)",
                (token_hash, user_id, csrf, expires),
            )
            self.conn.commit()

    def session(self, token_hash: str):
        now = int(time.time())
        with self._lock:
            row = self.conn.execute(
                """SELECT s.csrf, s.expires_at, u.*
                   FROM sessions s JOIN users u ON u.id = s.user_id
                   WHERE s.token_hash = ?""",
                (token_hash,),
            ).fetchone()
            if row is None or int(row["expires_at"]) < now:
                if row is not None:
                    self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                    self.conn.commit()
                return None
            return row

    def drop_session(self, token_hash: str) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            self.conn.commit()

    def create_invite(self, code_hash, role, max_uses, expires_at, created_by) -> int:
        with self._lock:
            cur = self.conn.execute(
                """INSERT INTO invites (code_hash, role, max_uses, uses, expires_at, created_by)
                   VALUES (?, ?, ?, 0, ?, ?)""",
                (code_hash, role, max_uses, expires_at, created_by),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def list_invites(self):
        with self._lock:
            return self.conn.execute(
                """SELECT id, role, max_uses, uses, expires_at, created_by, disabled
                   FROM invites ORDER BY id DESC"""
            ).fetchall()

    def consume_invite(self, code_hash: str):
        now = int(time.time())
        with self._lock:
            row = self.conn.execute("SELECT * FROM invites WHERE code_hash = ?", (code_hash,)).fetchone()
            if row is None:
                return None
            expires = int(row["expires_at"])
            if int(row["disabled"]) or (expires != 0 and expires < now) or int(row["uses"]) >= int(row["max_uses"]):
                return None
            self.conn.execute("UPDATE invites SET uses = uses + 1 WHERE id = ?", (row["id"],))
            self.conn.commit()
            return row

    def set_invite_disabled(self, invite_id: int, disabled: bool) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE invites SET disabled = ? WHERE id = ?",
                (1 if disabled else 0, invite_id),
            )
            self.conn.commit()

    def delete_invite(self, invite_id: int) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM invites WHERE id = ?", (invite_id,))
            self.conn.commit()

    def create_server(self, row: dict) -> None:
        with self._lock:
            self.conn.execute(
                """INSERT INTO servers
                   (id, name, loader, mc_version, loader_version, memory_mb, game_port,
                    localhost_only, eula_accepted, desired_running, launch, jar_name, argfile,
                    operator_name, created_at)
                   VALUES
                   (:id, :name, :loader, :mc_version, :loader_version, :memory_mb, :game_port,
                    :localhost_only, :eula_accepted, 0, :launch, :jar_name, :argfile,
                    :operator_name, :created_at)""",
                row,
            )
            self.conn.commit()

    def update_server(self, server_id: str, **fields) -> None:
        if not fields:
            return
        allowed = {
            "name",
            "loader",
            "mc_version",
            "loader_version",
            "memory_mb",
            "game_port",
            "localhost_only",
            "eula_accepted",
            "desired_running",
            "launch",
            "jar_name",
            "argfile",
            "operator_name",
        }
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError("bad column")
        sets = ", ".join(f"{key} = ?" for key in fields)
        values = list(fields.values()) + [server_id]
        with self._lock:
            self.conn.execute(f"UPDATE servers SET {sets} WHERE id = ?", values)
            self.conn.commit()

    def get_server(self, server_id: str):
        with self._lock:
            return self.conn.execute("SELECT * FROM servers WHERE id = ?", (server_id,)).fetchone()

    def list_servers(self):
        with self._lock:
            return self.conn.execute("SELECT * FROM servers ORDER BY created_at").fetchall()

    def delete_server(self, server_id: str) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM servers WHERE id = ?", (server_id,))
            self.conn.commit()

    def used_ports(self) -> set[int]:
        with self._lock:
            rows = self.conn.execute("SELECT game_port FROM servers").fetchall()
            return {int(row["game_port"]) for row in rows}

    def audit(self, user_id: int | None, action: str, detail: str) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO audit (ts, user_id, action, detail) VALUES (?, ?, ?, ?)",
                (int(time.time()), user_id, action[:80], detail[:300]),
            )
            self.conn.commit()

    def list_audit(self, limit: int = 50):
        with self._lock:
            return self.conn.execute(
                "SELECT ts, user_id, action, detail FROM audit ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
