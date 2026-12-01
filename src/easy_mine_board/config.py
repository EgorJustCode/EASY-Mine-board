"""Panel configuration. The listener stays on loopback or the local network."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from .errors import PanelError
from .security import assert_data_dir, assert_panel_bind, is_safe_java


@dataclass
class Config:
    bind: str = "0.0.0.0"
    port: int = 8790
    data_dir: Path = Path("data")
    max_memory_mb: int = 16384
    max_servers: int = 8
    java_bin: str | None = None

    @property
    def servers_dir(self) -> Path:
        return self.data_dir / "servers"


def load_config(path: Path | None = None, *, data: Path | None = None, port: int | None = None, bind: str | None = None) -> Config:
    chosen = path
    if chosen is None:
        env = os.environ.get("EMB_CONFIG")
        if env:
            chosen = Path(env)
        elif Path("/etc/easy-mine-board/config.json").is_file():
            chosen = Path("/etc/easy-mine-board/config.json")
    raw: dict = {}
    if chosen is not None and chosen.is_file():
        try:
            raw = json.loads(chosen.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PanelError("bad_config", status=500) from exc
        if not isinstance(raw, dict):
            raise PanelError("bad_config", status=500)
    data_dir = data or Path(raw.get("data_dir") or "data")
    try:
        listen = assert_panel_bind(bind or str(raw.get("bind") or "0.0.0.0"))
    except PanelError:
        raise SystemExit(
            "Refusing to start: the panel listens on the local network only. "
            "A public address is not allowed, and router ports are not opened."
        )
    listen_port = int(port or raw.get("port") or 8790)
    if not 1024 <= listen_port <= 65535:
        raise SystemExit("Panel port must be between 1024 and 65535.")
    java_bin = raw.get("java_bin")
    if java_bin:
        if not is_safe_java(Path(java_bin)):
            raise SystemExit("java_bin must point at a java executable.")
        java_bin = str(Path(java_bin).resolve())
    cfg = Config(
        bind=listen,
        port=listen_port,
        data_dir=assert_data_dir(Path(data_dir)),
        max_memory_mb=max(1024, min(int(raw.get("max_memory_mb") or 16384), 32768)),
        max_servers=max(1, min(int(raw.get("max_servers") or 8), 32)),
        java_bin=java_bin,
    )
    cfg.servers_dir.mkdir(parents=True, exist_ok=True)
    return cfg
