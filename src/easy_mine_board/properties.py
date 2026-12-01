"""A small, strict editor for server.properties. RCON and query stay off."""

from __future__ import annotations

from pathlib import Path

from .errors import PanelError

EDITABLE = {
    "motd": "text",
    "max-players": "int",
    "difficulty": "enum",
    "gamemode": "enum",
    "pvp": "bool",
    "white-list": "bool",
    "enforce-whitelist": "bool",
    "online-mode": "bool",
    "view-distance": "int",
    "simulation-distance": "int",
    "allow-flight": "bool",
    "enable-command-block": "bool",
    "level-name": "level",
    "server-port": "port",
    "level-seed": "seed",
    "spawn-protection": "int",
}

ENUMS = {
    "difficulty": {"peaceful", "easy", "normal", "hard"},
    "gamemode": {"survival", "creative", "adventure", "spectator"},
}

FORCED = {
    "enable-rcon": "false",
    "enable-query": "false",
    "broadcast-rcon-to-ops": "false",
    "enable-jmx-monitoring": "false",
}


def read_properties(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file() or path.is_symlink():
        return values
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def public_properties(values: dict[str, str]) -> dict[str, str]:
    return {key: values.get(key, "") for key in EDITABLE}


def apply_updates(values: dict[str, str], updates: dict, *, confirm_offline: bool, panel_port: int) -> dict[str, str]:
    merged = dict(values)
    for key, value in updates.items():
        if key not in EDITABLE:
            raise PanelError("bad_property")
        merged[key] = _coerce(key, value, panel_port)
    if merged.get("online-mode", "true") == "false" and not confirm_offline:
        raise PanelError("offline_mode_confirm")
    merged.update(FORCED)
    return merged


def write_properties(path: Path, values: dict[str, str]) -> None:
    lines = [f"{key}={values[key]}" for key in sorted(values)]
    text = "# managed by EASY Mine Board\n" + "\n".join(lines) + "\n"
    from .security import write_private

    write_private(path, text, mode=0o640)


def _coerce(key: str, value, panel_port: int) -> str:
    kind = EDITABLE[key]
    if kind == "bool":
        if value is True or value == "true":
            return "true"
        if value is False or value == "false":
            return "false"
        raise PanelError("bad_property")
    if kind == "enum":
        text = str(value).lower()
        if text not in ENUMS[key]:
            raise PanelError("bad_property")
        return text
    if kind == "int":
        number = int(value)
        high = 32 if "distance" in key else 1000
        low = 0 if key == "spawn-protection" else 1
        if key == "max-players":
            high = 100
        if not low <= number <= high:
            raise PanelError("bad_property")
        return str(number)
    if kind == "port":
        number = int(value)
        if not 1024 <= number <= 65535 or number == panel_port:
            raise PanelError("bad_port")
        return str(number)
    if kind == "level":
        text = str(value)
        if not text or "/" in text or "\\" in text or text in {".", ".."} or len(text) > 32:
            raise PanelError("bad_property")
        return text
    if kind == "seed":
        text = str(value)
        if len(text) > 64 or any(ord(ch) < 32 for ch in text):
            raise PanelError("bad_property")
        return text
    text = str(value).replace("\n", " ").replace("\r", "")
    if len(text) > 59:
        raise PanelError("bad_property")
    return text
