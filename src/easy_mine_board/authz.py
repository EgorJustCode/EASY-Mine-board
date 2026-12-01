"""Role capabilities. The HTTP layer checks these; hiding a button is not enough."""

from __future__ import annotations

from .errors import PanelError

ROLE_CAPS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read"}),
    "operator": frozenset({"read", "power", "console"}),
    "admin": frozenset({"read", "power", "console", "install", "content", "settings", "invite", "backup"}),
    "owner": frozenset(
        {
            "read",
            "power",
            "console",
            "install",
            "content",
            "settings",
            "invite",
            "backup",
            "share",
            "users",
            "destroy",
        }
    ),
}

_RANK = {"viewer": 1, "operator": 2, "admin": 3, "owner": 4}


def caps_for(role: str) -> list[str]:
    return sorted(ROLE_CAPS.get(role, frozenset()))


def require(role: str, capability: str) -> None:
    if capability not in ROLE_CAPS.get(role, frozenset()):
        raise PanelError("forbidden", status=403)


def can_grant(actor_role: str, target_role: str) -> bool:
    if target_role not in _RANK or target_role == "owner":
        return False
    return _RANK.get(actor_role, 0) > _RANK[target_role]
