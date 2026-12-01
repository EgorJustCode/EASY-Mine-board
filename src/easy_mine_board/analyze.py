"""Local log assistant. It never sends the log anywhere; it only matches known lines."""

from __future__ import annotations

import re

_MISSING_QUOTED = re.compile(
    r"requires version .+ of (?:mod|plugin) '([^']+)' \(([a-z0-9_\-]+)\), which is missing",
    re.IGNORECASE,
)
_MISSING_BARE = re.compile(
    r"requires .+ of (?:mod |plugin )?([a-z0-9_\-]+), which is missing",
    re.IGNORECASE,
)
_NEOFORGE_MISSING = re.compile(
    r"Mod ID: '([a-z0-9_\-]+)', Requested by:.*MISSING",
    re.IGNORECASE,
)
_PLUGIN_MISSING = re.compile(
    r"Unknown/missing dependency plugins: \[([^\]]+)\]",
    re.IGNORECASE,
)
_CLASS_VERSION = re.compile(r"class file version (\d+)\.0")
_SLUG = re.compile(r"^[a-z0-9_\-]{2,64}$")

# JVM class-file major version -> Java release.
_CLASS_TO_JAVA = {
    61: 17,
    62: 18,
    63: 19,
    64: 20,
    65: 21,
    66: 22,
    67: 23,
    68: 24,
    69: 25,
    70: 26,
}


def analyze_log(text: str, *, memory_mb: int = 2048) -> list[dict]:
    found: list[dict] = []
    seen: set[str] = set()

    def add(item: dict) -> None:
        key = item["id"] + ":" + str(item.get("params"))
        if key in seen:
            return
        seen.add(key)
        found.append(item)

    for match in _MISSING_QUOTED.finditer(text):
        _add_mod(add, match.group(2), match.group(1))
    for match in _MISSING_BARE.finditer(text):
        _add_mod(add, match.group(1), match.group(1))
    for match in _NEOFORGE_MISSING.finditer(text):
        _add_mod(add, match.group(1), match.group(1))
    for match in _PLUGIN_MISSING.finditer(text):
        for part in match.group(1).split(","):
            slug = re.sub(r"[^a-z0-9_\-]", "", part.strip().lower())
            _add_mod(add, slug, part.strip())

    if "You need to agree to the EULA" in text:
        add({"id": "eula", "severity": "error", "params": {}, "action": {"type": "accept_eula"}})
    if "OutOfMemoryError" in text or "insufficient memory for the Java Runtime" in text:
        suggest = min(max(memory_mb * 2, 2048), 16384)
        add(
            {
                "id": "out_of_memory",
                "severity": "error",
                "params": {"memory_mb": suggest},
                "action": {"type": "increase_ram", "memory_mb": suggest},
            }
        )
    if "Address already in use" in text or "Failed to bind to port" in text:
        add({"id": "port_in_use", "severity": "error", "params": {}, "action": {"type": "change_port"}})
    class_match = _CLASS_VERSION.search(text)
    if class_match or "UnsupportedClassVersionError" in text or "Unsupported Java detected" in text:
        major = int(class_match.group(1)) if class_match else 0
        java = _CLASS_TO_JAVA.get(major)
        add(
            {
                "id": "java_too_old",
                "severity": "error",
                "params": {"java": java or ""},
                "action": {"type": "hint_java", "java": java},
            }
        )
    if "Invalid or corrupt jarfile" in text:
        add({"id": "corrupt_jar", "severity": "error", "params": {}, "action": {"type": "reinstall"}})
    return found


def _add_mod(add, slug: str, title: str) -> None:
    slug = slug.strip().lower()
    if not _SLUG.fullmatch(slug):
        return
    add(
        {
            "id": "missing_mod",
            "severity": "error",
            "params": {"slug": slug, "name": title.strip() or slug},
            "action": {"type": "install_project", "slug": slug},
        }
    )
