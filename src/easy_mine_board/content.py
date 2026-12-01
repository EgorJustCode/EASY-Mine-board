"""Mods and plugins from Modrinth only, checked against the server's loader."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote, urlencode

from . import download
from .errors import PanelError
from .installers import content_kind
from .security import contained, validate_jar_name, validate_version

_LOADER_FACET = {
    "paper": ["paper", "purpur", "bukkit"],
    "folia": ["paper", "purpur", "folia"],
    "purpur": ["purpur", "paper", "bukkit"],
    "fabric": ["fabric"],
    "quilt": ["quilt", "fabric"],
    "forge": ["forge"],
    "neoforge": ["neoforge"],
}


def search(query: str, loader: str, mc_version: str) -> list[dict]:
    kind = content_kind(loader)
    if kind is None:
        raise PanelError("content_unsupported")
    mc_version = validate_version(mc_version)
    text = "".join(ch for ch in query if ch.isprintable())[:80]
    facets = [[f"project_type:{'mod' if kind == 'mods' else 'plugin'}"]]
    loaders = _LOADER_FACET[loader]
    facets.append([f"categories:{item}" for item in loaders])
    facets.append([f"versions:{mc_version}"])
    params = urlencode(
        {
            "query": text,
            "limit": "20",
            "index": "relevance",
            "facets": json.dumps(facets, separators=(",", ":")),
        }
    )
    payload = download.get_json("https://api.modrinth.com/v2/search?" + params)
    hits = []
    for item in payload.get("hits", []):
        hits.append(
            {
                "slug": item.get("slug"),
                "title": item.get("title"),
                "description": (item.get("description") or "")[:240],
                "project_id": item.get("project_id"),
            }
        )
    return hits


def install_project(slug: str, loader: str, mc_version: str, server_dir: Path) -> dict:
    _check_slug(slug)
    mc_version = validate_version(mc_version)
    kind = content_kind(loader)
    if kind is None:
        raise PanelError("content_unsupported")
    loaders = [loader] if loader not in {"paper", "folia", "purpur"} else ["paper", "purpur", "bukkit"]
    if loader == "quilt":
        loaders = ["quilt", "fabric"]
    if loader == "folia":
        loaders = ["folia", "paper"]
    params = urlencode(
        {
            "loaders": json.dumps(loaders),
            "game_versions": json.dumps([mc_version]),
        }
    )
    versions = download.get_json(f"https://api.modrinth.com/v2/project/{quote(slug, safe='')}/version?{params}")
    if not isinstance(versions, list) or not versions:
        raise PanelError("mod_not_found", status=404)
    chosen = next((item for item in versions if item.get("version_type") == "release"), versions[0])
    return _install_version_payload(chosen, kind, server_dir, loader)


def list_installed(server_dir: Path, loader: str) -> list[dict]:
    kind = content_kind(loader)
    if kind is None:
        return []
    folder = contained(server_dir, kind)
    if not folder.is_dir():
        return []
    rows = []
    for path in sorted(folder.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix != ".jar":
            continue
        rows.append({"file": path.name, "bytes": path.stat().st_size})
    return rows


def delete_installed(server_dir: Path, loader: str, filename: str) -> None:
    kind = content_kind(loader)
    if kind is None:
        raise PanelError("content_unsupported")
    name = validate_jar_name(filename)
    path = contained(server_dir, Path(kind) / name)
    if not path.is_file() or path.is_symlink():
        raise PanelError("not_found", status=404)
    path.unlink()


def _install_version_payload(version: dict, kind: str, server_dir: Path, loader: str) -> dict:
    files = version.get("files") or []
    primary = next((item for item in files if item.get("primary")), None) or (files[0] if files else None)
    if not primary:
        raise PanelError("mod_not_found", status=404)
    url = primary.get("url") or ""
    hashes = primary.get("hashes") or {}
    algo = "sha512" if hashes.get("sha512") else "sha1" if hashes.get("sha1") else ""
    if not algo:
        raise PanelError("hash_mismatch")
    filename = validate_jar_name(Path(primary.get("filename") or "addon.jar").name)
    folder = contained(server_dir, kind)
    folder.mkdir(parents=True, exist_ok=True)
    dest = contained(folder, filename)
    download.fetch(
        url,
        dest=dest,
        expected=hashes[algo],
        algo=algo,
        max_bytes=80_000_000,
        timeout=180,
    )
    return {"file": filename, "version": version.get("version_number"), "loader": loader}


def _check_slug(slug: str) -> None:
    if not isinstance(slug, str) or not slug or len(slug) > 64:
        raise PanelError("bad_project")
    if any(not (ch.isalnum() or ch in "_-") for ch in slug):
        raise PanelError("bad_project")
