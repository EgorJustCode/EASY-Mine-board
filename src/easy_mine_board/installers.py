"""Install Minecraft server software from official metadata APIs only."""

from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path
from urllib.parse import quote

from . import download
from .errors import PanelError
from .runtime import clean_env
from .security import contained, validate_version

LOADERS = {
    "vanilla": {"content": None},
    "paper": {"content": "plugins"},
    "folia": {"content": "plugins"},
    "purpur": {"content": "plugins"},
    "fabric": {"content": "mods"},
    "quilt": {"content": "mods"},
    "forge": {"content": "mods"},
    "neoforge": {"content": "mods"},
}

_STABLE_SKIP = re.compile(r"(?i)(snapshot|pre|rc|beta|alpha)")


def content_kind(loader: str) -> str | None:
    if loader not in LOADERS:
        raise PanelError("bad_loader")
    return LOADERS[loader]["content"]


def list_game_versions(loader: str, snapshots: bool = False) -> list[str]:
    if loader not in LOADERS:
        raise PanelError("bad_loader")
    if loader == "vanilla":
        return _vanilla_versions(snapshots)
    if loader in {"paper", "folia"}:
        return _fill_versions(loader, snapshots)
    if loader == "purpur":
        return _purpur_versions(snapshots)
    if loader == "fabric":
        return _tagged_versions("https://meta.fabricmc.net/v2/versions/game", snapshots)
    if loader == "quilt":
        return _tagged_versions("https://meta.quiltmc.org/v3/versions/game", snapshots)
    if loader == "forge":
        return _forge_game_versions(snapshots)
    return _neoforge_game_versions(snapshots)


def list_loader_versions(loader: str, mc_version: str, snapshots: bool = False) -> list[dict]:
    mc_version = validate_version(mc_version)
    if loader in {"vanilla"}:
        return []
    if loader in {"paper", "folia"}:
        return _fill_builds(loader, mc_version)
    if loader == "purpur":
        return _purpur_builds(mc_version)
    if loader == "fabric":
        return _fabric_loaders(mc_version, snapshots)
    if loader == "quilt":
        return _quilt_loaders(mc_version, snapshots)
    if loader == "forge":
        return _forge_builds(mc_version)
    if loader == "neoforge":
        return _neoforge_builds(mc_version, snapshots)
    raise PanelError("bad_loader")


def install(loader: str, mc_version: str, loader_version: str | None, server_dir: Path, java: Path, log) -> dict:
    loader_version = validate_version(loader_version) if loader_version else None
    mc_version = validate_version(mc_version)
    server_dir.mkdir(parents=True, exist_ok=True)
    if loader == "vanilla":
        return _install_vanilla(mc_version, server_dir, log)
    if loader in {"paper", "folia"}:
        if not loader_version:
            raise PanelError("bad_version")
        return _install_fill(loader, mc_version, loader_version, server_dir, log)
    if loader == "purpur":
        if not loader_version:
            raise PanelError("bad_version")
        return _install_purpur(mc_version, loader_version, server_dir, log)
    if loader == "fabric":
        if not loader_version:
            raise PanelError("bad_version")
        return _install_fabric(mc_version, loader_version, server_dir, log)
    if loader == "quilt":
        if not loader_version:
            raise PanelError("bad_version")
        return _install_quilt(mc_version, loader_version, server_dir, java, log)
    if loader == "forge":
        if not loader_version:
            raise PanelError("bad_version")
        return _install_forge_like(
            "forge",
            mc_version,
            loader_version,
            server_dir,
            java,
            log,
        )
    if loader == "neoforge":
        if not loader_version:
            raise PanelError("bad_version")
        return _install_neoforge(loader_version, server_dir, java, log)
    raise PanelError("bad_loader")


def _vanilla_versions(snapshots: bool) -> list[str]:
    payload = download.get_json("https://piston-meta.mojang.com/mc/game/version_manifest_v2.json")
    versions = []
    for item in payload.get("versions", []):
        if item.get("type") != "release" and not snapshots:
            continue
        vid = item.get("id")
        if isinstance(vid, str):
            versions.append(vid)
    return versions


def _install_vanilla(mc_version: str, server_dir: Path, log) -> dict:
    manifest = download.get_json("https://piston-meta.mojang.com/mc/game/version_manifest_v2.json")
    meta_url = None
    for item in manifest.get("versions", []):
        if item.get("id") == mc_version:
            meta_url = item.get("url")
            break
    if not meta_url:
        raise PanelError("unknown_version")
    log(f"metadata {mc_version}")
    version_json = download.get_json(meta_url)
    server = version_json.get("downloads", {}).get("server") or {}
    url = server.get("url")
    sha1 = server.get("sha1")
    if not url or not sha1:
        raise PanelError("upstream_bad_json", status=502)
    dest = server_dir / "server.jar"
    log("downloading vanilla server.jar")
    download.fetch(url, dest=dest, expected=sha1, algo="sha1", max_bytes=300_000_000, timeout=180)
    return {"launch": "jar", "jar_name": "server.jar", "argfile": None, "loader_version": mc_version}


def _fill_versions(project: str, snapshots: bool) -> list[str]:
    payload = download.get_json(f"https://fill.papermc.io/v3/projects/{project}")
    groups = payload.get("versions", {})
    found: list[str] = []
    if isinstance(groups, dict):
        for values in groups.values():
            if isinstance(values, list):
                found.extend(str(item) for item in values)
    elif isinstance(groups, list):
        found.extend(str(item) for item in groups)
    if not snapshots:
        found = [item for item in found if not _STABLE_SKIP.search(item)]
    return _dedupe(found)


def _fill_builds(project: str, mc_version: str) -> list[dict]:
    url = f"https://fill.papermc.io/v3/projects/{project}/versions/{quote(mc_version, safe='')}/builds?channel=STABLE"
    payload = download.get_json(url)
    rows = payload if isinstance(payload, list) else payload.get("builds", [])
    builds = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        if str(item.get("channel", "STABLE")).upper() not in {"STABLE", ""}:
            continue
        builds.append({"id": str(item.get("id")), "stable": True, "label": f"build {item.get('id')}"})
        if len(builds) >= 20:
            break
    return builds


def _install_fill(project: str, mc_version: str, build: str, server_dir: Path, log) -> dict:
    validate_version(build)
    url = (
        f"https://fill.papermc.io/v3/projects/{project}/versions/"
        f"{quote(mc_version, safe='')}/builds/{quote(build, safe='')}"
    )
    payload = download.get_json(url)
    info = (payload.get("downloads") or {}).get("server:default") or {}
    file_url = info.get("url")
    checksums = info.get("checksums") or {}
    sha256 = checksums.get("sha256")
    if not file_url or not sha256:
        raise PanelError("upstream_bad_json", status=502)
    name = info.get("name") or f"{project}.jar"
    if not name.endswith(".jar"):
        name = f"{project}.jar"
    dest = server_dir / "server.jar"
    log(f"downloading {project} {mc_version} build {build}")
    download.fetch(file_url, dest=dest, expected=sha256, algo="sha256", max_bytes=300_000_000, timeout=180)
    return {"launch": "jar", "jar_name": "server.jar", "argfile": None, "loader_version": build, "saved_as": name}


def _purpur_versions(snapshots: bool) -> list[str]:
    payload = download.get_json("https://api.purpurmc.org/v2/purpur")
    versions = [str(item) for item in payload.get("versions", [])]
    if not snapshots:
        versions = [item for item in versions if not _STABLE_SKIP.search(item)]
    return versions


def _purpur_builds(mc_version: str) -> list[dict]:
    payload = download.get_json(f"https://api.purpurmc.org/v2/purpur/{quote(mc_version, safe='')}")
    builds = payload.get("builds", {})
    latest = str(builds.get("latest", ""))
    all_builds = [str(item) for item in builds.get("all", [])]
    ordered = []
    if latest:
        ordered.append(latest)
    for item in reversed(all_builds):
        if item not in ordered:
            ordered.append(item)
        if len(ordered) >= 20:
            break
    return [{"id": item, "stable": item == latest, "label": f"build {item}"} for item in ordered]


def _install_purpur(mc_version: str, build: str, server_dir: Path, log) -> dict:
    validate_version(build)
    meta_url = f"https://api.purpurmc.org/v2/purpur/{quote(mc_version, safe='')}/{quote(build, safe='')}"
    payload = download.get_json(meta_url)
    md5 = (payload.get("md5") or payload.get("hashes", {}).get("md5") or "")
    dest = server_dir / "server.jar"
    file_url = meta_url + "/download"
    log(f"downloading purpur {mc_version} build {build}")
    download.fetch(
        file_url,
        dest=dest,
        expected=md5 or None,
        algo="md5",
        max_bytes=300_000_000,
        timeout=180,
    )
    return {"launch": "jar", "jar_name": "server.jar", "argfile": None, "loader_version": build}


def _tagged_versions(url: str, snapshots: bool) -> list[str]:
    payload = download.get_json(url)
    found = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        if not snapshots and not item.get("stable", True):
            continue
        version = item.get("version")
        if isinstance(version, str):
            found.append(version)
    return found


def _fabric_loaders(mc_version: str, snapshots: bool) -> list[dict]:
    url = f"https://meta.fabricmc.net/v2/versions/loader/{quote(mc_version, safe='')}"
    payload = download.get_json(url)
    rows = []
    for item in payload:
        loader = item.get("loader") or {}
        version = loader.get("version")
        stable = bool(loader.get("stable", True))
        if not version or (not snapshots and not stable):
            continue
        rows.append({"id": version, "stable": stable, "label": version})
        if len(rows) >= 20:
            break
    return rows


def _installer_version(url: str) -> str:
    payload = download.get_json(url)
    for item in payload:
        if isinstance(item, dict) and item.get("stable", True) and item.get("version"):
            return str(item["version"])
    if payload and isinstance(payload[0], dict) and payload[0].get("version"):
        return str(payload[0]["version"])
    raise PanelError("upstream_bad_json", status=502)


def _install_fabric(mc_version: str, loader_version: str, server_dir: Path, log) -> dict:
    installer = _installer_version("https://meta.fabricmc.net/v2/versions/installer")
    validate_version(installer)
    url = (
        "https://meta.fabricmc.net/v2/versions/loader/"
        f"{quote(mc_version, safe='')}/{quote(loader_version, safe='')}/"
        f"{quote(installer, safe='')}/server/jar"
    )
    dest = server_dir / "server.jar"
    log(f"downloading fabric launcher {loader_version}")
    # Fabric's launcher URL is official, but the meta API does not publish a jar checksum.
    download.fetch(url, dest=dest, expected=None, max_bytes=20_000_000, timeout=120)
    return {"launch": "jar", "jar_name": "server.jar", "argfile": None, "loader_version": loader_version}


def _quilt_loaders(mc_version: str, snapshots: bool) -> list[dict]:
    url = f"https://meta.quiltmc.org/v3/versions/loader/{quote(mc_version, safe='')}"
    payload = download.get_json(url)
    rows = []
    for item in payload:
        loader = item.get("loader") if isinstance(item, dict) else None
        if not isinstance(loader, dict):
            continue
        version = loader.get("version")
        if not version:
            continue
        stable = "beta" not in version and "alpha" not in version
        if not snapshots and not stable:
            continue
        rows.append({"id": version, "stable": stable, "label": version})
        if len(rows) >= 20:
            break
    return rows


def _install_quilt(mc_version: str, loader_version: str, server_dir: Path, java: Path, log) -> dict:
    installers = download.get_json("https://meta.quiltmc.org/v3/versions/installer")
    chosen = None
    for item in installers:
        if isinstance(item, dict) and item.get("url") and item.get("hashes", {}).get("sha256"):
            chosen = item
            break
    if chosen is None:
        raise PanelError("upstream_bad_json", status=502)
    jar_path = server_dir / "quilt-installer.jar"
    log("downloading quilt installer")
    download.fetch(
        chosen["url"],
        dest=jar_path,
        expected=chosen["hashes"]["sha256"],
        algo="sha256",
        max_bytes=40_000_000,
        timeout=180,
    )
    _run_installer(
        [
            str(java),
            "-jar",
            jar_path.name,
            "install",
            "server",
            mc_version,
            "--download-server",
            "--install-dir",
            str(server_dir),
            "--loader-version",
            loader_version,
        ],
        server_dir,
        log,
    )
    launch = _find_named_jar(server_dir, ("quilt-server-launch.jar", "server.jar"))
    if launch is None:
        argfile = _find_argfile(server_dir, "quilt")
        if argfile:
            return {"launch": "argfile", "jar_name": None, "argfile": argfile, "loader_version": loader_version}
        raise PanelError("installer_failed")
    return {"launch": "jar", "jar_name": launch, "argfile": None, "loader_version": loader_version}


def _forge_game_versions(snapshots: bool) -> list[str]:
    payload = download.get_json("https://files.minecraftforge.net/net/minecraftforge/forge/promotions_slim.json")
    promos = payload.get("promos", {})
    found = []
    for key in promos:
        if key.endswith("-recommended") or key.endswith("-latest"):
            game = key.rsplit("-", 1)[0]
            if snapshots or not _STABLE_SKIP.search(game):
                found.append(game)
    return _dedupe(found)


def _forge_builds(mc_version: str) -> list[dict]:
    payload = download.get_json("https://files.minecraftforge.net/net/minecraftforge/forge/promotions_slim.json")
    promos = payload.get("promos", {})
    rows = []
    for label, suffix in (("recommended", "-recommended"), ("latest", "-latest")):
        value = promos.get(mc_version + suffix)
        if value:
            rows.append({"id": str(value), "stable": label == "recommended", "label": f"{label} {value}"})
    return rows


def _install_forge_like(kind: str, mc_version: str, forge_version: str, server_dir: Path, java: Path, log) -> dict:
    version = f"{mc_version}-{forge_version}"
    validate_version(version)
    base = f"https://maven.minecraftforge.net/net/minecraftforge/forge/{quote(version, safe='')}/forge-{version}-installer.jar"
    log("downloading forge installer")
    sha1 = download.parse_hash_file(download.fetch(base + ".sha1", max_bytes=200).decode("utf-8", "replace"))
    jar_path = server_dir / "forge-installer.jar"
    download.fetch(base, dest=jar_path, expected=sha1, algo="sha1", max_bytes=30_000_000, timeout=180)
    _run_installer([str(java), "-jar", jar_path.name, "--installServer"], server_dir, log)
    argfile = _find_argfile(server_dir, "forge")
    if not argfile:
        raise PanelError("installer_failed")
    return {"launch": "argfile", "jar_name": None, "argfile": argfile, "loader_version": forge_version}


def neoforge_game_version(version: str) -> str:
    base = version.split("-", 1)[0]
    parts = base.split(".")
    if len(parts) >= 4:
        kept = parts[:3]
        if kept[-1] == "0":
            kept = kept[:2]
        return ".".join(kept)
    if len(parts) == 3 and parts[0].isdigit() and int(parts[0]) >= 20:
        if parts[1] == "0":
            return f"1.{parts[0]}"
        return f"1.{parts[0]}.{parts[1]}"
    return base


def _neoforge_versions() -> list[str]:
    import xml.etree.ElementTree as ET

    raw = download.fetch(
        "https://maven.neoforged.net/releases/net/neoforged/neoforge/maven-metadata.xml",
        max_bytes=2_000_000,
    )
    root = ET.fromstring(raw)
    return [item.text for item in root.iter("version") if item.text]


def _neoforge_game_versions(snapshots: bool) -> list[str]:
    found = []
    for version in _neoforge_versions():
        if not snapshots and _STABLE_SKIP.search(version):
            continue
        found.append(neoforge_game_version(version))
    return _dedupe(found)


def _neoforge_builds(mc_version: str, snapshots: bool) -> list[dict]:
    rows = []
    for version in _neoforge_versions():
        if neoforge_game_version(version) != mc_version:
            continue
        if not snapshots and _STABLE_SKIP.search(version):
            continue
        rows.append({"id": version, "stable": not _STABLE_SKIP.search(version), "label": version})
        if len(rows) >= 30:
            break
    return rows


def _install_neoforge(version: str, server_dir: Path, java: Path, log) -> dict:
    validate_version(version)
    base = (
        "https://maven.neoforged.net/releases/net/neoforged/neoforge/"
        f"{quote(version, safe='')}/neoforge-{version}-installer.jar"
    )
    log("downloading neoforge installer")
    sha256 = download.parse_hash_file(download.fetch(base + ".sha256", max_bytes=200).decode("utf-8", "replace"))
    jar_path = server_dir / "neoforge-installer.jar"
    download.fetch(base, dest=jar_path, expected=sha256, algo="sha256", max_bytes=40_000_000, timeout=180)
    _run_installer([str(java), "-jar", jar_path.name, "--installServer"], server_dir, log)
    argfile = _find_argfile(server_dir, "neoforge")
    if not argfile:
        raise PanelError("installer_failed")
    return {"launch": "argfile", "jar_name": None, "argfile": argfile, "loader_version": version}


def _run_installer(cmd: list[str], server_dir: Path, log) -> None:
    # The argument list is built by this module, not from a shell string.
    if any(shlex.quote(part) == "" for part in cmd):
        raise PanelError("installer_failed")
    log("running official installer")
    try:
        proc = subprocess.run(
            cmd,
            cwd=server_dir,
            env=clean_env(server_dir),
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PanelError("installer_failed") from exc
    tail = (proc.stdout or "")[-1500:] + (proc.stderr or "")[-1500:]
    for line in tail.splitlines()[-20:]:
        log(line[:300])
    if proc.returncode != 0:
        raise PanelError("installer_failed")


def _find_argfile(server_dir: Path, kind: str) -> str | None:
    needle = "neoforged" if kind == "neoforge" else kind
    matches = []
    for path in server_dir.rglob("unix_args.txt"):
        if path.is_symlink():
            continue
        try:
            contained(server_dir, path.relative_to(server_dir))
        except (ValueError, PanelError):
            continue
        matches.append(path)
    chosen = None
    for path in matches:
        if needle in path.as_posix():
            chosen = path
            break
    if chosen is None and matches:
        chosen = matches[0]
    if chosen is None:
        return None
    return chosen.relative_to(server_dir).as_posix()


def _find_named_jar(server_dir: Path, names: tuple[str, ...]) -> str | None:
    for name in names:
        path = server_dir / name
        if path.is_file() and not path.is_symlink():
            return name
    return None


def _dedupe(items: list[str]) -> list[str]:
    seen = set()
    result = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result
