"""Security helpers. These checks are the boundary around files, URLs, and passwords."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import socket
import stat
from pathlib import Path

from .errors import PanelError, SecurityError

# Official project hosts only. Installers never accept a URL from the browser.
ALLOWED_HOSTS = frozenset(
    {
        "piston-meta.mojang.com",
        "piston-data.mojang.com",
        "launchermeta.mojang.com",
        "launcher.mojang.com",
        "fill.papermc.io",
        "fill-data.papermc.io",
        "api.purpurmc.org",
        "meta.fabricmc.net",
        "maven.fabricmc.net",
        "meta.quiltmc.org",
        "maven.quiltmc.org",
        "files.minecraftforge.net",
        "maven.minecraftforge.net",
        "maven.neoforged.net",
        "api.modrinth.com",
        "cdn.modrinth.com",
    }
)

_VERSION_RE = re.compile(r"^[A-Za-z0-9._+\-]{1,64}$")
_USERNAME_RE = re.compile(r"^[a-z][a-z0-9_-]{2,31}$")
_SERVER_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_JAR_NAME_RE = re.compile(r"^[A-Za-z0-9._+\-]{1,120}\.jar$")
_BACKUP_RE = re.compile(r"^world-\d{8}-\d{6}\.zip$")
_MC_NAME_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_RESERVED_USERS = frozenset({"root", "easy-mine", "daemon", "nobody"})

FORBIDDEN_DATA_DIRS = frozenset(
    {
        Path("/"),
        Path("/etc"),
        Path("/usr"),
        Path("/bin"),
        Path("/sbin"),
        Path("/lib"),
        Path("/var"),
        Path("/home"),
        Path("/root"),
        Path("/tmp"),
        Path("/dev"),
        Path("/proc"),
        Path("/sys"),
    }
)


def b64e(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64d(text: str) -> bytes:
    import base64

    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def hash_password(password: str) -> str:
    if not isinstance(password, str) or not 10 <= len(password) <= 128:
        raise PanelError("weak_password")
    salt = secrets.token_bytes(16)
    try:
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return f"scrypt$16384$8$1${b64e(salt)}${b64e(dk)}"
    except (AttributeError, ValueError):
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)
        return f"pbkdf2$600000${b64e(salt)}${b64e(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        kind, *rest = stored.split("$")
        if kind == "scrypt":
            n, r, p, salt_b, hash_b = rest
            dk = hashlib.scrypt(
                password.encode("utf-8"),
                salt=b64d(salt_b),
                n=int(n),
                r=int(r),
                p=int(p),
                dklen=32,
            )
            return hmac.compare_digest(b64e(dk), hash_b)
        if kind == "pbkdf2":
            rounds, salt_b, hash_b = rest
            dk = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), b64d(salt_b), int(rounds)
            )
            return hmac.compare_digest(b64e(dk), hash_b)
    except (ValueError, TypeError):
        return False
    return False


def generate_password() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    return "".join(secrets.choice(alphabet) for _ in range(20))


def new_token() -> str:
    return secrets.token_urlsafe(32)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def validate_username(name: str) -> str:
    if not isinstance(name, str) or name.lower() in _RESERVED_USERS or not _USERNAME_RE.fullmatch(name):
        raise PanelError("bad_username")
    return name


def validate_version(value: str) -> str:
    if not isinstance(value, str) or not _VERSION_RE.fullmatch(value) or ".." in value:
        raise PanelError("bad_version")
    return value


def validate_server_id(value: str) -> str:
    if not isinstance(value, str) or not _SERVER_ID_RE.fullmatch(value):
        raise PanelError("bad_server")
    return value


def validate_jar_name(name: str) -> str:
    if not isinstance(name, str) or name.startswith(".") or not _JAR_NAME_RE.fullmatch(name):
        raise PanelError("bad_filename")
    return name


def validate_backup_name(name: str) -> str:
    if not isinstance(name, str) or not _BACKUP_RE.fullmatch(name):
        raise PanelError("bad_filename")
    return name


def validate_mc_name(name: str) -> str:
    if not isinstance(name, str) or not _MC_NAME_RE.fullmatch(name):
        raise PanelError("bad_player_name")
    return name


def validate_fingerprint(value: str) -> str:
    if not isinstance(value, str):
        raise PanelError("bad_fingerprint")
    text = value.strip().lower().replace(":", "")
    if not _FINGERPRINT_RE.fullmatch(text):
        raise PanelError("bad_fingerprint")
    return text


_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_TUNNEL_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=._-]{40,2000}$")


def validate_hostname(value: str) -> str:
    if not isinstance(value, str):
        raise PanelError("bad_tunnel")
    text = value.strip().lower().rstrip(".")
    if text in {"localhost"} or not _HOSTNAME_RE.fullmatch(text):
        raise PanelError("bad_tunnel")
    return text


def validate_tunnel_token(value: str) -> str:
    if not isinstance(value, str):
        raise PanelError("bad_tunnel")
    text = "".join(value.split())
    if not _TUNNEL_TOKEN_RE.fullmatch(text):
        raise PanelError("bad_tunnel")
    return text


def validate_server_name(name: str) -> str:
    if not isinstance(name, str):
        raise PanelError("bad_name")
    cleaned = " ".join(name.split())
    if not 1 <= len(cleaned) <= 32 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.\-]{0,31}", cleaned):
        raise PanelError("bad_name")
    return cleaned


INVITE_LENGTH = 30
_INVITE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def generate_invite_token() -> str:
    return "".join(secrets.choice(_INVITE_ALPHABET) for _ in range(INVITE_LENGTH))


def validate_invite_token(code: str) -> str:
    text = "".join(str(code or "").split())
    if len(text) != INVITE_LENGTH or any(ch not in _INVITE_ALPHABET for ch in text):
        raise PanelError("bad_invite", status=403)
    return text


def assert_panel_bind(host: str) -> str:
    """Listen on loopback or the local network. A public address is refused.

    0.0.0.0 lets the owner on the same LAN open the panel. It does not
    configure the router, and clients from public IPs are still rejected.
    """
    if not isinstance(host, str):
        raise PanelError("public_bind_forbidden")
    value = host.strip().lower()
    if value == "localhost":
        return "127.0.0.1"
    if value in {"127.0.0.1", "::1", "0.0.0.0", "::"}:
        return value
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise PanelError("public_bind_forbidden") from exc
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return value
    raise PanelError("public_bind_forbidden")


def is_local_address(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(value).split("%", 1)[0])
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return bool(ip.is_loopback or ip.is_private or ip.is_link_local)


def local_panel_urls(port: int) -> list[str]:
    urls = [f"http://127.0.0.1:{port}"]
    found: list[str] = []
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 9))
            found.append(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            found.append(info[4][0])
    except OSError:
        pass
    for item in found:
        if not is_local_address(item):
            continue
        ip = ipaddress.ip_address(item.split("%", 1)[0])
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            ip = mapped
        if ip.is_loopback or ip.is_link_local or ip.version != 4:
            continue
        url = f"http://{ip}:{port}"
        if url not in urls:
            urls.append(url)
    return urls


def assert_data_dir(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    blocked = [
        Path("/etc"),
        Path("/usr"),
        Path("/bin"),
        Path("/sbin"),
        Path("/lib"),
        Path("/lib64"),
        Path("/boot"),
        Path("/dev"),
        Path("/proc"),
        Path("/sys"),
        Path("/root"),
    ]
    if resolved in FORBIDDEN_DATA_DIRS or resolved.parent == Path("/"):
        raise SecurityError("unsafe data directory")
    for prefix in blocked:
        if resolved == prefix or resolved.is_relative_to(prefix):
            raise SecurityError("unsafe data directory")
    resolved.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(resolved, 0o750)
    return resolved


def contained(root: Path, relative: str | Path) -> Path:
    """Resolve a path and refuse anything that escapes root, including symlinks."""
    base = root.resolve()
    raw = Path(relative)
    if raw.is_absolute() or ".." in raw.parts:
        raise SecurityError("path escapes server directory")
    candidate = (base / raw).resolve()
    if not candidate.is_relative_to(base):
        raise SecurityError("path escapes server directory")
    return candidate


def write_private(path: Path, data: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    try:
        os.write(fd, data.encode("utf-8"))
    finally:
        os.close(fd)
    if os.name == "posix":
        os.chmod(path, mode)


def tighten(path: Path, mode: int) -> None:
    if os.name == "posix" and path.exists() and not path.is_symlink():
        os.chmod(path, mode)


def is_safe_java(path: Path) -> bool:
    name = path.name.lower()
    if name not in {"java", "java.exe"}:
        return False
    try:
        resolved = path.resolve()
    except OSError:
        return False
    if not resolved.is_file():
        return False
    if os.name == "posix" and not os.access(resolved, os.X_OK):
        return False
    return True


def check_url(url: str, hosts: frozenset[str] | set[str] = ALLOWED_HOSTS):
    import urllib.parse

    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme != "https":
        raise SecurityError("only https downloads are allowed")
    if parts.username or parts.password:
        raise SecurityError("credentials in download URLs are not allowed")
    if parts.port not in (None, 443):
        raise SecurityError("download port must be 443")
    if host not in hosts or not host:
        raise SecurityError("download host is not allowed")
    return parts


def safe_rmtree(root: Path) -> None:
    """Delete a directory tree without following symlinks."""
    if not root.exists():
        return
    if root.is_symlink():
        raise SecurityError("refusing to delete a symlink")
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        current = Path(dirpath)
        for name in filenames:
            item = current / name
            if item.is_symlink() or item.is_file():
                item.unlink()
        for name in dirnames:
            item = current / name
            if item.is_symlink():
                item.unlink()
            elif item.is_dir():
                item.rmdir()
    root.rmdir()


def file_mode_private(path: Path) -> None:
    if os.name != "posix" or not path.exists():
        return
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
