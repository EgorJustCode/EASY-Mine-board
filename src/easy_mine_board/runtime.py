"""Minecraft process control. Commands go to Java stdin and never to a shell."""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import threading
from pathlib import Path

from .errors import PanelError
from .security import is_safe_java

_VERSION_LINE = re.compile(r'version "(?:1\.)?(\d+)')


def required_java(mc_version: str) -> int:
    parts = [piece for piece in re.split(r"[^0-9]", mc_version) if piece]
    nums = [int(piece) for piece in parts[:3]] or [1, 0]
    if nums[0] >= 26:
        return 25
    if nums[0] != 1:
        return 21
    minor = nums[1] if len(nums) > 1 else 0
    patch = nums[2] if len(nums) > 2 else 0
    if minor > 20 or (minor == 20 and patch >= 5):
        return 21
    return 17


def java_major(path: Path) -> int | None:
    try:
        proc = subprocess.run(
            [str(path), "-version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = _VERSION_LINE.search((proc.stderr or "") + (proc.stdout or ""))
    if not match:
        return None
    return int(match.group(1))


def candidate_javas(configured: str | None = None) -> list[Path]:
    found: list[Path] = []
    if configured:
        found.append(Path(configured))
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        name = "java.exe" if os.name == "nt" else "java"
        found.append(Path(java_home) / "bin" / name)
    which = shutil.which("java")
    if which:
        found.append(Path(which))
    if os.name == "posix":
        for base in (Path("/usr/lib/jvm"), Path("/usr/lib64/jvm")):
            if base.is_dir():
                found.extend(base.glob("*/bin/java"))
    unique: list[Path] = []
    seen: set[str] = set()
    for item in found:
        if not is_safe_java(item):
            continue
        key = str(item.resolve())
        if key in seen:
            continue
        seen.add(key)
        unique.append(item.resolve())
    return unique


def select_java(mc_version: str, configured: str | None = None) -> tuple[Path, int]:
    need = required_java(mc_version)
    best: tuple[Path, int] | None = None
    for path in candidate_javas(configured):
        major = java_major(path)
        if major is None:
            continue
        if major >= need and (best is None or major > best[1]):
            best = (path, major)
    if best is None:
        found = [java_major(path) for path in candidate_javas(configured)]
        have = max([item for item in found if item], default=0)
        raise PanelError("java_too_old", status=400, required=need, found=have)
    return best


def clean_env(server_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("LD_PRELOAD", "BASH_ENV", "ENV", "SHELLOPTS", "PS4"):
        env.pop(key, None)
    env["HOME"] = str(server_dir)
    env.setdefault("LANG", "C.UTF-8")
    return env


class ServerProcess:
    """One Minecraft process. stdout is copied into console.log."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None

    def running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def start(self, cmd: list[str], cwd: Path, log_path: Path) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                raise PanelError("already_running", status=409)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_handle = log_path.open("a", encoding="utf-8", errors="replace")
            self._proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                stdin=subprocess.PIPE,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                env=clean_env(cwd),
                start_new_session=(os.name == "posix"),
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )

    def send(self, command: str) -> None:
        if "\n" in command or "\r" in command or not command.strip():
            raise PanelError("bad_command")
        if len(command) > 256:
            raise PanelError("bad_command")
        with self._lock:
            proc = self._proc
            if proc is None or proc.poll() is not None or proc.stdin is None:
                raise PanelError("not_running", status=409)
            proc.stdin.write(command + "\n")
            proc.stdin.flush()

    def stop(self, timeout: float = 30) -> None:
        with self._lock:
            proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.write("stop\n")
                proc.stdin.flush()
        except (OSError, ValueError):
            pass
        try:
            proc.wait(timeout)
            return
        except subprocess.TimeoutExpired:
            pass
        _terminate(proc)
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            _kill(proc)


def _terminate(proc: subprocess.Popen) -> None:
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            return
        except (ProcessLookupError, PermissionError):
            pass
    proc.terminate()


def _kill(proc: subprocess.Popen) -> None:
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError):
            pass
    proc.kill()
