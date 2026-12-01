"""Command line for the local panel and the optional VPS relay."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from . import __version__
from .app import PanelServer
from .config import load_config
from .security import assert_panel_bind, local_panel_urls
from .service import Panel


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="easy-mine-board",
        description="Local Minecraft server panel. The owner uses the LAN. Public clients are refused.",
    )
    parser.add_argument("--version", action="version", version=f"easy-mine-board {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the panel on localhost")
    _add_common(serve)
    init = sub.add_parser("init", help="create the data directory and the first owner")
    _add_common(init)
    reset = sub.add_parser("reset-password", help="write a new password for an account")
    _add_common(reset)
    reset.add_argument("--username", default="owner")

    relay = sub.add_parser(
        "relay",
        help="run the public relay on a VPS. Do not run this on the home machine.",
    )
    relay.add_argument("--data", type=Path, default=Path("/var/lib/easy-mine-relay"))
    relay.add_argument("--token-file", type=Path, required=True)
    relay.add_argument("--control-port", type=int, default=7000)
    relay.add_argument("--https-port", type=int, default=8443)
    relay.add_argument("--mc-port", type=int, default=25565)
    relay.add_argument("--bind", default="0.0.0.0")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if args.command == "relay":
        return _relay(args)
    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
        logging.error("Refusing to run as root. Use the easy-mine service user.")
        return 1
    config = load_config(path=args.config, data=args.data, port=args.port, bind=args.bind)
    assert_panel_bind(config.bind)
    panel = Panel(config)
    if args.command == "init":
        print(f"Ready. Data directory: {config.data_dir}")
        password = config.data_dir / "initial-password"
        if password.is_file():
            print(f"Initial password file: {password}")
        return 0
    if args.command == "reset-password":
        path = panel.reset_password(args.username)
        print(f"New password written to {path}")
        return 0
    httpd = PanelServer((config.bind, config.port), panel)
    for url in local_panel_urls(config.port):
        logging.info("Panel on the local network: %s", url)
    logging.info("Public clients are refused. Router ports are not opened.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        return 0
    return 0


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--data", type=Path, default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--bind", default=None)


def _relay(args) -> int:
    from .tunnel import RelayServer

    token = args.token_file.read_text(encoding="utf-8").strip()
    if len(token) < 20:
        logging.error("Relay token is missing or too short.")
        return 1
    if args.token_file.stat().st_mode & 0o077 and os.name == "posix":
        logging.error("Relay token file must not be group or world readable.")
        return 1
    server = RelayServer(
        token=token,
        data_dir=args.data,
        control_port=args.control_port,
        https_port=args.https_port,
        mc_port=args.mc_port,
        control_host=args.bind,
        https_host=args.bind,
        mc_host=args.bind,
    )
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
