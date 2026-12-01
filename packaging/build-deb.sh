#!/bin/sh
# Build an architecture-independent .deb. Run this on Debian or Ubuntu.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
VERSION=1.0.0
STAGE=$(mktemp -d)
DEST="$STAGE/easy-mine-board_${VERSION}_all"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

mkdir -p "$DEST/DEBIAN" \
  "$DEST/usr/bin" \
  "$DEST/usr/lib/systemd/system" \
  "$DEST/usr/share/easy-mine-board" \
  "$DEST/usr/share/doc/easy-mine-board"

cp -a "$ROOT/src/easy_mine_board" "$DEST/usr/share/easy-mine-board/"
find "$DEST/usr/share/easy-mine-board" -type d -name '__pycache__' -exec rm -rf {} +
find "$DEST/usr/share/easy-mine-board" -name '*.pyc' -delete
cp "$ROOT/packaging/config.default.json" "$DEST/usr/share/easy-mine-board/config.default.json"
install -m 0755 "$ROOT/packaging/bin/easy-mine-board" "$DEST/usr/bin/easy-mine-board"
install -m 0644 "$ROOT/packaging/easy-mine-board.service" "$DEST/usr/lib/systemd/system/easy-mine-board.service"
install -m 0644 "$ROOT/packaging/copyright" "$DEST/usr/share/doc/easy-mine-board/copyright"
if [ -f "$ROOT/README.md" ]; then
  install -m 0644 "$ROOT/README.md" "$DEST/usr/share/doc/easy-mine-board/README.md"
fi

install -m 0755 "$ROOT/packaging/debian/postinst" "$DEST/DEBIAN/postinst"
install -m 0755 "$ROOT/packaging/debian/prerm" "$DEST/DEBIAN/prerm"
install -m 0755 "$ROOT/packaging/debian/postrm" "$DEST/DEBIAN/postrm"
SIZE=$(du -sk "$DEST" | awk '{print $1}')
sed "s/^Installed-Size: SIZE$/Installed-Size: $SIZE/" "$ROOT/packaging/debian/control" > "$DEST/DEBIAN/control"

OUT="$ROOT/dist"
mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$DEST" "$OUT/easy-mine-board_${VERSION}_all.deb"
echo "Built $OUT/easy-mine-board_${VERSION}_all.deb"
