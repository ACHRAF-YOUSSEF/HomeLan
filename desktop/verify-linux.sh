#!/usr/bin/env bash
# Exercise the files inside the distribution packages, independent of Cargo's build tree.
set -euo pipefail
cd "$(dirname "$0")"
bundle="$PWD/src-tauri/target/release/bundle"
out="${RUNNER_TEMP:?}/packages"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/deb" "$stage/rpm" "$out"

bsdtar -xOf "$bundle"/deb/*.deb 'data.tar.*' | bsdtar -xf - -C "$stage/deb"
bsdtar -xf "$bundle"/rpm/*.rpm -C "$stage/rpm"
(cd "$stage" && "$bundle"/appimage/*.AppImage --appimage-extract 'usr/bin/*' >/dev/null)

for format in deb rpm squashfs-root; do
  echo "Checking binaries in $format"
  bin="$stage/$format/usr/bin"
  test -x "$bin/homelan-desktop"
  test -x "$bin/homelan-server"
  HOMELAN_TEST_SERVER="$bin/homelan-server" bun test smoke.test.ts
done

tar -C "$stage/deb/usr/bin" -czf "$out/Homelan-Linux-$(uname -m).tar.gz" homelan-desktop homelan-server
cp "$bundle"/deb/*.deb "$bundle"/rpm/*.rpm "$bundle"/appimage/*.AppImage "$out/"
