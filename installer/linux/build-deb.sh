#!/bin/sh
# Builds the Remote PC Diagnostics Simulator package for Debian and Ubuntu (docs/linux.md):
#   installer/linux/build-deb.sh [linux-x64|linux-arm64] [output folder] [extra dotnet publish options...]
# The app (Host.Unix) and the Agent go self-contained into /opt/remotepcdiagnostics-simulator; rpcd-simulator-setup adds simulated PCs.
# To build against RemoteBlazorWebView source instead of the package, pass -p:UseRbwvSource=true (with ../RemoteBlazorWebView next to this repo).
set -eu

RID=${1:-linux-x64}
OUT=${2:-artifacts}
[ $# -ge 2 ] && shift 2 || shift $#
REPO=$(cd "$(dirname "$0")/../.." && pwd)
case "$RID" in linux-x64) ARCH=amd64 ;; linux-arm64) ARCH=arm64 ;; *) echo "build-deb.sh: unknown runtime $RID" >&2; exit 2 ;; esac

VERSION=$(dotnet msbuild "$REPO/src/RemotePCDiagnostics.Host.Unix" -getProperty:InformationalVersion)
[ -n "$VERSION" ] || VERSION=$(dotnet msbuild "$REPO/src/RemotePCDiagnostics.Host.Unix" -getProperty:Version)
VERSION=${VERSION%%+*}
# Debian versions can't contain '-' in the upstream part without a revision; use '+' (1.4.0-ci.2674.1 -> 1.4.0+ci.2674.1)
# so every CI build is newer than both the bare 1.4.0 package and earlier CI builds.
DEB_VERSION=$(echo "$VERSION" | tr '-' '+')
NAME=remotepcdiagnostics-simulator
WORK=$(mktemp -d)
ROOT="$WORK/$NAME"
APP="$ROOT/opt/$NAME"

dotnet publish "$REPO/src/RemotePCDiagnostics.Host.Unix" -c Release -r "$RID" --self-contained true -o "$APP" "$@"
dotnet publish "$REPO/src/RemotePCDiagnostics.Agent" -c Release -r "$RID" --self-contained true -o "$APP"

install -D -m 0755 "$REPO/installer/linux/rpcd-simulator-setup" "$ROOT/usr/sbin/rpcd-simulator-setup"
install -D -m 0440 "$REPO/installer/linux/rpcd-simulator.sudoers" "$ROOT/etc/sudoers.d/rpcd-simulator"
install -D -m 0644 "$REPO/installer/linux/49-rpcd-simulator.rules" "$ROOT/usr/share/polkit-1/rules.d/49-rpcd-simulator.rules"
mkdir -p "$ROOT/DEBIAN"
for script in postinst prerm postrm; do install -m 0755 "$REPO/installer/linux/$script" "$ROOT/DEBIAN/$script"; done
cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: $NAME
Version: $DEB_VERSION
Architecture: $ARCH
Maintainer: PeakSWC <support@remotepcdiagnostics.com>
Section: utils
Priority: optional
Depends: libwebkit2gtk-4.1-0, libnotify4, xvfb, xauth, policykit-1 | polkitd, systemd, sudo, apt
Description: Remote PC Diagnostics Simulator
 Simulated Windows PCs for demos, training and tests: each plays a recording of a real PC in the Remote PC Diagnostics app,
 shows up in Remote PC Diagnostics Admin, and restarts and uninstalls for real. Add one with rpcd-simulator-setup.
CONTROL

mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$ROOT" "$OUT/${NAME}_${DEB_VERSION}_${ARCH}.deb"
rm -rf "$WORK"
