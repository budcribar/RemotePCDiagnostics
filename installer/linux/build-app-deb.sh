#!/bin/sh
# Builds the Remote PC Diagnostics app package for Debian and Ubuntu: the real app that checks the Linux PC it runs on (docs/linux.md).
#   installer/linux/build-app-deb.sh [linux-x64|linux-arm64] [output folder] [extra dotnet publish options...]
# The app (Host.Unix) and the Agent go self-contained into /opt/remotepcdiagnostics, with /usr/bin/remotepcdiagnostics, a menu entry and
# an icon. The Agent is installed but not enrolled: `sudo /opt/remotepcdiagnostics/RemotePCDiagnostics.Agent install --server=... --key=...`
# (or the portal's Linux enroll download) makes it the root service remotepcdiagnostics-agent. It is not the Simulator package
# (build-deb.sh): no simulated PCs, no sudo or polkit rules. The two can be installed side by side.
set -eu

RID=${1:-linux-x64}
OUT=${2:-artifacts}
[ $# -ge 2 ] && shift 2 || shift $#
REPO=$(cd "$(dirname "$0")/../.." && pwd)
case "$RID" in linux-x64) ARCH=amd64 ;; linux-arm64) ARCH=arm64 ;; *) echo "build-app-deb.sh: unknown runtime $RID" >&2; exit 2 ;; esac

VERSION=$(dotnet msbuild "$REPO/src/RemotePCDiagnostics.Host.Unix" -getProperty:InformationalVersion)
[ -n "$VERSION" ] || VERSION=$(dotnet msbuild "$REPO/src/RemotePCDiagnostics.Host.Unix" -getProperty:Version)
VERSION=${VERSION%%+*}
# Debian versions can't contain '-' in the upstream part without a revision; use '+' (1.4.0-ci.2674.1 -> 1.4.0+ci.2674.1)
# so every CI build is newer than both the bare 1.4.0 package and earlier CI builds.
DEB_VERSION=$(echo "$VERSION" | tr '-' '+')
NAME=remotepcdiagnostics
WORK=$(mktemp -d)
ROOT="$WORK/$NAME"
APP="$ROOT/opt/$NAME"

dotnet publish "$REPO/src/RemotePCDiagnostics.Host.Unix" -c Release -r "$RID" --self-contained true -o "$APP" "$@"
dotnet publish "$REPO/src/RemotePCDiagnostics.Agent" -c Release -r "$RID" --self-contained true -o "$APP"
dotnet publish "$REPO/src/RemotePCDiagnostics.MemTest" -c Release -r "$RID" --self-contained true -o "$APP"

# A script rather than a link, so the app always starts from its own folder (builtin-modules, wwwroot).
mkdir -p "$ROOT/usr/bin"
cat > "$ROOT/usr/bin/$NAME" <<'LAUNCHER'
#!/bin/sh
exec /opt/remotepcdiagnostics/RemotePCDiagnostics.Host "$@"
LAUNCHER
chmod 0755 "$ROOT/usr/bin/$NAME"

install -D -m 0644 "$REPO/src/RemotePCDiagnostics.Host/Assets/diagnostics-icon.svg" "$ROOT/usr/share/icons/hicolor/scalable/apps/$NAME.svg"
mkdir -p "$ROOT/usr/share/applications"
cat > "$ROOT/usr/share/applications/$NAME.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Remote PC Diagnostics
GenericName=PC health check
Comment=Check this computer's hardware, drives, battery, logs and security
Exec=$NAME
Icon=$NAME
Terminal=false
Categories=System;Utility;Monitor;
Keywords=diagnostics;health;battery;drive;SMART;hardware;
StartupNotify=true
DESKTOP

mkdir -p "$ROOT/DEBIAN"
for script in postinst prerm postrm; do install -m 0755 "$REPO/installer/linux/app-$script" "$ROOT/DEBIAN/$script"; done
# Recommends: the tools some checks read (SMART through udisks, PCI devices, addresses, ping without root, failed units, the journal), and
# zenity, the Agent's consent prompt (kdialog works too on KDE). Without a tool, that check says what it couldn't read; the app still runs.
cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: $NAME
Version: $DEB_VERSION
Architecture: $ARCH
Maintainer: PeakSWC <support@remotepcdiagnostics.com>
Section: utils
Priority: optional
Depends: libwebkit2gtk-4.1-0, libnotify4
Recommends: udisks2, pciutils, iproute2, iputils-ping, systemd, zenity
Description: Remote PC Diagnostics
 Checks the health of this Linux PC: hardware inventory, battery wear, drive health (SMART), temperatures, resource hogs, network,
 error log, crashes, failed services, pending updates, drivers, security basics and sleep. Start it from the applications menu or run
 remotepcdiagnostics.
CONTROL

mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$ROOT" "$OUT/${NAME}_${DEB_VERSION}_${ARCH}.deb"
rm -rf "$WORK"
