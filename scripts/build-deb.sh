#!/bin/sh
set -eu
[ "$#" = 1 ] || { echo 'Usage: scripts/build-deb.sh PATH_TO_FRONTEND_DIST' >&2; exit 1; }
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
assets=$(CDPATH= cd -- "$1" && pwd)
[ -f "$assets/index.html" ] || { echo 'Build frontend first' >&2; exit 1; }
cd "$repo"
version=${PANASMS_PACKAGE_VERSION:-$(cat VERSION)}
dpkg --validate-version "$version"
arch=$(dpkg --print-architecture)
[ "$(go env GOARCH)" = "$(go env GOHOSTARCH)" ] || { echo 'Use native build or an explicitly configured sysroot' >&2; exit 1; }
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT HUP INT TERM
mkdir -p dist "$stage/DEBIAN" "$stage/usr/lib/panasms" "$stage/usr/share/panasms/ui" "$stage/usr/lib/systemd/system" "$stage/etc/pam.d" "$stage/usr/sbin"
go build -buildvcs=false -trimpath -ldflags "-X panasms.local/backend/internal/api.BuildVersion=$version" -o "$stage/usr/lib/panasms/panasms-core" ./cmd/panasms-core
for helper in panasms-system-helper panasms-keys panasms-networkd panasms-oled panasms-updater; do
 go build -buildvcs=false -trimpath -o "$stage/usr/lib/panasms/$helper" "./cmd/$helper"
done
go build -buildvcs=false -trimpath -tags pam -o "$stage/usr/lib/panasms/panasms-agent" ./cmd/panasms-agent
go build -buildvcs=false -trimpath -tags pam -o "$stage/usr/lib/panasms/panasms-password" ./cmd/panasms-password
install -d "$stage/usr/share/doc/panasms-prototype"
install -m 0644 LICENSE "$stage/usr/share/doc/panasms-prototype/LICENSE"
install -m 0644 NOTICE "$stage/usr/share/doc/panasms-prototype/copyright"
cp -R "$assets/." "$stage/usr/share/panasms/ui/"
install -d "$stage/usr/share/keyrings"
install -m 0644 packaging/panasms-updates.gpg "$stage/usr/share/keyrings/"
install -d "$stage/usr/lib/panasms/management" "$stage/etc/panasms/module-keys"
install -m 0644 packaging/panasms-local.pem packaging/panasms-ci.pem "$stage/etc/panasms/module-keys/"
install -m 0644 VERSION "$stage/usr/lib/panasms/VERSION"
install -m 0644 management/*.py "$stage/usr/lib/panasms/management/"
install -m 0644 packaging/profile-keys.py "$stage/usr/lib/panasms/profile-keys.py"
install -D -m 0644 packaging/panasms.tmpfiles "$stage/usr/lib/tmpfiles.d/panasms.conf"
install -m 0755 packaging/start-core "$stage/usr/lib/panasms/start-core"
install -m 0755 packaging/panasms-tls "$stage/usr/sbin/panasms-tls"
install -m 0755 packaging/start-agent "$stage/usr/lib/panasms/start-agent"
install -m 0755 packaging/panasms-uninstall "$stage/usr/sbin/panasms-uninstall"
install -m 0755 packaging/panasms-inspect-hardware "$stage/usr/sbin/panasms-inspect-hardware"
install -m 0755 packaging/panasms-maintenance "$stage/usr/sbin/panasms-maintenance"
install -m 0755 packaging/panasms-configure "$stage/usr/sbin/panasms-configure"
install -m 0644 packaging/pam "$stage/etc/pam.d/panasms"
install -d "$stage/usr/lib/udev/rules.d"
install -m 0644 packaging/*.rules "$stage/usr/lib/udev/rules.d/"
install -m 0644 packaging/*.service packaging/*.timer "$stage/usr/lib/systemd/system/"
for unit in smbd nfs-server; do
 install -D -m 0644 packaging/panasms-sharing-restore.conf "$stage/usr/lib/systemd/system/$unit.service.d/panasms-sharing-restore.conf"
done
install -D -m 0644 packaging/panasms-mdns.conf "$stage/usr/lib/systemd/system/avahi-daemon.service.d/panasms-mdns.conf"
for script in preinst postinst prerm postrm; do install -m 0755 "packaging/$script" "$stage/DEBIAN/$script"; done
sed -i "s/@PANASMS_PACKAGE_VERSION@/$version/g" "$stage/DEBIAN/preinst"
python3 - "$stage/DEBIAN/preinst" <<'REINSTALL'
from pathlib import Path
import sys
path = Path(sys.argv[1])
source = Path('management/sharing_compat.py').read_text().split("if __name__ == '__main__':", 1)[0]
import_line = 'from common import Rejected, require'
assert source.count(import_line) == 1, 'Sharing compatibility import changed'
source = source.replace(import_line, 'class Rejected(Exception): pass\ndef require(condition, message):\n    if not condition: raise Rejected(message)')
source += '\nprepare_reinstall(sys.argv[1], sys.argv[2])\n'
template = path.read_text()
assert template.count('@PANASMS_REINSTALL_PREFLIGHT@') == 1, 'Reinstall preflight placeholder changed'
path.write_text(template.replace('@PANASMS_REINSTALL_PREFLIGHT@', source))
REINSTALL
printf '/etc/pam.d/panasms\n' > "$stage/DEBIAN/conffiles"
mkdir -p "$stage/debian"
printf 'Source: panasms-prototype\nSection: admin\nPriority: optional\nMaintainer: PaNasMs\n\nPackage: panasms-prototype\nArchitecture: any\nDescription: PaNasMs\n' > "$stage/debian/control"
shared_deps=$(cd "$stage" && dpkg-shlibdeps -O -eusr/lib/panasms/panasms-core -eusr/lib/panasms/panasms-agent -eusr/lib/panasms/panasms-password -eusr/lib/panasms/panasms-system-helper -eusr/lib/panasms/panasms-keys -eusr/lib/panasms/panasms-networkd -eusr/lib/panasms/panasms-oled -eusr/lib/panasms/panasms-updater | sed -n 's/^shlibs:Depends=//p')
[ -n "$shared_deps" ] || { echo 'Runtime library dependencies missing' >&2; exit 1; }
rm "$stage/debian/control"
rmdir "$stage/debian"
cat > "$stage/DEBIAN/control" <<CONTROL
Package: panasms-prototype
Version: $version
Section: admin
Priority: optional
Architecture: $arch
Maintainer: PaNasMs local development
Depends: avahi-daemon, apt, gpgv, dpkg-repack, $shared_deps, libpam-runtime, libpam-modules, libpam-systemd, systemd, adduser, openssl, ca-certificates, util-linux, mount, fdisk, initramfs-tools, udev, usb-modeswitch, python3, python3-dbus, hostapd | network-manager, wpasupplicant, iproute2, iw, dnsmasq-base, nftables, openssh-client, passwd, mdadm, parted, e2fsprogs, dosfstools, ntfs-3g, exfatprogs, xfsprogs, btrfs-progs, cryptsetup-bin, systemd-cryptsetup | systemd (<< 256), cifs-utils, nfs-common, nfs-kernel-server, samba, samba-common-bin, smbclient, acl, smartmontools, psmisc, hdparm, rsync
Description: PaNasMs management panel, PAM login and Linux system operations
CONTROL
dpkg-deb --root-owner-group --build "$stage" "dist/panasms-prototype_${version}_${arch}.deb"
