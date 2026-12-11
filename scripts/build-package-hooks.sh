#!/bin/sh
set -eu
stage=$1
version=$2
dpkg --validate-version "$version"
for script in postinst prerm; do install -m 0755 "packaging/$script" "$stage/DEBIAN/$script"; done
go build -buildvcs=false -trimpath -ldflags '-s -w' -o "$stage/usr/lib/panasms/panasms-package-hook" ./cmd/panasms-package-hook
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags '-s -w' -o "$work/preflight" ./cmd/panasms-package-hook
gzip -n -9c "$work/preflight" > "$work/preflight.gz"
base64 "$work/preflight.gz" > "$work/encoded"
for script in preinst postrm; do
 sed -e "s/@PANASMS_PACKAGE_VERSION@/$version/g" -e "/^@PANASMS_EMBEDDED_HOOK@\$/ {
r $work/encoded
d
}" "packaging/$script" > "$stage/DEBIAN/$script"
 chmod 0755 "$stage/DEBIAN/$script"
done
