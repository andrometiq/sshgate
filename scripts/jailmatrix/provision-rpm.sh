#!/bin/sh
# Verified RPM-family (RHEL 9 / Rocky / Alma / AL2023) guest provisioning recipe
# for Phase 6/7 jail matrix. Verifies Go tarball SHA-256 before install.
set -eu
GO_TARBALL="${1:?usage: provision-rpm.sh <go-tarball> <expected-sha256>}"
GO_SHA256="${2:?usage: provision-rpm.sh <go-tarball> <expected-sha256>}"

printf '%s  %s\n' "$GO_SHA256" "$GO_TARBALL" | sha256sum -c -
PKG_MGR="dnf"
command -v dnf >/dev/null 2>&1 || PKG_MGR="yum"
sudo "$PKG_MGR" install -y -q \
  gcc make git rsync tree sqlite attr e2fsprogs fuse3 fuse3-devel \
  curl wget socat xfsprogs iproute procps-ng util-linux lsof net-tools \
  bind-utils iputils traceroute file less hostname || true
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf "$GO_TARBALL"
sudo modprobe fuse || true
test -c /dev/fuse
/usr/local/go/bin/go version
