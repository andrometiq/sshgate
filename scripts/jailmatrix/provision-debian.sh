#!/bin/sh
# Verified Debian/Ubuntu guest provisioning recipe for Phase 6/7 jail matrix.
# Expects verified Go tarball + GO_SHA256 checked before install.
set -eu
GO_TARBALL="${1:?usage: provision-debian.sh <go-tarball> <expected-sha256>}"
GO_SHA256="${2:?usage: provision-debian.sh <go-tarball> <expected-sha256>}"

printf '%s  %s\n' "$GO_SHA256" "$GO_TARBALL" | sha256sum -c -
sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  gcc make git rsync tree docker.io sqlite3 attr e2fsprogs fuse3 libfuse3-dev \
  curl wget socat xfsprogs iproute2 procps util-linux lsof net-tools \
  dnsutils iputils-ping traceroute plocate file less
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf "$GO_TARBALL"
sudo modprobe fuse || true
test -c /dev/fuse
sudo systemctl enable --now docker || true
/usr/local/go/bin/go version
