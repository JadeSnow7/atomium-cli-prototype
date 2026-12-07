#!/bin/sh
set -eu
arch="$1"
case "$arch" in arm64|amd64) ;; *) exit 2 ;; esac
base="/output/apt-$arch"
mkdir -p "$base/lists/partial" "$base/archives/partial" "$base/etc"
: > "$base/status"
printf 'deb [arch=%s] https://deb.debian.org/debian trixie main\ndeb [arch=%s] https://security.debian.org/debian-security trixie-security main\n' "$arch" "$arch" > "$base/etc/sources.list"
aptget() {
    apt-get -o "APT::Architecture=$arch" -o "APT::Architectures::=$arch" \
      -o "Dir::State::status=$base/status" -o "Dir::State::lists=$base/lists" \
      -o "Dir::Cache::archives=$base/archives" -o "Dir::Etc::sourcelist=$base/etc/sources.list" \
      -o 'Dir::Etc::sourceparts=-' "$@"
}
aptget update -qq
aptget install --download-only --no-install-recommends -y chromium fonts-noto-cjk fonts-liberation fonts-noto-color-emoji ca-certificates fontconfig
