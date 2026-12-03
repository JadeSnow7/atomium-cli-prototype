#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p tmp/modules tmp/vendor
if [ ! -d tmp/vendor/libc ]; then
  cp -R "$HOME"/.cargo/registry/src/*/libc-0.2.191 tmp/vendor/libc
fi
export CARGO_HOME="$PWD/tmp/cargo-home" CARGO_TARGET_DIR="$PWD/tmp/target"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$(rustc --print sysroot)/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
sysroot=$(ls -d "$PWD"/tmp/rust-std-*/rust-std-aarch64-unknown-linux-musl)
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="--sysroot=$sysroot" cargo build --offline --release --manifest-path src/Cargo.toml --target aarch64-unknown-linux-musl --bin guestd-spike
clang -O2 -c src/wire.c -o tmp/wire.o
ar rcs tmp/libwire.a tmp/wire.o
RUSTFLAGS="-Lnative=$PWD/tmp -lstatic=wire --remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/l3 -Cstrip=symbols" cargo build --release --offline --manifest-path src/Cargo.toml --bin control-spike
swiftc -swift-version 6 -O -module-cache-path tmp/modules -import-objc-header src/wire.h src/host.swift tmp/wire.o -o tmp/macos-vm-host-spike
codesign -s - --entitlements src/entitlements.plist --force tmp/macos-vm-host-spike
