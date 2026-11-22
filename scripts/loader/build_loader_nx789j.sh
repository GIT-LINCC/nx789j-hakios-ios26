#!/bin/bash
set -euo pipefail

SRC_DIR=/mnt/h/nx789j-hakios-ios26/loader
BUILD_DIR=/tmp/nx789j-loader-build
OUT_DIR=/root/hakios-nx789j/out

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR" "$OUT_DIR"
cp "$SRC_DIR/loader.c" "$SRC_DIR/efi.h" "$SRC_DIR/identity.h" "$BUILD_DIR/"
cd "$BUILD_DIR"

clang-18 --target=aarch64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mgeneral-regs-only -O1 -Wall -Wextra -Wno-unused-parameter \
  -DPAYLOAD_BASE=0xA8000000ULL -DPAYLOAD_MAX_SIZE=0x10000000ULL \
  -c loader.c -o "$OUT_DIR/loader-nx789j.obj"

/usr/local/bin/lld-link /subsystem:efi_application /entry:efi_main /nodefaultlib \
  /base:0xA1000000 /out:"$OUT_DIR/loader-nx789j.efi" \
  "$OUT_DIR/loader-nx789j.obj"

ls -la "$OUT_DIR/loader-nx789j.efi"
sha256sum "$OUT_DIR/loader-nx789j.efi"
llvm-readobj --file-headers "$OUT_DIR/loader-nx789j.efi" | grep -E "ImageBase|Subsystem|Machine|AddressOfEntryPoint"
echo "LOADER_NX789J_BUILD_OK"
