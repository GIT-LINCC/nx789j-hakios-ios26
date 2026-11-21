#!/bin/bash
set -euo pipefail

mkdir -p /root/hakios-nx789j/out
cd /root/hakios-nx789j/repo/base/xnuloader

clang-18 --target=aarch64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mgeneral-regs-only -O1 -Wall -Wextra -Wno-unused-parameter \
  -DPAYLOAD_BASE=0xA8000000ULL -DPAYLOAD_MAX_SIZE=0x10000000ULL \
  -c loader.c -o /root/hakios-nx789j/out/loader-nx789j.obj

/usr/local/bin/lld-link /subsystem:efi_application /entry:efi_main /nodefaultlib \
  /base:0xA1000000 /out:/root/hakios-nx789j/out/loader-nx789j.efi \
  /root/hakios-nx789j/out/loader-nx789j.obj

ls -la /root/hakios-nx789j/out/loader-nx789j.efi
sha256sum /root/hakios-nx789j/out/loader-nx789j.efi
llvm-readobj --file-headers /root/hakios-nx789j/out/loader-nx789j.efi | grep -E "ImageBase|Subsystem|Machine|AddressOfEntryPoint"
