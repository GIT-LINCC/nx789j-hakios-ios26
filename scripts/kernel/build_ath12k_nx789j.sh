#!/bin/bash
# Build NX789J-specific ath12k.o in /root/hakios-nx789j/build-ath12k-nx789j/
# WITHOUT modifying /root/hakios-nx789j/repo.
#
# Changes relative to /root/hakios-nx789j/repo/base/xnu-deps/build/ath12k:
#   - Gate nw_wifi_htt_stats(int type) on hakios_dada_wifi_htt_stats() (default 0,
#     boot-arg dadawifi_httstats=1) so heartbeat() at n=10 does not send
#     HTT_EXT_STATS 37 (RING_IF_INFO), which triggers MHI_CB_EE_RDDM on NX789J's
#     peach QCC2072 firmware (WLAN.GNG.1.0-03392.3).
set -euo pipefail

ORIG=/root/hakios-nx789j/repo/base/xnu-deps/build/ath12k
WORK=/root/hakios-nx789j/build-ath12k-nx789j
LD=/root/hakios-nx789j/repo/base/xnu-deps/host/bin/ld64
W="$ORIG/ath12kwifi"

export PATH="/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:$PATH"

rm -rf "$WORK"
mkdir -p "$WORK/gen/src" "$WORK/obj" "$WORK/out"

cp -a "$ORIG/obj/"*.o "$WORK/obj/"
cp -f "$ORIG/gen/src/nw_wifi.c" "$WORK/gen/src/nw_wifi.c"

python3 - "$WORK/gen/src/nw_wifi.c" << 'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = 'void nw_wifi_htt_stats(int type) {\n  if (!g_hw) return;'
new = ('void nw_wifi_htt_stats(int type) {\n'
       '  extern int hakios_dada_wifi_htt_stats(void);\n'
       '  if (!g_hw || !hakios_dada_wifi_htt_stats()) return;')
assert s.count(old) == 1, f"expected 1 match for nw_wifi_htt_stats, got {s.count(old)}"
p.write_text(s.replace(old, new))
PY

CC="clang -target arm64e-apple-ios16.5"
CINC=$(clang -print-resource-dir)/include
CFLAGS="-mkernel -mgeneral-regs-only -fno-builtin -fno-common -ffreestanding -fno-strict-aliasing -nostdinc \
  -isystem $W/shim/libc -isystem $CINC -std=gnu11 -O2 -g0 -w -DCONFIG_ATH12K_DEBUG -include lx_pci.h \
  -I$W/shim/include -I$W/include -I$ORIG/gen/pinned -I$W/src -I$ORIG/gen/ath12k-src -I$ORIG/gen/ath12k-src/wifi7 \
  -I$ORIG/gen/mhi-src"

$CC $CFLAGS -c "$WORK/gen/src/nw_wifi.c" -o "$WORK/obj/nw_wifi.o"

"$LD" -r -arch arm64e "$WORK/obj/"*.o -o "$WORK/out/all.o"

KERNEL="hakios_dada_wifi_note hakios_dada_wifi_rddm_seen hakios_dada_wifi_cbc_cold hakios_dada_wifi_sol_crash \
  hakios_dada_wifi_coex hakios_dada_wifi_htt_stats hakios_dada_wifi_vcmode hakios_dada_wifi_credits \
  hakios_dada_wifi_cycle hakios_dada_wifi_settle hakios_dada_wifi_skip_nss hakios_dada_wifi_idle_ps \
  hakios_dada_wifi_hw_mode hakios_dada_wifi_sar hakios_dada_wifi_passive hakios_dada_wifi_nm_modem \
  hakios_dada_wifi_just_cycled hakios_dada_wifi_features hakios_dada_wifi_no_cbc \
  memcmp memcpy memmove memset strcmp strncmp strlen strnlen strchr strrchr strncpy strlcpy strlcat strtoul bzero \
  snprintf vsnprintf __stack_chk_fail __stack_chk_guard"

nm -u "$WORK/out/all.o" | sed 's/^_//' | sort -u > "$WORK/out/undefined.txt"
for s in $(cat "$WORK/out/undefined.txt"); do
  case " $(echo $KERNEL) " in *" $s "*) continue ;; esac
  echo "build_ath12k_nx789j.sh: unexpected undefined symbol: $s" >&2
  exit 1
done
grep -q '^hakios_dada_wifi_htt_stats$' "$WORK/out/undefined.txt"

printf '_nw_wifi_*\n_lx_stack_peak\n_lx_depth_peak\n' > "$WORK/out/exported.txt"
"$LD" -r -arch arm64e -exported_symbols_list "$WORK/out/exported.txt" "$WORK/out/all.o" -o "$WORK/out/ath12k.o"
rm -f "$WORK/out/all.o"

SHA=$(sha256sum "$WORK/out/ath12k.o" | awk '{print $1}')
echo "ATH12K_NX789J_OK sha256=$SHA size=$(stat -c%s "$WORK/out/ath12k.o")"
