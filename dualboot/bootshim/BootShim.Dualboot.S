/*
 * BootShim.Dualboot.S (v9) - RedMagic 10 Pro (NX789J, SM8750)
 * - Records a 64-byte validated DUALBOOT_HANDOFF block at 0xA75FF800 before entering
 *   SILICIUM_UEFI.fd so the UEFI menu can hand off directly to Android 15 in-place (< 1s,
 *   zero warm reboot) while keeping the proven dual-cookie + VIRT_WDT reboot path as fallback.
 * - Preserves offline charger (act=C) and GKI v4 Recovery/Fastbootd (act=R) passthrough.
 * - Relocates stock Android 15 GKI kernel to exact 0xA8000000 via 0xA764A000 trampoline
 *   on warm-reboot/passthrough paths regardless of ABL's gzip base.
 */

#ifndef ANDROID_KERNEL_OFFSET
#define ANDROID_KERNEL_OFFSET 0x400000
#endif
#ifndef ANDROID_TARGET_PA
#define ANDROID_TARGET_PA     0xA8000000
#endif
#ifndef ANDROID_KERNEL_BYTES
#define ANDROID_KERNEL_BYTES  35904000
#endif
#ifndef ANDROID_IMAGE_SIZE
#define ANDROID_IMAGE_SIZE    0x022D0000
#endif
#ifndef DUALBOOT_COOKIE_A
#define DUALBOOT_COOKIE_A     0xA75FF000
#endif
#ifndef DUALBOOT_HANDOFF_PA
#define DUALBOOT_HANDOFF_PA   0xA75FF800
#endif
#ifndef DUALBOOT_COOKIE_B
#define DUALBOOT_COOKIE_B     0xA7FFF000
#endif
#ifndef SHIM_TRAMPOLINE_PA
#define SHIM_TRAMPOLINE_PA    0xA764A000
#endif
#ifndef SHIM_SCRATCH_STACK
#define SHIM_SCRATCH_STACK    0xA764C000
#endif
#ifndef RAMOOPS_BASE
#define RAMOOPS_BASE          0xE4A00000
#endif
#ifndef RAMOOPS_SIZE
#define RAMOOPS_SIZE          0x00200000
#endif

/* Compile-time layout & alignment invariants (C preprocessor, zero binary overhead) */
#if (DUALBOOT_HANDOFF_PA & 63) != 0
  #error "DUALBOOT_HANDOFF_PA must be 64-byte aligned"
#endif
#if (DUALBOOT_COOKIE_A + 0x100) > DUALBOOT_HANDOFF_PA
  #error "DUALBOOT_COOKIE_A bank overlaps DUALBOOT_HANDOFF_PA"
#endif
#if (ANDROID_TARGET_PA & 0x1FFFFF) != 0
  #error "ANDROID_TARGET_PA must be 2 MiB aligned per ARM64 boot protocol"
#endif
#if ANDROID_KERNEL_BYTES > ANDROID_IMAGE_SIZE
  #error "ANDROID_KERNEL_BYTES exceeds ANDROID_IMAGE_SIZE"
#endif
#if defined(FD_BASE) && defined(FD_SIZE)
  #if (FD_BASE + FD_SIZE) > DUALBOOT_COOKIE_A
    #error "UEFI FD window overlaps Cookie Bank A / Handoff"
  #endif
  #if ANDROID_KERNEL_OFFSET < (0x1000 + FD_SIZE)
    #error "ANDROID_KERNEL_OFFSET overlaps BootShim + SILICIUM_UEFI.fd"
  #endif
#endif
#if (SHIM_TRAMPOLINE_PA + 0x200) > SHIM_SCRATCH_STACK
  #error "SHIM_TRAMPOLINE_PA overlaps SHIM_SCRATCH_STACK"
#endif

.section .text.head, "ax"
.global _Head
_Head:
  adr   x1, _Head
  b     _Start

_StackBase:
  .quad 0x0                 /* text_offset = 0 */
_StackSize:
  .quad IMAGE_SIZE          /* 0x400000 + 0x22d0000 = 0x26D0000 */
  .quad 0x0a                /* flags = 0xa */
  .quad 0
  .quad 0
  .quad 0
  .ascii "ARM\x64"
  .long 0

_Start:
  mov   x19, x0             /* x19 = original ABL FDT pointer */
  mov   x20, x1             /* x20 = runtime _Head */

  /* Cache D-cache line size: x26 = bytes, x27 = mask */
  mrs   x9, ctr_el0
  ubfx  x9, x9, #16, #4
  mov   x10, #4
  lsl   x26, x10, x9
  sub   x27, x26, #1

  /* Count cookie matches in Bank A (0xA75FF000) -> w21 and Bank B (0xA7FFF000) -> w22 */
  ldr   x10, =DUALBOOT_COOKIE_A
  bl    _CountCookie
  mov   w21, w0
  ldr   x10, =DUALBOOT_COOKIE_B
  bl    _CountCookie
  mov   w22, w0

#ifdef FORCE_ANDROID_BOOT
  mov   w23, #'F'
  bl    _LogShimRamoops
  b     _JumpAndroid
#endif

  /* If either bank has >= 8/16 valid 128-bit copies -> one-shot consume & boot Android! */
  cmp   w21, #8
  b.hs  _ConsumeAndBootAndroid
  cmp   w22, #8
  b.hs  _ConsumeAndBootAndroid

  /* Check offline charger (1='C') or Recovery/Fastbootd (2='R') in FDT & initrd #BOOTCONFIG */
  mov   x10, sp
  ldr   x11, =SHIM_SCRATCH_STACK
  mov   sp, x11
  stp   x10, x30, [sp, #-16]!
  mov   x0, x19
  mov   x1, #0x400000
  bl    nx789j_is_charger_boot
  mov   w9, w0
  ldp   x10, x30, [sp], #16
  mov   sp, x10
  cbz   w9, _BootUefi

  mov   w23, #'C'
  cmp   w9, #2
  b.ne  1f
  mov   w23, #'R'
1:
  bl    _LogShimRamoops
  b     _JumpAndroid

_ConsumeAndBootAndroid:
  /* Clear BOTH cookie banks (256 B each) and flush to RAM before entering Android */
  ldr   x10, =DUALBOOT_COOKIE_A
  bl    _ClearCookie
  ldr   x10, =DUALBOOT_COOKIE_B
  bl    _ClearCookie
  mov   w23, #'A'
  bl    _LogShimRamoops
  b     _JumpAndroid

_BootUefi:
  mov   w23, #'U'
  bl    _LogShimRamoops

  /* Persist validated 64-byte direct-boot handoff struct at DUALBOOT_HANDOFF_PA (0xA75FF800) */
  bl    _WriteHandoff

  /* Copy SILICIUM_UEFI.fd from (_Head + 0x1000) -> FD_BASE (0xA7100000) */
  ldr   x10, =FD_BASE
  add   x11, x20, #0x1000
  ldr   x12, =FD_SIZE
  bl    _OverlapCopy

  ldr   x5, =FD_BASE
  mov   x10, x5
  ldr   x11, =FD_SIZE
  bl    _CleanDcacheRange
  dsb   sy
  ic    iallu
  dsb   sy
  isb
  mov   x0, x19
  br    x5

/* Write 64-byte DUALBOOT_HANDOFF struct to DUALBOOT_HANDOFF_PA (0xA75FF800) & clean D-cache:
 *   +0x00: magic              (0x395646484244584E = "NXDBHFV9")
 *   +0x08: fdt_pa             (x19)
 *   +0x10: shim_head_pa       (x20)
 *   +0x18: android_offset     (ANDROID_KERNEL_OFFSET)
 *   +0x20: android_bytes      (ANDROID_KERNEL_BYTES)
 *   +0x28: android_image_size (ANDROID_IMAGE_SIZE)
 *   +0x30: fdt_total_size     (be32(*(fdt_pa + 4)) if valid 0xD00DFEED FDT, else 0)
 *   +0x38: checksum           (64-bit avalanche hash over +0x00..+0x30)
 */
_WriteHandoff:
  mov   x28, x30
  mov   x16, xzr
  cbz   x19, 1f
  tst   x19, #3
  b.ne  1f
  ldr   x11, =0x80000000
  cmp   x19, x11
  b.lo  1f
  ldr   x11, =0xFFE00000
  cmp   x19, x11
  b.hs  1f
  ldr   w12, [x19, #0]
  rev   w12, w12
  movz  w13, #0xFEED
  movk  w13, #0xD00D, lsl #16
  cmp   w12, w13
  b.ne  1f
  ldr   w16, [x19, #4]
  rev   w16, w16
1:
  ldr   x10, =DUALBOOT_HANDOFF_PA
  ldr   x11, =0x395646484244584E
  str   x11, [x10, #0x00]
  str   x19, [x10, #0x08]
  str   x20, [x10, #0x10]
  ldr   x11, =ANDROID_KERNEL_OFFSET
  str   x11, [x10, #0x18]
  ldr   x11, =ANDROID_KERNEL_BYTES
  str   x11, [x10, #0x20]
  ldr   x11, =ANDROID_IMAGE_SIZE
  str   x11, [x10, #0x28]
  str   x16, [x10, #0x30]

  ldr   x11, =0x9E3779B97F4A7C15
  ldr   x12, =0xBF58476D1CE4E5B9
  mov   x13, x10
  mov   w14, #7
2:
  ldr   x15, [x13], #8
  eor   x11, x11, x15
  mul   x11, x11, x12
  eor   x11, x11, x11, lsr #31
  subs  w14, w14, #1
  b.ne  2b
  str   x11, [x10, #0x38]

  mov   x11, #64
  bl    _CleanDcacheRange
  ret   x28

/* Copy PIC trampoline to SHIM_TRAMPOLINE_PA (0xA764A000) so we can safely relocate
 * stock Android GKI kernel from (x20 + 0x400000) to EXACT 0xA8000000 even if x20 == 0xA8000000! */
_JumpAndroid:
  /* Clear any stale 64-byte DUALBOOT_HANDOFF record on direct-passthrough / warm-fallback paths */
  bl    _ClearHandoff

  ldr   x10, =SHIM_TRAMPOLINE_PA
  adr   x11, _AndroidTrampoline
  adr   x12, _AndroidTrampolineEnd
  sub   x12, x12, x11
  add   x12, x12, #15
  and   x12, x12, #~15
  bl    _OverlapCopy

  ldr   x10, =SHIM_TRAMPOLINE_PA
  mov   x11, #0x200
  bl    _CleanDcacheRange
  dsb   sy
  ic    iallu
  dsb   sy
  isb

  /* Pass parameters to trampoline:
   *   x0 = dst (0xA8000000)
   *   x1 = src (x20 + ANDROID_KERNEL_OFFSET)
   *   x2 = exact len (ANDROID_KERNEL_BYTES)
   *   x3 = FDT (x19)
   *   x4 = dcache line bytes (x26)
   *   x5 = dcache line mask  (x27)
   */
  ldr   x0, =ANDROID_TARGET_PA
  ldr   x1, =ANDROID_KERNEL_OFFSET
  add   x1, x20, x1
  ldr   x2, =ANDROID_KERNEL_BYTES
  mov   x3, x19
  mov   x4, x26
  mov   x5, x27
  ldr   x6, =SHIM_TRAMPOLINE_PA
  br    x6

/* 100% self-contained position-independent trampoline executed at 0xA764A000 */
.balign 16
_AndroidTrampoline:
  mov   x10, x0             /* dst = 0xA8000000 */
  mov   x11, x1             /* src = _Head + 0x400000 */
  mov   x12, x2             /* exact len */
  cbz   x12, 3f
  cmp   x10, x11
  b.eq  3f
  b.lo  1f
  add   x13, x11, x12
  cmp   x10, x13
  b.hs  1f
  /* Backward overlap copy: tail bytes first, then 16-byte blocks */
  add   x10, x10, x12
  add   x11, x11, x12
  and   x13, x12, #15
20:
  cbz   x13, 21f
  ldrb  w14, [x11, #-1]!
  strb  w14, [x10, #-1]!
  sub   x13, x13, #1
  sub   x12, x12, #1
  b     20b
21:
  cbz   x12, 3f
2:
  ldp   x14, x15, [x11, #-16]!
  stp   x14, x15, [x10, #-16]!
  subs  x12, x12, #16
  b.hi  2b
  b     3f
1:
  /* Forward copy: 16-byte blocks, then exact tail bytes */
  cmp   x12, #16
  b.lo  11f
  ldp   x14, x15, [x11], #16
  stp   x14, x15, [x10], #16
  sub   x12, x12, #16
  b     1b
11:
  cbz   x12, 3f
  ldrb  w14, [x11], #1
  strb  w14, [x10], #1
  sub   x12, x12, #1
  b     11b
3:
  /* Zero .bss tail [dst + exact_len, dst + ANDROID_IMAGE_SIZE) cleanly before cache clean */
  movz  x7, #(ANDROID_IMAGE_SIZE & 0xFFFF)
  movk  x7, #((ANDROID_IMAGE_SIZE >> 16) & 0xFFFF), lsl #16
  add   x7, x0, x7
  add   x10, x0, x2
35:
  add   x12, x10, #16
  cmp   x12, x7
  b.hi  37f
  stp   xzr, xzr, [x10], #16
  b     35b
37:
  cmp   x10, x7
  b.hs  36f
  strb  wzr, [x10], #1
  b     37b
36:
  /* Clean D-cache for [dst, dst + ANDROID_IMAGE_SIZE) */
  mov   x10, x0
  bic   x10, x10, x5
4:
  dc    cvac, x10
  add   x10, x10, x4
  cmp   x10, x7
  b.lo  4b
  dsb   sy
  ic    iallu
  dsb   sy
  isb
  /* Jump to stock Android 15 GKI kernel at EXACT 0xA8000000! */
  mov   x6, x0
  mov   x0, x3              /* x0 = FDT */
  mov   x1, xzr
  mov   x2, xzr
  mov   x3, xzr
  br    x6
.balign 16
_AndroidTrampolineEnd:

/* Count matching 128-bit cookies in 16 slots at x10 -> w0
 * Uses Hamming-distance tolerance (<= 24 differing bits out of 128) so VIRT_WDT
 * LPDDR5X single-bit flips (typically 0..6 bits/slot) achieve 16/16 detection,
 * while cleared/zero/random DRAM (~64 differing bits) stays strictly 0/16! */
_CountCookie:
  ldr   x11, =0x44424F4F54414E44
  mvn   x12, x11
  mov   w0, #0
  mov   w14, #16
  mov   x15, x10
1:
  ldp   x2, x3, [x15], #16
  eor   x4, x2, x11
  eor   x5, x3, x12
  mov   w6, #0
10:
  cbz   x4, 11f
  sub   x7, x4, #1
  and   x4, x4, x7
  add   w6, w6, #1
  b     10b
11:
  cbz   x5, 13f
  mov   x4, x5
  mov   x5, xzr
  b     10b
13:
  cmp   w6, #24
  b.hi  2f
  add   w0, w0, #1
2:
  subs  w14, w14, #1
  b.ne  1b
  ret

/* Clear 64 bytes (_ClearHandoff) or 256 bytes (_ClearCookie at x10) and clean D-cache */
_ClearHandoff:
  ldr   x10, =DUALBOOT_HANDOFF_PA
  mov   w14, #4
  b     _ClearSlots
_ClearCookie:
  mov   w14, #16
_ClearSlots:
  mov   x28, x30
  mov   x15, x10
  lsl   x11, x14, #4
1:
  stp   xzr, xzr, [x15], #16
  subs  w14, w14, #1
  b.ne  1b
  bl    _CleanDcacheRange
  ret   x28

/* Append "[DB_SHIM] x0=<hex64> x20=<hex64> m=<w21>/<w22> act=<w23>\n" to RAMOOPS */
_LogShimRamoops:
  mov   x24, x30
  ldr   x9, =RAMOOPS_BASE
  movz  x12, #(RAMOOPS_SIZE >> 16), lsl #16
  sub   x12, x12, #12
  movz  w13, #0x4244
  movk  w13, #0x4347, lsl #16 /* 'DBGC' */
  ldr   w10, [x9, #0]
  cmp   w10, w13
  b.ne  1f
  ldr   w10, [x9, #4]
  ldr   w11, [x9, #8]
  cmp   w10, w12
  b.hs  1f
  cmp   w11, w12
  b.hi  1f
  b     2f
1:
  mov   w10, wzr
  mov   w11, wzr
  dmb   sy
  str   w13, [x9, #0]
2:
  mov   x25, x10
  adr   x15, _MsgDbPre
  bl    _RamoopsPuts
  mov   x15, x19
  bl    _RamoopsPutHex64
  adr   x15, _MsgDbX20
  bl    _RamoopsPuts
  mov   x15, x20
  bl    _RamoopsPutHex64
  adr   x15, _MsgDbM
  bl    _RamoopsPuts
  mov   w0, w21
  bl    _RamoopsPutHex8
  mov   w0, #'/'
  bl    _RamoopsPutc
  mov   w0, w22
  bl    _RamoopsPutHex8
  adr   x15, _MsgDbAct
  bl    _RamoopsPuts
  mov   w0, w23
  bl    _RamoopsPutc
  mov   w0, #0x0A
  bl    _RamoopsPutc

  str   w10, [x9, #4]
  str   w11, [x9, #8]
  dmb   sy
  str   w13, [x9, #0]

  mov   x10, x9
  mov   x11, #16
  bl    _CleanDcacheRange
  add   x10, x9, #12
  add   x10, x10, x25
  sub   x11, x12, x25
  mov   x13, #256
  cmp   x11, x13
  csel  x11, x11, x13, lo
  bl    _CleanDcacheRange
  add   x10, x9, #12
  mov   x11, #256
  bl    _CleanDcacheRange
  ret   x24

_RamoopsPuts:
  mov   x28, x30
1:
  ldrb  w0, [x15], #1
  cbz   w0, 2f
  bl    _RamoopsPutc
  b     1b
2:
  ret   x28

_RamoopsPutHex8:
  lsl   x15, x0, #56
  mov   w16, #2
  b     _RamoopsPutHexN

_RamoopsPutHex64:
  mov   w16, #16
_RamoopsPutHexN:
  mov   x28, x30
1:
  lsr   x17, x15, #60
  add   w0, w17, #48
  cmp   w17, #10
  b.lo  2f
  add   w0, w0, #7
2:
  bl    _RamoopsPutc
  lsl   x15, x15, #4
  subs  w16, w16, #1
  b.ne  1b
  ret   x28

_RamoopsPutc:
  add   x14, x9, #12
  strb  w0, [x14, x10]
  add   w10, w10, #1
  cmp   w10, w12
  csel  w10, wzr, w10, hs
  cmp   w11, w12
  b.hs  1f
  add   w11, w11, #1
1:
  ret

_OverlapCopy:
  cbz   x12, 9f
  cmp   x10, x11
  b.eq  9f
  b.lo  1f
  add   x13, x11, x12
  cmp   x10, x13
  b.hs  1f
  add   x10, x10, x12
  add   x11, x11, x12
2:
  ldp   x2, x3, [x11, #-16]!
  stp   x2, x3, [x10, #-16]!
  subs  x12, x12, #16
  b.hi  2b
  ret
1:
  ldp   x2, x3, [x11], #16
  stp   x2, x3, [x10], #16
  subs  x12, x12, #16
  b.hi  1b
9:
  ret

_CleanDcacheRange:
  cbz   x11, 9f
  add   x11, x10, x11
  bic   x10, x10, x27
1:
  dc    cvac, x10
  add   x10, x10, x26
  cmp   x10, x11
  b.lo  1b
  dsb   sy
9:
  ret

_MsgDbPre:
  .asciz "\n[DB_SHIM] x0="
_MsgDbX20:
  .asciz " x20="
_MsgDbM:
  .asciz " m="
_MsgDbAct:
  .asciz " act="
  .balign 4

.ltorg
