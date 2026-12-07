// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// NX789J DualBoot v9 - In-Place ARM64 Linux Direct Handoff (EL1, zero stack after entry)
//
// Strictly follows Linux Documentation/arch/arm64/booting.rst:
//   1. Mask DAIF immediately, stop EL1 physical & virtual timers (CNTP_CTL_EL0 / CNTV_CTL_EL0 = 0).
//   2. Quiesce GICv3: ICC_IGRPEN1_EL1 = 0 (and ICC_IGRPEN0_EL1 = 0 iff GICD_CTLR.DS == 1 so
//      Non-Secure EL1 never traps under Qualcomm TrustZone/Gunyah!), clear & deactivate all
//      PPIs/SGIs in current CPU Redistributor and all SPIs in Distributor, wait RWP (bounded).
//   3. Clear handoff magic at 0xA75FF800; copy standalone PIC trampoline to 0xA75FE000.
//   4. Overlap-safe relocate Android GKI kernel (SrcPa -> 0xA8000000) & zero .bss tail while
//      MMU + WB D-Cache are still enabled (~15 ms for 35 MiB instead of ~1s uncached!).
//   5. Clean+Invalidate by VA (dc civac to PoC) for relocated kernel+.bss, FDT, trampoline,
//      handoff block, and this entry routine.
//   6. Disable D-Cache (SCTLR_EL1.C = 0), clean+invalidate all cache levels to LoC by set/way
//      (CCIDX-aware dc cisw) so zero dirty UEFI heap/stack lines can ever evict over Linux RAM.
//   7. Disable MMU + I-Cache (SCTLR_EL1.M = 0, I = 0), tlbi vmalle1, ic iallu, dsb sy, isb.
//   8. Branch to standalone PIC trampoline at 0xA75FE000 (MMU/C/I off), which sets
//      x0 = FdtPa, x1 = x2 = x3 = 0, and branches to 0xA8000000.
//
// Zero floating-point / NEON instructions. Zero stack accesses. 100% PIC.

#ifdef DUALBOOT_HOST_TEST
#define ASM_FUNC(Name) \
  .text; \
  .p2align 2; \
  .global Name; \
  .type Name, %function; \
Name:
#else
#include <AsmMacroLib.h>
#endif

// GICv3 architectural system register encodings (universal across clang/gas versions)
#define SYS_ICC_SRE_EL1      S3_0_C12_C12_5
#define SYS_ICC_IGRPEN0_EL1  S3_0_C12_C12_6
#define SYS_ICC_IGRPEN1_EL1  S3_0_C12_C12_7

ASM_FUNC(DualBootDirectEnterAsm)
L_DirectEnterStart:
  // 1. Mask all exceptions (D, A, I, F) immediately; abandon stack from here on.
  msr   daifset, #15
  isb

  // Load all 10 parameters from DUALBOOT_DIRECT_ARGS *x0 into x19..x28
  ldp   x19, x20, [x0, #0x00]   // x19 = DstPa (0xA8000000), x20 = SrcPa
  ldp   x21, x22, [x0, #0x10]   // x21 = CopyBytes,          x22 = ImageSize
  ldp   x23, x24, [x0, #0x20]   // x23 = FdtPa,              x24 = FdtTotalSize
  ldp   x25, x26, [x0, #0x30]   // x25 = TrampolinePa,       x26 = GicdBase
  ldp   x27, x28, [x0, #0x40]   // x27 = GicrBase,           x28 = HandoffPa

  // 2. Stop EL1 physical & virtual architectural timers completely
  msr   cntp_ctl_el0, xzr
  msr   cntv_ctl_el0, xzr
  isb

  // 3. Quiesce GICv3 CPU Interface, Redistributor (current CPU), and Distributor
  mrs   x9, SYS_ICC_SRE_EL1
  tbz   x9, #0, L_SkipIcc
  msr   SYS_ICC_IGRPEN1_EL1, xzr
  isb
  // Touch ICC_IGRPEN0_EL1 ONLY when GICD_CTLR.DS (bit 6) == 1 (single security state).
  // Under Qualcomm TrustZone (DS == 0), NS-EL1 access to ICC_IGRPEN0_EL1 can trap/UNDEF.
  cbz   x26, L_SkipIcc
  ldr   w9, [x26, #0x00]
  tbz   w9, #6, L_SkipIcc
  msr   SYS_ICC_IGRPEN0_EL1, xzr
  isb
L_SkipIcc:

  // Quiesce current CPU Redistributor SGI/PPIs (disable + clear pending + clear active)
  cbz   x27, L_SkipGicr
  mov   w9, #0xFFFFFFFF
  add   x10, x27, #0x10000      // SGI_base = GicrBase + 64 KiB
  str   w9, [x10, #0x180]       // GICR_ICENABLER0
  str   w9, [x10, #0x280]       // GICR_ICPENDR0
  str   w9, [x10, #0x380]       // GICR_ICACTIVER0
  dsb   sy
  movz  w13, #0x86A0            // 100000 bounded spin for GICR_CTLR.RWP (bit 3)
  movk  w13, #0x0001, lsl #16
L_WaitGicrRwp:
  ldr   w11, [x27, #0x00]
  tbz   w11, #3, L_SkipGicr
  subs  w13, w13, #1
  b.ne  L_WaitGicrRwp
L_SkipGicr:

  // Quiesce Distributor (clear EnableGrp0/1, disable + clear pending + clear active all SPIs)
  cbz   x26, L_SkipGicd
  ldr   w9, [x26, #0x00]        // GICD_CTLR
  bic   w9, w9, #7              // Clear EnableGrp0 / EnableGrp1NS / EnableGrp1S (keep ARE_NS)
  str   w9, [x26, #0x00]
  dsb   sy
  movz  w13, #0x86A0
  movk  w13, #0x0001, lsl #16
L_WaitGicdRwp1:
  ldr   w11, [x26, #0x00]
  tbz   w11, #31, L_GicdSpiClear
  subs  w13, w13, #1
  b.ne  L_WaitGicdRwp1

L_GicdSpiClear:
  ldr   w10, [x26, #0x04]       // GICD_TYPER
  and   w10, w10, #0x1F         // ITLinesNumber (0..31)
  cbz   w10, L_SkipGicd
  mov   w11, #1                 // Start at SPI word 1 (INTIDs 32..63)
  mov   w9, #0xFFFFFFFF
L_GicdSpiLoop:
  add   x12, x26, w11, uxtw #2
  str   w9, [x12, #0x180]       // GICD_ICENABLERn
  str   w9, [x12, #0x280]       // GICD_ICPENDRn
  str   w9, [x12, #0x380]       // GICD_ICACTIVERn
  add   w11, w11, #1
  cmp   w11, w10
  b.ls  L_GicdSpiLoop
  dsb   sy
  movz  w13, #0x86A0
  movk  w13, #0x0001, lsl #16
L_WaitGicdRwp2:
  ldr   w11, [x26, #0x00]
  tbz   w11, #31, L_SkipGicd
  subs  w13, w13, #1
  b.ne  L_WaitGicdRwp2
L_SkipGicd:
  dsb   sy
  isb

  // 4. Scrub entire 64-byte handoff record at HandoffPa (0xA75FF800) so no stale state persists
  cbz   x28, L_SkipClearHandoff
  stp   xzr, xzr, [x28, #0x00]
  stp   xzr, xzr, [x28, #0x10]
  stp   xzr, xzr, [x28, #0x20]
  stp   xzr, xzr, [x28, #0x30]
L_SkipClearHandoff:

  // 5. Copy standalone PIC final trampoline to TrampolinePa (0xA75FE000)
  mov   x10, x25
  adr   x11, L_DirectTrampoline
  adr   x12, L_DirectTrampolineEnd
  sub   x12, x12, x11
  add   x12, x12, #15
  bic   x12, x12, #15
L_CopyTramp:
  cbz   x12, L_CopyTrampDone
  ldp   x0, x1, [x11], #16
  stp   x0, x1, [x10], #16
  subs  x12, x12, #16
  b.hi  L_CopyTramp
L_CopyTrampDone:

  // 6. Overlap-safe exact-byte relocate Android GKI kernel (x20 -> x19, x21 bytes) while WB D-Cache is ON
  //    Preserves exact x21 (never over-reads trailing bytes into .bss when len % 16 != 0).
  mov   x10, x19                // dst
  mov   x11, x20                // src
  mov   x12, x21                // exact len
  cbz   x12, L_CopyDone
  cmp   x10, x11
  b.eq  L_CopyDone
  b.lo  L_Fwd64
  add   x13, x11, x12
  cmp   x10, x13
  b.hs  L_Fwd64

  // Backward overlap copy (src < dst < src + len): exact tail bytes first, then 16B blocks
  add   x10, x10, x12
  add   x11, x11, x12
  and   x13, x12, #15
L_BwdTail:
  cbz   x13, L_Bwd16Check
  ldrb  w0, [x11, #-1]!
  strb  w0, [x10, #-1]!
  sub   x13, x13, #1
  sub   x12, x12, #1
  b     L_BwdTail
L_Bwd16Check:
  cbz   x12, L_CopyDone
L_Bwd16:
  ldp   x0, x1, [x11, #-16]!
  stp   x0, x1, [x10, #-16]!
  subs  x12, x12, #16
  b.hi  L_Bwd16
  b     L_CopyDone

L_Fwd64:
  cmp   x12, #64
  b.lo  L_Fwd16
  ldp   x0, x1, [x11], #16
  ldp   x2, x3, [x11], #16
  ldp   x4, x5, [x11], #16
  ldp   x6, x7, [x11], #16
  stp   x0, x1, [x10], #16
  stp   x2, x3, [x10], #16
  stp   x4, x5, [x10], #16
  stp   x6, x7, [x10], #16
  sub   x12, x12, #64
  b     L_Fwd64
L_Fwd16:
  cmp   x12, #16
  b.lo  L_FwdByte
  ldp   x0, x1, [x11], #16
  stp   x0, x1, [x10], #16
  sub   x12, x12, #16
  b     L_Fwd16
L_FwdByte:
  cbz   x12, L_CopyDone
  ldrb  w0, [x11], #1
  strb  w0, [x10], #1
  sub   x12, x12, #1
  b     L_FwdByte

L_CopyDone:
  // 7. Zero .bss tail [DstPa + CopyBytes, DstPa + ImageSize)
  add   x10, x19, x21
  add   x11, x19, x22
L_ZeroBss16:
  add   x12, x10, #16
  cmp   x12, x11
  b.hi  L_ZeroBssByte
  stp   xzr, xzr, [x10], #16
  b     L_ZeroBss16
L_ZeroBssByte:
  cmp   x10, x11
  b.hs  L_ZeroBssDone
  strb  wzr, [x10], #1
  b     L_ZeroBssByte
L_ZeroBssDone:

  // 8. Clean+Invalidate by VA to PoC (dc civac) using CTR_EL0.DminLine:
  //    x14 = dcache line bytes, x15 = line mask
  mrs   x9, ctr_el0
  ubfx  x9, x9, #16, #4
  mov   x10, #4
  lsl   x14, x10, x9
  sub   x15, x14, #1

  // 8a. Relocated kernel + .bss [x19, x19 + x22)
  mov   x10, x19
  mov   x11, x22
  bl    L_CivacRange

  // 8b. ABL FDT [x23, x23 + x24)
  mov   x10, x23
  mov   x11, x24
  bl    L_CivacRange

  // 8c. Standalone PIC trampoline [x25, x25 + 0x1000)
  mov   x10, x25
  mov   x11, #0x1000
  bl    L_CivacRange

  // 8d. Cleared handoff record [x28, x28 + 64)
  cbz   x28, L_SkipCivacHandoff
  mov   x10, x28
  mov   x11, #64
  bl    L_CivacRange
L_SkipCivacHandoff:

  // 8e. This Stage A handoff routine itself (so post-MMU-off instruction fetch hits DRAM)
  adr   x10, L_DirectEnterStart
  adr   x11, L_DirectEnterEnd
  sub   x11, x11, x10
  bl    L_CivacRange
  dsb   sy

  // 9. Disable D-Cache (SCTLR_EL1.C = 0) FIRST so no new D-Cache allocations occur
  mrs   x9, sctlr_el1
  bic   x9, x9, #4
  msr   sctlr_el1, x9
  isb

  // 10. Clean+Invalidate every D-Cache level to LoC by set/way (CCIDX-aware, pure regs x0..x11)
  //     Evicts all remaining dirty UEFI heap/stack/page-table lines before MMU off!
  dmb   sy
  mrs   x0, clidr_el1
  and   x3, x0, #0x7000000      // LoC << 24
  lsr   x3, x3, #23             // LoC * 2
  cbz   x3, L_CiswDone
  mrs   x1, id_aa64mmfr2_el1
  ubfx  x8, x1, #20, #4         // CCIDX
  mov   x10, #0                 // level * 2
L_CiswLevel:
  add   x2, x10, x10, lsr #1
  lsr   x1, x0, x2
  and   x1, x1, #7              // cache type
  cmp   x1, #2
  b.lt  L_CiswNextLevel         // no data/unified cache
  msr   csselr_el1, x10
  isb
  mrs   x1, ccsidr_el1
  and   x2, x1, #7
  add   x2, x2, #4              // log2(line bytes)
  cbz   x8, L_CiswLegacy
  ubfx  x4, x1, #3, #21         // CCIDX: ways - 1
  ubfx  x7, x1, #32, #24        // CCIDX: sets - 1
  b     L_CiswSets
L_CiswLegacy:
  ubfx  x4, x1, #3, #10         // legacy: ways - 1
  ubfx  x7, x1, #13, #15        // legacy: sets - 1
L_CiswSets:
  clz   w5, w4                  // bit position of way field
L_CiswSetLoop:
  mov   x9, x4
L_CiswWayLoop:
  lsl   x6, x9, x5
  orr   x11, x10, x6
  lsl   x6, x7, x2
  orr   x11, x11, x6
  dc    cisw, x11
  subs  x9, x9, #1
  b.ge  L_CiswWayLoop
  subs  x7, x7, #1
  b.ge  L_CiswSetLoop
L_CiswNextLevel:
  // Drain writebacks from inner cache level before sweeping the next outer level
  dsb   sy
  add   x10, x10, #2
  cmp   x3, x10
  b.gt  L_CiswLevel
L_CiswDone:
  msr   csselr_el1, xzr
  dsb   sy
  isb

  // 11. Disable MMU (M, bit 0), Alignment check (A, bit 1), I-Cache (I, bit 12) & WXN (bit 19),
  //     then flush TLB & I-Cache completely before branching to MMU-off PIC trampoline.
  mrs   x9, sctlr_el1
  bic   x9, x9, #1
  bic   x9, x9, #2
  bic   x9, x9, #0x1000
  bic   x9, x9, #0x80000
  msr   sctlr_el1, x9
  isb
  tlbi  vmalle1
  dsb   sy
  ic    iallu
  dsb   sy
  isb

  // 12. Branch to standalone PIC trampoline at x25 (0xA75FE000) with MMU/C/I OFF
  mov   x0, x23                 // x0 = FdtPa
  mov   x4, x19                 // x4 = 0xA8000000
  br    x25

// Internal helper: dc civac over [x10, x10 + x11). Preserves x14, x15, x19..x28.
L_CivacRange:
  cbz   x11, 2f
  add   x11, x10, x11
  bic   x10, x10, x15
1:
  dc    civac, x10
  add   x10, x10, x14
  cmp   x10, x11
  b.lo  1b
  dsb   sy
2:
  ret

// 100% self-contained position-independent final trampoline executed at 0xA75FE000
.balign 16
L_DirectTrampoline:
  dsb   sy
  isb
  mov   x1, xzr
  mov   x2, xzr
  mov   x3, xzr
  br    x4
.balign 16
L_DirectTrampolineEnd:
L_DirectEnterEnd:
