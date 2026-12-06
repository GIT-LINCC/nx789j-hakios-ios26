#ifndef _VISOR_UI_H_
#define _VISOR_UI_H_

#include <Uefi.h>

typedef struct {
  UINT16  W;
  UINT16  H;
  INT16   Left;
  INT16   Top;
  UINT16  AdvanceQ6;
  UINT32  PixelOffset;
} VISOR_GLYPH;

typedef struct {
  UINT16             Size;
  UINT16             Ascent;
  UINT16             Descent;
  UINT16             LineHeight;
  UINT16             First;
  UINT16             Last;
  const VISOR_GLYPH  *Glyphs;
  const UINT8        *Pixels;
  UINT32             PackedSize;
  UINT32             UnpackedSize;
} VISOR_FONT;

typedef struct {
  UINT16       Width;
  UINT16       Height;
  const UINT8  *Packed;
  UINT32       PackedSize;
  UINT32       UnpackedSize;
} VISOR_ICON;

extern const VISOR_FONT gVisorFontSans;
extern const VISOR_FONT gVisorFontMono;
extern const VISOR_ICON gIconAndroid;
extern const VISOR_ICON gIconApple;
extern const VISOR_ICON gIconPower;

/* Pages & Selection indices */
#define VISOR_PAGE_MAIN       0U   /* 0=Android, 1=iOS, 2=Power Off, 3=Other Modes */
#define VISOR_PAGE_MODES      1U   /* 0=Safe Android (Warm), 1=Recovery, 2=Fastboot, 3=EDL 9008, 4=Reboot, 5=Last Boot Log (RO), 6=Back */
#define VISOR_MAIN_COUNT      4U
#define VISOR_MODES_COUNT     7U
#define VISOR_HIT_DIAG_BADGE     100 /* Page 0 tap on diagnostic summary badge -> opens 36-line RO log modal */
#define VISOR_HIT_PREFLIGHT_CARD 101 /* Page 1 tap on Preflight card -> opens Preflight & GPT Detail (RO) modal */

/* Unified input event (physical key OR touchscreen tap) */
#define VISOR_EV_NONE         0U
#define VISOR_EV_KEY          1U
#define VISOR_EV_TAP          2U

typedef struct {
  UINT32         Type;
  EFI_INPUT_KEY  Key;
  UINT32         TapX;
  UINT32         TapY;
} VISOR_INPUT_EVENT;

typedef BOOLEAN (*VISOR_POLL_EVENT_FN) (OUT VISOR_INPUT_EVENT *EvOut);

typedef struct {
  BOOLEAN  MmioReady;
  BOOLEAN  Ready;
  BOOLEAN  NeedStart;
  BOOLEAN  Hz120Active;
  BOOLEAN  TearModified;
  BOOLEAN  BufIsWc;
  BOOLEAN  Pending;
  UINT32   MeasuredHz;
  UINT32   CtlIdx;
  UINT32   PipeMask;
  UINT32   FlushMask;
  UINT32   OrigSrc0[10];
  UINT32   PipeAddrOff[10];
  UINT32   SavedVsync;
  UINT32   SavedAr;
  UINT32   BufPa[2];
  UINT32   BufBytes;
  UINT32   *Buf[2];
  INT32    Shown;
} VISOR_DPU_CTX;

typedef struct {
  UINT32         *Fb;
  UINT32         Width;
  UINT32         Height;
  UINT32         Stride;
  UINT32         *BackBuf;
  UINT32         *FromBuf;
  UINT32         *TargetBuf;
  UINT32         *SceneIosBuf;   /* Lazily pre-baked monochrome titanium Apple Dark Liquid Glass scene */
  UINT32         *StatusBgBuf;   /* Clean background slice y=2056..2218 for <0.2ms 120Hz status updates */
  UINT32         *TelemBgBuf;    /* Clean background slice y=540..684 for telemetry pill + optional diag badge */
  UINTN          FbPages;
  UINTN          StatusBgPages;
  UINTN          TelemBgPages;
  BOOLEAN        PrecheckOk;
  BOOLEAN        TouchReady;
  BOOLEAN        SceneIosBuilt;
  CHAR8          IosSub[96];
  CHAR8          AndroidSub[96];
  CHAR8          TelemetryPill[96];
  UINT8          DiagSeverity;   /* 0=none, 1=amber warn/trial-fail, 2=crimson XNU panic */
  CHAR8          DiagBadge[96];  /* Optional zero-write RAMOOPS panic / trial-fail summary badge */
  BOOLEAN        PreflightSet;
  BOOLEAN        PreflightDirectReady;
  CHAR8          PreflightLine1[96]; /* Page 1 Direct-Android READY vs Fallback-WDT line */
  CHAR8          PreflightLine2[96]; /* Page 1 LUN 4 GPT Slot A/B tries + VB_A line */
  UINT8          *IconAlpha[3];
  UINT8          *FontCovSans;
  UINT8          *FontCovMono;
  UINT32         CurrentPage;
  UINT32         CurrentSel;
  BOOLEAN        FirstFrameDone;
  BOOLEAN        PressActive;
  INT32          PressBandY0;
  INT32          PressBandY1;
  VISOR_DPU_CTX  Dpu;
} VISOR_UI_CTX;

BOOLEAN
VisorUiInit (
  OUT VISOR_UI_CTX  *Ctx,
  IN  UINT32        *Fb,
  IN  UINT32        Width,
  IN  UINT32        Height,
  IN  UINT32        Stride,
  IN  BOOLEAN       PrecheckOk,
  IN  CONST CHAR8   *PrecheckSub
  );

VOID
VisorUiRender (
  IN OUT VISOR_UI_CTX         *Ctx,
  IN     UINT32               Page,
  IN     UINT32               Sel,
  IN     INT32                CountdownMs,
  IN     INT32                MaxCountdownMs,
  IN     CONST CHAR8          *StatusOverride,
  IN     INT32                ProgressPct,
  IN     BOOLEAN              Animate,
  IN     VISOR_POLL_EVENT_FN  PollEvFn OPTIONAL,
  OUT    VISOR_INPUT_EVENT    *InterruptedEv OPTIONAL,
  OUT    BOOLEAN              *WasInterrupted OPTIONAL
  );

VOID
VisorUiUpdateStatus (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     UINT32        Page,
  IN     UINT32        Sel,
  IN     INT32         CountdownMs,
  IN     INT32         MaxCountdownMs,
  IN     CONST CHAR8   *StatusOverride,
  IN     INT32         ProgressPct
  );

/* Update top telemetry pill text (battery % / charging / slot / retry / direct mode) cleanly */
VOID
VisorUiSetTelemetry (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     CONST CHAR8   *TelemetryText,
  IN     CONST CHAR8   *AndroidSub OPTIONAL,
  IN     CONST CHAR8   *IosSub OPTIONAL,
  IN     BOOLEAN       LiveRepaint
  );

/* Set optional zero-write RAMOOPS / XNU panic diagnostic badge below the top telemetry pill */
VOID
VisorUiSetDiagBadge (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     UINT8         Severity,
  IN     CONST CHAR8   *BadgeText OPTIONAL,
  IN     BOOLEAN       LiveRepaint
  );

/* Set zero-write, zero-heap Page 1 Direct-Android Handoff & Slot-A Preflight status card */
VOID
VisorUiSetPreflight (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     BOOLEAN       DirectReady,
  IN     CONST CHAR8   *Line1 OPTIONAL,
  IN     CONST CHAR8   *Line2 OPTIONAL
  );

/* Render on-demand paginated 12-line read-only Last Boot Log diagnostic modal
 * (supports up to 3 pages x 12 lines = 36 lines, zero allocations, zero writes) */
VOID
VisorUiRenderLogModal (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     UINT8         Severity,
  IN     CONST CHAR8   *HeaderMeta OPTIONAL,
  IN     UINT32        PageIdx,
  IN     UINT32        PageCount,
  IN     UINT32        LineBaseNum,
  IN     UINT32        LineCount,
  IN     CONST CHAR8   *LinesFlat OPTIONAL,
  IN     UINT32        LineStride,
  IN     CONST UINT8   *LineSev OPTIONAL,
  IN     INT32         HighlightIdx,
  IN     BOOLEAN       Animate
  );

/* Touch hit-test inside Last Boot Log modal: -1=Prev page, +1=Next page, 0=Close */
INT32
VisorUiLogModalHitTest (
  IN UINT32  X,
  IN UINT32  Y,
  IN UINT32  PageCount
  );

/* Render zero-write, zero-heap paginated Page 1 tap-to-inspect Preflight & MemoryMap (RO) modal */
VOID
VisorUiRenderPreflightModal (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     BOOLEAN       DirectReady,
  IN     CONST CHAR8   *HeaderMeta OPTIONAL,
  IN     UINT32        PageIdx,
  IN     UINT32        PageCount,
  IN     UINT32        LineCount,
  IN     CONST CHAR8   *LinesFlat OPTIONAL,
  IN     UINT32        LineStride,
  IN     CONST UINT8   *LineTone OPTIONAL,
  IN     BOOLEAN       Animate
  );

/* Lazily pre-bake the iOS Dark Liquid Glass scene after Frame 1 so OLED lights up faster */
VOID
VisorUiWarmupScenes (
  IN OUT VISOR_UI_CTX  *Ctx
  );

/* Live 120Hz system-authentic touch press overlay:
 * - Material Design 3 surfaces -> bounded tonal ink ripple expanding from (Fx, Fy)
 * - Apple Dark Liquid Glass -> .interactive() monochrome luminous sheen + finger-tracking 1px rim catchlight */
VOID
VisorUiRenderPress (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     UINT32        Page,
  IN     UINT32        Sel,
  IN     INT32         HitIdx,
  IN     INT32         Fx,
  IN     INT32         Fy,
  IN     UINT32        ElapsedMs,
  IN     UINT32        Intensity256
  );

/* Cleanly clears active press overlay (or commits pressed band into BackBuf right before a morph) */
VOID
VisorUiEndPress (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     BOOLEAN       CommitToBackBuf
  );

INT32
VisorUiHitTest (
  IN UINT32  Page,
  IN UINT32  X,
  IN UINT32  Y
  );

VOID
VisorUiDeinit (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     BOOLEAN       RevertPanel60Hz
  );

#endif /* _VISOR_UI_H_ */
