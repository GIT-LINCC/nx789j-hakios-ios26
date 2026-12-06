#ifndef _NX_TOUCH_H_
#define _NX_TOUCH_H_

#include <Uefi.h>

typedef struct {
  BOOLEAN  Down;            /* Finger is currently touching screen */
  BOOLEAN  JustDown;        /* Edge: finger touched down on this poll */
  BOOLEAN  JustUp;          /* Edge: finger lifted on this poll */
  BOOLEAN  IsCleanTap;      /* Valid on JustUp: 18..1200ms, <=150px, 1-finger, debounced */
  BOOLEAN  MultiTouchSeen;  /* TRUE if >=2 active contacts were observed during this gesture */
  UINT32   FingerCount;     /* Active finger count in latest valid frame */
  UINT32   X;               /* Current (or lift) X in [0..FbWidth-1] */
  UINT32   Y;               /* Current (or lift) Y in [0..FbHeight-1] */
  UINT32   DownX;           /* Initial contact X */
  UINT32   DownY;           /* Initial contact Y */
  UINT64   DownUs;          /* Microsecond timestamp when finger touched down */
  UINT64   NowUs;           /* Current microsecond timestamp */
} NX_TOUCH_LIVE;

BOOLEAN
NxTouchInit (
  IN UINT32  FbWidth,
  IN UINT32  FbHeight
  );

/* Non-blocking 250Hz live touch state poller (DOWN / MOVE / UP + clean tap detection) */
BOOLEAN
NxTouchPollLive (
  OUT NX_TOUCH_LIVE  *Out
  );

/* Convenience wrapper: returns TRUE only on clean finger-up tap */
BOOLEAN
NxTouchPollTap (
  OUT UINT32  *TapX,
  OUT UINT32  *TapY
  );

VOID
NxTouchDeinit (
  VOID
  );

#endif /* _NX_TOUCH_H_ */
