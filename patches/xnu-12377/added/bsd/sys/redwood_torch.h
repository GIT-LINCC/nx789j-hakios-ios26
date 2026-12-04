/*
 * /dev/redwood-torch: SM8750 (PM8550 0x1ee) & Redwood (PM8350C 0x2ee) flash LED / torch ioctl contract.
 *
 * Legacy write() remains supported for steady Control Center / AVFlashlight torch (0..1000).
 * Phase M2 adds synchronous hardware-timed flash strobe control (TORCHIOC_FLASH_STROBE) and
 * capability query (TORCHIOC_G_CAPS) with hard kernel-enforced current & safety-timer ceilings:
 *   - Pre-Flash  : <= 300 mA total, hardware FLASH_SAFETY_TIMER armed (20..400 ms)
 *   - Main-Flash : <= 800 mA total (<= 500 mA/ch), dual-LED ch0+ch3 (0x9) per nx789j-stock.dts
 *                  camera-flash1/3, hardware FLASH_SAFETY_TIMER armed (20..400 ms)
 *   - Thermal / fault cutoff: PMIC temp alarm stage, OTST1/OTST2, VPH_LOW, battery < 45 C.
 */
#ifndef _SYS_REDWOOD_TORCH_H_
#define _SYS_REDWOOD_TORCH_H_

#include <stdint.h>
#if defined(__has_include)
#if __has_include(<sys/ioccom.h>)
#include <sys/ioccom.h>
#else
#include <sys/ioctl.h>
#endif
#elif defined(__APPLE__) || defined(XNU_KERNEL_PRIVATE)
#include <sys/ioccom.h>
#else
#include <sys/ioctl.h>
#endif

#define REDWOOD_TORCH_DEVICE            "/dev/redwood-torch"

/* Strobe modes for TORCHIOC_FLASH_STROBE */
#define REDWOOD_TORCH_STROBE_OFF        0u
#define REDWOOD_TORCH_STROBE_PREFLASH   1u  /* <= 300 mA total, hardware safety timer armed */
#define REDWOOD_TORCH_STROBE_MAINFLASH  2u  /* <= 800 mA total (dual-LED ch0+ch3), hardware safety timer armed */

#define REDWOOD_TORCH_MAX_PREFLASH_MA   300u
#define REDWOOD_TORCH_MAX_MAINFLASH_MA  800u
#define REDWOOD_TORCH_MAX_CH_MA         500u
#define REDWOOD_TORCH_MIN_STROBE_MS     20u
#define REDWOOD_TORCH_MAX_STROBE_MS     400u
#define REDWOOD_TORCH_DUAL_LED_MASK     0x9u /* nx789j-stock.dts camera-flash1/3: flash_0 (ch0) + flash_3 (ch3) */

#define REDWOOD_TORCH_CAP_STROBE        (1u << 0)
#define REDWOOD_TORCH_CAP_DUAL_LED      (1u << 1)
#define REDWOOD_TORCH_CAP_SAFETY_TIMER  (1u << 2)
#define REDWOOD_TORCH_CAP_TEMP_GUARD    (1u << 3)

struct redwood_torch_strobe {
	uint32_t mode;          /* REDWOOD_TORCH_STROBE_* */
	uint32_t current_ma;    /* total current across ch_mask in mA (0 = mode default) */
	uint32_t duration_ms;   /* hardware safety timer duration in ms (clamped 20..400 ms) */
	uint32_t ch_mask;       /* 4-bit channel mask (0 = board default: 0x9 on SM8750, 0x1 on redwood) */
};

struct redwood_torch_caps {
	uint32_t version;           /* 1 */
	uint32_t flags;             /* REDWOOD_TORCH_CAP_* */
	uint32_t max_torch_ma;      /* steady torch limit (mA) */
	uint32_t max_preflash_ma;   /* pre-flash limit (mA) */
	uint32_t max_mainflash_ma;  /* main-flash limit (mA) */
	uint32_t max_duration_ms;   /* max hardware safety timer (ms) */
	uint32_t default_ch_mask;   /* default strobe channel mask */
	uint32_t valid_ch_mask;     /* supported channel bits (0x0f) */
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct redwood_torch_strobe) == 16, "redwood_torch_strobe ABI");
_Static_assert(sizeof(struct redwood_torch_caps) == 32, "redwood_torch_caps ABI");
#endif

#define TORCHIOC_FLASH_STROBE           _IOW('T', 1, struct redwood_torch_strobe)
#define TORCHIOC_G_CAPS                 _IOR('T', 2, struct redwood_torch_caps)

#endif /* _SYS_REDWOOD_TORCH_H_ */
