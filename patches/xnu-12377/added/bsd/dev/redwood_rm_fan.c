/*
 * redwood_rm_fan.c -- Step 27B: NX789J (RedMagic 10 Pro, SM8750) active cooling centrifugal fan.
 *
 * Verified hardware topology (nx789j-stock.dts + trial-108 hw.nx789j_rm_stats):
 *   - fan,en-gpio    : TLMM gpio210 (0xd2), output-high enable, drive 8 mA (boot: out=0 OFF)
 *   - fan,speed-gpio : TLMM gpio183 (0xb7), Hall-effect tachometer open-drain input (bias-pull-up)
 *   - fan,pwm-gpio   : PM8550@1 GPIO9  (PPID 0x190, APID 611, owner 0, type 0x10, subtype 0x13 LV/MV)
 *                      func1 = LPG PWM output, push-pull, drive-strength=3, power-source=0
 *   - pwms@eb00      : PM8550@1 LPG ch3 (PPID 0x1eb, APID 616, owner 0, type 0x13, subtype 0x0b PWM)
 *                      stock DTS: pwms = <0x873 3 0x9c40> -> 40,000 ns (25 kHz)
 *
 * ABSOLUTE SAFETY REDLINES:
 *   1. DEFAULT OFF (duty=0%, gpio210=0) at boot -- ZERO SPMI/TLMM writes at boot (#262 silent!).
 *   2. PPID 0x1ee (PM8550 Flash LED) is HARD-SKIPPED in channel scans and explicitly forbidden
 *      in every SPMI read/write helper.
 *   3. EVERY SPMI read/write acquires redwood_spmi_lock()/redwood_spmi_unlock() (except panic
 *      quiesce with leaving=true), re-verifies APID->PPID + owner==0 before EVERY write, enforces
 *      a strict per-peripheral register whitelist, and verifies readback after every write (except
 *      self-clearing strobe PWM_SYNC 0x47). Any mismatch fails closed (stops fan, gpio210=0, broken=1).
 *   4. Auto-stops immediately on screen-off (hakios_dada_panel_is_off()), shutdown, reboot, and
 *      panic (redwood_rm_fan_quiesce(), interrupt-safe).
 *   5. ZERO ml_io_unmap() calls; 0 B cmdline growth (default enabled in passive standby on SM8750).
 *
 * Reference algorithms:
 *   - Mainline Linux drivers/leds/rgb/leds-qcom-lpg.c (lpg_calc_freq, lpg_calc_duty, lpg_apply +
 *     LPG PWM hardware bug double-write of PWM_VALUE after PWM_ENABLE_CONTROL)
 *   - Mainline Linux drivers/pinctrl/qcom/pinctrl-spmi-gpio.c (LV/MV subtype 0x13 mux/config)
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/hakios_rpmh.h>
#include <sys/kauth.h>
#include <sys/proc.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_putc(char c);
extern bool hakios_soc_is_sm8750(void);
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
extern int redwood_battery_temperature(void) __attribute__((weak));
extern int hakios_dada_cpu_soc_temp_dc(void) __attribute__((weak));

void redwood_rm_fan_init(void);
void redwood_rm_fan_quiesce(void);
int redwood_rm_fan_active_duty(void);

static int say(const char *fmt, ...) __printflike(1, 2);

static int
say(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	for (const char *c = line; *c != '\0'; c++) {
		loader_log_putc(*c);
	}
	printf("%s", line);
	return n;
}

static inline uint32_t
mmio_rd(vm_offset_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void
mmio_wr(vm_offset_t addr, uint32_t val)
{
	*(volatile uint32_t *)addr = val;
}

static inline void
hw_dsb(void)
{
#if defined(__aarch64__)
	__asm__ volatile ("dsb sy" ::: "memory");
#else
	__sync_synchronize();
#endif
}

/* ---- Hardware constants (SM8750 SPMI Arbiter v7 + TLMM + PM8550@1) ------------------------------- */

#define ARB_CORE_PHYS           0x0c400000UL
#define ARB_CORE_SIZE           0x3000UL
#define ARB_CNFG_PHYS           0x0c42d000UL
#define ARB_CNFG_SIZE           0x4000UL
#define ARB_OBSERVER_PHYS       0x0c440000UL
#define ARB_OBSERVER_SIZE       0x8000UL
#define ARB_CHNLS_PHYS          0x0c500000UL
#define ARB_CHNLS_STRIDE        0x1000UL
#define ARB_SYSTEM              0u

#define ARB_VERSION             0x000UL
#define ARB_VERSION_7           0x70000000u
#define ARB_VERSION_8           0x80000000u
#define ARB_FEATURES            0x004UL
#define ARB_CHANNEL(n)          (0x2000UL + 4UL * (uint32_t)(n))
#define ARB_OWNER(n)            (4UL * (uint32_t)(n))
#define ARB_MAX_CHANNELS        1024u

#define CHANNEL_COMMAND         0x00UL
#define CHANNEL_STATUS          0x08UL
#define CHANNEL_WDATA0          0x10UL
#define OBSERVER_DATA0          0x18UL
#define STATUS_DONE             0x1u
#define STATUS_FAILURE          0x2u
#define STATUS_DENIED           0x4u
#define STATUS_DROPPED          0x8u
#define COMMAND_WRITE           (0u << 27)
#define COMMAND_READ            (1u << 27)
#define TRANSFER_TIMEOUT_US     2000u

#define TLMM_PHYS               0x0f100000UL
#define TLMM_SIZE_SM8750        0x102000UL
#define TLMM_CFG(g)             ((vm_offset_t)(g) * 0x1000UL)
#define TLMM_IO(g)              ((vm_offset_t)(g) * 0x1000UL + 4UL)
#define TLMM_GPIO_FAN_PWR       210u            /* 0xd2: fan,en-gpio */
#define TLMM_GPIO_FAN_HALL      183u            /* 0xb7: fan,speed-gpio */
#define TLMM_CFG_PULL_NONE      0u
#define TLMM_CFG_PULL_UP        3u
#define TLMM_CFG_DRV_8MA        (3u << 6)
#define TLMM_CFG_DRV_16MA       (7u << 6)
#define TLMM_CFG_OE             (1u << 9)
#define TLMM_CFG_EGPIO_PRESENT  (1u << 11)      /* SM8750 eGPIO-capable pad (boot cfg 0x801) */
#define TLMM_CFG_EGPIO_ENABLE   (1u << 12)      /* SM8750 MUST set bit 12 so APPS TLMM owns pad! */
#define TLMM_IO_IN              (1u << 0)
#define TLMM_IO_OUT             (1u << 1)

/* PM8550@1 (SID 1) SPMI peripherals */
#define PPID_FAN_PWM_GPIO       0x190u          /* PM8550 GPIO9 */
#define PPID_FAN_LPG            0x1ebu          /* PM8550 pwms@eb00 (LPG ch3) */
#define PPID_PM8550_FLASH       0x1eeu          /* FORBIDDEN: Flash LED module -- HARD-SKIP! */

/* PMIC GPIO LV/MV registers (drivers/pinctrl/qcom/pinctrl-spmi-gpio.c) */
#define PMIC_REG_TYPE           0x04u
#define PMIC_REG_SUBTYPE        0x05u
#define PMIC_GPIO_TYPE          0x10u
#define PMIC_GPIO_SUBTYPE_LV_MIN 0x10u
#define PMIC_GPIO_SUBTYPE_MV_MAX 0x15u
#define PMIC_GPIO_MODE_CTL      0x40u           /* 0=input, 1=output */
#define PMIC_GPIO_DIG_VIN_CTL   0x41u           /* power-source 0..2 */
#define PMIC_GPIO_DIG_PULL_CTL  0x42u           /* 4=pull-down, 5=disable */
#define PMIC_GPIO_OUT_SRC_CTL   0x44u           /* LV/MV: [7]=invert, [3:0]=func (2=func1) */
#define PMIC_GPIO_DIG_OUT_CTL   0x45u           /* [5:4]=buf(0=CMOS), [1:0]=drv(1=DT strength 3 LOW) */
#define PMIC_GPIO_EN_CTL        0x46u           /* [7]=master enable */

/* QCOM LPG / PWM registers (drivers/leds/rgb/leds-qcom-lpg.c) */
#define LPG_TYPE_PWM            0x13u
#define LPG_SUBTYPE_PWM         0x0bu
#define LPG_SUBTYPE_HI_RES_PWM  0x0cu
#define LPG_SIZE_CLK_REG        0x41u
#define LPG_PREDIV_CLK_REG      0x42u
#define PWM_TYPE_CONFIG_REG     0x43u
#define  LPG_ENABLE_GLITCH_REM  (1u << 5)
#define PWM_VALUE_LSB_REG       0x44u
#define PWM_VALUE_MSB_REG       0x45u
#define PWM_ENABLE_CONTROL_REG  0x46u
#define  LPG_EN_OUTPUT          (1u << 7)
#define  LPG_EN_BUF_TRISTATE    (1u << 5)
#define  LPG_EN_SRC_PWM         (1u << 2)
#define PWM_SYNC_REG            0x47u
#define  LPG_SYNC_PWM           (1u << 0)

#define FAN_PWM_PERIOD_NS       40000ULL        /* nx789j-stock.dts: pwms = <0x873 3 0x9c40> (25 kHz) */
#define FAN_PWR_STABILIZE_MS    100u            /* stock soc_fan.ko fan_level_set: msleep(100) after en-gpio=1 */
#define FAN_TACH_PULSES_PER_REV 3u              /* stock soc_fan.ko fan_speed_show: count * 40 / 500ms -> 3 ppr */
#define FAN_TACH_WINDOW_MS      40u             /* 40 ms window (~250 RPM step, 2.5x shorter than 100 ms) */
#define FAN_TACH_SAMPLE_US      100u            /* 4.35x Nyquist oversampling at 23,000 RPM (1,150 Hz) */
#define FAN_TACH_PERIOD_TICKS   10u             /* sample tach every 10 s while running (~0.4% vs 10% CPU) */

/* ---- Pure LPG frequency & duty calculation (verbatim mainline leds-qcom-lpg.c) ------------------ */

struct fan_lpg_cfg {
	uint8_t  subtype;
	uint8_t  clk_sel;
	uint8_t  pre_div_sel;
	uint8_t  pre_div_exp;
	uint8_t  res_sel;
	uint8_t  size_clk_reg;
	uint8_t  prediv_clk_reg;
	uint16_t pwm_max;
	uint64_t actual_period_ns;
};

static uint32_t
u64_ilog2(uint64_t v)
{
	uint32_t r = 0;

	while (v > 1ULL) {
		v >>= 1;
		r++;
	}
	return r;
}

static bool
fan_lpg_calc_freq(uint8_t subtype, uint64_t period_ns, struct fan_lpg_cfg *out)
{
	static const uint32_t clk_std[4] = { 0u, 1024u, 32768u, 19200000u };
	static const uint32_t clk_hires[5] = { 0u, 1024u, 32768u, 19200000u, 76800000u };
	static const uint32_t pre_divs[4] = { 1u, 3u, 5u, 6u };
	/*
	 * Official NX789J stock leds-qcom-lpg.ko (.rodata.cst4 lpg_pwm_resolution = { 9 })
	 * uses 9-bit resolution exclusively for LPG_SUBTYPE_PWM (0x0b), always writing
	 * SIZE_CLK_REG (0x41) = clk_sel | 0x04 (pwm_max = 511, actual_period_ns = 26,615 ns
	 * for 40,000 ns target with clk=19.2 MHz, pre_div=1, exp=0).
	 */
	static const uint32_t res_std[1] = { 9u };
	static const uint32_t res_hires[8] = { 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u };
	const uint32_t *clk_arr;
	const uint32_t *res_arr;
	uint32_t clk_len, res_cnt;
	uint64_t best_err = UINT64_MAX;
	uint64_t best_period = 0;
	uint32_t best_clk = 0, best_div = 0, best_m = 0, best_res = 0;
	uint64_t min_period;

	if (out == NULL || (subtype != LPG_SUBTYPE_PWM && subtype != LPG_SUBTYPE_HI_RES_PWM)) {
		return false;
	}
	if (subtype == LPG_SUBTYPE_HI_RES_PWM) {
		clk_arr = clk_hires;
		clk_len = 5u;
		res_arr = res_hires;
		res_cnt = 8u;
	} else {
		clk_arr = clk_std;
		clk_len = 4u;
		res_arr = res_std;
		res_cnt = 1u;
	}
	min_period = (1000000000ULL * ((1ULL << res_arr[0]) - 1ULL)) / clk_arr[clk_len - 1u];
	if (period_ns <= min_period) {
		return false;
	}

	for (uint32_t i = 0; i < res_cnt; i++) {
		uint64_t resolution = (1ULL << res_arr[i]) - 1ULL;
		for (uint32_t clk_sel = 1u; clk_sel < clk_len; clk_sel++) {
			uint64_t num = period_ns * (uint64_t)clk_arr[clk_sel];
			for (uint32_t div = 0; div < 4u; div++) {
				uint64_t denom = 1000000000ULL * (uint64_t)pre_divs[div] * resolution;
				uint64_t ratio, actual, err;
				uint32_t m;

				if (num < denom) {
					continue;
				}
				ratio = num / denom;
				m = u64_ilog2(ratio);
				if (m > 7u) {
					m = 7u;
				}
				actual = (denom * (1ULL << m) + clk_arr[clk_sel] - 1ULL) / clk_arr[clk_sel];
				if (actual > period_ns) {
					continue;
				}
				err = period_ns - actual;
				if (err < best_err) {
					best_err = err;
					best_clk = clk_sel;
					best_div = div;
					best_m = m;
					best_res = i;
					best_period = actual;
				}
			}
		}
	}
	if (best_clk == 0) {
		return false;
	}
	out->subtype = subtype;
	out->clk_sel = (uint8_t)best_clk;
	out->pre_div_sel = (uint8_t)best_div;
	out->pre_div_exp = (uint8_t)best_m;
	if (subtype == LPG_SUBTYPE_HI_RES_PWM) {
		out->res_sel = (uint8_t)best_res;
		out->size_clk_reg = (uint8_t)((best_clk & 0x7u) | ((best_res & 0x7u) << 4));
	} else {
		/* LPG_SUBTYPE_PWM (0x0b): bit 2 = 1 selects 9-bit PWM size (matches leds-qcom-lpg.ko). */
		out->res_sel = 1u;
		out->size_clk_reg = (uint8_t)((best_clk & 0x3u) | 0x04u);
	}
	out->prediv_clk_reg = (uint8_t)(((best_div & 0x3u) << 5) | (best_m & 0x7u));
	out->pwm_max = (uint16_t)((1u << res_arr[best_res]) - 1u);
	out->actual_period_ns = best_period;
	return true;
}

static uint16_t
fan_lpg_calc_duty(const struct fan_lpg_cfg *cfg, uint32_t duty_pct, uint64_t period_ns)
{
	static const uint32_t clk_std[4] = { 0u, 1024u, 32768u, 19200000u };
	static const uint32_t clk_hires[5] = { 0u, 1024u, 32768u, 19200000u, 76800000u };
	static const uint32_t pre_divs[4] = { 1u, 3u, 5u, 6u };
	uint64_t clk_rate, eff_period_ns, duty_ns, denom, val;

	if (cfg == NULL || duty_pct == 0) {
		return 0;
	}
	if (duty_pct >= 100u) {
		return cfg->pwm_max;
	}
	clk_rate = (cfg->subtype == LPG_SUBTYPE_HI_RES_PWM) ?
	    clk_hires[cfg->clk_sel] : clk_std[cfg->clk_sel];
	/* Scale against actual achieved LPG period (e.g. 26,615 ns for 9-bit) so 1..99% is linear. */
	eff_period_ns = (cfg->actual_period_ns != 0) ? cfg->actual_period_ns : period_ns;
	duty_ns = (eff_period_ns * (uint64_t)duty_pct) / 100ULL;
	denom = 1000000000ULL * (uint64_t)pre_divs[cfg->pre_div_sel] * (1ULL << cfg->pre_div_exp);
	if (denom == 0) {
		return 0;
	}
	val = (duty_ns * clk_rate) / denom;
	if (val > cfg->pwm_max) {
		val = cfg->pwm_max;
	}
	return (uint16_t)val;
}

static uint32_t
fan_tach_calc_rpm(uint32_t edges, uint32_t window_ms)
{
	if (window_ms == 0 || FAN_TACH_PULSES_PER_REV == 0) {
		return 0;
	}
	return (uint32_t)(((uint64_t)edges * 60000ULL) /
	    ((uint64_t)window_ms * (uint64_t)FAN_TACH_PULSES_PER_REV));
}

/*
 * Opt-in hysteresis thermal fan curve (pure integer, deci-Celsius, 2.0 C hysteresis):
 *   mode 0 (default): OFF (manual hw.nx789j_fan_duty only, 0% silent boot)
 *   mode 1 (quiet):   38.0 C -> 40%, 42.0 C -> 70%, 45.0 C -> 100% (stop <= 36.0 C)
 *   mode 2 (perf):    35.0 C -> 50%, 39.0 C -> 80%, 42.0 C -> 100% (stop <= 33.0 C)
 * Invalid/corrupt temperatures (<= -200.0 C or > 120.0 C) always fail safe to 0%.
 */
static int
fan_thermal_curve_duty(int mode, int temp_dc, int prev_duty)
{
	int t_low, t_mid, t_high, d_low, d_mid, d_high;

	if (mode != 1 && mode != 2) {
		return 0;
	}
	if (temp_dc <= -2000 || temp_dc > 1200) {
		return 0;
	}
	if (mode == 1) {
		t_low = 380; t_mid = 420; t_high = 450;
		d_low = 40;  d_mid = 70;  d_high = 100;
	} else {
		t_low = 350; t_mid = 390; t_high = 420;
		d_low = 50;  d_mid = 80;  d_high = 100;
	}
	if (temp_dc >= t_high) {
		return d_high;
	}
	if (prev_duty >= d_high && temp_dc >= t_high - 20) {
		return d_high;
	}
	if (temp_dc >= t_mid) {
		return d_mid;
	}
	if (prev_duty >= d_mid && temp_dc >= t_mid - 20) {
		return d_mid;
	}
	if (temp_dc >= t_low) {
		return d_low;
	}
	if (prev_duty > 0 && temp_dc > t_low - 20) {
		return d_low;
	}
	return 0;
}

/*
 * SoC TSENS junction thermal curve (pure integer, deci-Celsius, 4.0 C hysteresis):
 * Reacts immediately to CPU/GPU load spikes minutes before battery temperature rises.
 *   mode 1 (quiet): 68.0 C -> 40%, 76.0 C -> 70%, 82.0 C -> 100% (stop <= 64.0 C)
 *   mode 2 (perf):  58.0 C -> 50%, 66.0 C -> 80%, 74.0 C -> 100% (stop <= 54.0 C)
 * Invalid/unavailable readings (<= -20.0 C or > 130.0 C) fail safe to 0%.
 */
static inline int __attribute__((unused))
fan_soc_thermal_curve_duty(int mode, int soc_dc, int prev_duty)
{
	int t_low, t_mid, t_high, d_low, d_mid, d_high;

	if (mode != 1 && mode != 2) {
		return 0;
	}
	if (soc_dc <= -200 || soc_dc > 1300) {
		return 0;
	}
	if (mode == 1) {
		t_low = 680; t_mid = 760; t_high = 820;
		d_low = 40;  d_mid = 70;  d_high = 100;
	} else {
		t_low = 580; t_mid = 660; t_high = 740;
		d_low = 50;  d_mid = 80;  d_high = 100;
	}
	if (soc_dc >= t_high) {
		return d_high;
	}
	if (prev_duty >= d_high && soc_dc >= t_high - 40) {
		return d_high;
	}
	if (soc_dc >= t_mid) {
		return d_mid;
	}
	if (prev_duty >= d_mid && soc_dc >= t_mid - 40) {
		return d_mid;
	}
	if (soc_dc >= t_low) {
		return d_low;
	}
	if (prev_duty > 0 && soc_dc > t_low - 40) {
		return d_low;
	}
	return 0;
}

static inline int __attribute__((unused))
fan_dual_thermal_curve_duty(int mode, int batt_dc, int soc_dc, int *batt_duty_io, int *soc_duty_io)
{
	int bd = fan_thermal_curve_duty(mode, batt_dc, batt_duty_io != NULL ? *batt_duty_io : 0);
	int sd = fan_soc_thermal_curve_duty(mode, soc_dc, soc_duty_io != NULL ? *soc_duty_io : 0);

	if (batt_duty_io != NULL) {
		*batt_duty_io = bd;
	}
	if (soc_duty_io != NULL) {
		*soc_duty_io = sd;
	}
	return (sd > bd) ? sd : bd;
}

/* ---- Pure v54 fan policy (manual override + screen-off thermal curve) ---- */
static inline int __attribute__((unused))
fan_effective_duty_v54(int manual_duty, int auto_mode, int auto_duty)
{
	/*
	 * v54 policy:
	 *   1. Manual constant mode (manual_duty > 0): strictly obeys manual_duty,
	 *      ignoring thermal curves AND screen on/off state until user stops or
	 *      switches back to auto mode.
	 *   2. Auto thermal mode (auto_mode > 0 && manual_duty == 0): follows battery
	 *      + SoC dual thermal hysteresis curve regardless of screen on/off state.
	 *   3. OFF (manual_duty == 0 && auto_mode == 0): 0% silent.
	 */
	if (manual_duty > 0) {
		return (manual_duty > 100) ? 100 : manual_duty;
	}
	if (auto_mode > 0 && auto_duty > 0) {
		return (auto_duty > 100) ? 100 : auto_duty;
	}
	return 0;
}

static inline uint32_t __attribute__((unused))
fan_idle_wait_ms_v54(bool panel_off, int auto_mode, int manual_duty)
{
	/*
	 * Idle poll interval when !g_running:
	 *   - Full OFF (auto_mode == 0 && manual_duty == 0): 10 s deep sleep (0.1 Hz).
	 *   - Screen-off auto thermal standby (panel_off && auto_mode > 0): 5 s
	 *     thermal sampling (balances dark-screen power and timely cooling).
	 *   - Screen-on auto/manual standby: 1 s poll.
	 */
	if (auto_mode <= 0 && manual_duty <= 0) {
		return 10000u;
	}
	if (panel_off) {
		return 5000u;
	}
	return 1000u;
}
/* ---- End pure v54 fan policy ---- */

/* ---- Driver state & SPMI safety helpers ---------------------------------------------------------- */

struct fan_periph {
	const char *name;
	uint16_t    ppid;
	uint16_t    apid;
	uint8_t     owner;
	uint8_t     type;
	uint8_t     subtype;
	bool        found;
	bool        writable;
	vm_offset_t write_ch;
};

static LCK_GRP_DECLARE(fan_lck_grp, "nx789j-fan");
static LCK_MTX_DECLARE(fan_lock, &fan_lck_grp);

static vm_offset_t g_arb_core, g_arb_cnfg, g_arb_observer, g_tlmm;
static uint32_t g_arb_channels;
static bool g_arb_ready;

static struct fan_periph g_pwm_gpio = { .name = "PM8550@1 GPIO9", .ppid = PPID_FAN_PWM_GPIO };
static struct fan_periph g_lpg      = { .name = "PM8550@1 LPG3",  .ppid = PPID_FAN_LPG };
static struct fan_lpg_cfg g_lpg_cfg;

static uint8_t  g_gpio9_boot[7];
static bool     g_gpio9_boot_valid;
static uint32_t g_pwr_boot_cfg;
static bool     g_pwr_cfg_saved;
static uint32_t g_hall_boot_cfg;
static bool     g_hall_cfg_changed;

static volatile bool     g_leaving;
static volatile bool     g_broken;
static volatile bool     g_ready;
static volatile bool     g_running;
static volatile bool     g_paused_dark;
static volatile bool     g_cfg_dirty;
static volatile int      g_target_duty;         /* user requested 0..100, DEFAULT 0 (OFF) */
static volatile int      g_auto_mode;           /* 0=manual/off (DEFAULT), 1=quiet curve, 2=perf curve */
static volatile int      g_auto_duty;           /* last computed thermal-curve duty 0..100 */
static volatile int      g_auto_batt_duty;      /* independent battery hysteresis state */
static volatile int      g_auto_soc_duty;       /* independent SoC TSENS hysteresis state */
static volatile int      g_last_batt_dc = -2730;
static volatile int      g_last_soc_dc = -2730;
static volatile int      g_active_duty;         /* currently applied 0..100 */
static volatile int      g_max_duty = 100;
static volatile int      g_pwm_invert = 1;      /* stock DTS fan_pwm output-high -> 0x190:0x44=0x82 active-low! */
static volatile uint16_t g_last_pwm_val;
static volatile uint32_t g_rpm;
static volatile uint32_t g_last_pulses;
static volatile uint64_t g_last_tach_ns;
static volatile uint32_t g_starts;
static volatile uint32_t g_stops;
static volatile uint32_t g_spmi_errors;
static int               fan_wake_chan;
static volatile bool     g_wake_pending;

static inline void
spmi_lock_if_live(void)
{
	if (!g_leaving) {
		redwood_spmi_lock();
	}
}

static inline void
spmi_unlock_if_live(void)
{
	if (!g_leaving) {
		redwood_spmi_unlock();
	}
}

static void
spin_us(uint32_t us)
{
	uint64_t until;

	nanoseconds_to_absolutetime((uint64_t)us * NSEC_PER_USEC, &until);
	until += mach_absolute_time();
	while (mach_absolute_time() < until) {
		__builtin_arm_yield();
	}
}

static void
wait_ms(uint32_t ms)
{
	if (g_leaving) {
		spin_us(ms * 1000u);
	} else {
		delay_for_interval(ms, NSEC_PER_MSEC);
	}
}

static void
fan_signal_worker(void)
{
	if (g_leaving) {
		return;
	}
	lck_mtx_lock(&fan_lock);
	g_wake_pending = true;
	wakeup(&fan_wake_chan);
	lck_mtx_unlock(&fan_lock);
}

void redwood_rm_fan_panel_wake(void);
void
redwood_rm_fan_panel_wake(void)
{
	if (!g_ready || g_leaving || !ml_get_interrupts_enabled()) {
		return;
	}
	fan_signal_worker();
}

int
redwood_rm_fan_active_duty(void)
{
	if (!g_running || g_leaving) {
		return 0;
	}
	int duty = g_active_duty;
	return (duty < 0) ? 0 : (duty > 100 ? 100 : duty);
}

static void
fan_wait_interruptible(uint32_t ms)
{
	struct timespec ts;

	if (g_leaving) {
		return;
	}
	ts.tv_sec = (time_t)(ms / 1000u);
	ts.tv_nsec = (long)((ms % 1000u) * NSEC_PER_MSEC);
	lck_mtx_lock(&fan_lock);
	if (!g_wake_pending && !g_leaving) {
		(void)msleep(&fan_wake_chan, &fan_lock, PZERO, "rm-fan-wait", &ts);
	}
	g_wake_pending = false;
	lck_mtx_unlock(&fan_lock);
}

static bool
reg_is_whitelisted(uint16_t ppid, uint8_t reg)
{
	if (ppid == PPID_PM8550_FLASH) {
		return false;   /* HARD-FORBIDDEN: flash LED */
	}
	if (ppid == PPID_FAN_PWM_GPIO) {
		return reg == PMIC_GPIO_MODE_CTL || reg == PMIC_GPIO_DIG_VIN_CTL ||
		    reg == PMIC_GPIO_DIG_PULL_CTL || reg == PMIC_GPIO_OUT_SRC_CTL ||
		    reg == PMIC_GPIO_DIG_OUT_CTL || reg == PMIC_GPIO_EN_CTL;
	}
	if (ppid == PPID_FAN_LPG) {
		return reg == LPG_SIZE_CLK_REG || reg == LPG_PREDIV_CLK_REG ||
		    reg == PWM_TYPE_CONFIG_REG || reg == PWM_VALUE_LSB_REG ||
		    reg == PWM_VALUE_MSB_REG || reg == PWM_ENABLE_CONTROL_REG ||
		    reg == PWM_SYNC_REG;
	}
	return false;
}

static inline uint32_t
tlmm_with_egpio(uint32_t boot_cfg, uint32_t low_bits)
{
	/*
	 * SM8750 (sun) eGPIO rule (verified via stock pinctrl-msm.ko msm_pinmux_set_mux &
	 * hakios_dada_audio.c): when BIT(11) (EGPIO_PRESENT) is set in TLMM_CFG, BIT(12)
	 * (EGPIO_ENABLE) MUST be set to 1 so APPS TLMM owns the physical pad instead of Island!
	 */
	uint32_t egpio = (boot_cfg & TLMM_CFG_EGPIO_PRESENT) ?
	    (TLMM_CFG_EGPIO_PRESENT | TLMM_CFG_EGPIO_ENABLE) : 0u;
	return egpio | low_bits;
}

static void
tlmm_fan_pwr(bool on)
{
	if (g_tlmm == 0) {
		return;
	}
	if (!g_pwr_cfg_saved) {
		g_pwr_boot_cfg = mmio_rd(g_tlmm + TLMM_CFG(TLMM_GPIO_FAN_PWR));
		g_pwr_cfg_saved = true;
	}
	/*
	 * Match pinctrl-msm.ko msm_gpio_direction_output: write TLMM_IO output level FIRST,
	 * then enable OE + EGPIO_ENABLE in TLMM_CFG, followed by DSB SY.
	 */
	mmio_wr(g_tlmm + TLMM_IO(TLMM_GPIO_FAN_PWR), on ? TLMM_IO_OUT : 0u);
	mmio_wr(g_tlmm + TLMM_CFG(TLMM_GPIO_FAN_PWR),
	    tlmm_with_egpio(g_pwr_boot_cfg, TLMM_CFG_PULL_NONE | TLMM_CFG_DRV_8MA | TLMM_CFG_OE));
	hw_dsb();
}

static void
tlmm_hall_configure(bool active)
{
	if (g_tlmm == 0) {
		return;
	}
	if (active) {
		if (!g_hall_cfg_changed) {
			g_hall_boot_cfg = mmio_rd(g_tlmm + TLMM_CFG(TLMM_GPIO_FAN_HALL));
			/* Open-drain Hall sensor needs pull-up input + EGPIO_ENABLE (nx789j-stock.dts). */
			mmio_wr(g_tlmm + TLMM_CFG(TLMM_GPIO_FAN_HALL),
			    tlmm_with_egpio(g_hall_boot_cfg, TLMM_CFG_PULL_UP | TLMM_CFG_DRV_16MA));
			hw_dsb();
			g_hall_cfg_changed = true;
		}
	} else if (g_hall_cfg_changed) {
		mmio_wr(g_tlmm + TLMM_CFG(TLMM_GPIO_FAN_HALL), g_hall_boot_cfg);
		hw_dsb();
		g_hall_cfg_changed = false;
	}
}

static bool
spmi_read_byte(const struct fan_periph *p, uint8_t reg, uint8_t *out)
{
	vm_offset_t ch;
	uint64_t start, interval;
	uint32_t st = 0, data0 = 0;

	if (!g_arb_ready || p == NULL || !p->found || p->ppid == PPID_PM8550_FLASH ||
	    p->apid >= g_arb_channels || out == NULL) {
		return false;
	}
	ch = g_arb_observer + 0x8000UL * ARB_SYSTEM + 0x20UL * (uint32_t)p->apid;
	nanoseconds_to_absolutetime((uint64_t)TRANSFER_TIMEOUT_US * NSEC_PER_USEC, &interval);

	for (unsigned tries = 0; tries < 10u; tries++) {
		spmi_lock_if_live();
		start = mach_absolute_time();
		while (mach_absolute_time() - start < interval) {
			st = mmio_rd(ch + CHANNEL_STATUS);
			if (st == 0 || (st & (STATUS_DONE | STATUS_DROPPED | STATUS_FAILURE | STATUS_DENIED))) {
				break;
			}
			__builtin_arm_yield();
		}
		mmio_wr(ch + CHANNEL_COMMAND, COMMAND_READ | ((uint32_t)reg << 4));
		start = mach_absolute_time();
		do {
			st = mmio_rd(ch + CHANNEL_STATUS);
		} while (!(st & STATUS_DONE) && mach_absolute_time() - start < interval);
		data0 = mmio_rd(ch + OBSERVER_DATA0);
		spmi_unlock_if_live();

		if ((st & STATUS_DONE) && !(st & (STATUS_DROPPED | STATUS_FAILURE | STATUS_DENIED))) {
			*out = (uint8_t)(data0 & 0xffu);
			return true;
		}
		if (!(st & STATUS_DROPPED) && (st & STATUS_DONE)) {
			break;
		}
		spin_us(150u);
	}
	g_spmi_errors++;
	return false;
}

static void
fan_fail_closed(const char *why)
{
	if (!g_broken) {
		g_broken = true;
		say("rm-fan: FAIL-CLOSED (%s): disabling fan permanently for this run\n", why);
	}
	tlmm_fan_pwr(false);
	tlmm_hall_configure(false);
	g_running = false;
	g_active_duty = 0;
	g_rpm = 0;
}

static bool
spmi_write_byte(const struct fan_periph *p, uint8_t reg, uint8_t val, bool verify_readback)
{
	uint64_t start, interval;
	uint32_t st = 0, map, owner;
	uint8_t back = 0xffu;

	if ((g_broken && !g_leaving) || !g_arb_ready || p == NULL || !p->found || !p->writable ||
	    p->write_ch == 0 || p->ppid == PPID_PM8550_FLASH || !reg_is_whitelisted(p->ppid, reg)) {
		if (!g_leaving) {
			fan_fail_closed("spmi write rejected by whitelist/guard");
		}
		return false;
	}
	/* Re-verify APID->PPID mapping and owner==0 before EVERY single SPMI write. */
	map = mmio_rd(g_arb_core + ARB_CHANNEL(p->apid));
	owner = mmio_rd(g_arb_cnfg + ARB_OWNER(p->apid)) & 7u;
	if (((map >> 8) & 0xfffu) != p->ppid || owner != ARB_SYSTEM) {
		if (!g_leaving) {
			fan_fail_closed("arbiter apid/ppid or owner drift before write");
		}
		return false;
	}

	nanoseconds_to_absolutetime((uint64_t)TRANSFER_TIMEOUT_US * NSEC_PER_USEC, &interval);
	for (unsigned tries = 0; tries < 10u; tries++) {
		spmi_lock_if_live();
		start = mach_absolute_time();
		while (mach_absolute_time() - start < interval) {
			st = mmio_rd(p->write_ch + CHANNEL_STATUS);
			if (st == 0 || (st & (STATUS_DONE | STATUS_DROPPED | STATUS_FAILURE | STATUS_DENIED))) {
				break;
			}
			__builtin_arm_yield();
		}
		mmio_wr(p->write_ch + CHANNEL_WDATA0, val);
		mmio_wr(p->write_ch + CHANNEL_COMMAND, COMMAND_WRITE | ((uint32_t)reg << 4));
		start = mach_absolute_time();
		do {
			st = mmio_rd(p->write_ch + CHANNEL_STATUS);
		} while (!(st & STATUS_DONE) && mach_absolute_time() - start < interval);
		spmi_unlock_if_live();

		if ((st & STATUS_DONE) && !(st & (STATUS_DROPPED | STATUS_FAILURE | STATUS_DENIED))) {
			break;
		}
		if (!(st & STATUS_DROPPED) && (st & STATUS_DONE)) {
			g_spmi_errors++;
			if (!g_leaving) {
				say("rm-fan: %s reg %#04x <- %#04x status=%#x\n", p->name, reg, val, st);
				fan_fail_closed("spmi write error");
			}
			return false;
		}
		spin_us(150u);
	}
	if (!(st & STATUS_DONE) || (st & (STATUS_DROPPED | STATUS_FAILURE | STATUS_DENIED))) {
		g_spmi_errors++;
		if (!g_leaving) {
			fan_fail_closed("spmi write timeout/dropped");
		}
		return false;
	}
	if (!verify_readback || g_leaving) {
		return true;
	}
	if (!spmi_read_byte(p, reg, &back)) {
		fan_fail_closed("spmi readback failed");
		return false;
	}
	if (back != val) {
		uint8_t later = back;
		wait_ms(1u);
		(void)spmi_read_byte(p, reg, &later);
		if (later != val) {
			say("rm-fan: %s reg %#04x <- %#04x readback=%#04x (%#04x)\n",
			    p->name, reg, val, back, later);
			fan_fail_closed("spmi readback mismatch");
			return false;
		}
	}
	return true;
}

static bool
fan_apply_gpio9(bool enable_pwm, bool invert)
{
	if (enable_pwm) {
		/*
		 * Official pinctrl-spmi-gpio.ko + nx789j-stock.dts fan_pwm:
		 *   0x41 = 0x00 (power-source 0), 0x42 = 0x05 (bias-disable),
		 *   0x44 = 0x02 | (invert << 7) (func1; 0x82 = inverted active-low PWM, 0x02 = level-5 solid LOW),
		 *   0x45 = 0x01 (CMOS push-pull + DT qcom,drive-strength=<3> -> reg 0x01),
		 *   0x40 = 0x01 (output-enable, input-disable), 0x46 = 0x80 (master enable).
		 */
		uint8_t src = (uint8_t)(0x02u | (invert ? 0x80u : 0x00u));
		return spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_DIG_VIN_CTL, 0x00u, true) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_DIG_PULL_CTL, 0x05u, true) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_OUT_SRC_CTL, src, true) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_DIG_OUT_CTL, 0x01u, true) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_MODE_CTL, 0x01u, true) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_EN_CTL, 0x80u, true);
	}
	/* Restore exact boot capture (trial-108: 00,00,04,00,00,01,80) or safe input/pull-down. */
	if (g_gpio9_boot_valid) {
		return spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_MODE_CTL, g_gpio9_boot[0], !g_leaving) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_DIG_VIN_CTL, g_gpio9_boot[1], !g_leaving) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_DIG_PULL_CTL, g_gpio9_boot[2], !g_leaving) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_OUT_SRC_CTL, g_gpio9_boot[4], !g_leaving) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_DIG_OUT_CTL, g_gpio9_boot[5], !g_leaving) &&
		    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_EN_CTL, g_gpio9_boot[6], !g_leaving);
	}
	return spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_MODE_CTL, 0x00u, !g_leaving) &&
	    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_DIG_PULL_CTL, 0x04u, !g_leaving) &&
	    spmi_write_byte(&g_pwm_gpio, PMIC_GPIO_OUT_SRC_CTL, 0x00u, !g_leaving);
}

static bool
fan_apply_lpg(bool enable, uint16_t pwm_val)
{
	uint8_t lsb = (uint8_t)(pwm_val & 0xffu);
	uint8_t msb = (uint8_t)((pwm_val >> 8) & 0xffu);
	/*
	 * Standalone PWM subtypes (0x0b PWM / 0x0c HI_RES_PWM, verified on NX789J PM8550@1
	 * PPID 0x1eb subtype=0x0b in trial-111) only implement BIT(7) (LPG_EN_OUTPUT=0x80)
	 * in PWM_ENABLE_CONTROL_REG (0x46); bits 5 (BUF_TRISTATE) and 2 (SRC_PWM) are RAZ.
	 */
	uint8_t ctrl = (g_lpg.subtype == LPG_SUBTYPE_PWM || g_lpg.subtype == LPG_SUBTYPE_HI_RES_PWM) ?
	    (enable ? LPG_EN_OUTPUT : 0x00u) :
	    (uint8_t)(LPG_EN_BUF_TRISTATE | LPG_EN_SRC_PWM | (enable ? LPG_EN_OUTPUT : 0u));

	if (enable) {
		/* Mainline leds-qcom-lpg.c lpg_apply() order: */
		if (!spmi_write_byte(&g_lpg, PWM_TYPE_CONFIG_REG, LPG_ENABLE_GLITCH_REM, true) ||
		    !spmi_write_byte(&g_lpg, LPG_SIZE_CLK_REG, g_lpg_cfg.size_clk_reg, true) ||
		    !spmi_write_byte(&g_lpg, LPG_PREDIV_CLK_REG, g_lpg_cfg.prediv_clk_reg, true) ||
		    !spmi_write_byte(&g_lpg, PWM_VALUE_LSB_REG, lsb, true) ||
		    !spmi_write_byte(&g_lpg, PWM_VALUE_MSB_REG, msb, true) ||
		    !spmi_write_byte(&g_lpg, PWM_ENABLE_CONTROL_REG, ctrl, true)) {
			return false;
		}
		/*
		 * Mainline LPG hardware bug workaround: in PWM mode, after enabling PWM_ENABLE_CONTROL,
		 * PWM_VALUE must be written a second time before PWM_SYNC!
		 */
		if (!spmi_write_byte(&g_lpg, PWM_VALUE_LSB_REG, lsb, true) ||
		    !spmi_write_byte(&g_lpg, PWM_VALUE_MSB_REG, msb, true)) {
			return false;
		}
		/* PWM_SYNC is a self-clearing strobe: verify SPMI ACK only. */
		if (!spmi_write_byte(&g_lpg, PWM_SYNC_REG, LPG_SYNC_PWM, false) ||
		    !spmi_write_byte(&g_lpg, PWM_TYPE_CONFIG_REG, 0x00u, true)) {
			return false;
		}
		g_last_pwm_val = pwm_val;
		return true;
	}
	/* Disable LPG output cleanly. */
	g_last_pwm_val = 0;
	return spmi_write_byte(&g_lpg, PWM_ENABLE_CONTROL_REG, ctrl, !g_leaving) &&
	    spmi_write_byte(&g_lpg, PWM_SYNC_REG, LPG_SYNC_PWM, false);
}

static bool
fan_set_hardware(int duty_pct)
{
	if (duty_pct <= 0) {
		bool was_running = g_running;
		(void)fan_apply_lpg(false, 0u);
		(void)fan_apply_gpio9(false, false);
		tlmm_fan_pwr(false);
		tlmm_hall_configure(false);
		g_running = false;
		g_active_duty = 0;
		g_rpm = 0;
		g_last_pulses = 0;
		if (was_running) {
			g_stops++;
			say("rm-fan: stopped (stops=%u)\n", g_stops);
		}
		return true;
	}
	if (!g_ready || g_broken) {
		return false;
	}
	if (duty_pct > g_max_duty) {
		duty_pct = g_max_duty;
	}
	if (duty_pct > 100) {
		duty_pct = 100;
	}

	/*
	 * Official soc_fan.ko fan_level_set() power-on sequence:
	 *   1. Assert TLMM gpio210 (fan,en-gpio) = HIGH FIRST and wait 100 ms for fan rail stabilization.
	 *   2. Program PM8550@1 GPIO9 (0x190) + LPG3 (0x1eb). At 100% with active-low polarity (invert=1),
	 *      match stock Level 5: 0x44=0x02 (non-inverted) + LPG OFF -> constant LOW (100% max speed).
	 */
	bool cold_start = !g_running;
	if (cold_start) {
		tlmm_hall_configure(true);
		tlmm_fan_pwr(true);
		wait_ms(FAN_PWR_STABILIZE_MS);
	}

	bool invert = (g_pwm_invert != 0);
	uint16_t pwm_val = fan_lpg_calc_duty(&g_lpg_cfg, (uint32_t)duty_pct, FAN_PWM_PERIOD_NS);
	if (duty_pct >= 100 && invert) {
		if (!fan_apply_gpio9(true, false) || !fan_apply_lpg(false, 0u)) {
			fan_fail_closed("failed to program level-5 max PWM/GPIO9");
			return false;
		}
		g_last_pwm_val = g_lpg_cfg.pwm_max;
	} else {
		if (!fan_apply_gpio9(true, invert) || !fan_apply_lpg(true, pwm_val)) {
			fan_fail_closed("failed to program PWM/GPIO9");
			return false;
		}
	}
	if (cold_start) {
		uint32_t io210 = g_tlmm ? mmio_rd(g_tlmm + TLMM_IO(TLMM_GPIO_FAN_PWR)) : 0u;
		uint32_t cfg210 = g_tlmm ? mmio_rd(g_tlmm + TLMM_CFG(TLMM_GPIO_FAN_PWR)) : 0u;
		g_starts++;
		say("rm-fan: started duty=%d%% (pwm=%u/%u inv=%d period=%lluns c210=%#x g210=%u/%u starts=%u)\n",
		    duty_pct, (unsigned)g_last_pwm_val, (unsigned)g_lpg_cfg.pwm_max,
		    invert ? 1 : 0, (unsigned long long)g_lpg_cfg.actual_period_ns,
		    cfg210, io210 & 1u, (io210 >> 1) & 1u, g_starts);
	}
	g_running = true;
	g_active_duty = duty_pct;
	return true;
}

static uint32_t
fan_sample_tach_rpm(uint32_t *pulses_out)
{
	uint64_t start, window_abstime, end;
	uint32_t prev, edges = 0;

	if (g_tlmm == 0 || !g_running || g_leaving) {
		if (pulses_out != NULL) {
			*pulses_out = 0;
		}
		return 0;
	}
	nanoseconds_to_absolutetime((uint64_t)FAN_TACH_WINDOW_MS * NSEC_PER_MSEC, &window_abstime);
	start = mach_absolute_time();
	end = start + window_abstime;
	prev = mmio_rd(g_tlmm + TLMM_IO(TLMM_GPIO_FAN_HALL)) & TLMM_IO_IN;
	while (mach_absolute_time() < end && g_running && !g_leaving) {
		uint32_t cur = mmio_rd(g_tlmm + TLMM_IO(TLMM_GPIO_FAN_HALL)) & TLMM_IO_IN;
		/* Match stock soc_fan.ko IRQF_TRIGGER_FALLING on open-drain Hall tachometer. */
		if (prev != 0 && cur == 0) {
			edges++;
		}
		prev = cur;
		spin_us(FAN_TACH_SAMPLE_US);
	}
	if (pulses_out != NULL) {
		*pulses_out = edges;
	}
	{
		uint64_t now_ns = 0;
		absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
		g_last_tach_ns = now_ns;
	}
	return fan_tach_calc_rpm(edges, FAN_TACH_WINDOW_MS);
}

static void
fan_find_periph(struct fan_periph *p)
{
	if (!g_arb_ready || p == NULL || p->ppid == PPID_PM8550_FLASH) {
		return;
	}
	for (uint32_t n = 0; n < g_arb_channels; n++) {
		uint32_t map = mmio_rd(g_arb_core + ARB_CHANNEL(n));
		uint16_t ppid = (uint16_t)((map >> 8) & 0xfffu);
		uint8_t owner;

		/* HARD-SKIP flash LED PPID 0x1ee during table scan! */
		if (map == 0 || ppid == PPID_PM8550_FLASH || ppid != p->ppid) {
			continue;
		}
		owner = (uint8_t)(mmio_rd(g_arb_cnfg + ARB_OWNER(n)) & 7u);
		if (!p->found || owner == ARB_SYSTEM) {
			p->found = true;
			p->apid = (uint16_t)n;
			p->owner = owner;
			p->writable = (owner == ARB_SYSTEM);
		}
	}
	if (p->found) {
		(void)spmi_read_byte(p, PMIC_REG_TYPE, &p->type);
		(void)spmi_read_byte(p, PMIC_REG_SUBTYPE, &p->subtype);
		if (p->writable) {
			p->write_ch = ml_io_map(ARB_CHNLS_PHYS + ARB_CHNLS_STRIDE * (uint32_t)p->apid, ARB_CHNLS_STRIDE);
			if (p->write_ch == 0) {
				p->writable = false;
			}
		}
	}
}

static void
fan_thread(__unused void *param, __unused wait_result_t result)
{
	/*
	 * Pure READ-ONLY discovery at boot: ZERO writes to PMIC/LPG/TLMM until user writes
	 * hw.nx789j_fan_duty > 0. Guarantees 100% silent boot (#262).
	 */
	g_arb_core = ml_io_map(ARB_CORE_PHYS, ARB_CORE_SIZE);
	g_arb_cnfg = ml_io_map(ARB_CNFG_PHYS, ARB_CNFG_SIZE);
	g_arb_observer = ml_io_map(ARB_OBSERVER_PHYS, ARB_OBSERVER_SIZE);
	g_tlmm = ml_io_map(TLMM_PHYS, TLMM_SIZE_SM8750);

	if (g_arb_core != 0 && g_arb_cnfg != 0 && g_arb_observer != 0 && g_tlmm != 0) {
		uint32_t ver = mmio_rd(g_arb_core + ARB_VERSION);
		g_arb_channels = mmio_rd(g_arb_core + ARB_FEATURES) & 0x7ffu;
		if (g_arb_channels == 0 || g_arb_channels > ARB_MAX_CHANNELS) {
			g_arb_channels = ARB_MAX_CHANNELS;
		}
		if (ver >= ARB_VERSION_7 && ver < ARB_VERSION_8) {
			__asm__ volatile ("dmb ishst" ::: "memory");
			g_arb_ready = true;
		}
	}
	if (!g_arb_ready) {
		say("rm-fan: SPMI v7 arbiter unavailable; disabled\n");
		thread_terminate(current_thread());
	}

	fan_find_periph(&g_pwm_gpio);
	fan_find_periph(&g_lpg);

	if (!g_pwm_gpio.found || !g_pwm_gpio.writable ||
	    g_pwm_gpio.type != PMIC_GPIO_TYPE ||
	    g_pwm_gpio.subtype < PMIC_GPIO_SUBTYPE_LV_MIN ||
	    g_pwm_gpio.subtype > PMIC_GPIO_SUBTYPE_MV_MAX) {
		say("rm-fan: PM8550@1 GPIO9(0x190) invalid (f=%u w=%u t=%#x s=%#x); disabled\n",
		    g_pwm_gpio.found ? 1u : 0u, g_pwm_gpio.writable ? 1u : 0u,
		    (unsigned)g_pwm_gpio.type, (unsigned)g_pwm_gpio.subtype);
		thread_terminate(current_thread());
	}
	if (!g_lpg.found || !g_lpg.writable ||
	    g_lpg.type != LPG_TYPE_PWM ||
	    !fan_lpg_calc_freq(g_lpg.subtype, FAN_PWM_PERIOD_NS, &g_lpg_cfg)) {
		say("rm-fan: PM8550@1 LPG3(0x1eb) invalid (f=%u w=%u t=%#x s=%#x); disabled\n",
		    g_lpg.found ? 1u : 0u, g_lpg.writable ? 1u : 0u,
		    (unsigned)g_lpg.type, (unsigned)g_lpg.subtype);
		thread_terminate(current_thread());
	}

	/* Snapshot boot GPIO9 0x40..0x46 read-only so stop restores exact boot state. */
	g_gpio9_boot_valid = true;
	for (uint8_t i = 0; i < 7u; i++) {
		if (!spmi_read_byte(&g_pwm_gpio, (uint8_t)(PMIC_GPIO_MODE_CTL + i), &g_gpio9_boot[i])) {
			g_gpio9_boot_valid = false;
			break;
		}
	}

	g_ready = true;
	say("rm-fan: ready (OFF at boot, 0 hw writes; pwm190=a%u/o%u lpg1eb=a%u/o%u/s%#x "
	    "clk=%u div=%u m=%u max=%u period=%lluns; 0x1ee hard-skipped)\n",
	    (unsigned)g_pwm_gpio.apid, (unsigned)g_pwm_gpio.owner,
	    (unsigned)g_lpg.apid, (unsigned)g_lpg.owner, (unsigned)g_lpg.subtype,
	    (unsigned)g_lpg_cfg.clk_sel, (unsigned)g_lpg_cfg.pre_div_sel,
	    (unsigned)g_lpg_cfg.pre_div_exp, (unsigned)g_lpg_cfg.pwm_max,
	    (unsigned long long)g_lpg_cfg.actual_period_ns);

	uint32_t tach_div = 0;
	while (!g_leaving) {
		bool panel_off = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
		int manual = g_target_duty;
		int auto_mode = g_auto_mode;
		int auto_duty = 0;
		int eff_duty;

		if (g_broken) {
			wait_ms(1000u);
			continue;
		}
		if (manual > 0) {
			/* Manual constant speed ignores thermal curve and screen on/off state. */
			g_auto_batt_duty = 0;
			g_auto_soc_duty = 0;
			auto_duty = 0;
		} else if (auto_mode > 0) {
			/* Auto thermal mode follows dual battery + SoC curve on both screen-on and screen-off. */
			int temp_dc = -2730;
			int soc_dc = (hakios_dada_cpu_soc_temp_dc != NULL) ? hakios_dada_cpu_soc_temp_dc() : -2730;
			int bd = g_auto_batt_duty;
			int sd = g_auto_soc_duty;
			struct hakios_battmgr_telem telem;

			hakios_battmgr_telemetry(&telem);
			if (telem.raw_batt_deci_c > -2000) {
				temp_dc = telem.raw_batt_deci_c;
			} else if (redwood_battery_temperature != NULL) {
				int tc = redwood_battery_temperature();
				if (tc > -200) {
					temp_dc = tc * 10;
				}
			}
			g_last_batt_dc = temp_dc;
			g_last_soc_dc = soc_dc;
			auto_duty = fan_dual_thermal_curve_duty(auto_mode, temp_dc, soc_dc, &bd, &sd);
			g_auto_batt_duty = bd;
			g_auto_soc_duty = sd;
		} else {
			g_auto_batt_duty = 0;
			g_auto_soc_duty = 0;
		}
		g_auto_duty = auto_duty;
		g_paused_dark = false;
		eff_duty = fan_effective_duty_v54(manual, auto_mode, auto_duty);

		lck_mtx_lock(&fan_lock);
		if (eff_duty != g_active_duty || (g_cfg_dirty && eff_duty > 0)) {
			g_cfg_dirty = false;
			(void)fan_set_hardware(eff_duty);
		}
		lck_mtx_unlock(&fan_lock);

		if (g_running && !g_leaving) {
			/* Sample once after spin-up (tick 2), then every 10 s (~0.4% CPU vs 10% prior). */
			if (tach_div == 2u || (tach_div >= FAN_TACH_PERIOD_TICKS && (tach_div % FAN_TACH_PERIOD_TICKS) == 0u)) {
				uint32_t pulses = 0;
				g_rpm = fan_sample_tach_rpm(&pulses);
				g_last_pulses = pulses;
			}
			tach_div++;
			fan_wait_interruptible(1000u);
		} else {
			tach_div = 0;
			/* OFF: 10s deep sleep; dark auto standby: 5s thermal poll; bright standby: 1s. */
			fan_wait_interruptible(fan_idle_wait_ms_v54(panel_off, auto_mode, manual));
		}
	}
	thread_terminate(current_thread());
}

/* ---- Sysctls: hw.nx789j_fan_duty (RW 0..100) + hw.nx789j_fan_stats (RD) ------------------------- */

/* Allow root and SpringBoard (native Control Center module, uid=501) to write fan duty/auto. */
static bool
fan_write_caller_allowed(void)
{
	char pname[32] = "";

	if (suser(kauth_cred_get(), NULL) == 0) {
		return true;
	}
	proc_selfname(pname, sizeof(pname));
	return strcmp(pname, "SpringBoard") == 0;
}

static int
sysctl_nx789j_fan_duty(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_target_duty;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (!fan_write_caller_allowed()) {
		return EPERM;
	}
	if (val < 0 || val > 100) {
		return EINVAL;
	}
	if (!g_ready && val > 0) {
		return ENXIO;
	}
	if (g_broken && val > 0) {
		return EIO;
	}
	g_target_duty = val;
	fan_signal_worker();
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_fan_duty, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_fan_duty, "I", "NX789J cooling fan PWM duty cycle (0=off .. 100, root/SpringBoard)");

static int
sysctl_nx789j_fan_auto(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_auto_mode;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (!fan_write_caller_allowed()) {
		return EPERM;
	}
	if (val < 0 || val > 2) {
		return EINVAL;
	}
	if (!g_ready && val > 0) {
		return ENXIO;
	}
	if (g_broken && val > 0) {
		return EIO;
	}
	g_auto_mode = val;
	if (val == 0) {
		g_auto_duty = 0;
		g_auto_batt_duty = 0;
		g_auto_soc_duty = 0;
	}
	fan_signal_worker();
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_fan_auto, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_fan_auto, "I", "NX789J cooling fan thermal curve mode (0=off/manual, 1=quiet, 2=perf, root/SpringBoard)");

static int
sysctl_nx789j_fan_invert(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_pwm_invert;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val != 0 && val != 1) {
		return EINVAL;
	}
	if (val != g_pwm_invert) {
		g_pwm_invert = val;
		g_cfg_dirty = true;
		fan_signal_worker();
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_fan_invert, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_fan_invert, "I", "NX789J cooling fan PWM polarity invert (1=active-low stock, 0=normal)");

static int
sysctl_nx789j_fan_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[448];
	uint32_t cfg210 = g_tlmm ? mmio_rd(g_tlmm + TLMM_CFG(TLMM_GPIO_FAN_PWR)) : 0u;
	uint32_t io210 = g_tlmm ? mmio_rd(g_tlmm + TLMM_IO(TLMM_GPIO_FAN_PWR)) : 0u;
	uint32_t cfg183 = g_tlmm ? mmio_rd(g_tlmm + TLMM_CFG(TLMM_GPIO_FAN_HALL)) : 0u;
	uint32_t io183 = g_tlmm ? mmio_rd(g_tlmm + TLMM_IO(TLMM_GPIO_FAN_HALL)) : 0u;
	int batt_c = (redwood_battery_temperature != NULL) ? redwood_battery_temperature() : -1;
	int batt_dc = g_last_batt_dc;
	int soc_dc = (hakios_dada_cpu_soc_temp_dc != NULL) ? hakios_dada_cpu_soc_temp_dc() : g_last_soc_dc;
	if (g_running && !g_leaving) {
		uint64_t now_ns = 0;
		absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
		if (now_ns < g_last_tach_ns || now_ns - g_last_tach_ns >= NSEC_PER_SEC) {
			lck_mtx_lock(&fan_lock);
			if (g_running && !g_leaving) {
				uint32_t pulses = 0;
				g_rpm = fan_sample_tach_rpm(&pulses);
				g_last_pulses = pulses;
			}
			lck_mtx_unlock(&fan_lock);
		}
	}
	/* Always refresh live battery telemetry when querying stats (keeps manual/OFF mode temps fresh). */
	{
		struct hakios_battmgr_telem telem;
		hakios_battmgr_telemetry(&telem);
		if (telem.raw_batt_deci_c > -2000) {
			batt_dc = telem.raw_batt_deci_c;
		} else if (batt_dc <= -2000 && batt_c > -200) {
			batt_dc = batt_c * 10;
		}
	}
	int len = snprintf(buf, sizeof(buf),
	    "ready=%u broken=%u duty=%d target=%d auto=%d auto_duty=%d running=%u dark_pause=%u rpm=%u pulses=%u "
	    "starts=%u stops=%u c210=%#x g210=%u/%u c183=%#x g183=%u inv=%d pwm190=a%u/o%u/t%02x/s%02x "
	    "lpg1eb=a%u/o%u/t%02x/s%02x/val%u/%u batt_c=%d batt_dc=%d soc_dc=%d err=%u",
	    g_ready ? 1u : 0u, g_broken ? 1u : 0u, g_active_duty, g_target_duty,
	    g_auto_mode, g_auto_duty,
	    g_running ? 1u : 0u, g_paused_dark ? 1u : 0u, g_rpm, g_last_pulses,
	    g_starts, g_stops, cfg210, io210 & 1u, (io210 >> 1) & 1u, cfg183, io183 & 1u,
	    g_pwm_invert, (unsigned)g_pwm_gpio.apid, (unsigned)g_pwm_gpio.owner,
	    (unsigned)g_pwm_gpio.type, (unsigned)g_pwm_gpio.subtype,
	    (unsigned)g_lpg.apid, (unsigned)g_lpg.owner,
	    (unsigned)g_lpg.type, (unsigned)g_lpg.subtype,
	    (unsigned)g_last_pwm_val, (unsigned)g_lpg_cfg.pwm_max,
	    batt_c, batt_dc, soc_dc, g_spmi_errors);

	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_fan_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_fan_stats, "A", "NX789J RedMagic active cooling fan telemetry");

void
redwood_rm_fan_init(void)
{
	uint32_t enabled = 1u;
	thread_t thread;

	if (!hakios_soc_is_sm8750()) {
		return;
	}
	if (PE_parse_boot_argn("rm_fan", &enabled, sizeof(enabled)) && enabled == 0) {
		return;
	}
	if (kernel_thread_start(fan_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

/* Interrupt-safe shutdown/reboot/panic quiesce: no sleeping locks, stops fan immediately. */
void
redwood_rm_fan_quiesce(void)
{
	g_leaving = true;
	g_wake_pending = true;
	g_target_duty = 0;
	g_auto_mode = 0;
	g_auto_duty = 0;
	g_auto_batt_duty = 0;
	g_auto_soc_duty = 0;
	if (g_running || g_active_duty > 0) {
		(void)fan_apply_lpg(false, 0u);
		(void)fan_apply_gpio9(false, false);
		tlmm_fan_pwr(false);
		tlmm_hall_configure(false);
		g_running = false;
		g_active_duty = 0;
		g_rpm = 0;
	}
}
