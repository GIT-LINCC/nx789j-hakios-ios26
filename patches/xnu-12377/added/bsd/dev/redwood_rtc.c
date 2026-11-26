/*
 * redwood_rtc.c -- NX789J (SM8750) Trial-108 4-in-1 strictly read-only Stage 1 hardware probe:
 *
 *   1. Step 24 PMK8550 RTC (PPID 0x061) & SDAM (PPID 0x071 + 0x070 ref) -> hw.nx789j_rtc_stats
 *   2. Step 22 Bluetooth QCC2072 (LUN 4 bluetooth_b/a FAT + PM8550VE@5 0x58a/0x58d + TLMM + GCC/SE14)
 *      -> hw.nx789j_bt_probe
 *   3. Step 27 RedMagic side gaming slider switch (TLMM gpio198/199) -> hw.nx789j_rm_stats
 *   4. Step 27 RedMagic cooling fan (TLMM gpio210/183 + PM8550@1 0x190 + 0x1e8..0x1ef, hard-skip 0x1ee)
 *      -> merged into hw.nx789j_rm_stats
 *
 * ABSOLUTE ZERO-WRITE & REDLINE GUARANTEES:
 *   - ARB_CHNLS_PHYS (0x0c500000) is NEVER mapped; COMMAND_WRITE does not exist in this file.
 *   - Sole MMIO write is SPMI v7 observer COMMAND_READ (1u << 27) under redwood_spmi_lock().
 *   - ZERO writes to RTC, SDAM, PMIC, TLMM, GCC, HSUART, or any power rail (s7i untouched).
 *   - PPID 0x1ee (flash LED) is HARD-SKIPPED (zero SPMI transfers).
 *   - hsuart0@0x898000 is mapped/read ONLY when wrap2 s_ahb & m_ahb CLK_OFF == 0.
 *   - ZERO ml_io_unmap() calls (ml_io_unmap=0).
 *   - Default ON on SM8750 (0 B cmdline cost); periph_probe=0 disables all 4 probes.
 */

#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_putc(char c);
extern bool hakios_soc_is_sm8750(void);

extern int redwood_bt_fat_info(char *part_out, size_t part_cap, uint32_t *fat_bits_out, uint32_t *bps_out, uint32_t *csz_out, uint32_t *entries_out, bool *has_image_dir_out);
extern int redwood_bt_fat_iter(int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx);
extern int redwood_bt_fat_iter_subdir(const char *subdir, int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx);

void redwood_rtc_init(void);
bool redwood_rtc_read_sec(uint32_t *sec_out);

#define ARB_CORE_PHYS           0x0c400000UL
#define ARB_CORE_SIZE           0x3000UL
#define ARB_CNFG_PHYS           0x0c42d000UL
#define ARB_CNFG_SIZE           0x4000UL
#define ARB_OBSERVER_PHYS       0x0c440000UL
#define ARB_OBSERVER_SIZE       0x8000UL        /* EE 0: 1024 * 0x20 */
#define ARB_SYSTEM              0u

#define ARB_VERSION             0x000UL
#define ARB_VERSION_7           0x70000000u
#define ARB_VERSION_8           0x80000000u
#define ARB_FEATURES            0x004UL
#define ARB_CHANNEL(n)          (0x2000UL + 4UL * (uint32_t)(n))
#define ARB_OWNER(n)            (4UL * (uint32_t)(n))
#define ARB_MAX_CHANNELS        1024u

#define OBSERVER_COMMAND        0x00UL
#define OBSERVER_STATUS         0x08UL
#define OBSERVER_DATA0          0x18UL
#define OBSERVER_DATA1          0x1cUL
#define STATUS_DONE             0x1u
#define STATUS_FAILURE          0x2u
#define STATUS_DENIED           0x4u
#define STATUS_DROPPED          0x8u
#define COMMAND_READ            (1u << 27)
#define TRANSFER_TIMEOUT_US     2000u

#define TLMM_PHYS               0x0f100000UL
#define TLMM_SIZE_SM8750        0x102000UL

#define GCC_PHYS                0x00100000UL
#define GCC_SIZE_PROBE          0x60000UL
#define GCC_QUP2_S6_CBCR        0x1e76cUL
#define GCC_QUP2_S6_RCG         0x1e77cUL
#define GCC_QUP2_M_AHB_CBCR     0x23298UL
#define GCC_QUP2_S_AHB_CBCR     0x2329cUL
#define GCC_QUP2_CORE_CBCR      0x232a0UL
#define GCC_QUP_VOTE            0x52010UL

#define QUP2_SE6_PHYS           0x00898000UL
#define QUP2_SE6_SIZE           0x4000UL

#define PPID_PMK_RTC            0x061u
#define PPID_PMK_SDAM70         0x070u
#define PPID_PMK_SDAM71         0x071u
#define PPID_BT_EN              0x58au
#define PPID_BT_FMD_CLK         0x58du
#define PPID_FAN_PWM_GPIO       0x190u
#define PPID_PM8550_FLASH       0x1eeu

#define PERIPH_PROBE_DEFAULT_DELAY_S 15u
#define PROBE_COLD              __attribute__((noinline, minsize))

static int PROBE_COLD say(const char *fmt, ...) __printflike(1, 2);

static int PROBE_COLD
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
mmio_rd32(vm_offset_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void
spmi_obs_kick_read(vm_offset_t obs_ch, uint8_t reg, uint32_t count)
{
	*(volatile uint32_t *)(obs_ch + OBSERVER_COMMAND) = COMMAND_READ | ((uint32_t)reg << 4) | ((count - 1u) & 0x7u);
}

static size_t PROBE_COLD
buf_append(char *dst, size_t cap, size_t pos, const char *fmt, ...) __printflike(4, 5);

static size_t PROBE_COLD
buf_append(char *dst, size_t cap, size_t pos, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (cap == 0 || pos >= cap - 1u) {
		return pos;
	}
	va_start(ap, fmt);
	n = vsnprintf(dst + pos, cap - pos, fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return pos;
	}
	return ((size_t)n >= cap - pos) ? (cap - 1u) : (pos + (size_t)n);
}

static size_t PROBE_COLD
buf_hex(char *dst, size_t cap, size_t pos, const uint8_t *src, unsigned len, char sep)
{
	for (unsigned i = 0; i < len; i++) {
		if (i != 0 && sep != '\0') {
			pos = buf_append(dst, cap, pos, "%c", sep);
		}
		pos = buf_append(dst, cap, pos, "%02x", (unsigned)src[i]);
	}
	return pos;
}

static LCK_GRP_DECLARE(probe_lck_grp, "nx789j-periph");
static LCK_MTX_DECLARE(probe_lock, &probe_lck_grp);

static vm_offset_t g_arb_core, g_arb_cnfg, g_arb_observer;
static vm_offset_t g_tlmm, g_gcc, g_se14;
static uint32_t g_arb_version, g_arb_channels;
static bool g_arb_ready;

struct spmi_target {
	uint16_t ppid;
	uint16_t apid;
	uint8_t  owner;
	uint8_t  matches;
	uint8_t  type;
	uint8_t  subtype;
	bool     found;
	bool     id_ok;
};

struct pmic_gpio_snap {
	struct spmi_target tgt;
	uint8_t            r08;
	uint8_t            r10;
	uint8_t            r40[7];
	bool               ok;
};

struct tlmm_pin_snap {
	uint16_t gpio;
	bool     valid;
	uint32_t cfg;
	uint32_t io;
};

struct pm8550_lpg_slot {
	uint16_t           ppid;
	bool               skipped_flash;
	struct spmi_target tgt;
	bool               cfg_ok;
	uint8_t            cfg[8];
};

/* All probe state in __bss (zero-initialized -> 0 B file overhead) */
static struct {
	bool               done;
	struct spmi_target rtc;
	struct spmi_target sdam71;
	struct spmi_target sdam70;
	uint8_t            rtc_ctrl0;
	uint8_t            rtc_ctrl1;
	bool               rtc_t0_ok;
	bool               rtc_t1_ok;
	uint32_t           rtc_t0;
	uint32_t           rtc_t1;
	uint32_t           rtc_dt;
	bool               rtc_ticking;
	int64_t            cal_delta;
	uint8_t            sdam71_sz_reg;
	uint32_t           sdam71_bytes;
	bool               sdam71_dump_ok;
	uint8_t            sdam71_bc[4];
	uint32_t           sdam71_nz_count;
	uint32_t           sdam71_bc_le32;
	char               sdam71_nz_map[144];
	uint8_t            sdam70_sz_reg;
	uint32_t           spmi_errors;
} g_rtc;

static struct {
	bool                  done;
	bool                  fat_ok;
	char                  fat_part[16];
	uint32_t              fat_bits;
	uint32_t              fat_bps;
	uint32_t              fat_csz;
	bool                  fat_has_img;
	uint32_t              fat_files;
	uint32_t              fat_dirs;
	uint64_t              fat_bytes;
	char                  fat_list[360];
	bool                  fat_trunc;
	struct pmic_gpio_snap bt_en;
	struct pmic_gpio_snap bt_fmd;
	struct tlmm_pin_snap  pins[5];          /* 18, 24, 25, 26, 27 */
	uint32_t              qup_vote;
	uint32_t              cbcr[4];          /* core, s_ahb, m_ahb, s6 */
	uint32_t              rcg[5];           /* cmd, cfg, m, n, d */
	bool                  se14_read;
	uint32_t              se14[9];          /* fw, hw, ifd, st, p0, p1, dma, out, mclk */
} g_bt;

static struct {
	bool                   done;
	struct tlmm_pin_snap   pins_boot[4];    /* 198, 199, 210, 183 */
	struct pmic_gpio_snap  fan_pwm;
	struct pm8550_lpg_slot lpg[8];          /* 0x1e8..0x1ef */
} g_rm;

static int PROBE_COLD
spmi_read_ro_once(uint16_t apid, uint8_t reg, uint8_t *bytes, uint32_t count)
{
	vm_offset_t ch;
	uint64_t start, interval;
	uint32_t st, data0, data1 = 0;

	if (!g_arb_ready || apid >= g_arb_channels || count == 0 || count > 8u || bytes == NULL) {
		return EINVAL;
	}
	ch = g_arb_observer + 0x8000UL * ARB_SYSTEM + 0x20UL * (uint32_t)apid;
	nanoseconds_to_absolutetime((uint64_t)TRANSFER_TIMEOUT_US * NSEC_PER_USEC, &interval);

	redwood_spmi_lock();
	start = mach_absolute_time();
	while (mach_absolute_time() - start < interval) {
		st = mmio_rd32(ch + OBSERVER_STATUS);
		if (st == 0 || (st & (STATUS_DONE | STATUS_DROPPED | STATUS_FAILURE | STATUS_DENIED))) {
			break;
		}
		__builtin_arm_yield();
	}
	spmi_obs_kick_read(ch, reg, count);
	start = mach_absolute_time();
	do {
		st = mmio_rd32(ch + OBSERVER_STATUS);
	} while (!(st & STATUS_DONE) && mach_absolute_time() - start < interval);
	data0 = mmio_rd32(ch + OBSERVER_DATA0);
	if (count > 4u) {
		data1 = mmio_rd32(ch + OBSERVER_DATA1);
	}
	redwood_spmi_unlock();

	if (!(st & STATUS_DONE)) {
		return ETIMEDOUT;
	}
	if (st & STATUS_DROPPED) {
		return EAGAIN;
	}
	if (st & STATUS_DENIED) {
		return EACCES;
	}
	if (st & STATUS_FAILURE) {
		return EIO;
	}
	for (uint32_t i = 0; i < count; i++) {
		bytes[i] = (uint8_t)((i < 4u ? data0 : data1) >> (8u * (i & 3u)));
	}
	return 0;
}

static int PROBE_COLD
spmi_read_ro(uint16_t apid, uint8_t reg, uint8_t *bytes, uint32_t count)
{
	int err = EIO;
	uint64_t until;

	for (unsigned tries = 0; tries < 10u; tries++) {
		err = spmi_read_ro_once(apid, reg, bytes, count);
		if (err != EAGAIN && err != ETIMEDOUT) {
			break;
		}
		nanoseconds_to_absolutetime(150u * (uint64_t)NSEC_PER_USEC, &until);
		until += mach_absolute_time();
		while (mach_absolute_time() < until) {
			__builtin_arm_yield();
		}
	}
	return err;
}

static bool PROBE_COLD
spmi_find_and_id(uint16_t ppid, struct spmi_target *out)
{
	uint8_t id[2] = { 0, 0 };

	memset(out, 0, sizeof(*out));
	out->ppid = ppid;
	out->owner = 0xffu;
	if (!g_arb_ready) {
		return false;
	}
	for (uint32_t n = 0; n < g_arb_channels; n++) {
		uint32_t map = mmio_rd32(g_arb_core + ARB_CHANNEL(n));
		uint8_t owner;

		if (map == 0 || ((map >> 8) & 0xfffu) != ppid) {
			continue;
		}
		owner = (uint8_t)(mmio_rd32(g_arb_cnfg + ARB_OWNER(n)) & 7u);
		out->matches++;
		if (!out->found || owner == ARB_SYSTEM) {
			out->found = true;
			out->apid = (uint16_t)n;
			out->owner = owner;
		}
	}
	if (out->found && spmi_read_ro(out->apid, 0x04u, id, 2u) == 0) {
		out->type = id[0];
		out->subtype = id[1];
		out->id_ok = true;
	}
	return out->found;
}

static void PROBE_COLD
spmi_probe_gpio(const char *tag, const char *label, uint16_t ppid, struct pmic_gpio_snap *out)
{
	char hex[32];

	memset(out, 0, sizeof(*out));
	if (spmi_find_and_id(ppid, &out->tgt) &&
	    spmi_read_ro(out->tgt.apid, 0x08u, &out->r08, 1u) == 0 &&
	    spmi_read_ro(out->tgt.apid, 0x10u, &out->r10, 1u) == 0 &&
	    spmi_read_ro(out->tgt.apid, 0x40u, out->r40, 7u) == 0) {
		out->ok = true;
	}
	hex[0] = '\0';
	(void)buf_hex(hex, sizeof(hex), 0, out->r40, 7u, ' ');
	say("%s: %s(0x%03x) f=%u a=%u o=%u t=%#x s=%#x ok=%u 08=%02x 10=%02x 40..46=%s\n",
	    tag, label, (unsigned)ppid, out->tgt.found ? 1u : 0u, (unsigned)out->tgt.apid,
	    (unsigned)out->tgt.owner, (unsigned)out->tgt.type, (unsigned)out->tgt.subtype,
	    out->ok ? 1u : 0u, (unsigned)out->r08, (unsigned)out->r10, hex);
}

static struct tlmm_pin_snap PROBE_COLD
tlmm_read_pin(uint16_t gpio)
{
	struct tlmm_pin_snap s = { .gpio = gpio, .valid = false, .cfg = 0, .io = 0 };

	if (g_tlmm != 0 && gpio < 256u) {
		vm_offset_t base = g_tlmm + 0x1000UL * (uint32_t)gpio;
		s.cfg = mmio_rd32(base);
		s.io = mmio_rd32(base + 4UL);
		s.valid = true;
	}
	return s;
}

static void PROBE_COLD
tlmm_probe_list(const char *tag, const uint16_t *gpios, const char *const *roles, unsigned count, struct tlmm_pin_snap *out)
{
	static const char *const pulls[4] = { "none", "pd", "keep", "pu" };

	for (unsigned i = 0; i < count; i++) {
		out[i] = tlmm_read_pin(gpios[i]);
		if (!out[i].valid) {
			say("%s: gpio%u UNMAPPED (%s)\n", tag, (unsigned)gpios[i], roles[i]);
			continue;
		}
		uint32_t c = out[i].cfg, io = out[i].io;
		say("%s: gpio%-3u cfg=%#010x io=%#x fn=%u %s %umA %s in=%u out=%u | %s\n",
		    tag, (unsigned)gpios[i], c, io, (c >> 2) & 0xfu, pulls[c & 3u],
		    (((c >> 6) & 7u) + 1u) * 2u, ((c >> 9) & 1u) ? "out" : "in",
		    io & 1u, (io >> 1) & 1u, roles[i]);
	}
}

/* ---- Probe 1: Step 24 PMK8550 RTC (0x061) & SDAM (0x071 / 0x070) --------------------------------- */

static bool PROBE_COLD
rtc_read_stable(uint16_t apid, uint8_t *ctrl_out, uint32_t *sec_out)
{
	uint8_t c = 0, b1[4], b2[4];
	uint32_t s1, s2;

	if (spmi_read_ro(apid, 0x46u, &c, 1u) != 0) {
		return false;
	}
	for (unsigned tries = 0; tries < 5u; tries++) {
		if (spmi_read_ro(apid, 0x48u, b1, 4u) != 0 || spmi_read_ro(apid, 0x48u, b2, 4u) != 0) {
			return false;
		}
		s1 = (uint32_t)b1[0] | ((uint32_t)b1[1] << 8) | ((uint32_t)b1[2] << 16) | ((uint32_t)b1[3] << 24);
		s2 = (uint32_t)b2[0] | ((uint32_t)b2[1] << 8) | ((uint32_t)b2[2] << 16) | ((uint32_t)b2[3] << 24);
		if (s2 >= s1 && (s2 - s1) <= 1u) {
			*ctrl_out = c;
			*sec_out = s2;
			return true;
		}
	}
	return false;
}

static void PROBE_COLD
probe_rtc_sdam(void)
{
	struct spmi_target rtc, sdam71, sdam70;
	uint8_t ctrl0 = 0, ctrl1 = 0, sz71 = 0, sz70 = 0, mem[128];
	uint32_t t0 = 0, t1 = 0, spmi_err = 0, nz = 0, bc_le32 = 0;
	bool t0_ok = false, t1_ok = false, dump_ok = false;
	clock_sec_t cal_sec = 0;
	clock_usec_t cal_usec = 0;
	char nz_map[144];
	size_t nz_pos = 0;

	memset(mem, 0, sizeof(mem));
	nz_map[0] = '\0';

	say("periph-rtc: [1/4] PMK8550 RTC(0x061) & SDAM(0x071/0x070) RO\n");
	spmi_find_and_id(PPID_PMK_RTC, &rtc);
	spmi_find_and_id(PPID_PMK_SDAM71, &sdam71);
	spmi_find_and_id(PPID_PMK_SDAM70, &sdam70);
	say("periph-rtc: 0x061 f=%u a=%u o=%u m=%u t=%#x s=%#x | 0x071 f=%u a=%u o=%u m=%u t=%#x s=%#x | 0x070 f=%u a=%u o=%u t=%#x s=%#x\n",
	    rtc.found ? 1u : 0u, (unsigned)rtc.apid, (unsigned)rtc.owner, (unsigned)rtc.matches, (unsigned)rtc.type, (unsigned)rtc.subtype,
	    sdam71.found ? 1u : 0u, (unsigned)sdam71.apid, (unsigned)sdam71.owner, (unsigned)sdam71.matches, (unsigned)sdam71.type, (unsigned)sdam71.subtype,
	    sdam70.found ? 1u : 0u, (unsigned)sdam70.apid, (unsigned)sdam70.owner, (unsigned)sdam70.type, (unsigned)sdam70.subtype);

	if (rtc.found) {
		t0_ok = rtc_read_stable(rtc.apid, &ctrl0, &t0);
		clock_get_calendar_microtime(&cal_sec, &cal_usec);
		if (t0_ok) {
			delay_for_interval(1500u, NSEC_PER_MSEC);
			t1_ok = rtc_read_stable(rtc.apid, &ctrl1, &t1);
		}
		if (!t0_ok || !t1_ok) {
			spmi_err++;
		}
		say("periph-rtc: 0x061 t0=%u(ok=%u,c=%#x) t1=%u(ok=%u,c=%#x) dt=%u cal=%lld delta=%lld\n",
		    t0, t0_ok ? 1u : 0u, (unsigned)ctrl0, t1, t1_ok ? 1u : 0u, (unsigned)ctrl1,
		    (t0_ok && t1_ok && t1 >= t0) ? (t1 - t0) : 0u,
		    (long long)cal_sec, t0_ok ? ((long long)cal_sec - (long long)t0) : 0LL);
	}

	if (sdam70.found && spmi_read_ro(sdam70.apid, 0x44u, &sz70, 1u) != 0) {
		spmi_err++;
	}

	if (sdam71.found) {
		if (spmi_read_ro(sdam71.apid, 0x44u, &sz71, 1u) != 0) {
			spmi_err++;
		}
		say("periph-rtc: sdam71 0x44=%#x(%uB) sdam70 0x44=%#x(%uB)\n",
		    (unsigned)sz71, (unsigned)sz71 * 32u, (unsigned)sz70, (unsigned)sz70 * 32u);
		dump_ok = true;
		for (unsigned off = 0; off < 128u; off += 8u) {
			if (spmi_read_ro(sdam71.apid, (uint8_t)(0x40u + off), mem + off, 8u) != 0) {
				dump_ok = false;
				spmi_err++;
				memset(mem + off, 0xff, 8u);
			}
		}
		for (unsigned row = 0; row < 128u; row += 16u) {
			char line[128];
			size_t p = buf_append(line, sizeof(line), 0, "periph-rtc: sdam71 %02x:", 0x40u + row);
			for (unsigned j = 0; j < 16u; j++) {
				p = buf_append(line, sizeof(line), p, " %02x", (unsigned)mem[row + j]);
			}
			say("%s\n", line);
		}
		for (unsigned off = 0; off < 128u; off++) {
			if (mem[off] != 0) {
				nz++;
				if (nz_pos < sizeof(nz_map) - 10u) {
					nz_pos = buf_append(nz_map, sizeof(nz_map), nz_pos, "%s%02x:%02x",
					    nz_pos ? "," : "", 0x40u + off, (unsigned)mem[off]);
				}
			}
		}
		bc_le32 = (uint32_t)mem[0x7c] | ((uint32_t)mem[0x7d] << 8) |
		    ((uint32_t)mem[0x7e] << 16) | ((uint32_t)mem[0x7f] << 24);
		say("periph-rtc: sdam71 0xbc..0xbf=%02x %02x %02x %02x (le32=%#010x) nz=%u/128\n",
		    (unsigned)mem[0x7c], (unsigned)mem[0x7d], (unsigned)mem[0x7e], (unsigned)mem[0x7f], bc_le32, nz);
	}

	lck_mtx_lock(&probe_lock);
	g_rtc.rtc = rtc;
	g_rtc.sdam71 = sdam71;
	g_rtc.sdam70 = sdam70;
	g_rtc.rtc_ctrl0 = ctrl0;
	g_rtc.rtc_ctrl1 = ctrl1;
	g_rtc.rtc_t0_ok = t0_ok;
	g_rtc.rtc_t1_ok = t1_ok;
	g_rtc.rtc_t0 = t0;
	g_rtc.rtc_t1 = t1;
	g_rtc.rtc_dt = (t0_ok && t1_ok && t1 >= t0) ? (t1 - t0) : 0u;
	g_rtc.rtc_ticking = (t0_ok && t1_ok && g_rtc.rtc_dt >= 1u && g_rtc.rtc_dt <= 3u);
	g_rtc.cal_delta = t0_ok ? ((int64_t)cal_sec - (int64_t)t0) : 0;
	g_rtc.sdam71_sz_reg = sz71;
	g_rtc.sdam71_bytes = (uint32_t)sz71 * 32u;
	g_rtc.sdam71_dump_ok = dump_ok;
	memcpy(g_rtc.sdam71_bc, &mem[0x7c], 4u);
	g_rtc.sdam71_nz_count = nz;
	g_rtc.sdam71_bc_le32 = bc_le32;
	strlcpy(g_rtc.sdam71_nz_map, nz_map, sizeof(g_rtc.sdam71_nz_map));
	g_rtc.sdam70_sz_reg = sz70;
	g_rtc.spmi_errors = spmi_err;
	g_rtc.done = true;
	lck_mtx_unlock(&probe_lock);
}

/* ---- Probe 2: Step 22 Bluetooth QCC2072 read-only survey ----------------------------------------- */

struct bt_enum_ctx {
	const char *prefix;
	uint32_t    files;
	uint32_t    dirs;
	uint64_t    bytes;
	char        list[360];
	size_t      list_pos;
	bool        trunc;
	char        subdirs[4][24];
	uint32_t    subdir_count;
};

static int
bt_fat_enum_cb(const char *name, uint32_t size, bool is_dir, void *vctx)
{
	struct bt_enum_ctx *ctx = vctx;

	if (is_dir) {
		ctx->dirs++;
		say("periph-bt:   [DIR] %s%s/\n", ctx->prefix, name);
		if (ctx->prefix[0] == '\0' && ctx->subdir_count < 4u) {
			strlcpy(ctx->subdirs[ctx->subdir_count++], name, sizeof(ctx->subdirs[0]));
		}
		return 0;
	}
	ctx->files++;
	ctx->bytes += size;
	say("periph-bt:   [%2u] %s%s (%u B)\n", ctx->files, ctx->prefix, name, size);
	if (!ctx->trunc) {
		char entry[64];
		int elen = snprintf(entry, sizeof(entry), "%s%s:%u", ctx->prefix, name, size);
		size_t sep = ctx->list_pos ? 1u : 0u;
		if (elen > 0 && ctx->list_pos + sep + (size_t)elen < sizeof(ctx->list) - 4u) {
			ctx->list_pos = buf_append(ctx->list, sizeof(ctx->list), ctx->list_pos, "%s%s", sep ? "," : "", entry);
		} else {
			ctx->trunc = true;
		}
	}
	return 0;
}

static void PROBE_COLD
probe_bt_ro(void)
{
	static const uint16_t bt_gpios[5] = { 18u, 24u, 25u, 26u, 27u };
	static const char *const bt_roles[5] = { "sw_ctrl", "uart_cts", "uart_rfr", "uart_tx", "uart_rx" };
	static const uint32_t cbcr_offs[4] = { GCC_QUP2_CORE_CBCR, GCC_QUP2_S_AHB_CBCR, GCC_QUP2_M_AHB_CBCR, GCC_QUP2_S6_CBCR };
	static const uint32_t se14_offs[9] = { 0x68u, 0x6cu, 0x64u, 0x40u, 0xe24u, 0xe28u, 0xc04u, 0x24u, 0x48u };
	char part[16] = "none";
	uint32_t bits = 0, bps = 0, csz = 0, entries = 0;
	bool has_img = false, fat_ok = false, se14_read = false;
	struct bt_enum_ctx ectx;
	struct pmic_gpio_snap bt_en, bt_fmd;
	struct tlmm_pin_snap pins[5];
	uint32_t vote = 0, cbcr[4] = { 0 }, rcg[5] = { 0 }, se14[9] = { 0 };

	memset(&ectx, 0, sizeof(ectx));
	ectx.prefix = "";

	say("periph-bt: [2/4] QCC2072 BT RO (zero BT_EN/rails)\n");
	if (redwood_bt_fat_info(part, sizeof(part), &bits, &bps, &csz, &entries, &has_img) == 0) {
		fat_ok = true;
		say("periph-bt: FAT%u /dev/rufs_%s bps=%u csz=%u dir=%s\n", bits, part, bps, csz, has_img ? "/image/" : "/");
		(void)redwood_bt_fat_iter(bt_fat_enum_cb, &ectx);
		for (uint32_t s = 0; s < ectx.subdir_count; s++) {
			char pfx[32];
			snprintf(pfx, sizeof(pfx), "%s/", ectx.subdirs[s]);
			ectx.prefix = pfx;
			(void)redwood_bt_fat_iter_subdir(ectx.subdirs[s], bt_fat_enum_cb, &ectx);
		}
		say("periph-bt: FAT total=%u files (%llu B) %u dirs\n", ectx.files, (unsigned long long)ectx.bytes, ectx.dirs);
	} else {
		say("periph-bt: bluetooth_b/a FAT unavailable\n");
	}

	spmi_probe_gpio("periph-bt", "BT_EN", PPID_BT_EN, &bt_en);
	spmi_probe_gpio("periph-bt", "BT_FMD", PPID_BT_FMD_CLK, &bt_fmd);
	tlmm_probe_list("periph-bt", bt_gpios, bt_roles, 5u, pins);

	if (g_gcc != 0) {
		vote = mmio_rd32(g_gcc + GCC_QUP_VOTE);
		for (unsigned i = 0; i < 4u; i++) {
			cbcr[i] = mmio_rd32(g_gcc + cbcr_offs[i]);
		}
		for (unsigned i = 0; i < 5u; i++) {
			rcg[i] = mmio_rd32(g_gcc + GCC_QUP2_S6_RCG + 4UL * i);
		}
		say("periph-bt: gcc vote=%#x cbcr(core=%#x sahb=%#x mahb=%#x s6=%#x) rcg(%#x %#x %#x %#x %#x)\n",
		    vote, cbcr[0], cbcr[1], cbcr[2], cbcr[3], rcg[0], rcg[1], rcg[2], rcg[3], rcg[4]);

		/* Clock-gate guard: read hsuart0@0x898000 ONLY if wrap2 s_ahb & m_ahb CLK_OFF == 0 */
		uint32_t cb_sahb = cbcr[1], cb_mahb = cbcr[2];
		if ((cb_sahb & (1u << 31)) == 0u && (cb_mahb & (1u << 31)) == 0u) {
			if (g_se14 == 0) {
				g_se14 = ml_io_map(QUP2_SE6_PHYS, QUP2_SE6_SIZE);
			}
			if (g_se14 != 0) {
				for (unsigned i = 0; i < 9u; i++) {
					se14[i] = mmio_rd32(g_se14 + se14_offs[i]);
				}
				se14_read = true;
				say("periph-bt: se14@898000 fw=%#x(p=%u) hw=%#x ifd=%#x st=%#x p0=%#x p1=%#x dma=%#x out=%#x mclk=%#x\n",
				    se14[0], (se14[0] >> 8) & 0xffu, se14[1], se14[2], se14[3], se14[4], se14[5], se14[6], se14[7], se14[8]);
			}
		} else {
			say("periph-bt: se14@898000 gated (skipped, no bus fault)\n");
		}
	}

	lck_mtx_lock(&probe_lock);
	g_bt.fat_ok = fat_ok;
	strlcpy(g_bt.fat_part, part, sizeof(g_bt.fat_part));
	g_bt.fat_bits = bits;
	g_bt.fat_bps = bps;
	g_bt.fat_csz = csz;
	g_bt.fat_has_img = has_img;
	g_bt.fat_files = ectx.files;
	g_bt.fat_dirs = ectx.dirs;
	g_bt.fat_bytes = ectx.bytes;
	strlcpy(g_bt.fat_list, ectx.list, sizeof(g_bt.fat_list));
	g_bt.fat_trunc = ectx.trunc;
	g_bt.bt_en = bt_en;
	g_bt.bt_fmd = bt_fmd;
	memcpy(g_bt.pins, pins, sizeof(pins));
	g_bt.qup_vote = vote;
	memcpy(g_bt.cbcr, cbcr, sizeof(cbcr));
	memcpy(g_bt.rcg, rcg, sizeof(rcg));
	g_bt.se14_read = se14_read;
	memcpy(g_bt.se14, se14, sizeof(se14));
	g_bt.done = true;
	lck_mtx_unlock(&probe_lock);
}

/* ---- Probe 3 & 4: Step 27 RedMagic side slider + cooling fan ------------------------------------- */

static void PROBE_COLD
probe_redmagic_ro(void)
{
	static const uint16_t rm_gpios[4] = { 198u, 199u, 210u, 183u };
	static const char *const rm_roles[4] = { "sw_gpion", "sw_gpios", "fan_en", "fan_hall" };
	struct tlmm_pin_snap pins[4];
	struct pmic_gpio_snap fan_pwm;
	struct pm8550_lpg_slot lpg[8];

	memset(lpg, 0, sizeof(lpg));
	say("periph-rm: [3-4/4] RM slider(198/199) & fan(210/183 + SID1 0x190/0x1e8..0x1ef) RO\n");
	tlmm_probe_list("periph-rm", rm_gpios, rm_roles, 4u, pins);
	spmi_probe_gpio("periph-rm", "fan_pwm", PPID_FAN_PWM_GPIO, &fan_pwm);

	for (unsigned i = 0; i < 8u; i++) {
		uint16_t ppid = (uint16_t)(0x1e8u + i);
		lpg[i].ppid = ppid;
		if (ppid == PPID_PM8550_FLASH) {
			lpg[i].skipped_flash = true;
			say("periph-rm: 0x1ee HARD-SKIPPED (flash LED)\n");
			continue;
		}
		if (spmi_find_and_id(ppid, &lpg[i].tgt)) {
			char hex[32];
			lpg[i].cfg_ok = (spmi_read_ro(lpg[i].tgt.apid, 0x40u, lpg[i].cfg, 8u) == 0);
			hex[0] = '\0';
			(void)buf_hex(hex, sizeof(hex), 0, lpg[i].cfg, 8u, ' ');
			say("periph-rm: 0x%03x a=%u o=%u m=%u t=%#x s=%#x 40..47=%s\n",
			    (unsigned)ppid, (unsigned)lpg[i].tgt.apid, (unsigned)lpg[i].tgt.owner,
			    (unsigned)lpg[i].tgt.matches, (unsigned)lpg[i].tgt.type, (unsigned)lpg[i].tgt.subtype, hex);
		} else {
			say("periph-rm: 0x%03x unmapped\n", (unsigned)ppid);
		}
	}

	lck_mtx_lock(&probe_lock);
	memcpy(g_rm.pins_boot, pins, sizeof(pins));
	g_rm.fan_pwm = fan_pwm;
	memcpy(g_rm.lpg, lpg, sizeof(lpg));
	g_rm.done = true;
	lck_mtx_unlock(&probe_lock);
}

/* ---- Early read-only SPMI arbiter & PMK8550 RTC channel discovery (Step 24 offline clock) ------- */

static bool g_rtc_fast_probed;
static struct spmi_target g_rtc_fast_tgt;

static bool PROBE_COLD
rtc_ensure_arb_mapped(void)
{
	lck_mtx_lock(&probe_lock);
	if (g_arb_ready) {
		lck_mtx_unlock(&probe_lock);
		return true;
	}
	if (g_arb_core == 0) {
		g_arb_core = ml_io_map(ARB_CORE_PHYS, ARB_CORE_SIZE);
	}
	if (g_arb_cnfg == 0) {
		g_arb_cnfg = ml_io_map(ARB_CNFG_PHYS, ARB_CNFG_SIZE);
	}
	if (g_arb_observer == 0) {
		g_arb_observer = ml_io_map(ARB_OBSERVER_PHYS, ARB_OBSERVER_SIZE);
	}
	if (g_arb_core != 0 && g_arb_cnfg != 0 && g_arb_observer != 0) {
		g_arb_version = mmio_rd32(g_arb_core + ARB_VERSION);
		g_arb_channels = mmio_rd32(g_arb_core + ARB_FEATURES) & 0x7ffu;
		if (g_arb_channels == 0 || g_arb_channels > ARB_MAX_CHANNELS) {
			g_arb_channels = ARB_MAX_CHANNELS;
		}
		if (g_arb_version >= ARB_VERSION_7 && g_arb_version < ARB_VERSION_8) {
			__asm__ volatile ("dmb ishst" ::: "memory");
			g_arb_ready = true;
		}
	}
	lck_mtx_unlock(&probe_lock);
	return g_arb_ready;
}

static bool PROBE_COLD
rtc_ensure_channel(uint16_t *apid_out)
{
	struct spmi_target tgt;

	if (!hakios_soc_is_sm8750()) {
		return false;
	}
	if (!rtc_ensure_arb_mapped()) {
		return false;
	}
	lck_mtx_lock(&probe_lock);
	if (g_rtc.rtc.found) {
		*apid_out = g_rtc.rtc.apid;
		lck_mtx_unlock(&probe_lock);
		return true;
	}
	if (g_rtc_fast_probed) {
		bool found = g_rtc_fast_tgt.found;
		if (found) {
			*apid_out = g_rtc_fast_tgt.apid;
		}
		lck_mtx_unlock(&probe_lock);
		return found;
	}
	lck_mtx_unlock(&probe_lock);

	(void)spmi_find_and_id(PPID_PMK_RTC, &tgt);

	lck_mtx_lock(&probe_lock);
	if (!g_rtc_fast_probed) {
		g_rtc_fast_tgt = tgt;
		g_rtc_fast_probed = true;
	}
	if (g_rtc_fast_tgt.found) {
		*apid_out = g_rtc_fast_tgt.apid;
		lck_mtx_unlock(&probe_lock);
		return true;
	}
	lck_mtx_unlock(&probe_lock);
	return false;
}

/*
 * Step 24: strictly read-only live monotonic seconds from PMK8550 rtc@6100 (PPID 0x061).
 * Available immediately at early boot (before init / SpringBoard) without waiting for
 * the 15s full peripheral survey thread. ZERO PMIC/RTC writes.
 */
bool
redwood_rtc_read_sec(uint32_t *sec_out)
{
	uint16_t apid = 0;
	uint8_t ctrl = 0;
	uint32_t sec = 0;

	if (sec_out == NULL) {
		return false;
	}
	if (!rtc_ensure_channel(&apid)) {
		return false;
	}
	if (!rtc_read_stable(apid, &ctrl, &sec)) {
		return false;
	}
	if ((ctrl & 0x80u) == 0) {
		/* RTC_EN bit is clear: counter is not running; do not return untrusted seconds. */
		return false;
	}
	*sec_out = sec;
	return true;
}

static int
sysctl_nx789j_rtc_sec(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t sec32 = 0;
	uint64_t sec64;

	if (!redwood_rtc_read_sec(&sec32)) {
		return ENXIO;
	}
	sec64 = (uint64_t)sec32;
	return SYSCTL_OUT(req, &sec64, sizeof(sec64));
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_rtc_sec, CTLTYPE_QUAD | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_rtc_sec, "Q", "NX789J PMK8550 RTC read-only monotonic seconds");

/* ---- Sysctls: hw.nx789j_rtc_stats / hw.nx789j_bt_probe / hw.nx789j_rm_stats ---------------------- */

static int PROBE_COLD
sysctl_nx789j_rtc_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[640];
	size_t pos = 0;
	uint8_t live_ctrl = 0;
	uint32_t live_sec = 0;
	bool live_ok = false, rtc_found;
	uint16_t rtc_apid;

	lck_mtx_lock(&probe_lock);
	rtc_found = g_rtc.rtc.found;
	rtc_apid = g_rtc.rtc.apid;
	lck_mtx_unlock(&probe_lock);

	if (rtc_found && g_arb_ready) {
		live_ok = rtc_read_stable(rtc_apid, &live_ctrl, &live_sec);
	}

	lck_mtx_lock(&probe_lock);
	pos = buf_append(buf, sizeof(buf), pos,
	    "state=%s arb=%#x/%u rtc(f=%u,a=%u,o=%u,t=%#x,s=%#x,c0=%#x,c1=%#x,t0=%u,t1=%u,dt=%u,tick=%u,now=%u/%u,cdelta=%lld) "
	    "sdam71(f=%u,a=%u,o=%u,t=%#x,s=%#x,sz=%u/%uB,dmp=%u,nz=%u,bc_bf=0x%08x[%02x%02x%02x%02x]) "
	    "sdam70(f=%u,a=%u,o=%u,sz=%u) err=%u",
	    g_rtc.done ? "done" : "idle", g_arb_version, g_arb_channels,
	    g_rtc.rtc.found ? 1u : 0u, (unsigned)g_rtc.rtc.apid, (unsigned)g_rtc.rtc.owner,
	    (unsigned)g_rtc.rtc.type, (unsigned)g_rtc.rtc.subtype,
	    (unsigned)g_rtc.rtc_ctrl0, (unsigned)g_rtc.rtc_ctrl1,
	    g_rtc.rtc_t0, g_rtc.rtc_t1, g_rtc.rtc_dt, g_rtc.rtc_ticking ? 1u : 0u,
	    live_ok ? 1u : 0u, live_sec, (long long)g_rtc.cal_delta,
	    g_rtc.sdam71.found ? 1u : 0u, (unsigned)g_rtc.sdam71.apid, (unsigned)g_rtc.sdam71.owner,
	    (unsigned)g_rtc.sdam71.type, (unsigned)g_rtc.sdam71.subtype,
	    (unsigned)g_rtc.sdam71_sz_reg, g_rtc.sdam71_bytes, g_rtc.sdam71_dump_ok ? 1u : 0u,
	    g_rtc.sdam71_nz_count, g_rtc.sdam71_bc_le32,
	    (unsigned)g_rtc.sdam71_bc[0], (unsigned)g_rtc.sdam71_bc[1],
	    (unsigned)g_rtc.sdam71_bc[2], (unsigned)g_rtc.sdam71_bc[3],
	    g_rtc.sdam70.found ? 1u : 0u, (unsigned)g_rtc.sdam70.apid, (unsigned)g_rtc.sdam70.owner,
	    (unsigned)g_rtc.sdam70_sz_reg, g_rtc.spmi_errors);
	if (g_rtc.sdam71_nz_map[0] != '\0') {
		pos = buf_append(buf, sizeof(buf), pos, " nz=[%s]", g_rtc.sdam71_nz_map);
	}
	lck_mtx_unlock(&probe_lock);
	return SYSCTL_OUT(req, buf, pos + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_rtc_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_rtc_stats, "A", "NX789J PMK8550 RTC/SDAM RO probe");

static int PROBE_COLD
sysctl_nx789j_bt_probe(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[832];
	size_t pos = 0;

	lck_mtx_lock(&probe_lock);
	pos = buf_append(buf, sizeof(buf), pos,
	    "state=%s fat(ok=%u,part=%s,bits=%u,bps=%u,csz=%u,img=%u,files=%u,dirs=%u,bytes=%llu%s) "
	    "bt_en(f=%u,a=%u,o=%u,t=%#x,s=%#x,r08=%02x,r10=%02x,r40=",
	    g_bt.done ? "done" : "idle", g_bt.fat_ok ? 1u : 0u,
	    g_bt.fat_part[0] ? g_bt.fat_part : "none", g_bt.fat_bits, g_bt.fat_bps, g_bt.fat_csz,
	    g_bt.fat_has_img ? 1u : 0u, g_bt.fat_files, g_bt.fat_dirs,
	    (unsigned long long)g_bt.fat_bytes, g_bt.fat_trunc ? ",trunc" : "",
	    g_bt.bt_en.tgt.found ? 1u : 0u, (unsigned)g_bt.bt_en.tgt.apid, (unsigned)g_bt.bt_en.tgt.owner,
	    (unsigned)g_bt.bt_en.tgt.type, (unsigned)g_bt.bt_en.tgt.subtype,
	    (unsigned)g_bt.bt_en.r08, (unsigned)g_bt.bt_en.r10);
	pos = buf_hex(buf, sizeof(buf), pos, g_bt.bt_en.r40, 7u, ',');
	pos = buf_append(buf, sizeof(buf), pos, ") tlmm(");
	for (unsigned i = 0; i < 5u; i++) {
		pos = buf_append(buf, sizeof(buf), pos, "%sg%u=%#x/%x", i ? "," : "",
		    (unsigned)g_bt.pins[i].gpio, g_bt.pins[i].cfg, g_bt.pins[i].io);
	}
	pos = buf_append(buf, sizeof(buf), pos,
	    ") gcc(v=%#x,c=%u,sa=%u,ma=%u,s6=%u,rcg=%#x/%#x) ",
	    g_bt.qup_vote, (g_bt.cbcr[0] & (1u << 31)) ? 0u : 1u, (g_bt.cbcr[1] & (1u << 31)) ? 0u : 1u,
	    (g_bt.cbcr[2] & (1u << 31)) ? 0u : 1u, (g_bt.cbcr[3] & (1u << 31)) ? 0u : 1u,
	    g_bt.rcg[0], g_bt.rcg[1]);
	if (g_bt.se14_read) {
		pos = buf_append(buf, sizeof(buf), pos, "se14(fw=%#x,p=%u,ifd=%#x,st=%#x,p0=%#x,p1=%#x) ",
		    g_bt.se14[0], (g_bt.se14[0] >> 8) & 0xffu, g_bt.se14[2], g_bt.se14[3], g_bt.se14[4], g_bt.se14[5]);
	} else {
		pos = buf_append(buf, sizeof(buf), pos, "se14=gated ");
	}
	pos = buf_append(buf, sizeof(buf), pos, "fw=[%s]", g_bt.fat_list);
	lck_mtx_unlock(&probe_lock);
	return SYSCTL_OUT(req, buf, pos + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_probe, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bt_probe, "A", "NX789J QCC2072 BT RO probe");

static int PROBE_COLD
sysctl_nx789j_rm_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[768];
	size_t pos = 0;
	struct tlmm_pin_snap live[4];
	static const uint16_t rm_gpios[4] = { 198u, 199u, 210u, 183u };

	for (unsigned i = 0; i < 4u; i++) {
		live[i] = tlmm_read_pin(rm_gpios[i]);
	}

	lck_mtx_lock(&probe_lock);
	pos = buf_append(buf, sizeof(buf), pos,
	    "state=%s sw198(%#x/%x,in=%u,b=%u) sw199(%#x/%x,in=%u,b=%u) "
	    "fan210(%#x/%x,in=%u,out=%u) fan183(%#x/%x,in=%u) "
	    "pwm190(f=%u,a=%u,o=%u,t=%#x,s=%#x,r40=",
	    g_rm.done ? "done" : "idle",
	    live[0].cfg, live[0].io, live[0].io & 1u, g_rm.pins_boot[0].io & 1u,
	    live[1].cfg, live[1].io, live[1].io & 1u, g_rm.pins_boot[1].io & 1u,
	    live[2].cfg, live[2].io, live[2].io & 1u, (live[2].io >> 1) & 1u,
	    live[3].cfg, live[3].io, live[3].io & 1u,
	    g_rm.fan_pwm.tgt.found ? 1u : 0u, (unsigned)g_rm.fan_pwm.tgt.apid, (unsigned)g_rm.fan_pwm.tgt.owner,
	    (unsigned)g_rm.fan_pwm.tgt.type, (unsigned)g_rm.fan_pwm.tgt.subtype);
	pos = buf_hex(buf, sizeof(buf), pos, g_rm.fan_pwm.r40, 7u, ',');
	pos = buf_append(buf, sizeof(buf), pos, ") lpg=[");
	for (unsigned i = 0; i < 8u; i++) {
		const struct pm8550_lpg_slot *sl = &g_rm.lpg[i];
		uint16_t ppid = (uint16_t)(0x1e8u + i);
		if (sl->skipped_flash || ppid == PPID_PM8550_FLASH) {
			pos = buf_append(buf, sizeof(buf), pos, "%s1ee:skip", i ? "," : "");
		} else if (sl->tgt.found) {
			pos = buf_append(buf, sizeof(buf), pos, "%s%03x:a%u/o%u/t%02x/s%02x",
			    i ? "," : "", (unsigned)ppid, (unsigned)sl->tgt.apid,
			    (unsigned)sl->tgt.owner, (unsigned)sl->tgt.type, (unsigned)sl->tgt.subtype);
		} else {
			pos = buf_append(buf, sizeof(buf), pos, "%s%03x:none", i ? "," : "", (unsigned)ppid);
		}
	}
	pos = buf_append(buf, sizeof(buf), pos, "]");
	lck_mtx_unlock(&probe_lock);
	return SYSCTL_OUT(req, buf, pos + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_rm_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_rm_stats, "A", "NX789J RM slider/fan RO probe");

static void PROBE_COLD
periph_probe_thread(void *param, __unused wait_result_t result)
{
	uint32_t delay_s = (uint32_t)(uintptr_t)param;

	if (delay_s > 0) {
		say("periph-probe: t108 4-in-1 RO probe in %u s (0 hw writes)\n", delay_s);
		delay_for_interval(delay_s, NSEC_PER_SEC);
	}

	(void)rtc_ensure_arb_mapped();
	if (g_tlmm == 0) {
		g_tlmm = ml_io_map(TLMM_PHYS, TLMM_SIZE_SM8750);
	}
	if (g_gcc == 0) {
		g_gcc = ml_io_map(GCC_PHYS, GCC_SIZE_PROBE);
	}

	if (g_arb_ready) {
		say("periph-probe: SPMI v7 ready=%u ver=%#x ch=%u tlmm=%u gcc=%u\n",
		    g_arb_ready ? 1u : 0u, g_arb_version, g_arb_channels,
		    g_tlmm != 0 ? 1u : 0u, g_gcc != 0 ? 1u : 0u);
	}

	probe_rtc_sdam();
	probe_bt_ro();
	probe_redmagic_ro();

	say("periph-probe: t108 4-in-1 RO probe DONE (0 hw writes)\n");
	thread_terminate(current_thread());
}

void
redwood_rtc_init(void)
{
	uint32_t enabled = 0, delay_s = PERIPH_PROBE_DEFAULT_DELAY_S;
	uint32_t early_sec = 0;
	thread_t thread;

	if (!hakios_soc_is_sm8750()) {
		return;
	}
	/* Step 24: make read-only hw.nx789j_rtc_sec available immediately before init / SpringBoard. */
	if (redwood_rtc_read_sec(&early_sec)) {
		say("periph-rtc: PMK8550 RO RTC ready early (apid=%u owner=%u sec=%u, 0 hw writes)\n",
		    (unsigned)g_rtc_fast_tgt.apid, (unsigned)g_rtc_fast_tgt.owner, early_sec);
	}
	if (!PE_parse_boot_argn("periph_probe", &enabled, sizeof(enabled))) {
		enabled = 1u;
	}
	if (enabled == 0) {
		return;
	}
	if (PE_parse_boot_argn("periph_probe_delay", &delay_s, sizeof(delay_s)) && delay_s > 120u) {
		delay_s = 120u;
	}
	if (kernel_thread_start(periph_probe_thread, (void *)(uintptr_t)delay_s, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
