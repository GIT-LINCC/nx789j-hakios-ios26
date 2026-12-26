/*
 * The touch screen of the nubia RedMagic 10 Pro (NX789J, SM8750): a Goodix GT9916 ("Berlin-D")
 * on the SPI bus of serial engine 4 of the first QUP wrapper (qupv3_1_geni_se@ac0000 ->
 * spi@a90000), as a source of touches for /dev/redwood-touch (sys/redwood_input.h). Only with
 * boot-arg nx789jtouch=1: every address below comes from sm8750-nx789j.dtb and SM8750 hardware
 * references.
 *
 *   power    vdd (IOVDD) 1.8 V from LDO4 of PMIC B ("ldob4"), avdd 3.2 V from LDO14 ("ldob14"),
 *            through RPMh (APPS DRV 2 at 0x16520000, RSC version 3, cmd-db at 0x81c60000)
 *   clocks   QUPv3 wrap 1 core/AHB + SE4 (GCC index 0x60 = 96: vote bit 26 in 0x52008, CBCR
 *            0x183cc, RCG2/DFS cmd 0x183dc)
 *   pins     gpio48..51 to SE4 (MISO=48 l0, MOSI=49 l1, CLK=50 l2, CS=51 l3; TLMM function 1),
 *            gpio161 reset (active low), gpio162 interrupt (active low)
 *   SPI      GENI SE4 (0x00a90000) in FIFO mode, polled; with bitbang SPI fallback on gpio48..51
 *            if SE4's FIFO interface is disabled by hypervisor/GSI mode or unresponsive
 *   chip     Goodix GT9916 (Berlin-D): reads firmware version (0x10014) and IC info (0x10070,
 *            v1 or v2 TLV) to locate touch_data_addr and command_address, then polls every 4 ms
 *            (touch_poll_us=N) and posts normalized coordinates (scaled against panel_max_x/y and
 *            fbwidth/fbheight, default 1216 x 2688) via redwood_touch_post().
 *
 * Diagnostic boot-args:
 *   nx789jtouch=1        enable this driver (silent no-op otherwise)
 *   nx789jtouch_step=N   stop before bring-up step N (0=TLMM, 1=GCC, 2=RSC/cmd-db, 3=LDOs,
 *                        4=clocks/SE4, 5=SPI/probe, >=6=run)
 *   nx789jtouch_pause=M  sleep M ms before each diagnostic step (default 0)
 *   nx789jtouch_delay=S  delay S seconds before starting bring-up (default 0)
 *   touch_poll_us=N      polling interval in us (default 2000)
 *   touch_spi_hz=N       GENI SPI clock in Hz (default 1000000, max 20000000)
 *   touch_half_ns=N      bitbang half clock period in ns (default 150)
 *   touch_rate=480       request 480 Hz report rate via command 0xc0
 *   touch_flip=M         bit 0 flips X, bit 1 flips Y
 *   touch_lat=1          emit "tl: c ..." timing records
 */
#ifndef HOST_TOUCH_TEST
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/hakios_rpmh.h>
#include <sys/nx789j_thp.h>
#include <sys/proc.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <vm/memory_types.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>

extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern void redwood_fingerprint_on_touch(uint16_t x_px, uint16_t y_px, uint16_t major_px, bool touch_down)
    __attribute__((weak));
extern boolean_t ml_set_interrupts_enabled(boolean_t enable);
extern kern_return_t kernel_thread_start_priority(thread_continue_t continuation,
    void *parameter, integer_t priority, thread_t *new_thread);

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern uint64_t kvtophys(vm_offset_t va);
extern lck_mtx_t redwood_smmu_lock;
extern kern_return_t thread_terminate(thread_t thread);
extern const char *hakios_soc_device(void);

static bool
touch_is_nx789j_board(void)
{
	const char *dev = hakios_soc_device();

	return dev != NULL && strcmp(dev, "nx789j") == 0;
}

/* ---- Pure v58-w7 NX789J touch cmdline-diet default helper (host-testable, FP_ARITH=0) -------- */
static inline bool
nx789j_touch_should_enable(bool has_arg, uint32_t arg_val, bool is_nx789j)
{
	return has_arg ? (arg_val == 1u) : is_nx789j;
}
/* ---- End pure v58-w7 NX789J touch cmdline-diet default helper -------------------------------- */

#define say(...) redwood_tl("nxtouch: " __VA_ARGS__)
#define TOUCH_STATIC static
#else
#define TOUCH_STATIC
#endif

/* ---- Pure Stage-C SE4 GSI DMA & THP ring/batch helpers (host-testable, FP_ARITH=0) ---- */
#define NXTHP_PURE_RING_SLOTS           20u
#define NXTHP_PURE_SLOT_BYTES           0x2800u
#define NXTHP_PURE_SLOT_HDR_BYTES       12u
#define NXTHP_PURE_SLOT_MAX_PAYLOAD     (NXTHP_PURE_SLOT_BYTES - NXTHP_PURE_SLOT_HDR_BYTES)
#define NXTHP_PURE_SPI_MIN_HZ           100000u
#define NXTHP_PURE_SPI_MAX_HZ           20000000u
#define NXTHP_PURE_KEEPALIVE_US         8000u   /* 125 Hz stationary-hold HID keepalive */

#define NXGSI_TRE_BYTES                 16u
#define NXGSI_CH_ELEMS                  64u
#define NXGSI_EV_ELEMS                  128u
#define NXGSI_EV_BYTES                  (NXGSI_EV_ELEMS * NXGSI_TRE_BYTES) /* 2048 B */
#define NXGSI_TX_BYTES                  (NXGSI_CH_ELEMS * NXGSI_TRE_BYTES) /* 1024 B */
#define NXGSI_RX_BYTES                  (NXGSI_CH_ELEMS * NXGSI_TRE_BYTES) /* 1024 B */
#define NXGSI_TRE_TYPE_DMA              0x10u
#define NXGSI_TRE_TYPE_GO               0x20u
#define NXGSI_TRE_TYPE_CONFIG0          0x22u
#define NXGSI_TRE_CHAIN                 (1u << 0)
#define NXGSI_TRE_IEOB                  (1u << 8)
#define NXGSI_TRE_IEOT                  (1u << 9)
#define NXGSI_TRE_LINK                  (1u << 11)
#define NXGSI_TRE_TYPE_SHIFT            16u
#define NXGSI_SPI_CMD_DUPLEX            3u

static inline bool
nx789j_spi_pick_clock(const uint32_t dfs_hz[8], const uint8_t dfs_parent[8], bool dfs_en,
    bool gpll0_locked, uint32_t req_hz, uint32_t *out_sel, uint32_t *out_div,
    uint32_t *out_actual_hz)
{
	uint32_t best_sel = 0u, best_div = 1u, best_actual = 0u, best_src = 0xffffffffu;
	uint32_t limit = dfs_en ? 8u : 1u;

	if (req_hz < NXTHP_PURE_SPI_MIN_HZ) {
		req_hz = NXTHP_PURE_SPI_MIN_HZ;
	} else if (req_hz > NXTHP_PURE_SPI_MAX_HZ) {
		req_hz = NXTHP_PURE_SPI_MAX_HZ;
	}
	for (uint32_t l = 0u; l < limit; l++) {
		uint32_t src = dfs_hz[l];
		uint32_t div, actual;

		if (src < NXTHP_PURE_SPI_MIN_HZ) {
			continue;
		}
		if (dfs_parent[l] != 0u && !gpll0_locked) {
			continue;
		}
		div = (src + req_hz - 1u) / req_hz;
		if (div == 0u) {
			div = 1u;
		}
		if (div > 4095u) {
			continue;
		}
		actual = src / div;
		if (actual > best_actual || (actual == best_actual && src < best_src)) {
			best_actual = actual;
			best_sel = l;
			best_div = div;
			best_src = src;
		}
	}
	if (best_actual == 0u) {
		return false;
	}
	if (out_sel != NULL) {
		*out_sel = best_sel;
	}
	if (out_div != NULL) {
		*out_div = best_div;
	}
	if (out_actual_hz != NULL) {
		*out_actual_hz = best_actual;
	}
	return true;
}

static inline void
nx789j_gsi_build_spi_tres(uint32_t tx_tre[3][4], uint32_t rx_tre[4],
    uint32_t word_len, uint32_t clk_div, uint32_t clk_src, uint32_t cs,
    uint64_t tx_phys, uint64_t rx_phys, uint32_t len)
{
	/* CONFIG0: 8-bit word_len=(8-4), mode 0 (CPHA=0, CPOL=0), TX_PACK|RX_PACK, clk_div/src */
	tx_tre[0][0] = (word_len & 0x1fu) | (1u << 24) | (1u << 25);
	tx_tre[0][1] = 0u;
	tx_tre[0][2] = (clk_div & 0xfffu) | ((clk_src & 0xfu) << 16);
	tx_tre[0][3] = (NXGSI_TRE_TYPE_CONFIG0 << NXGSI_TRE_TYPE_SHIFT) | NXGSI_TRE_CHAIN;

	/* GO: full-duplex SPI, CHAIN -> TX DMA, LINK -> paired RX channel */
	tx_tre[1][0] = ((cs & 0x7u) << 8) | NXGSI_SPI_CMD_DUPLEX;
	tx_tre[1][1] = 0u;
	tx_tre[1][2] = 0u;
	tx_tre[1][3] = (NXGSI_TRE_TYPE_GO << NXGSI_TRE_TYPE_SHIFT) | NXGSI_TRE_CHAIN | NXGSI_TRE_LINK;

	/* TX DMA: MEM_TO_DEV with IEOT completion event on ch0 */
	tx_tre[2][0] = (uint32_t)tx_phys;
	tx_tre[2][1] = (uint32_t)(tx_phys >> 32);
	tx_tre[2][2] = len & 0xffffffu;
	tx_tre[2][3] = (NXGSI_TRE_TYPE_DMA << NXGSI_TRE_TYPE_SHIFT) | NXGSI_TRE_IEOT;

	/* RX DMA: DEV_TO_MEM (no IEOT; hardware retires ch1 RING_RP on completion) */
	rx_tre[0] = (uint32_t)rx_phys;
	rx_tre[1] = (uint32_t)(rx_phys >> 32);
	rx_tre[2] = len & 0xffffffu;
	rx_tre[3] = (NXGSI_TRE_TYPE_DMA << NXGSI_TRE_TYPE_SHIFT);
}

static inline uint32_t
nx789j_gsi_ev_hw_idx(uint32_t hw_rp_lsb, uint64_t ev_phys, uint32_t cur_ev_rp)
{
	uint32_t off = hw_rp_lsb - (uint32_t)ev_phys;

	if (off < NXGSI_EV_BYTES && (off & (NXGSI_TRE_BYTES - 1u)) == 0u) {
		return off / NXGSI_TRE_BYTES;
	}
	return cur_ev_rp;
}

static inline bool
nxthp_validate_frame_hdr(const uint8_t hdr[14], uint32_t *out_total_len)
{
	uint32_t sum = 0u;
	uint16_t expect, total;

	for (uint32_t i = 0u; i < 12u; i++) {
		sum += hdr[i];
	}
	expect = (uint16_t)((uint16_t)hdr[12] | ((uint16_t)hdr[13] << 8));
	if ((uint16_t)sum != expect) {
		return false;
	}
	total = (uint16_t)((uint16_t)hdr[6] | ((uint16_t)hdr[7] << 8));
	if (total <= 14u || total > NXTHP_PURE_SLOT_MAX_PAYLOAD) {
		return false;
	}
	if (out_total_len != NULL) {
		*out_total_len = (uint32_t)total;
	}
	return true;
}

struct nxthp_ring_state {
	uint32_t ridx;
	uint32_t widx;
	uint32_t seq;
	uint32_t frames;
	uint32_t drops;
	uint32_t slot_copy_len[NXTHP_PURE_RING_SLOTS];
	uint64_t slot_ts_us[NXTHP_PURE_RING_SLOTS];
};

static inline uint32_t
nxthp_ring_count(const struct nxthp_ring_state *st)
{
	return (st->widx + NXTHP_PURE_RING_SLOTS - st->ridx) % NXTHP_PURE_RING_SLOTS;
}

static inline bool
nxthp_ring_put(struct nxthp_ring_state *st, uint8_t *ring_buf, uint32_t type,
    const uint8_t *payload, uint32_t payload_len, uint64_t ts_us)
{
	uint32_t next_w, off, hdr_len, seq_val;
	uint8_t *slot;

	if (st == NULL || ring_buf == NULL || payload_len > NXTHP_PURE_SLOT_MAX_PAYLOAD) {
		return false;
	}
	next_w = (st->widx + 1u) % NXTHP_PURE_RING_SLOTS;
	if (next_w == st->ridx) {
		st->ridx = (st->ridx + 1u) % NXTHP_PURE_RING_SLOTS;
		st->drops++;
	}
	off = st->widx * NXTHP_PURE_SLOT_BYTES;
	slot = ring_buf + off;
	hdr_len = payload_len + 8u;
	seq_val = st->seq++;
	slot[0] = (uint8_t)(hdr_len & 0xffu);
	slot[1] = (uint8_t)((hdr_len >> 8) & 0xffu);
	slot[2] = (uint8_t)((hdr_len >> 16) & 0xffu);
	slot[3] = (uint8_t)((hdr_len >> 24) & 0xffu);
	slot[4] = (uint8_t)(seq_val & 0xffu);
	slot[5] = (uint8_t)((seq_val >> 8) & 0xffu);
	slot[6] = (uint8_t)((seq_val >> 16) & 0xffu);
	slot[7] = (uint8_t)((seq_val >> 24) & 0xffu);
	slot[8] = (uint8_t)(type & 0xffu);
	slot[9] = (uint8_t)((type >> 8) & 0xffu);
	slot[10] = (uint8_t)((type >> 16) & 0xffu);
	slot[11] = (uint8_t)((type >> 24) & 0xffu);
	if (payload_len > 0u && payload != NULL) {
		memcpy(slot + NXTHP_PURE_SLOT_HDR_BYTES, payload, payload_len);
	}
	st->slot_copy_len[st->widx] = NXTHP_PURE_SLOT_HDR_BYTES + payload_len;
	st->slot_ts_us[st->widx] = ts_us;
	st->widx = next_w;
	st->frames++;
	return true;
}

static inline void
nxthp_ring_advance(struct nxthp_ring_state *st)
{
	if (st != NULL && st->ridx != st->widx) {
		st->ridx = (st->ridx + 1u) % NXTHP_PURE_RING_SLOTS;
	}
}

static inline bool
nxthp_keepalive_due(bool down, uint64_t now_us, uint64_t last_post_us, uint32_t interval_us)
{
	if (!down || interval_us == 0u) {
		return false;
	}
	return now_us >= last_post_us && (now_us - last_post_us) >= (uint64_t)interval_us;
}
/* ---- End pure Stage-C SE4 GSI DMA & THP ring/batch helpers ---- */

#ifndef HOST_TOUCH_TEST

static LCK_GRP_DECLARE(g_touch_lck_grp, "nx789j-touch");
static LCK_MTX_DECLARE(g_touch_getf_mtx, &g_touch_lck_grp);
static LCK_MTX_DECLARE(g_touch_capture_mtx, &g_touch_lck_grp);
static LCK_MTX_DECLARE(g_touch_spi_mtx, &g_touch_lck_grp);
static LCK_MTX_DECLARE(g_touch_ring_mtx, &g_touch_lck_grp);
static LCK_MTX_DECLARE(g_touch_contact_mtx, &g_touch_lck_grp);

static vm_offset_t tlmm, gcc, se, rsc, cmd_db, gpi_regs, apps_smmu;

static inline uint32_t
rd(vm_offset_t address)
{
	return *(volatile uint32_t *)address;
}

static inline void
wr(vm_offset_t address, uint32_t value)
{
	*(volatile uint32_t *)address = value;
}

static void
sleep_us(uint32_t us)
{
	delay_for_interval(us, NSEC_PER_USEC);
}

static void
sleep_ms(uint32_t ms)
{
	delay_for_interval(ms, NSEC_PER_MSEC);
}

static uint64_t micros_now(void);

/* ---- pins (TLMM) ------------------------------------------------------------------------------- */

#define TLMM_PHYS               0x0f100000UL    /* GPIO 0 (pinctrl@f000000 + 0x100000) */
#define TLMM_SIZE               0x102000UL
#define GPIO_CFG(n)             (tlmm + 0x1000UL * (n))         /* [1:0] pull, [5:2] function, [8:6] drive, [9] output */
#define GPIO_IO(n)              (tlmm + 0x1000UL * (n) + 4)     /* bit 0 in, bit 1 out */
#define GPIO_INTR_CFG(n)        (tlmm + 0x1000UL * (n) + 8)     /* [0] enable, [1] polarity, [3:2] detect (2=neg edge), [4] raw status */
#define GPIO_INTR_STATUS(n)     (tlmm + 0x1000UL * (n) + 0xc)   /* [0] latched edge status */
#define PULL_NONE               0
#define PULL_DOWN               1
#define PULL_UP                 3

/* sm8750-nx789j.dtb qupv3_se4_spi_pins + pmx_ts_active + pinctrl-sm8750.c */
#define PIN_MISO                48      /* qup1_se4_l0 (phandle 0x2a6) */
#define PIN_MOSI                49      /* qup1_se4_l1 (phandle 0x2a5) */
#define PIN_CLK                 50      /* qup1_se4_l2 (phandle 0x2a7) */
#define PIN_CS                  51      /* qup1_se4_l3 (phandle 0x2a8) */
#define PIN_RESET               161     /* 0xa1, low = in reset */
#define PIN_INT                 162     /* 0xa2, low = report waiting */
#define PIN_FUNCTION_SPI        1       /* "qup1_se4" in pinctrl-sm8750.c */

static void
gpio_configure(unsigned pin, unsigned function, unsigned pull, unsigned ma, bool output)
{
	wr(GPIO_CFG(pin), pull | function << 2 | (ma / 2 - 1) << 6 | (output ? 1u << 9 : 0));
}

static void
gpio_set(unsigned pin, bool high)
{
	wr(GPIO_IO(pin), high ? 2 : 0);
}

static bool
gpio_get(unsigned pin)
{
	return (rd(GPIO_IO(pin)) & 1) != 0;
}

static void
gpio_output(unsigned pin, bool high, unsigned pull, unsigned ma)
{
	gpio_set(pin, high);            /* level before output enable */
	gpio_configure(pin, 0, pull, ma, true);
}

/* ---- supplies (RPMh) --------------------------------------------------------------------------- */

#define CMD_DB_PHYS             0x81c60000UL
#define CMD_DB_SIZE             0x20000UL
#define RSC_PHYS                0x16520000UL    /* rsc@16500000 drv-2 */
#define RSC_SIZE                0x10000UL
#define TCS_BASE                0xd00           /* active TCS slot 0 */
#define MSGID_WRITE_4_BYTES     0x10008
#define MSGID_RESPONSE          0x100
#define VRM_VOLTAGE             0
#define VRM_ENABLE              4
#define VRM_MODE                8
#define VRM_MODE_LDO_HPM        7

static struct {
	uint32_t wait, control, status, cmd_enable, msgid, addr, data, cmd_size;
} tcs_reg = { 0x10, 0x14, 0x18, 0x1c, 0x30, 0x34, 0x38, 20 };
#define TCS_IRQ_ENABLE          0x00
#define TCS_IRQ_STATUS          0x04
#define TCS_IRQ_CLEAR           0x08
#define TCS_CONTROL_ENABLE      (1u << 16)
#define TCS_CONTROL_TRIGGER     (1u << 24)
#define TCS(reg)                (rsc + TCS_BASE + (reg))

struct cmd_db_slave {
	uint16_t id, header_offset, data_offset, count, version, reserved[3];
};
struct cmd_db_header {
	uint32_t version;
	uint8_t magic[4];
	struct cmd_db_slave slave[8];
	uint32_t checksum, reserved;
	uint8_t data[];
};
struct cmd_db_entry {
	char id[8];
	uint32_t priority[2];
	uint32_t address;
	uint16_t length, offset;
};

static uint32_t
rpmh_address(const char *name)
{
	const struct cmd_db_header *db = (const struct cmd_db_header *)cmd_db;
	char id[8] = { 0 };

	if (db->magic[0] != 0xdb || db->magic[1] != 0x30 || db->magic[2] != 0x03 || db->magic[3] != 0x0c) {
		say("no cmd-db (magic %02x %02x %02x %02x)\n", db->magic[0], db->magic[1], db->magic[2], db->magic[3]);
		return 0;
	}
	strlcpy(id, name, sizeof(id));
	for (unsigned s = 0; s < 8; s++) {
		const struct cmd_db_slave *slave = &db->slave[s];
		const struct cmd_db_entry *entry = (const struct cmd_db_entry *)(db->data + slave->header_offset);

		if (slave->id == 0 || (uint32_t)slave->header_offset >= CMD_DB_SIZE - 0x1000u || slave->count > 512) {
			continue;
		}
		for (unsigned i = 0; i < slave->count; i++) {
			if (memcmp(entry[i].id, id, sizeof(id)) == 0) {
				return entry[i].address;
			}
		}
	}
	return 0;
}

static bool
rpmh_wait(uint32_t reg, uint32_t mask, uint32_t value, const char *what)
{
	for (int i = 0; i < 2000; i++) {
		if ((rd(TCS(reg)) & mask) == value) {
			return true;
		}
		sleep_us(100);
	}
	say("RPMh timeout waiting for %s (%#x = %#x)\n", what, reg, rd(TCS(reg)));
	return false;
}

static bool
rpmh_write(const uint32_t *address, const uint32_t *data, unsigned count)
{
	uint32_t irq_enable = rd(TCS(TCS_IRQ_ENABLE));
	bool done;

	for (int i = 0; rd(TCS(tcs_reg.status)) == 0; i++) {
		if (i > 2000) {
			say("RPMh TCS0 stays busy\n");
			return false;
		}
		sleep_us(100);
	}
	wr(TCS(tcs_reg.control), rd(TCS(tcs_reg.control)) & ~TCS_CONTROL_TRIGGER);
	wr(TCS(tcs_reg.control), rd(TCS(tcs_reg.control)) & ~TCS_CONTROL_ENABLE);
	wr(TCS(TCS_IRQ_CLEAR), 1);
	for (unsigned i = 0; i < count; i++) {
		wr(TCS(tcs_reg.msgid + tcs_reg.cmd_size * i), MSGID_WRITE_4_BYTES | MSGID_RESPONSE);
		wr(TCS(tcs_reg.addr + tcs_reg.cmd_size * i), address[i]);
		wr(TCS(tcs_reg.data + tcs_reg.cmd_size * i), data[i]);
	}
	wr(TCS(tcs_reg.wait), (1u << count) - 1);
	wr(TCS(tcs_reg.cmd_enable), (1u << count) - 1);
	wr(TCS(TCS_IRQ_ENABLE), irq_enable | 1);
	wr(TCS(tcs_reg.control), TCS_CONTROL_ENABLE);
	wr(TCS(tcs_reg.control), TCS_CONTROL_ENABLE | TCS_CONTROL_TRIGGER);

	done = rpmh_wait(TCS_IRQ_STATUS, 1, 1, "tcs0");
	wr(TCS(tcs_reg.control), rd(TCS(tcs_reg.control)) & ~TCS_CONTROL_TRIGGER);
	wr(TCS(tcs_reg.control), rd(TCS(tcs_reg.control)) & ~TCS_CONTROL_ENABLE);
	wr(TCS(tcs_reg.cmd_enable), 0);
	wr(TCS(tcs_reg.wait), 0);
	wr(TCS(TCS_IRQ_CLEAR), 1);
	wr(TCS(TCS_IRQ_ENABLE), irq_enable);
	return done;
}

static bool
ldo_on(const char *name, uint32_t millivolts)
{
	uint32_t base = rpmh_address(name);
	uint32_t address[3] = { base + VRM_VOLTAGE, base + VRM_ENABLE, base + VRM_MODE };
	uint32_t data[3] = { millivolts, 1, VRM_MODE_LDO_HPM };

	if (base == 0 || ((base >> 16) & 0xf) != 4) {
		say("RPMh: no regulator \"%s\" (addr %#x)\n", name, base);
		return false;
	}
	if (!rpmh_write(address, data, 3)) {
		return false;
	}
	say("%s on at %u mV (RPMh %#x)\n", name, millivolts, base);
	return true;
}

static void
rsc_init_layout(void)
{
	uint32_t id = rd(rsc);
	uint32_t major = (id >> 16) & 0xff;

	if (major >= 3) {
		tcs_reg.wait = 0x20;
		tcs_reg.control = 0x24;
		tcs_reg.status = 0x28;
		tcs_reg.cmd_enable = 0x2c;
		tcs_reg.msgid = 0x34;
		tcs_reg.addr = 0x38;
		tcs_reg.data = 0x3c;
		tcs_reg.cmd_size = 24;
	}
}

static void
supplies_on(void)
{
	/* sm8750-nx789j.dtb gt9916@0: vdd=ldob4 (1.8 V), avdd=ldob14 (3.2 V) */
	ldo_on("ldob4", 1800);
	sleep_ms(3);
	ldo_on("ldob14", 3200);
	sleep_ms(15);
}

/* ---- clocks (GCC, drivers/clk/qcom/gcc-sm8750.c) ----------------------------------------------- */

#define GCC_PHYS                0x00100000UL
#define GCC_SIZE                0x60000UL
#define GCC_GPLL0_MODE          (gcc + 0x00000)
#define GCC_GPLL0_LOCK_DET      (1u << 31)
#define GCC_VOTE                (gcc + 0x52008)
#define VOTE_QUP1_CORE_2X       (1u << 18)      /* cbcr 0x2315c */
#define VOTE_QUP1_CORE          (1u << 19)      /* cbcr 0x23148 */
#define VOTE_QUP1_M_AHB         (1u << 20)      /* cbcr 0x23140 */
#define VOTE_QUP1_S_AHB         (1u << 21)      /* cbcr 0x23144 */
#define VOTE_QUP1_S4            (1u << 26)      /* GCC_QUPV3_WRAP1_S4_CLK (96 = 0x60), cbcr 0x183cc */
#define GCC_QUP1_M_AHB_CBCR     (gcc + 0x23140)
#define GCC_QUP1_S_AHB_CBCR     (gcc + 0x23144)
#define GCC_QUP1_S4_CBCR        (gcc + 0x183cc)
#define GCC_QUP1_S4_CMD         (gcc + 0x183dc) /* gcc_qupv3_wrap1_s4_clk_src.cmd_rcgr */
#define GCC_QUP1_S4_CFG         (gcc + 0x183e0)
#define GCC_QUP1_S4_DFSR        (gcc + 0x183f0)
#define GCC_QUP1_S4_PERF_CFG(l) (gcc + 0x183f8 + 4 * (l))
#define GCC_QUP1_S4_PERF_M(l)   (gcc + 0x18438 + 4 * (l))
#define GCC_QUP1_S4_PERF_N(l)   (gcc + 0x18478 + 4 * (l))
#define CLOCK_OFF               (1u << 31)
#define XO_HZ                   19200000

static uint32_t se_source_hz, se_clock_select, se_cur_div = 1u, se_cur_spi_hz = 1000000u;
static uint32_t se_dfs_hz[8];
static uint8_t se_dfs_parent[8];
static bool se_dfs_enabled, se_gpll0_locked;

static uint32_t
rcg_rate(uint32_t cfg, uint32_t m, uint32_t not_n_minus_m)
{
	/* gcc_parent_map_0: 0 BI_TCXO (19.2 MHz), 1 GPLL0_OUT_MAIN (600 MHz), 6 GPLL0_OUT_EVEN (300 MHz) */
	static const uint32_t parent[8] = { XO_HZ, 600000000, 0, 0, 0, 0, 300000000, 0 };
	uint64_t hz = parent[(cfg >> 8) & 7];
	uint32_t divider = cfg & 0x1f, mode = (cfg >> 12) & 3;

	if (divider) {
		hz = hz * 2 / (divider + 1);
	}
	if (mode) {
		uint32_t n = (~not_n_minus_m & 0xffff) + (m & 0xffff);

		if (n) {
			hz = hz * (m & 0xffff) / n;
		}
	}
	return (uint32_t)hz;
}

static bool
clocks_on(void)
{
	uint32_t sel = 0u, div = 1u, actual = 0u;

	wr(GCC_VOTE, rd(GCC_VOTE) | VOTE_QUP1_CORE_2X | VOTE_QUP1_CORE | VOTE_QUP1_M_AHB | VOTE_QUP1_S_AHB);
	se_gpll0_locked = (rd(GCC_GPLL0_MODE) & GCC_GPLL0_LOCK_DET) != 0u;
	memset(se_dfs_hz, 0, sizeof(se_dfs_hz));
	memset(se_dfs_parent, 0, sizeof(se_dfs_parent));

	if (rd(GCC_QUP1_S4_DFSR) & 1) {
		se_dfs_enabled = true;
		for (uint32_t level = 0; level < 8; level++) {
			uint32_t cfg = rd(GCC_QUP1_S4_PERF_CFG(level));
			se_dfs_parent[level] = (uint8_t)((cfg >> 8) & 7u);
			se_dfs_hz[level] = rcg_rate(cfg, rd(GCC_QUP1_S4_PERF_M(level)),
			    rd(GCC_QUP1_S4_PERF_N(level)));
		}
		if (!nx789j_spi_pick_clock(se_dfs_hz, se_dfs_parent, true, se_gpll0_locked,
		    3500000u, &sel, &div, &actual)) {
			say("no usable S4 DFS preset rate (gpll0=%u)\n", se_gpll0_locked ? 1u : 0u);
			return false;
		}
		se_clock_select = sel;
		se_cur_div = div;
		se_source_hz = se_dfs_hz[sel];
		se_cur_spi_hz = actual;
		say("S4 DFS gpll0=%u table[0..7]=%u,%u,%u,%u,%u,%u,%u,%u kHz\n",
		    se_gpll0_locked ? 1u : 0u,
		    se_dfs_hz[0] / 1000u, se_dfs_hz[1] / 1000u, se_dfs_hz[2] / 1000u, se_dfs_hz[3] / 1000u,
		    se_dfs_hz[4] / 1000u, se_dfs_hz[5] / 1000u, se_dfs_hz[6] / 1000u, se_dfs_hz[7] / 1000u);
	} else {
		se_dfs_enabled = false;
		wr(GCC_QUP1_S4_CFG, (rd(GCC_QUP1_S4_CFG) & ~0x371fu) | 1);
		wr(GCC_QUP1_S4_CMD, rd(GCC_QUP1_S4_CMD) | 1);
		for (int i = 0; i < 500 && (rd(GCC_QUP1_S4_CMD) & 1); i++) {
			sleep_us(10);
		}
		if (rd(GCC_QUP1_S4_CMD) & 1) {
			say("S4 RCG cmd did not clear (%#x)\n", rd(GCC_QUP1_S4_CMD));
			return false;
		}
		se_dfs_hz[0] = XO_HZ;
		se_dfs_parent[0] = 0u;
		se_source_hz = XO_HZ;
		se_clock_select = 0u;
		se_cur_div = 6u;
		se_cur_spi_hz = XO_HZ / 6u;
	}
	wr(GCC_VOTE, rd(GCC_VOTE) | VOTE_QUP1_S4);
	for (int i = 0; i < 1000; i++) {
		if (!((rd(GCC_QUP1_M_AHB_CBCR) | rd(GCC_QUP1_S_AHB_CBCR) | rd(GCC_QUP1_S4_CBCR)) & CLOCK_OFF)) {
			return true;
		}
		sleep_us(10);
	}
	say("clocks stay off: m_ahb %#x s_ahb %#x s4 %#x\n", rd(GCC_QUP1_M_AHB_CBCR), rd(GCC_QUP1_S_AHB_CBCR),
	    rd(GCC_QUP1_S4_CBCR));
	return false;
}

/* ---- SPI through QUPv3 wrap 1 SE4 (GENI) ------------------------------------------------------- */

#define SE_PHYS                 0x00a90000UL    /* spi@a90000 (SE4) */
#define SE_SIZE                 0x4000UL
#define GENI_FORCE_DEFAULT      (se + 0x020)
#define GENI_OUTPUT_CTRL        (se + 0x024)
#define GENI_CGC_CTRL           (se + 0x028)
#define GENI_STATUS             (se + 0x040)
#define GENI_SER_M_CLK_CFG      (se + 0x048)
#define GENI_IF_DISABLE_RO      (se + 0x064)
#define GENI_FW_REVISION_RO     (se + 0x068)
#define GENI_CLK_SEL            (se + 0x07c)
#define SPI_CPHA                (se + 0x224)
#define SPI_LOOPBACK            (se + 0x22c)
#define SPI_CPOL                (se + 0x230)
#define SPI_DEMUX_OUTPUT_INV    (se + 0x24c)
#define SPI_DEMUX_SEL           (se + 0x250)
#define GENI_BYTE_GRAN          (se + 0x254)
#define GENI_DMA_MODE_EN        (se + 0x258)
#define SPI_TRANS_CFG           (se + 0x25c)
#define GENI_TX_PACKING_CFG0    (se + 0x260)
#define GENI_TX_PACKING_CFG1    (se + 0x264)
#define SPI_WORD_LEN            (se + 0x268)
#define SPI_TX_TRANS_LEN        (se + 0x26c)
#define SPI_RX_TRANS_LEN        (se + 0x270)
#define SPI_DELAY_COUNTERS      (se + 0x278)
#define GENI_RX_PACKING_CFG0    (se + 0x284)
#define GENI_RX_PACKING_CFG1    (se + 0x288)
#define GENI_M_CMD0             (se + 0x600)
#define GENI_M_CMD_CTRL         (se + 0x604)
#define GENI_M_IRQ_STATUS       (se + 0x610)
#define GENI_M_IRQ_EN           (se + 0x614)
#define GENI_M_IRQ_CLEAR        (se + 0x618)
#define GENI_S_IRQ_CLEAR        (se + 0x648)
#define GENI_TX_FIFO            (se + 0x700)
#define GENI_RX_FIFO            (se + 0x780)
#define GENI_TX_FIFO_STATUS     (se + 0x800)
#define GENI_RX_FIFO_STATUS     (se + 0x804)
#define GENI_TX_WATERMARK       (se + 0x80c)
#define GENI_RX_WATERMARK       (se + 0x810)
#define GENI_RX_RFR_WATERMARK   (se + 0x814)
#define SE_DMA_TX_IRQ_CLR       (se + 0xc44)
#define SE_DMA_RX_IRQ_CLR       (se + 0xd44)
#define SE_GSI_EVENT_EN         (se + 0xe18)
#define SE_IRQ_EN               (se + 0xe1c)
#define SE_HW_PARAM_0           (se + 0xe24)
#define SE_DMA_GENERAL_CFG      (se + 0xe30)

#define M_CMD_DONE              (1u << 0)
#define M_CMD_CANCEL            (1u << 4)
#define M_CMD_ABORT             (1u << 5)
#define M_ERRORS                ((1u << 1) | (1u << 2) | (1u << 3) | (1u << 24) | (1u << 25) | (1u << 28) | (1u << 29))
#define SPI_FULL_DUPLEX         (3u << 27)

static uint32_t fifo_depth;

static bool
se_apply_clock_locked(uint32_t req_hz)
{
	uint32_t sel = 0u, div = 1u, actual = 0u;

	if (!nx789j_spi_pick_clock(se_dfs_hz, se_dfs_parent, se_dfs_enabled, se_gpll0_locked,
	    req_hz, &sel, &div, &actual)) {
		return false;
	}
	se_clock_select = sel;
	se_cur_div = div;
	se_source_hz = se_dfs_hz[sel];
	se_cur_spi_hz = actual;
	if (se != 0) {
		wr(GENI_CLK_SEL, se_clock_select & 7u);
		wr(GENI_SER_M_CLK_CFG, ((div ? div : 1u) << 4) | 1u);
	}
	return true;
}

static const char *
geni_spi_init(uint32_t hz)
{
	if (((rd(GENI_FW_REVISION_RO) >> 8) & 0xff) != 1) {
		return "SE4 has no SPI firmware";
	}
	if (rd(GENI_IF_DISABLE_RO) & 1) {
		return "SE4 FIFO interface disabled";
	}
	fifo_depth = (rd(SE_HW_PARAM_0) >> 16) & 0x3f;
	if (fifo_depth < 4) {
		return "SE4 reports no FIFO";
	}
	wr(SE_GSI_EVENT_EN, 0);
	wr(GENI_M_IRQ_CLEAR, 0xffffffff);
	wr(GENI_S_IRQ_CLEAR, 0xffffffff);
	wr(SE_DMA_TX_IRQ_CLR, 0xffffffff);
	wr(SE_DMA_RX_IRQ_CLR, 0xffffffff);
	wr(GENI_CGC_CTRL, rd(GENI_CGC_CTRL) | 0x7f);
	wr(SE_DMA_GENERAL_CFG, rd(SE_DMA_GENERAL_CFG) | 0xf);
	wr(GENI_OUTPUT_CTRL, 0x7f);
	wr(GENI_FORCE_DEFAULT, 1);
	wr(GENI_DMA_MODE_EN, rd(GENI_DMA_MODE_EN) & ~1u);
	wr(GENI_RX_WATERMARK, fifo_depth - 3);
	wr(GENI_RX_RFR_WATERMARK, fifo_depth - 2);
	wr(GENI_TX_WATERMARK, 0);
	wr(SE_IRQ_EN, rd(SE_IRQ_EN) | 0xf);
	wr(GENI_M_IRQ_EN, rd(GENI_M_IRQ_EN) | 0x7fc0007f);

	/* mode 0, CS0, 8-bit MSB first, 4 bytes per FIFO word */
	wr(SPI_LOOPBACK, 0);
	wr(SPI_DEMUX_SEL, 0);
	wr(SPI_CPHA, 0);
	wr(SPI_CPOL, 0);
	wr(SPI_DEMUX_OUTPUT_INV, 0);
	wr(SPI_TRANS_CFG, rd(SPI_TRANS_CFG) & ~2u);
	wr(SPI_DELAY_COUNTERS, 0);
	wr(GENI_TX_PACKING_CFG0, 0x0007f8fe);
	wr(GENI_TX_PACKING_CFG1, 0x000ffefe);
	wr(GENI_RX_PACKING_CFG0, 0x0007f8fe);
	wr(GENI_RX_PACKING_CFG1, 0x000ffefe);
	wr(GENI_BYTE_GRAN, 0);
	wr(SPI_WORD_LEN, 8 - 4);

	if (!se_apply_clock_locked(hz)) {
		return "SE4 clock select failed";
	}
	return NULL;
}

static void
geni_drain(uint8_t *rx, uint32_t length, uint32_t *received)
{
	uint32_t status = rd(GENI_RX_FIFO_STATUS), words = status & 0x01ffffff, bytes = words * 4;

	if (status & 0x80000000u) {
		uint32_t valid = (status >> 28) & 7;

		if (valid && valid < 4) {
			bytes -= 4 - valid;
		}
	}
	for (uint32_t i = 0; i < words; i++) {
		uint32_t word = rd(GENI_RX_FIFO);

		for (int j = 0; j < 4 && bytes; j++, bytes--) {
			if (*received < length) {
				if (rx) {
					rx[*received] = (uint8_t)(word >> (8 * j));
				}
				(*received)++;
			}
		}
	}
}

static void
geni_recover(void)
{
	wr(GENI_M_CMD_CTRL, 1u << 2);
	for (int i = 0; i < 2000 && !(rd(GENI_M_IRQ_STATUS) & M_CMD_CANCEL); i++) {
		sleep_us(100);
	}
	if (!(rd(GENI_M_IRQ_STATUS) & M_CMD_CANCEL)) {
		wr(GENI_M_CMD_CTRL, 1u << 1);
		for (int i = 0; i < 2000 && !(rd(GENI_M_IRQ_STATUS) & M_CMD_ABORT); i++) {
			sleep_us(100);
		}
	}
	for (int i = 0; i < 64 && (rd(GENI_RX_FIFO_STATUS) & 0x01ffffff); i++) {
		(void)rd(GENI_RX_FIFO);
	}
	wr(GENI_M_IRQ_CLEAR, 0xffffffff);
}

static bool
geni_transfer(const uint8_t *tx, uint8_t *rx, uint32_t length)
{
	static unsigned complaints;
	uint32_t sent = 0, received = 0, status = 0;
	uint64_t deadline;

	for (int i = 0; rd(GENI_STATUS) & 1; i++) {
		if (i > 2000) {
			geni_recover();
			break;
		}
		sleep_us(100);
	}
	wr(GENI_M_IRQ_CLEAR, 0xffffffff);
	wr(SPI_TX_TRANS_LEN, length);
	wr(SPI_RX_TRANS_LEN, length);
	wr(GENI_M_CMD0, SPI_FULL_DUPLEX);
	clock_interval_to_deadline(200, NSEC_PER_MSEC, &deadline);
	while (mach_absolute_time() < deadline) {
		while (sent < length && (rd(GENI_TX_FIFO_STATUS) & 0x0fffffff) + 1 < fifo_depth) {
			uint32_t word = 0;

			for (int j = 0; j < 4 && sent < length; j++, sent++) {
				word |= (uint32_t)(tx ? tx[sent] : 0) << (8 * j);
			}
			wr(GENI_TX_FIFO, word);
		}
		status = rd(GENI_M_IRQ_STATUS);
		geni_drain(rx, length, &received);
		if (status & M_ERRORS) {
			break;
		}
		if (status & M_CMD_DONE) {
			geni_drain(rx, length, &received);
			wr(GENI_M_IRQ_CLEAR, status);
			if (received == length) {
				return true;
			}
			break;
		}
	}
	if (complaints++ < 8) {
		say("SPI xfer %u B failed: st %#x tx %u rx %u\n", length, status, sent, received);
	}
	geni_recover();
	return false;
}

/* ---- SM8750 QUPv3 wrap 1 SE4 GSI/GPI DMA (gpi_dma1@a00000) ------------------------------------- */

#define GPI_DMA1_PHYS                   0x00a00000UL    /* gpi_dma1@a00000 */
#define GPI_DMA1_SIZE                   0x00040000UL
#define GSI_EE_OFF                      0x10000u        /* SM8750 GPII 1..4 decode window */
#define GSI_SEID_SE4                    4u              /* spi@a90000 = SE4 */
#define GSI_SID_GPI                     0xb6u           /* gpi_dma1: iommus = <&apps_smmu 0xb6 0> */
#define GSI_SID_QUP                     0xa3u           /* qupv3_1:  iommus = <&apps_smmu 0xa3 0> */

#define GSI_SMMU_PHYS                   0x15000000UL
#define GSI_SMMU_SIZE                   0x00100000UL
#define GSI_SMMU_IDR0                   0x020u
#define GSI_SMMU_IDR1                   0x024u
#define GSI_SMMU_SGFSR                  0x048u
#define GSI_SMMU_SMR(i)                 (0x800u + 4u * (i))
#define GSI_SMMU_S2CR(i)                (0xc00u + 4u * (i))
#define GSI_SMMU_CBAR(b)                (0x1000u + 4u * (b))
#define GSI_SMMU_CBA2R(b)               (0x1800u + 4u * (b))
#define GSI_SMMU_SMR_VALID              (1u << 31)

/* GPII register offsets relative to ee_base = gpi_regs - GSI_EE_OFF */
#define GSI_CH_CNTXT(n, k)              (0x20000u + 0x4000u * (n) + 0x80u * (k))
#define GSI_CH_QOS(n, k)                (0x2005Cu + 0x4000u * (n) + 0x80u * (k))
#define GSI_CH_SCRATCH(n, k)            (0x20060u + 0x4000u * (n) + 0x80u * (k))
#define GSI_CH_DB(n, k)                 (0x22000u + 0x4000u * (n) + 0x8u * (k))
#define GSI_EV_CNTXT(n)                 (0x21000u + 0x4000u * (n))
#define GSI_EV_DB(n)                    (0x22100u + 0x4000u * (n))
#define GSI_EE_STATUS(n)                (0x23000u + 0x4000u * (n))
#define GSI_CH_CMD(n)                   (0x23008u + 0x4000u * (n))
#define GSI_EV_CMD(n)                   (0x23010u + 0x4000u * (n))
#define GSI_EE_SW_VERSION(n)            (0x23044u + 0x4000u * (n))
#define GSI_TYPE_IRQ(n)                 (0x23080u + 0x4000u * (n))
#define GSI_TYPE_IRQ_MSK(n)             (0x23088u + 0x4000u * (n))
#define GSI_SRC_CH_IRQ(n)               (0x23090u + 0x4000u * (n))
#define GSI_SRC_EV_CH_IRQ(n)            (0x23094u + 0x4000u * (n))
#define GSI_SRC_CH_IRQ_MSK(n)           (0x23098u + 0x4000u * (n))
#define GSI_SRC_EV_CH_IRQ_MSK(n)        (0x2309Cu + 0x4000u * (n))
#define GSI_SRC_CH_IRQ_CLR(n)           (0x230A0u + 0x4000u * (n))
#define GSI_SRC_EV_CH_IRQ_CLR(n)        (0x230A4u + 0x4000u * (n))
#define GSI_SRC_IEOB_IRQ_MSK(n)         (0x230B8u + 0x4000u * (n))
#define GSI_SRC_IEOB_IRQ_CLR(n)         (0x230C0u + 0x4000u * (n))
#define GSI_GLOB_IRQ_STTS(n)            (0x23100u + 0x4000u * (n))
#define GSI_GLOB_IRQ_EN(n)              (0x23108u + 0x4000u * (n))
#define GSI_GPII_IRQ_EN(n)              (0x23120u + 0x4000u * (n))
#define GSI_INTSET(n)                   (0x23180u + 0x4000u * (n))
#define GSI_MSI_BASE_LSB(n)             (0x23188u + 0x4000u * (n))
#define GSI_MSI_BASE_MSB(n)             (0x2318Cu + 0x4000u * (n))
#define GSI_ERRL(n)                     (0x23200u + 0x4000u * (n))
#define GSI_GPII_SCRATCH_0(n)           (0x23400u + 0x4000u * (n))
#define GSI_GPII_SCRATCH_1(n)           (0x23404u + 0x4000u * (n))

#define GSI_C_CONFIG                    0x00u
#define GSI_C_R_LENGTH                  0x04u
#define GSI_C_RING_BASE_LSB             0x08u
#define GSI_C_RING_BASE_MSB             0x0Cu
#define GSI_C_RING_RP_LSB               0x10u
#define GSI_C_RING_RP_MSB               0x14u
#define GSI_C_RING_INT_MOD              0x20u
#define GSI_C_RING_MSI_LSB              0x28u
#define GSI_C_RING_MSI_MSB              0x2Cu
#define GSI_C_RING_RP_UPDATE_LSB        0x30u
#define GSI_C_RING_RP_UPDATE_MSB        0x34u

#define GSI_C0_EL_SIZE(sz)              ((uint32_t)(sz) << 24)
#define GSI_C0_CHSTATE(v)               (((v) >> 20) & 0xfu)
#define GSI_C0_CHSTATE_MASK             0x00f00000u
#define GSI_C0_DIR_OUT                  0x8u
#define GSI_C0_PROTO_GPI                0x2u
#define GSI_SE_PROTO_SPI                0x1u
#define GSI_EV_C0_INTTYPE_IRQ           (1u << 16)
#define GSI_EV_C0_CHTYPE_GPI_EV         0x2u

#define GSI_ST_ALLOCATED                0x1u
#define GSI_ST_STARTED                  0x2u
#define GSI_ST_ERROR                    0xFu
#define GSI_CMD_ALLOCATE                0u
#define GSI_CMD_START                   1u
#define GSI_EV_XFER_COMPLETE            0x22u
#define GSI_TCE_UNEXP_ERR               16u

/* Contiguous DMA block layout (272 KiB = 0x44000 B, 4 KiB page-aligned) */
#define GSI_DMA_EV_OFF                  0x00000u
#define GSI_DMA_TX_RING_OFF             0x01000u
#define GSI_DMA_RX_RING_OFF             0x02000u
#define GSI_DMA_TX_BUF_OFF              0x04000u
#define GSI_DMA_RX_BUF_OFF              0x24000u
#define GSI_DMA_POOL_BYTES              0x44000u        /* 16 KiB rings + 128 KiB TX + 128 KiB RX */

static struct {
	bool enabled;
	bool ready;
	uint32_t gpii;
	int32_t smmu_rc;
	uint32_t smmu_slot_gpi;
	uint32_t smmu_slot_qup;
	uint32_t smmu_bank;
	uint32_t ee_stat;
	uint32_t ee_swver;
	uint32_t errl;
	uint32_t tr_all;
	vm_offset_t pool_va;
	uint64_t pool_pa;
	uint8_t *ev_va;
	uint8_t *tx_ring_va;
	uint8_t *rx_ring_va;
	uint8_t *tx_buf_va;
	uint8_t *rx_buf_va;
	uint64_t ev_pa;
	uint64_t tx_ring_pa;
	uint64_t rx_ring_pa;
	uint64_t tx_buf_pa;
	uint64_t rx_buf_pa;
	uint32_t tx_wp;
	uint32_t rx_wp;
	uint32_t ev_rp;
	uint32_t ev_wp;
	uint32_t xfers;
	uint32_t errs;
	uint32_t last_us;
	uint64_t total_us;
} g_gsi;

static const char *g_spi_backend_name = "none";

static inline void
gsi_dcache_clean(const void *ptr, size_t len)
{
	vm_offset_t start = (vm_offset_t)ptr & ~(vm_offset_t)63u;
	vm_offset_t end = (vm_offset_t)ptr + len;

	for (vm_offset_t p = start; p < end; p += 64u) {
		__asm__ volatile ("dc cvac, %0" : : "r" (p) : "memory");
	}
	__asm__ volatile ("dsb sy" : : : "memory");
}

static inline void
gsi_dcache_civac(const void *ptr, size_t len)
{
	vm_offset_t start = (vm_offset_t)ptr & ~(vm_offset_t)63u;
	vm_offset_t end = (vm_offset_t)ptr + len;

	for (vm_offset_t p = start; p < end; p += 64u) {
		__asm__ volatile ("dc civac, %0" : : "r" (p) : "memory");
	}
	__asm__ volatile ("dsb sy" : : : "memory");
}

static inline uint32_t
gsi_rd(uint32_t gpii_off)
{
	return *(volatile uint32_t *)(gpi_regs + (gpii_off - GSI_EE_OFF));
}

static inline void
gsi_wr(uint32_t gpii_off, uint32_t v)
{
	*(volatile uint32_t *)(gpi_regs + (gpii_off - GSI_EE_OFF)) = v;
	__asm__ volatile ("dsb sy" : : : "memory");
}

static void
gsi_spin_us(uint32_t us)
{
	uint64_t deadline;

	nanoseconds_to_absolutetime((uint64_t)us * NSEC_PER_USEC, &deadline);
	deadline += mach_absolute_time();
	while (mach_absolute_time() < deadline) {
	}
}

static int32_t
gsi_smmu_bypass_up(void)
{
	static const uint16_t sids[2] = { GSI_SID_GPI, GSI_SID_QUP };
	uint32_t assigned[2] = { ~0u, ~0u };

	if (apps_smmu == 0) {
		apps_smmu = ml_io_map(GSI_SMMU_PHYS, GSI_SMMU_SIZE);
	}
	if (apps_smmu == 0) {
		return -1;
	}
	lck_mtx_lock(&redwood_smmu_lock);
	uint32_t idr0 = rd(apps_smmu + GSI_SMMU_IDR0);
	uint32_t idr1 = rd(apps_smmu + GSI_SMMU_IDR1);
	uint32_t count = idr0 & 0xffu;
	uint32_t banks = idr1 & 0xffu;
	uint32_t pages = 1u << (((idr1 >> 28) & 7u) + 1u);

	if (count > 128u) {
		count = 128u;
	}
	if ((idr1 >> 31) != 0 || banks < 2u || pages > 128u ||
	    (uint64_t)(pages + banks) * 0x1000ULL > GSI_SMMU_SIZE) {
		lck_mtx_unlock(&redwood_smmu_lock);
		return -2;
	}
	/* Use last untranslating bypass CB (same QHEE-safe CB shared with camera/audio/iris/spectra) */
	uint32_t bank = banks - 1u;
	uint32_t cb_off = (pages + bank) * 0x1000u;

	if ((rd(apps_smmu + cb_off) & 1u) != 0) {
		lck_mtx_unlock(&redwood_smmu_lock);
		return -3;
	}
	if (rd(apps_smmu + cb_off) != 0 ||
	    rd(apps_smmu + GSI_SMMU_CBAR(bank)) != 0x10000u ||
	    rd(apps_smmu + GSI_SMMU_CBA2R(bank)) != 1u) {
		wr(apps_smmu + cb_off, 0u);
		wr(apps_smmu + GSI_SMMU_CBA2R(bank), 1u);
		wr(apps_smmu + GSI_SMMU_CBAR(bank), 0x10000u);
		__asm__ volatile ("dsb sy" : : : "memory");
	}
	if (rd(apps_smmu + cb_off) != 0 ||
	    rd(apps_smmu + GSI_SMMU_CBA2R(bank)) != 1u ||
	    rd(apps_smmu + GSI_SMMU_CBAR(bank)) != 0x10000u) {
		lck_mtx_unlock(&redwood_smmu_lock);
		return -4;
	}

	for (unsigned j = 0; j < 2u; j++) {
		uint32_t sid = sids[j];
		uint32_t free_slot = ~0u;
		bool matched = false;

		for (uint32_t i = 0; i < count; i++) {
			uint32_t smr = rd(apps_smmu + GSI_SMMU_SMR(i));
			if ((smr & GSI_SMMU_SMR_VALID) == 0u) {
				if (free_slot == ~0u) {
					free_slot = i;
				}
				continue;
			}
			uint32_t mask = (smr >> 16) & 0x7fffu;
			if ((((smr ^ sid) & 0x7fffu) & ~mask) == 0u) {
				uint32_t s2cr = rd(apps_smmu + GSI_SMMU_S2CR(i));
				uint32_t cur_cb = s2cr & 0xffu;
				uint32_t cur_cb_off = (pages + cur_cb) * 0x1000u;
				if (((s2cr >> 16) & 3u) == 0u && cur_cb < banks &&
				    (rd(apps_smmu + cur_cb_off) & 1u) == 0u) {
					assigned[j] = i;
					matched = true;
					break;
				}
				lck_mtx_unlock(&redwood_smmu_lock);
				return -5 - (int32_t)j;
			}
		}
		if (matched) {
			continue;
		}
		if (free_slot == ~0u) {
			lck_mtx_unlock(&redwood_smmu_lock);
			return -7;
		}
		/* Never write S2CR=0 (CB0 is QHEE/GPU-protected on SM8750) */
		wr(apps_smmu + GSI_SMMU_S2CR(free_slot), bank);
		__asm__ volatile ("dsb sy" : : : "memory");
		if (rd(apps_smmu + GSI_SMMU_S2CR(free_slot)) != bank) {
			lck_mtx_unlock(&redwood_smmu_lock);
			return -8;
		}
		wr(apps_smmu + GSI_SMMU_SMR(free_slot), GSI_SMMU_SMR_VALID | sid);
		__asm__ volatile ("dsb sy" : : : "memory");
		if (rd(apps_smmu + GSI_SMMU_SMR(free_slot)) != (GSI_SMMU_SMR_VALID | sid)) {
			wr(apps_smmu + GSI_SMMU_SMR(free_slot), 0u);
			(void)rd(apps_smmu + GSI_SMMU_SMR(free_slot));
			lck_mtx_unlock(&redwood_smmu_lock);
			return -9;
		}
		assigned[j] = free_slot;
	}
	g_gsi.smmu_bank = bank;
	g_gsi.smmu_slot_gpi = assigned[0];
	g_gsi.smmu_slot_qup = assigned[1];
	lck_mtx_unlock(&redwood_smmu_lock);
	return 0;
}

static void
gsi_se_gpi_mode(void)
{
	/* Never touch SE+0x2004 or SE+0x2008 (external abort on SM8750 PROG_RAM). */
	wr(SE_GSI_EVENT_EN, 0);
	wr(GENI_M_IRQ_CLEAR, 0xffffffffu);
	wr(GENI_S_IRQ_CLEAR, 0xffffffffu);
	wr(SE_DMA_TX_IRQ_CLR, 0xffffffffu);
	wr(SE_DMA_RX_IRQ_CLR, 0xffffffffu);
	wr(GENI_CGC_CTRL, rd(GENI_CGC_CTRL) | 0x7fu);
	wr(SE_DMA_GENERAL_CFG, rd(SE_DMA_GENERAL_CFG) | 0xfu);
	wr(GENI_OUTPUT_CTRL, 0x7fu);
	wr(GENI_FORCE_DEFAULT, 1u);
	wr(SE_IRQ_EN, 0);
	wr(GENI_M_IRQ_EN, rd(GENI_M_IRQ_EN) & ~((1u << 0) | (1u << 26) | (1u << 27) | (1u << 30)));
	wr(se + 0x644u, rd(se + 0x644u) & ~1u);
	wr(GENI_DMA_MODE_EN, rd(GENI_DMA_MODE_EN) | 1u);
	wr(SE_GSI_EVENT_EN, rd(SE_GSI_EVENT_EN) | 0xfu);
	__asm__ volatile ("dsb sy" : : : "memory");
}

static int
gsi_wait_state(uint32_t cntxt, uint32_t want)
{
	for (uint32_t i = 0; i < 1000u; i++) {
		uint32_t st = GSI_C0_CHSTATE(gsi_rd(cntxt + GSI_C_CONFIG));
		if (st == want) {
			return 0;
		}
		if (st == GSI_ST_ERROR) {
			return -5;
		}
		gsi_spin_us(100);
	}
	return -110;
}

static void
gsi_program_chan(uint32_t n, uint32_t ch, uint64_t phys, uint32_t len)
{
	uint32_t base = GSI_CH_CNTXT(n, ch);
	uint32_t keep = gsi_rd(base + GSI_C_CONFIG) & GSI_C0_CHSTATE_MASK;

	gsi_wr(base + GSI_C_CONFIG,
	    keep | GSI_C0_EL_SIZE(NXGSI_TRE_BYTES) | (ch == 0u ? GSI_C0_DIR_OUT : 0u) | GSI_C0_PROTO_GPI);
	gsi_wr(base + GSI_C_R_LENGTH, len);
	gsi_wr(base + GSI_C_RING_BASE_LSB, (uint32_t)phys);
	gsi_wr(base + GSI_C_RING_BASE_MSB, (uint32_t)(phys >> 32));
	gsi_wr(GSI_CH_DB(n, ch) + (GSI_C_RING_RP_MSB - GSI_C_RING_RP_LSB), (uint32_t)(phys >> 32));
	gsi_wr(GSI_CH_SCRATCH(n, ch),
	    ((uint32_t)(ch ? 0u : 1u) << 16) | (GSI_SE_PROTO_SPI << 4) | (GSI_SEID_SE4 & 0x7u));
	gsi_wr(GSI_CH_SCRATCH(n, ch) + 0x4u, 0u);
	gsi_wr(GSI_CH_SCRATCH(n, ch) + 0x8u, 0u);
	gsi_wr(GSI_CH_SCRATCH(n, ch) + 0xCu, 0u);
	gsi_wr(GSI_CH_QOS(n, ch), 1u);
}

static void
gsi_program_ev(uint32_t n)
{
	uint32_t base = GSI_EV_CNTXT(n);
	uint64_t phys = g_gsi.ev_pa;

	gsi_wr(base + GSI_C_CONFIG,
	    GSI_C0_EL_SIZE(NXGSI_TRE_BYTES) | GSI_EV_C0_INTTYPE_IRQ | GSI_EV_C0_CHTYPE_GPI_EV);
	gsi_wr(base + GSI_C_R_LENGTH, NXGSI_EV_BYTES);
	gsi_wr(base + GSI_C_RING_BASE_LSB, (uint32_t)phys);
	gsi_wr(base + GSI_C_RING_BASE_MSB, (uint32_t)(phys >> 32));
	gsi_wr(GSI_EV_DB(n) + (GSI_C_RING_RP_MSB - GSI_C_RING_RP_LSB), (uint32_t)(phys >> 32));
	gsi_wr(base + GSI_C_RING_INT_MOD, 0u);
	gsi_wr(base + GSI_C_RING_MSI_LSB, 0u);
	gsi_wr(base + GSI_C_RING_MSI_MSB, 0u);
	gsi_wr(base + GSI_C_RING_RP_UPDATE_LSB, 0u);
	gsi_wr(base + GSI_C_RING_RP_UPDATE_MSB, 0u);
}

static bool
gsi_try_gpii(uint32_t n, uint32_t *trace_out)
{
	uint32_t trace = 0u;
	uint32_t errl_alloc;

	gsi_wr(GSI_TYPE_IRQ_MSK(n), 0x4fu);
	gsi_wr(GSI_SRC_IEOB_IRQ_MSK(n), 0x1u);
	gsi_wr(GSI_SRC_CH_IRQ_MSK(n), 0x3u);
	gsi_wr(GSI_SRC_EV_CH_IRQ_MSK(n), 0x1u);
	gsi_wr(GSI_GLOB_IRQ_EN(n), 1u);
	gsi_wr(GSI_GPII_IRQ_EN(n), 0xfu);
	gsi_wr(GSI_MSI_BASE_LSB(n), 0u);
	gsi_wr(GSI_MSI_BASE_MSB(n), 0u);
	gsi_wr(GSI_GPII_SCRATCH_0(n), 0u);
	gsi_wr(GSI_GPII_SCRATCH_1(n), 0u);
	gsi_wr(GSI_INTSET(n), 1u);
	gsi_wr(GSI_ERRL(n), 0u);
	gsi_wr(GSI_SRC_CH_IRQ_CLR(n), 0x3u);
	gsi_wr(GSI_SRC_IEOB_IRQ_CLR(n), 0x1u);
	gsi_wr(GSI_SRC_EV_CH_IRQ_CLR(n), 0x1u);

	/* Allocate and program event ring */
	gsi_wr(GSI_EV_CMD(n), (GSI_CMD_ALLOCATE << 24) | 0u);
	(void)gsi_wait_state(GSI_EV_CNTXT(n), GSI_ST_ALLOCATED);
	gsi_program_ev(n);
	g_gsi.ev_rp = 0u;
	g_gsi.ev_wp = NXGSI_EV_ELEMS - 1u;
	gsi_wr(GSI_EV_DB(n), (uint32_t)(g_gsi.ev_pa + (uint64_t)g_gsi.ev_wp * NXGSI_TRE_BYTES));

	/* Allocate and program TX (ch 0) & RX (ch 1) rings */
	for (uint32_t ch = 0u; ch < 2u; ch++) {
		gsi_wr(GSI_SRC_CH_IRQ_CLR(n), 1u << ch);
		gsi_wr(GSI_CH_CMD(n), (GSI_CMD_ALLOCATE << 24) | ch);
		int rc = gsi_wait_state(GSI_CH_CNTXT(n, ch), GSI_ST_ALLOCATED);
		uint32_t code = (rc == 0) ? 0u : ((rc == -110) ? 1u : 2u);
		trace |= code << (2u * ch);
		if (rc != 0) {
			*trace_out = trace;
			return false;
		}
		gsi_program_chan(n, ch, ch == 0u ? g_gsi.tx_ring_pa : g_gsi.rx_ring_pa,
		    ch == 0u ? NXGSI_TX_BYTES : NXGSI_RX_BYTES);
	}
	errl_alloc = gsi_rd(GSI_ERRL(n));

	/* Start TX & RX channels */
	for (uint32_t ch = 0u; ch < 2u; ch++) {
		gsi_wr(GSI_SRC_CH_IRQ_CLR(n), 1u << ch);
		gsi_wr(GSI_CH_CMD(n), (GSI_CMD_START << 24) | ch);
		int rc = gsi_wait_state(GSI_CH_CNTXT(n, ch), GSI_ST_STARTED);
		uint32_t code = (rc == 0) ? 0u : ((rc == -110) ? 1u : 2u);
		trace |= code << (4u + 2u * ch);
	}
	*trace_out = trace;
	g_gsi.errl = gsi_rd(GSI_ERRL(n));
	if ((trace & 0xf0u) != 0u) {
		return false;
	}
	if (g_gsi.errl != 0u && errl_alloc != 0u) {
		return false;
	}
	gsi_wr(GSI_SRC_CH_IRQ_CLR(n), 0x3u);
	gsi_wr(GSI_SRC_EV_CH_IRQ_CLR(n), 0x1u);
	gsi_wr(GSI_SRC_IEOB_IRQ_CLR(n), 0x1u);
	g_gsi.tx_wp = 0u;
	g_gsi.rx_wp = 0u;
	return true;
}

static bool
gsi_spi_init(uint32_t hz)
{
	if (((rd(GENI_FW_REVISION_RO) >> 8) & 0xffu) != 1u) {
		say("gsi: SE4 has no SPI firmware (%#x)\n", rd(GENI_FW_REVISION_RO));
		return false;
	}
	if (!se_apply_clock_locked(hz)) {
		say("gsi: SE4 clock pick failed for %u Hz\n", hz);
		return false;
	}
	if (gpi_regs == 0) {
		gpi_regs = ml_io_map(GPI_DMA1_PHYS, GPI_DMA1_SIZE);
		if (gpi_regs == 0) {
			say("gsi: failed to map gpi_dma1\n");
			return false;
		}
	}
	if (g_gsi.pool_va == 0) {
		vm_offset_t va = 0;
		if (kmem_alloc_contig(kernel_map, &va, GSI_DMA_POOL_BYTES, PAGE_MASK, 0, 0,
		    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS || va == 0) {
			say("gsi: kmem_alloc_contig(%u B) failed\n", GSI_DMA_POOL_BYTES);
			return false;
		}
		uint64_t pa = kvtophys(va);
		if (pa == 0 || (pa >> 40) != 0 || (pa & 0xfffULL) != 0) {
			say("gsi: bad DMA PA %#llx\n", (unsigned long long)pa);
			return false;
		}
		g_gsi.pool_va = va;
		g_gsi.pool_pa = pa;
		g_gsi.ev_va = (uint8_t *)(va + GSI_DMA_EV_OFF);
		g_gsi.tx_ring_va = (uint8_t *)(va + GSI_DMA_TX_RING_OFF);
		g_gsi.rx_ring_va = (uint8_t *)(va + GSI_DMA_RX_RING_OFF);
		g_gsi.tx_buf_va = (uint8_t *)(va + GSI_DMA_TX_BUF_OFF);
		g_gsi.rx_buf_va = (uint8_t *)(va + GSI_DMA_RX_BUF_OFF);
		g_gsi.ev_pa = pa + GSI_DMA_EV_OFF;
		g_gsi.tx_ring_pa = pa + GSI_DMA_TX_RING_OFF;
		g_gsi.rx_ring_pa = pa + GSI_DMA_RX_RING_OFF;
		g_gsi.tx_buf_pa = pa + GSI_DMA_TX_BUF_OFF;
		g_gsi.rx_buf_pa = pa + GSI_DMA_RX_BUF_OFF;
		gsi_dcache_civac((void *)va, GSI_DMA_POOL_BYTES);
	}
	g_gsi.smmu_rc = gsi_smmu_bypass_up();
	if (g_gsi.smmu_rc != 0) {
		say("gsi: SMMU bypass failed (rc=%d)\n", g_gsi.smmu_rc);
		return false;
	}
	gsi_se_gpi_mode();
	g_gsi.ee_stat = gsi_rd(GSI_EE_STATUS(1));
	g_gsi.ee_swver = gsi_rd(GSI_EE_SW_VERSION(1));
	g_gsi.tr_all = 0u;

	for (uint32_t n = 1u; n <= 4u; n++) {
		uint32_t trace = 0u;
		bool ok = gsi_try_gpii(n, &trace);
		g_gsi.tr_all |= (trace & 0xffu) << (8u * (n - 1u));
		if (ok) {
			g_gsi.gpii = n;
			g_gsi.ready = true;
			say("gsi: ready gpii=%u ee_st=%#x swver=%#x smmu=CB[%u](%u,%u) hz=%u (dfs=%u div=%u)\n",
			    n, g_gsi.ee_stat, g_gsi.ee_swver, g_gsi.smmu_bank,
			    g_gsi.smmu_slot_gpi, g_gsi.smmu_slot_qup,
			    se_cur_spi_hz, se_clock_select, se_cur_div);
			return true;
		}
	}
	say("gsi: no GPII started (ee_st=%#x swver=%#x tr_all=%#x errl=%#x)\n",
	    g_gsi.ee_stat, g_gsi.ee_swver, g_gsi.tr_all, g_gsi.errl);
	return false;
}

static bool
gsi_transfer(const uint8_t *tx, uint8_t *rx, uint32_t length)
{
	static unsigned gsi_complaints;
	uint32_t tx_tre[3][4], rx_tre[4];
	uint32_t n = g_gsi.gpii;
	uint32_t tx0, tx1, tx2, rx0;
	uint32_t rx_db_lsb;
	uint64_t t0_us, deadline;
	bool done = false, failed = false;

	if (!g_gsi.ready || length == 0u || length > NX789J_THP_MAX_SPI_LEN) {
		return false;
	}
	t0_us = micros_now();
	if (tx != NULL) {
		memcpy(g_gsi.tx_buf_va, tx, length);
	} else {
		memset(g_gsi.tx_buf_va, 0, length);
	}
	nx789j_gsi_build_spi_tres(tx_tre, rx_tre, 8u - 4u, se_cur_div, se_clock_select, 0u,
	    g_gsi.tx_buf_pa, g_gsi.rx_buf_pa, length);

	tx0 = g_gsi.tx_wp;
	tx1 = (tx0 + 1u) % NXGSI_CH_ELEMS;
	tx2 = (tx0 + 2u) % NXGSI_CH_ELEMS;
	rx0 = g_gsi.rx_wp;

	for (uint32_t w = 0u; w < 4u; w++) {
		((volatile uint32_t *)g_gsi.tx_ring_va)[tx0 * 4u + w] = tx_tre[0][w];
		((volatile uint32_t *)g_gsi.tx_ring_va)[tx1 * 4u + w] = tx_tre[1][w];
		((volatile uint32_t *)g_gsi.tx_ring_va)[tx2 * 4u + w] = tx_tre[2][w];
		((volatile uint32_t *)g_gsi.rx_ring_va)[rx0 * 4u + w] = rx_tre[w];
	}
	g_gsi.tx_wp = (tx0 + 3u) % NXGSI_CH_ELEMS;
	g_gsi.rx_wp = (rx0 + 1u) % NXGSI_CH_ELEMS;

	gsi_dcache_clean(g_gsi.tx_buf_va, length);
	gsi_dcache_civac(g_gsi.rx_buf_va, length);
	gsi_dcache_clean(g_gsi.tx_ring_va, NXGSI_TX_BYTES);
	gsi_dcache_clean(g_gsi.rx_ring_va, NXGSI_RX_BYTES);

	rx_db_lsb = (uint32_t)(g_gsi.rx_ring_pa + (uint64_t)g_gsi.rx_wp * NXGSI_TRE_BYTES);
	gsi_wr(GSI_CH_DB(n, 1), rx_db_lsb);
	gsi_wr(GSI_CH_DB(n, 0), (uint32_t)(g_gsi.tx_ring_pa + (uint64_t)g_gsi.tx_wp * NXGSI_TRE_BYTES));

	clock_interval_to_deadline(400u, NSEC_PER_MSEC, &deadline);
	for (uint32_t iter = 0u; mach_absolute_time() < deadline && !done; iter++) {
		uint32_t hw_rp = gsi_rd(GSI_EV_CNTXT(n) + GSI_C_RING_RP_LSB);
		uint32_t hw_idx = nx789j_gsi_ev_hw_idx(hw_rp, g_gsi.ev_pa, g_gsi.ev_rp);
		bool progressed = false;

		while (g_gsi.ev_rp != hw_idx) {
			uint8_t *ev_slot = g_gsi.ev_va + (size_t)g_gsi.ev_rp * NXGSI_TRE_BYTES;
			gsi_dcache_civac(ev_slot, NXGSI_TRE_BYTES);
			uint32_t d2 = ((volatile uint32_t *)ev_slot)[2];
			uint32_t d3 = ((volatile uint32_t *)ev_slot)[3];
			uint32_t ev_type = (d3 >> 16) & 0xffu;
			uint32_t chid = (d3 >> 24) & 0xffu;
			uint32_t code = (d2 >> 24) & 0xffu;

			g_gsi.ev_rp = (g_gsi.ev_rp + 1u) % NXGSI_EV_ELEMS;
			g_gsi.ev_wp = (g_gsi.ev_wp + 1u) % NXGSI_EV_ELEMS;
			progressed = true;
			if (ev_type == GSI_EV_XFER_COMPLETE) {
				if (code == GSI_TCE_UNEXP_ERR) {
					failed = true;
					done = true;
					break;
				}
				if (chid == 0u) {
					done = true;
					break;
				}
			}
		}
		if (progressed) {
			gsi_wr(GSI_EV_DB(n),
			    (uint32_t)(g_gsi.ev_pa + (uint64_t)g_gsi.ev_wp * NXGSI_TRE_BYTES));
		}
		if (!done) {
			if (iter < 3000u) {
				gsi_spin_us(1);
			} else {
				sleep_us(100);
			}
		}
	}

	if (done && !failed) {
		/* Ensure paired RX DMA descriptor has retired before invalidating RX bounce buffer */
		for (uint32_t w = 0u; w < 500u; w++) {
			if (gsi_rd(GSI_CH_CNTXT(n, 1) + GSI_C_RING_RP_LSB) == rx_db_lsb) {
				break;
			}
			gsi_spin_us(1);
		}
		gsi_wr(GSI_SRC_IEOB_IRQ_CLR(n), 0x1u);
		gsi_wr(GSI_SRC_CH_IRQ_CLR(n), 0x3u);
		if (rx != NULL) {
			gsi_dcache_civac(g_gsi.rx_buf_va, length);
			memcpy(rx, g_gsi.rx_buf_va, length);
		}
		uint32_t dt = (uint32_t)(micros_now() - t0_us);
		g_gsi.last_us = dt;
		g_gsi.total_us += dt;
		g_gsi.xfers++;
		return true;
	}

	g_gsi.errs++;
	g_gsi.errl = gsi_rd(GSI_ERRL(n));
	if (gsi_complaints++ < 8u) {
		say("gsi xfer %u B failed (done=%u err=%u errl=%#x glob=%#x ch0=%#x ch1=%#x sgfsr=%#x)\n",
		    length, done ? 1u : 0u, failed ? 1u : 0u, g_gsi.errl,
		    gsi_rd(GSI_GLOB_IRQ_STTS(n)), gsi_rd(GSI_CH_CNTXT(n, 0)),
		    gsi_rd(GSI_CH_CNTXT(n, 1)), apps_smmu ? rd(apps_smmu + GSI_SMMU_SGFSR) : 0u);
	}
	return false;
}

/* ---- bitbang SPI fallback on gpio48..51 -------------------------------------------------------- */

static unsigned bitbang_in = PIN_MISO, bitbang_out = PIN_MOSI;
static uint32_t bitbang_half_ns = 150;

static void
bitbang_init(void)
{
	gpio_output(PIN_CS, true, PULL_NONE, 6);
	gpio_output(PIN_CLK, false, PULL_NONE, 6);
	gpio_output(bitbang_out, false, PULL_NONE, 6);
	gpio_configure(bitbang_in, 0, PULL_DOWN, 2, false);
}

static inline void
bitbang_wait(void)
{
	uint64_t until = mach_absolute_time() + bitbang_half_ns / 52;

	while (mach_absolute_time() < until) {
	}
}

static bool
bitbang_transfer(const uint8_t *tx, uint8_t *rx, uint32_t length)
{
	/*
	 * Chunk IRQ masking to 16 bytes (< 50 us per window with CS held low) so GIC/timer/GPU
	 * interrupts cannot stretch SPI bitbang clock edges and corrupt touch checksums.
	 */
	gpio_set(PIN_CS, false);
	(void)gpio_get(PIN_CS);
	bitbang_wait();
	for (uint32_t off = 0; off < length; off += 16U) {
		uint32_t chunk = (length - off) > 16U ? 16U : (length - off);
		boolean_t intr = ml_set_interrupts_enabled(FALSE);

		for (uint32_t k = 0; k < chunk; k++) {
			uint32_t i = off + k;
			uint8_t out = tx ? tx[i] : 0, in = 0;

			for (int bit = 7; bit >= 0; bit--) {
				gpio_set(bitbang_out, (out >> bit) & 1);
				(void)gpio_get(bitbang_in);
				bitbang_wait();
				gpio_set(PIN_CLK, true);
				(void)gpio_get(PIN_CLK);
				bitbang_wait();
				in = (uint8_t)((in << 1) | gpio_get(bitbang_in));
				gpio_set(PIN_CLK, false);
			}
			if (rx) {
				rx[i] = in;
			}
		}
		(void)ml_set_interrupts_enabled(intr);
	}
	(void)gpio_get(bitbang_in);
	bitbang_wait();
	gpio_set(PIN_CS, true);
	(void)gpio_get(PIN_CS);
	bitbang_wait();
	return true;
}

static bool (*spi_transfer)(const uint8_t *tx, uint8_t *rx, uint32_t length) = geni_transfer;
#endif /* !HOST_TOUCH_TEST */

/* ---- Goodix GT9916 (Berlin-D) ------------------------------------------------------------------ */

#define GOODIX_DEV_CONFIRM              0x10000
#define GOODIX_FW_VERSION               0x10014         /* 28 bytes */
#define GOODIX_IC_INFO                  0x10070         /* u16 len, then len bytes */
#define GOODIX_MAX_READ                 2048
#define GOODIX_MAX_TOUCHES              10
#define GOODIX_STATUS_TOUCH             0x80
#define GOODIX_STATUS_REQUEST           0x40
#define GOODIX_REQUEST_RESET            3
#define GOODIX_CMD_RAWDATA_CTRL         0x90
#define GOODIX_CMD_TOUCH_CTRL           0x91
#define GOODIX_CMD_SLEEP                0x84
#define GOODIX_CMD_SCAN_RATE            0x9d
#define GOODIX_CMD_HIGH_RATE            0xc0
#define GOODIX_ACK_OK                   0x80
#define GOODIX_ACK_BUSY                 0x02
#define GOODIX_ACK_BUSY_ALT             0x01
#define GOODIX_BRL_SRAM_TASK_TABLE1     0x00026c04U
#define GOODIX_BRL_TASK_TABLE4_COUNT    0x00000024U
#define GOODIX_BRL_TASK_TABLE4_PTR      0x00026924U
#define GOODIX_THP_FRAME_LEN            1990U
#define GOODIX_THP_HEADER_LEN           14U
#define GOODIX_THP_MUTUAL_OFFSET        20U
#define GOODIX_THP_TX_NUM               16U
#define GOODIX_THP_RX_NUM               36U
#define GOODIX_THP_MUTUAL_CELLS         (GOODIX_THP_TX_NUM * GOODIX_THP_RX_NUM)
#define GOODIX_THP_ON_THRESH            80
#define GOODIX_THP_OFF_THRESH           50

static uint8_t spi_tx[8 + GOODIX_MAX_READ], spi_rx[8 + GOODIX_MAX_READ];
static uint32_t touch_address, frame_address, command_address;
static bool sram_table_switched;
static const char *report_rate = "240";
/* sm8750-nx789j.dtb gt9916@0: panel-max-x = 0x4c00 (19456), panel-max-y = 0xa800 (43008) */
static uint32_t max_x = 19456, max_y = 43008;
static uint32_t fb_w = 1216, fb_h = 2688;
static uint32_t flip;

TOUCH_STATIC struct {
	uint32_t polls, reports, touches, bad, healed_ups, last_x, last_y;
	uint32_t trig_edge, trig_lvl, trig_fb, edge_empty;
} seen;

TOUCH_STATIC struct {
	bool down, seen;
	uint32_t x, y;
	uint16_t px_x, px_y;
	uint64_t last_seen_us;
	uint64_t last_post_us;
	uint8_t miss_frames;
} contact[GOODIX_MAX_TOUCHES];

/* Optical under-display fingerprint circle (nx789j-stock.dts: 608, 2024, r=120 px) */
#define NX789J_UFP_CX_PX        608u
#define NX789J_UFP_CY_PX        2024u
#define NX789J_UFP_RAD2_PX      (120u * 120u)

TOUCH_STATIC bool ufp_down_fed;

static void
nx789j_touch_notify_ufp(void)
{
#ifndef HOST_TOUCH_TEST
	bool hit = false;
	uint16_t hit_x = 0u, hit_y = 0u;

	if (redwood_fingerprint_on_touch == NULL) {
		return;
	}
	for (uint32_t i = 0; i < GOODIX_MAX_TOUCHES; i++) {
		if (!contact[i].down) {
			continue;
		}
		int32_t dx = (int32_t)contact[i].px_x - (int32_t)NX789J_UFP_CX_PX;
		int32_t dy = (int32_t)contact[i].px_y - (int32_t)NX789J_UFP_CY_PX;
		uint32_t dist2 = (uint32_t)(dx * dx) + (uint32_t)(dy * dy);
		if (dist2 <= NX789J_UFP_RAD2_PX) {
			hit = true;
			hit_x = contact[i].px_x;
			hit_y = contact[i].px_y;
			break;
		}
	}
	if (hit) {
		ufp_down_fed = true;
		redwood_fingerprint_on_touch(hit_x, hit_y, 0u, true);
	} else if (ufp_down_fed) {
		ufp_down_fed = false;
		redwood_fingerprint_on_touch(0u, 0u, 0u, false);
	}
#endif
}

#ifndef HOST_TOUCH_TEST
static uint64_t micros_now(void);
#endif

static bool
any_contact_down(void)
{
	for (uint32_t i = 0; i < GOODIX_MAX_TOUCHES; i++) {
		if (contact[i].down) {
			return true;
		}
	}
	return false;
}

static uint16_t
le16(const uint8_t *p)
{
	return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t
le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void
wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static bool
goodix_read(uint32_t address, uint8_t *data, uint32_t length)
{
	bool ok;

	if (length > GOODIX_MAX_READ) {
		return false;
	}
#ifndef HOST_TOUCH_TEST
	lck_mtx_lock(&g_touch_spi_mtx);
#endif
	spi_tx[0] = 0xf1;
	spi_tx[1] = (uint8_t)(address >> 24);
	spi_tx[2] = (uint8_t)(address >> 16);
	spi_tx[3] = (uint8_t)(address >> 8);
	spi_tx[4] = (uint8_t)address;
	spi_tx[5] = spi_tx[6] = spi_tx[7] = 0xff;
	memset(spi_tx + 8, 0, length);
	ok = spi_transfer(spi_tx, spi_rx, 8 + length);
	if (ok) {
		memcpy(data, spi_rx + 8, length);
	}
#ifndef HOST_TOUCH_TEST
	lck_mtx_unlock(&g_touch_spi_mtx);
#endif
	return ok;
}

static bool
goodix_write(uint32_t address, const uint8_t *data, uint32_t length)
{
	bool ok;

	if (length > GOODIX_MAX_READ) {
		return false;
	}
#ifndef HOST_TOUCH_TEST
	lck_mtx_lock(&g_touch_spi_mtx);
#endif
	spi_tx[0] = 0xf0;
	spi_tx[1] = (uint8_t)(address >> 24);
	spi_tx[2] = (uint8_t)(address >> 16);
	spi_tx[3] = (uint8_t)(address >> 8);
	spi_tx[4] = (uint8_t)address;
	memcpy(spi_tx + 5, data, length);
	ok = spi_transfer(spi_tx, NULL, 5 + length);
#ifndef HOST_TOUCH_TEST
	lck_mtx_unlock(&g_touch_spi_mtx);
#endif
	return ok;
}

static bool
goodix_checksum_ok(const uint8_t *data, uint32_t length)
{
	uint32_t sum = 0;
	bool blank = true;

	if (length < 2) {
		return false;
	}
	for (uint32_t i = 0; i < length - 2; i++) {
		sum += data[i];
		blank &= (data[i] == 0 || data[i] == 0xff);
	}
	return !blank && (uint16_t)sum == le16(data + length - 2);
}

#ifndef HOST_TOUCH_TEST
static void
touch_reset(void)
{
	gpio_set(PIN_RESET, false);
	sleep_ms(10);
	gpio_set(PIN_RESET, true);
	sleep_ms(200);
}
#endif

static bool
goodix_dev_confirm(void)
{
	uint8_t tx[8], rx[8];

	memset(tx, 0xaa, sizeof(tx));
	gpio_set(PIN_RESET, false);
	sleep_ms(5);
	gpio_set(PIN_RESET, true);
	sleep_ms(4);
	for (int i = 0; i < 3; i++) {
		if (!goodix_write(GOODIX_DEV_CONFIRM, tx, sizeof(tx)) ||
		    !goodix_read(GOODIX_DEV_CONFIRM, rx, sizeof(rx))) {
			return false;
		}
		if (memcmp(tx, rx, sizeof(tx)) == 0) {
			sleep_ms(200);
			return true;
		}
		sleep_ms(5);
	}
	say("dev_confirm rx %02x %02x %02x %02x\n", rx[0], rx[1], rx[2], rx[3]);
	return false;
}

static bool
parse_ic_info_v2(const uint8_t *info, uint32_t length, uint32_t *out_cmd, uint32_t *out_frame,
    uint32_t *out_touch, uint16_t *out_max_x, uint16_t *out_max_y, uint16_t *out_real_x,
    uint16_t *out_real_y)
{
	uint32_t offset = 2 + 10; /* length + struct ic_info_v2_compatible_head */

	*out_frame = 0;

	while (offset + 4 <= length - 2) {
		uint32_t hdr = le32(info + offset);
		uint32_t pkg_len = hdr & 0xff;
		uint32_t pkg_tag = (hdr >> 20) & 0xfff;

		if (pkg_len < 4 || offset + pkg_len > length - 2) {
			break;
		}
		if (pkg_tag == 120 && pkg_len >= 8) {
			*out_cmd = le32(info + offset + 4);
		} else if (pkg_tag == 160 && pkg_len >= 23) {
			*out_touch = le32(info + offset + 11);
			*out_real_x = le16(info + offset + 19);
			*out_real_y = le16(info + offset + 21);
		} else if (pkg_tag == 230 && pkg_len >= 18) {
			*out_max_x = le16(info + offset + 14);
			*out_max_y = le16(info + offset + 16);
		}
		offset += pkg_len;
	}
	return *out_touch != 0;
}

static bool
parse_ic_info_v1(const uint8_t *info, uint32_t length, uint32_t *out_cmd, uint32_t *out_frame,
    uint32_t *out_touch, uint16_t *out_max_x, uint16_t *out_max_y, uint16_t *out_real_x,
    uint16_t *out_real_y)
{
	uint32_t offset = 2 + 16 + 10 + 4;

	for (int i = 0; i < 5; i++) {
		if (offset >= length) {
			return false;
		}
		offset += 1 + 2u * info[offset];
	}
	if (offset + 48 + 2 > length) {
		return false;
	}
	*out_cmd = le32(info + offset + 0);
	*out_frame = le32(info + offset + 24);
	*out_touch = le32(info + offset + 44);
	if (offset + 56 <= length) {
		*out_real_x = le16(info + offset + 52);
		*out_real_y = le16(info + offset + 54);
	}
	if (offset + 122 + 20 + 2 <= length) {
		*out_max_x = le16(info + offset + 122 + 16);
		*out_max_y = le16(info + offset + 122 + 18);
	}
	return *out_touch != 0;
}

static bool
goodix_probe(bool try_confirm)
{
	static uint8_t info[GOODIX_MAX_READ];
	uint8_t version[28];
	uint32_t length, cmd_addr = 0, frm_addr = 0, td_addr = 0;
	uint16_t ic_x = 0, ic_y = 0, real_x = 0, real_y = 0;
	bool parsed;

	touch_reset();
	if (!goodix_read(GOODIX_FW_VERSION, version, sizeof(version))) {
		return false;
	}
	if (!goodix_checksum_ok(version, sizeof(version))) {
		if (try_confirm && goodix_dev_confirm()) {
			if (!goodix_read(GOODIX_FW_VERSION, version, sizeof(version)) ||
			    !goodix_checksum_ok(version, sizeof(version))) {
				say("bad fw version after confirm: %02x %02x %02x %02x\n",
				    version[0], version[1], version[2], version[3]);
				return false;
			}
		} else {
			say("no valid fw version: %02x %02x %02x %02x ... %02x %02x\n",
			    version[0], version[1], version[2], version[3], version[26], version[27]);
			return false;
		}
	}
	say("chip \"%.6s\" fw \"%.8s\" %02x.%02x.%02x.%02x sensor %u\n", (const char *)version,
	    (const char *)version + 10, version[18], version[19], version[20], version[21], version[23]);

	if (!goodix_read(GOODIX_IC_INFO, info, 2)) {
		return false;
	}
	length = le16(info);
	if (length < 40 || length >= GOODIX_MAX_READ || !goodix_read(GOODIX_IC_INFO, info, length) ||
	    !goodix_checksum_ok(info, length)) {
		say("bad ic_info (len %u)\n", length);
		return false;
	}
	if (info[3] == 0x02) {
		parsed = parse_ic_info_v2(info, length, &cmd_addr, &frm_addr, &td_addr, &ic_x, &ic_y, &real_x, &real_y);
	} else {
		parsed = parse_ic_info_v1(info, length, &cmd_addr, &frm_addr, &td_addr, &ic_x, &ic_y, &real_x, &real_y);
	}
	if (!parsed || td_addr == 0) {
		say("ic_info ver %#x len %u missing touch_addr\n", info[3], length);
		return false;
	}
	command_address = cmd_addr;
	frame_address = frm_addr;
	touch_address = td_addr;
	if (ic_x && ic_y) {
		max_x = ic_x;
		max_y = ic_y;
	}
	PE_parse_boot_argn("touch_max_x", &max_x, sizeof(max_x));
	PE_parse_boot_argn("touch_max_y", &max_y, sizeof(max_y));
	say("ic_info v%u: touch %#x frm %#x cmd %#x ic %ux%u real %ux%u fb %ux%u\n",
	    info[3], touch_address, frame_address, command_address, max_x, max_y, real_x, real_y, fb_w, fb_h);
	return true;
}

static bool
goodix_send_cmd_len(uint8_t command, uint16_t data, uint8_t len_field, uint8_t rx_out[8])
{
	uint8_t buffer[8];
	uint8_t d0 = (uint8_t)(data & 0xffU), d1 = (uint8_t)(data >> 8);
	uint32_t sum;

	if (command_address == 0) {
		return false;
	}
	memset(buffer, 0, sizeof(buffer));
	buffer[2] = len_field;
	buffer[3] = command;
	buffer[4] = d0;
	if (len_field >= 6U) {
		sum = 6U + command + d0 + d1;
		buffer[5] = d1;
		buffer[6] = (uint8_t)sum;
		buffer[7] = (uint8_t)(sum >> 8);
	} else {
		sum = 5U + command + d0;
		buffer[5] = (uint8_t)sum;
		buffer[6] = (uint8_t)(sum >> 8);
	}
	for (int attempt = 0; attempt < 4; attempt++) {
		if (!goodix_write(command_address, buffer, sizeof(buffer))) {
			return false;
		}
		for (int look = 0; look < 12; look++) {
			uint8_t answer[8] = { 0 };

			if (!goodix_read(command_address, answer, sizeof(answer))) {
				return false;
			}
			if (rx_out) {
				memcpy(rx_out, answer, sizeof(answer));
			}
			if (answer[1] == GOODIX_ACK_OK) {
				sleep_ms(10);
				return true;
			}
			if (answer[1] == 0x00 || answer[1] == GOODIX_ACK_BUSY ||
			    answer[1] == GOODIX_ACK_BUSY_ALT || answer[1] == 0x04) {
				sleep_ms(5);
				continue;
			}
			sleep_ms(1);
			break;
		}
	}
	return false;
}

static bool
goodix_command_ext(uint8_t command, uint16_t data, uint8_t rx_out[8])
{
	if (goodix_send_cmd_len(command, data, 6U, rx_out)) {
		return true;
	}
	return goodix_send_cmd_len(command, data, 5U, rx_out);
}

static bool
goodix_command(uint8_t command, uint8_t data)
{
	return goodix_command_ext(command, data, NULL);
}

TOUCH_STATIC struct {
	int16_t baseline[GOODIX_THP_MUTUAL_CELLS];
	bool baseline_ready;
	bool touch_down;
	uint32_t frames;
	uint32_t quiet_frames;
} thp;

static void
thp_reset(void)
{
	memset(&thp, 0, sizeof(thp));
}

static void
goodix_clear_latched(void)
{
	const uint8_t zero = 0;
	uint8_t hdr[GOODIX_THP_HEADER_LEN];

	if (touch_address != 0 && goodix_read(touch_address, hdr, 8) && hdr[0] != 0) {
		(void)goodix_write(touch_address, &zero, 1);
	}
	if (frame_address != 0 && goodix_read(frame_address, hdr, sizeof(hdr)) && hdr[0] != 0) {
		(void)goodix_write(frame_address, &zero, 1);
	}
}

static void
goodix_enter_touch_mode_ex(bool verbose, uint32_t settle_ms)
{
	uint8_t pre[8] = { 0 }, post[8] = { 0 }, task4[8] = { 0 };
	uint8_t rx0[8] = { 0 }, rx1[8] = { 0 }, rx2[8] = { 0 };
	bool c0, c1, c2, rd_pre, wr_t4, rd_post;

	/*
	 * GT9916 on NX789J (BERLIN_a0ff021f) boots into work_mode=4 with SRAM 0x26c04
	 * pointing to Task Table[1] (THP raw frame only). Enable coordinate reporting
	 * commands and switch 0x26c04 -> Task Table[4] for on-chip 0x10308 touch output.
	 */
	c0 = goodix_command_ext(GOODIX_CMD_RAWDATA_CTRL, 0U, rx0);
	c1 = goodix_command_ext(GOODIX_CMD_TOUCH_CTRL, 1U, rx1);
	c2 = goodix_command_ext(GOODIX_CMD_SCAN_RATE, 4U, rx2);

	wr_le32(task4 + 0, GOODIX_BRL_TASK_TABLE4_COUNT);
	wr_le32(task4 + 4, GOODIX_BRL_TASK_TABLE4_PTR);
	rd_pre = goodix_read(GOODIX_BRL_SRAM_TASK_TABLE1, pre, sizeof(pre));
	wr_t4 = goodix_write(GOODIX_BRL_SRAM_TASK_TABLE1, task4, sizeof(task4));
	rd_post = goodix_read(GOODIX_BRL_SRAM_TASK_TABLE1, post, sizeof(post));
	sram_table_switched = wr_t4 && rd_post && memcmp(post, task4, sizeof(task4)) == 0;

	if (settle_ms != 0u) {
		sleep_ms(settle_ms);
	}
	goodix_clear_latched();
	thp_reset();

	if (verbose) {
		say("mode: cmd=%u/%u/%u (%02x,%02x,%02x) sw=%u rw=%u/%u/%u int=%s\n",
		    c0, c1, c2, rx0[1], rx1[1], rx2[1], sram_table_switched ? 1U : 0U,
		    rd_pre, wr_t4, rd_post, gpio_get(PIN_INT) ? "hi" : "lo");
		say("sram 0x%x: %02x%02x%02x%02x%02x%02x%02x%02x -> %02x%02x%02x%02x%02x%02x%02x%02x\n",
		    GOODIX_BRL_SRAM_TASK_TABLE1,
		    pre[0], pre[1], pre[2], pre[3], pre[4], pre[5], pre[6], pre[7],
		    post[0], post[1], post[2], post[3], post[4], post[5], post[6], post[7]);
	} else {
		(void)c0;
		(void)c1;
		(void)c2;
		(void)rd_pre;
	}
}

static void
goodix_enter_touch_mode(void)
{
	goodix_enter_touch_mode_ex(true, 30u);
}

TOUCH_STATIC void
goodix_report(const uint8_t *touches, uint32_t count)
{
	static unsigned shown;
	uint64_t now_us = micros_now();
	uint32_t active_seen = 0;

#ifndef HOST_TOUCH_TEST
	lck_mtx_lock(&g_touch_contact_mtx);
#endif
	for (int i = 0; i < GOODIX_MAX_TOUCHES; i++) {
		contact[i].seen = false;
	}
	for (uint32_t i = 0; i < count; i++) {
		const uint8_t *t = touches + 8 * i;
		uint32_t id = (t[0] >> 4) & 0xf, kind = t[0] & 0xf;
		uint32_t raw_x = le16(t + 2), raw_y = le16(t + 4);
		uint32_t px_x, px_y, x, y;

		if (id >= GOODIX_MAX_TOUCHES || kind == 1 || kind == 3 || kind == 5) {
			continue;
		}
		seen.touches++;
		seen.last_x = raw_x;
		seen.last_y = raw_y;
		/* Scale raw panel coords via fb_w x fb_h into /dev/redwood-touch 0..65535 */
		px_x = raw_x >= max_x ? fb_w - 1 : (uint32_t)((uint64_t)raw_x * fb_w / max_x);
		px_y = raw_y >= max_y ? fb_h - 1 : (uint32_t)((uint64_t)raw_y * fb_h / max_y);
		x = raw_x >= max_x ? 65535u : (uint32_t)((uint64_t)raw_x * 65535u / max_x);
		y = raw_y >= max_y ? 65535u : (uint32_t)((uint64_t)raw_y * 65535u / max_y);
		if (flip & 1) {
			x = 65535u - x;
			px_x = (fb_w - 1) - px_x;
		}
		if (flip & 2) {
			y = 65535u - y;
			px_y = (fb_h - 1) - px_y;
		}
		if (shown < 20) {
			shown++;
			say("finger %u at %u,%u (raw %u,%u norm %u,%u)\n", id, px_x, px_y, raw_x, raw_y, x, y);
		}
		/*
		 * Self-heal missed UP packet: if a contact stayed marked down with >= 80 ms silence
		 * and suddenly reappears > ~16% of the panel away, close the stale stroke first so
		 * the next swipe starts with a clean TOUCH_DOWN instead of a dead JUMP+MOVE.
		 */
		if (contact[id].down) {
			uint64_t dt_us = now_us >= contact[id].last_seen_us ? now_us - contact[id].last_seen_us : 0;
			uint32_t dx = x > contact[id].x ? x - contact[id].x : contact[id].x - x;
			uint32_t dy = y > contact[id].y ? y - contact[id].y : contact[id].y - y;

			if (dt_us >= 80000ULL && (dx > 10500U || dy > 10500U)) {
				redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
				contact[id].down = false;
				contact[id].miss_frames = 0;
				seen.healed_ups++;
				if (seen.healed_ups <= 8) {
					say("healed stuck finger %u (gap %llu ms jump %u,%u)\n",
					    id, dt_us / 1000ULL, dx, dy);
				}
			}
		}
		contact[id].seen = true;
		contact[id].miss_frames = 0;
		contact[id].last_seen_us = now_us;
		active_seen++;
		if (!contact[id].down) {
			redwood_touch_post(REDWOOD_TOUCH_DOWN, id, x, y);
			contact[id].last_post_us = now_us;
		} else if (contact[id].x != x || contact[id].y != y) {
			redwood_touch_post(REDWOOD_TOUCH_MOVE, id, x, y);
			contact[id].last_post_us = now_us;
		}
		contact[id].down = true;
		contact[id].x = x;
		contact[id].y = y;
		contact[id].px_x = (uint16_t)px_x;
		contact[id].px_y = (uint16_t)px_y;
	}
	for (uint32_t id = 0; id < GOODIX_MAX_TOUCHES; id++) {
		if (contact[id].down && !contact[id].seen) {
			if (count == 0 || active_seen == 0) {
				contact[id].down = false;
				contact[id].miss_frames = 0;
				redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
				contact[id].last_post_us = now_us;
			} else {
				/* Partial multi-touch dropout retention (UniXNU 897ea4f): tolerate up to 2 short misses */
				uint64_t gap = now_us >= contact[id].last_seen_us ? now_us - contact[id].last_seen_us : 0;

				contact[id].miss_frames++;
				if (contact[id].miss_frames > 2 || gap > 16000ULL) {
					contact[id].down = false;
					contact[id].miss_frames = 0;
					redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
					contact[id].last_post_us = now_us;
				}
			}
		}
	}
	nx789j_touch_notify_ufp();
#ifndef HOST_TOUCH_TEST
	lck_mtx_unlock(&g_touch_contact_mtx);
#endif
}

static void
release_all_contacts(void)
{
#ifndef HOST_TOUCH_TEST
	lck_mtx_lock(&g_touch_contact_mtx);
#endif
	for (uint32_t id = 0; id < GOODIX_MAX_TOUCHES; id++) {
		if (contact[id].down) {
			contact[id].down = false;
			contact[id].miss_frames = 0;
			redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
		}
	}
	nx789j_touch_notify_ufp();
#ifndef HOST_TOUCH_TEST
	lck_mtx_unlock(&g_touch_contact_mtx);
#endif
}

static void
thp_poll_fallback(void)
{
	static uint8_t fbuf[GOODIX_THP_FRAME_LEN];
	const uint8_t zero = 0;
	const uint8_t *mutual;
	int32_t max_abs = 0;
	uint8_t peak_tx = 0, peak_rx = 0;
	bool was_down, now_down;

	if (frame_address == 0 || !goodix_read(frame_address, fbuf, GOODIX_THP_HEADER_LEN) ||
	    !(fbuf[0] & GOODIX_STATUS_TOUCH)) {
		return;
	}
	if (!goodix_read(frame_address, fbuf, GOODIX_THP_FRAME_LEN)) {
		(void)goodix_write(frame_address, &zero, 1);
		return;
	}
	(void)goodix_write(frame_address, &zero, 1);
	if (!goodix_checksum_ok(fbuf, GOODIX_THP_HEADER_LEN) || fbuf[1] != 0x02 || fbuf[2] != 0x07 ||
	    le16(fbuf + 6) != GOODIX_THP_FRAME_LEN) {
		seen.bad++;
		return;
	}
	seen.reports++;
	thp.frames++;
	mutual = fbuf + GOODIX_THP_MUTUAL_OFFSET;
	if (!thp.baseline_ready) {
		for (uint32_t i = 0; i < GOODIX_THP_MUTUAL_CELLS; i++) {
			thp.baseline[i] = (int16_t)le16(mutual + 2U * i);
		}
		thp.baseline_ready = true;
		return;
	}
	for (uint8_t t = 0; t < GOODIX_THP_TX_NUM; t++) {
		for (uint8_t r = 0; r < GOODIX_THP_RX_NUM; r++) {
			uint32_t idx = (uint32_t)t * GOODIX_THP_RX_NUM + r;
			int32_t diff = (int32_t)(int16_t)le16(mutual + 2U * idx) - (int32_t)thp.baseline[idx];
			int32_t ad = diff < 0 ? -diff : diff;

			if (ad > max_abs || idx == 0) {
				max_abs = ad;
				peak_tx = t;
				peak_rx = r;
			}
		}
	}
	was_down = thp.touch_down;
	now_down = max_abs >= (was_down ? GOODIX_THP_OFF_THRESH : GOODIX_THP_ON_THRESH);
	if (!now_down) {
		thp.quiet_frames++;
		/* Wait 8 consecutive quiet scans before adapting panel baseline (UniXNU 897ea4f) */
		if (thp.quiet_frames >= 8U) {
			for (uint32_t i = 0; i < GOODIX_THP_MUTUAL_CELLS; i++) {
				int32_t diff = (int32_t)(int16_t)le16(mutual + 2U * i) - (int32_t)thp.baseline[i];
				int32_t step = diff / 16;

				if (step == 0 && diff != 0 && (thp.frames & 7U) == 0) {
					step = diff > 0 ? 1 : -1;
				}
				thp.baseline[i] = (int16_t)((int32_t)thp.baseline[i] + step);
			}
		}
		thp.touch_down = false;
		if (was_down) {
			goodix_report(NULL, 0);
		}
		return;
	}
	thp.quiet_frames = 0;
	int32_t noise_floor = GOODIX_THP_OFF_THRESH / 4;
	uint64_t sw = 0, st = 0, sr = 0;
	for (int dt = -1; dt <= 1; dt++) {
		int t = (int)peak_tx + dt;

		if (t < 0 || t >= (int)GOODIX_THP_TX_NUM) {
			continue;
		}
		for (int dr = -1; dr <= 1; dr++) {
			int r = (int)peak_rx + dr;

			if (r < 0 || r >= (int)GOODIX_THP_RX_NUM) {
				continue;
			}
			uint32_t cidx = (uint32_t)t * GOODIX_THP_RX_NUM + (uint32_t)r;
			int32_t cd = (int32_t)(int16_t)le16(mutual + 2U * cidx) - (int32_t)thp.baseline[cidx];
			int32_t ca = cd < 0 ? -cd : cd;

			if (ca > noise_floor) {
				sw += (uint64_t)ca;
				st += (uint64_t)(unsigned)t * (uint64_t)ca;
				sr += (uint64_t)(unsigned)r * (uint64_t)ca;
			}
		}
	}
	if (sw == 0) {
		sw = 1;
		st = peak_tx;
		sr = peak_rx;
	}
	uint32_t rx_c = (uint32_t)((st * (uint64_t)(max_x - 1U)) / (sw * (GOODIX_THP_TX_NUM - 1U)));
	uint32_t ry_c = (uint32_t)((sr * (uint64_t)(max_y - 1U)) / (sw * (GOODIX_THP_RX_NUM - 1U)));
	uint32_t x = rx_c >= max_x ? 65535U : (uint32_t)((uint64_t)rx_c * 65535U / max_x);
	uint32_t y = ry_c >= max_y ? 65535U : (uint32_t)((uint64_t)ry_c * 65535U / max_y);
	uint32_t px_x = rx_c >= max_x ? fb_w - 1u : (uint32_t)((uint64_t)rx_c * fb_w / max_x);
	uint32_t px_y = ry_c >= max_y ? fb_h - 1u : (uint32_t)((uint64_t)ry_c * fb_h / max_y);
	if (flip & 1) {
		x = 65535U - x;
		px_x = (fb_w - 1u) - px_x;
	}
	if (flip & 2) {
		y = 65535U - y;
		px_y = (fb_h - 1u) - px_y;
	}
	seen.touches++;
	seen.last_x = rx_c;
	seen.last_y = ry_c;
	thp.touch_down = true;
	redwood_touch_post(was_down ? REDWOOD_TOUCH_MOVE : REDWOOD_TOUCH_DOWN, 0, x, y);
	contact[0].down = true;
	contact[0].x = x;
	contact[0].y = y;
	contact[0].px_x = (uint16_t)px_x;
	contact[0].px_y = (uint16_t)px_y;
	nx789j_touch_notify_ufp();
}

TOUCH_STATIC bool
goodix_poll(void)
{
	static uint8_t report[8 + 8 * GOODIX_MAX_TOUCHES + 2];
	static unsigned bad;
	const uint8_t zero = 0;
	const uint32_t first = 8 + 8 * 2 + 2;

	seen.polls++;
	for (int attempt = 0; attempt < 3; attempt++) {
		uint32_t count;

		if (attempt > 0) {
			sleep_us(120);
		}
		if (!goodix_read(touch_address, report, first)) {
			continue;
		}
		if (report[0] == 0) {
			if (!sram_table_switched) {
				thp_poll_fallback();
			} else if (frame_address != 0 && !gpio_get(PIN_INT)) {
				uint8_t fh[GOODIX_THP_HEADER_LEN];

				if (goodix_read(frame_address, fh, sizeof(fh)) && (fh[0] & GOODIX_STATUS_TOUCH)) {
					(void)goodix_write(frame_address, &zero, 1);
				}
			}
			return true;
		}
		if (!goodix_checksum_ok(report, 8)) {
			if (attempt < 2) {
				continue;
			}
			(void)goodix_write(touch_address, &zero, 1);
			seen.bad++;
			if (bad++ < 8) {
				say("bad hdr: %02x %02x %02x %02x %02x %02x %02x %02x\n", report[0], report[1],
				    report[2], report[3], report[4], report[5], report[6], report[7]);
			}
			return false;
		}
		if (report[0] & GOODIX_STATUS_REQUEST) {
			(void)goodix_write(touch_address, &zero, 1);
			if ((report[2] & 0xf) == GOODIX_REQUEST_RESET || report[2] == GOODIX_REQUEST_RESET) {
				say("chip requested reset\n");
				release_all_contacts();
				touch_reset();
				goodix_enter_touch_mode();
			}
			return true;
		}
		if (!(report[0] & GOODIX_STATUS_TOUCH)) {
			(void)goodix_write(touch_address, &zero, 1);
			return true;
		}
		count = report[2] & 0xf;
		if (count > GOODIX_MAX_TOUCHES) {
			if (attempt < 2) {
				continue;
			}
			(void)goodix_write(touch_address, &zero, 1);
			seen.bad++;
			if (bad++ < 8) {
				say("bad count (%u)\n", count);
			}
			return false;
		}
		if (count > 2 && !goodix_read(touch_address + 8, report + 8, 8 * count + 2)) {
			if (attempt < 2) {
				continue;
			}
			(void)goodix_write(touch_address, &zero, 1);
			seen.bad++;
			return false;
		}
		if (count > 0 && !goodix_checksum_ok(report + 8, count * 8 + 2)) {
			if (attempt < 2) {
				continue;
			}
			(void)goodix_write(touch_address, &zero, 1);
			seen.bad++;
			if (bad++ < 8) {
				say("bad payload (%u touches)\n", count);
			}
			return false;
		}
		/* Acknowledge touch_address ONLY after header & payload checksums verify */
		(void)goodix_write(touch_address, &zero, 1);
		seen.reports++;
		goodix_report(report + 8, count);
		return true;
	}
	seen.bad++;
	return false;
}

#ifndef HOST_TOUCH_TEST
/*
 * GT9916 on SM8750 emits a brief falling-edge pulse on PIN_INT (gpio162) rather than holding
 * the line low until read; polling only gpio_get(PIN_INT) misses most pulses between sleeps
 * and leaves fast taps/swipes waiting on fallback reads. Enable SM8750 TLMM raw status latching
 * (bit 4=raw_status, bits 3:2=2 neg edge, bit 1=1 polarity, bit 0=0 GIC IRQ off — matching
 * Linux pinctrl-sm8750.c and upstream Goodix Berlin-D reference) so every edge is captured in
 * GPIO_INTR_STATUS(PIN_INT) bit 0.
 */
static bool int_latched;

static void
int_latch_on(void)
{
	uint32_t before = rd(GPIO_INTR_CFG(PIN_INT));

	wr(GPIO_INTR_CFG(PIN_INT), (before & ~0x1fu) | (1u << 4) | (2u << 2) | (1u << 1));
	wr(GPIO_INTR_STATUS(PIN_INT), 0);
	int_latched = true;
	say("int latch pin %u: intr_cfg %#x -> %#x\n", PIN_INT, before, rd(GPIO_INTR_CFG(PIN_INT)));
}
#endif

TOUCH_STATIC void
nx789j_touch_poll_tick(uint32_t idle_fb_us, uint32_t active_fb_us, uint64_t *last_poll_us,
    uint64_t *before, uint64_t *reading, uint32_t *reads, uint32_t latency)
{
	uint64_t looked = micros_now(), read_at;
	bool lvl = !gpio_get(PIN_INT);
	bool edge = false;

#ifndef HOST_TOUCH_TEST
	if (int_latched && (rd(GPIO_INTR_STATUS(PIN_INT)) & 1u)) {
		/* Clear status BEFORE SPI read so a new edge during the ~750 us transfer stays latched. */
		wr(GPIO_INTR_STATUS(PIN_INT), 0);
		edge = true;
	}
#endif
	if (lvl || edge) {
		uint32_t rep_before = seen.reports;
		bool ok = goodix_poll();

		read_at = micros_now();
		*reads += 1;
		*reading += read_at - looked;
		if (edge) {
			seen.trig_edge++;
			if (seen.reports == rep_before) {
				seen.edge_empty++;
			}
		} else {
			seen.trig_lvl++;
		}
		*last_poll_us = (!ok && any_contact_down()) ? 0 : read_at;
		if (latency) {
			redwood_tl("tl: c before %llu seen %llu read %llu\n", *before, looked, read_at);
		}
	} else {
		uint32_t fb_us = any_contact_down() ? active_fb_us : idle_fb_us;

		if (*last_poll_us == 0 || (looked >= *last_poll_us && (looked - *last_poll_us) >= fb_us)) {
			bool ok = goodix_poll();

			read_at = micros_now();
			*reads += 1;
			*reading += read_at - looked;
			seen.trig_fb++;
			*last_poll_us = (!ok && any_contact_down()) ? 0 : read_at;
		}
	}
	*before = looked;
}

#ifndef HOST_TOUCH_TEST
/* ---- bring-up & polling thread ----------------------------------------------------------------- */

static void
show_state(const char *when)
{
	say("%s: rst %#x/%u int %#x/%u spi %#x %#x %#x %#x\n", when, rd(GPIO_CFG(PIN_RESET)),
	    rd(GPIO_IO(PIN_RESET)), rd(GPIO_CFG(PIN_INT)), rd(GPIO_IO(PIN_INT)), rd(GPIO_CFG(PIN_MISO)),
	    rd(GPIO_CFG(PIN_MOSI)), rd(GPIO_CFG(PIN_CLK)), rd(GPIO_CFG(PIN_CS)));
}

static bool
step_gate(uint32_t step, uint32_t stop, uint32_t pause_ms, const char *desc)
{
	if (step >= stop) {
		say("stopping before step %u: %s (nx789jtouch_step=%u)\n", step, desc, stop);
		return false;
	}
	if (pause_ms) {
		say("step %u: %s\n", step, desc);
		sleep_ms(pause_ms);
	}
	return true;
}

static bool
bring_up(void)
{
	uint32_t stop = 99, pause_ms = 0, spi_hz = 0, gsi_arg = 1;
	uint32_t probe_hz;
	const char *problem = "S4 clocks failed";
	bool clks_ok = false;

	PE_parse_boot_argn("nx789jtouch_step", &stop, sizeof(stop));
	PE_parse_boot_argn("nx789jtouch_pause", &pause_ms, sizeof(pause_ms));
	PE_parse_boot_argn("touch_spi_hz", &spi_hz, sizeof(spi_hz));
	PE_parse_boot_argn("touch_gsi", &gsi_arg, sizeof(gsi_arg));
	g_gsi.enabled = (gsi_arg != 0u);
	if (spi_hz != 0u && (spi_hz < 100000u || spi_hz > 20000000u)) {
		spi_hz = 3500000u;
	}
	probe_hz = (spi_hz != 0u) ? spi_hz : 3500000u;
	PE_parse_boot_argn("touch_half_ns", &bitbang_half_ns, sizeof(bitbang_half_ns));

	if (!step_gate(0, stop, pause_ms, "TLMM inspect")) {
		return false;
	}
	show_state("as found");

	if (!step_gate(1, stop, pause_ms, "GCC inspect")) {
		return false;
	}
	say("gcc: vote %#x ahb %#x/%#x s4 %#x cmd %#x dfs %#x\n", rd(GCC_VOTE), rd(GCC_QUP1_M_AHB_CBCR),
	    rd(GCC_QUP1_S_AHB_CBCR), rd(GCC_QUP1_S4_CBCR), rd(GCC_QUP1_S4_CMD), rd(GCC_QUP1_S4_DFSR));

	if (!step_gate(2, stop, pause_ms, "RSC/cmd-db inspect")) {
		return false;
	}
	rsc_init_layout();
	say("rsc id %#x tcs0 st %#x ldob4 %#x ldob14 %#x\n", rd(rsc), rd(TCS(tcs_reg.status)),
	    rpmh_address("ldob4"), rpmh_address("ldob14"));

	if (!step_gate(3, stop, pause_ms, "RPMh ldob4+ldob14 on")) {
		return false;
	}
	gpio_output(PIN_RESET, false, PULL_UP, 8);
	gpio_configure(PIN_INT, 0, PULL_UP, 8, false);
	supplies_on();

	if (!step_gate(4, stop, pause_ms, "GCC QUP1+SE4 clocks")) {
		return false;
	}
	clks_ok = clocks_on();
	if (clks_ok) {
		say("SE4 fw %#x if_dis %#x hw %#x src %u Hz sel %u\n", rd(GENI_FW_REVISION_RO),
		    rd(GENI_IF_DISABLE_RO), rd(SE_HW_PARAM_0), se_source_hz, se_clock_select);
	}

	if (!step_gate(5, stop, pause_ms, "SPI & GT9916 probe")) {
		return false;
	}

	/* Priority 1: SM8750 SE4 GSI/GPI DMA (up to 20 MHz, required when FIFO_IF_DISABLE=1) */
	if (clks_ok && g_gsi.enabled) {
		gpio_configure(PIN_MISO, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		gpio_configure(PIN_MOSI, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		gpio_configure(PIN_CLK, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		gpio_configure(PIN_CS, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		if (gsi_spi_init(probe_hz)) {
			spi_transfer = gsi_transfer;
			g_spi_backend_name = "gsi";
			show_state("powered GSI");
			say("trying SE4 GSI DMA SPI at %u Hz\n", se_cur_spi_hz);
			if (goodix_probe(true)) {
				/* Ramp up to 10 MHz (or explicit touch_spi_hz) for runtime efficiency */
				uint32_t run_hz = (spi_hz != 0u) ? spi_hz : 10000000u;
				lck_mtx_lock(&g_touch_spi_mtx);
				(void)se_apply_clock_locked(run_hz);
				lck_mtx_unlock(&g_touch_spi_mtx);
				say("GT9916 active on SE4 GSI DMA at %u Hz (gpii=%u)\n",
				    se_cur_spi_hz, g_gsi.gpii);
				return true;
			}
			say("GT9916 did not answer over SE4 GSI DMA; falling back\n");
			g_gsi.ready = false;
		}
	}

	/* Priority 2: GENI FIFO (if hardware has FIFO enabled) */
	if (clks_ok) {
		problem = geni_spi_init(spi_hz ? spi_hz : 1000000u);
	}
	if (problem == NULL) {
		gpio_configure(PIN_MISO, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		gpio_configure(PIN_MOSI, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		gpio_configure(PIN_CLK, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		gpio_configure(PIN_CS, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		spi_transfer = geni_transfer;
		g_spi_backend_name = "fifo";
		show_state("powered GENI");
		say("trying GENI SPI at %u Hz\n", se_cur_spi_hz);
		if (goodix_probe(true)) {
			return true;
		}
		say("GT9916 did not answer over GENI; falling back to bitbang\n");
	} else {
		say("%s; falling back to bitbang (half %u ns)\n", problem, bitbang_half_ns);
	}

	/* Priority 3: GPIO bitbang fallback */
	spi_transfer = bitbang_transfer;
	g_spi_backend_name = "bitbang";
	for (int attempt = 0; attempt < 2; attempt++) {
		bitbang_in = (attempt == 0) ? PIN_MISO : PIN_MOSI;
		bitbang_out = (attempt == 0) ? PIN_MOSI : PIN_MISO;
		bitbang_init();
		show_state(attempt == 0 ? "bitbang" : "bitbang swap");
		if (goodix_probe(true)) {
			say("GT9916 answers on bitbang (MISO gpio%u MOSI gpio%u)\n", bitbang_in, bitbang_out);
			return true;
		}
	}
	bitbang_in = PIN_MISO;
	bitbang_out = PIN_MOSI;
	show_state("no answer");
	return false;
}

static uint64_t
micros_now(void)
{
	uint64_t ns;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000;
}

/* ---- /dev/nx789j-thp stock Goodix THP kernel bridge & 125 Hz stationary keepalive -------------- */

static int g_thp_ring_event;
static volatile uint32_t g_thp_open;
static volatile uint32_t g_thp_reenter_legacy;
static volatile uint32_t g_thp_user_suspended;
static volatile uint32_t g_thp_ready;
static volatile uint32_t g_thp_irq_en;
static volatile uint32_t g_thp_in_reset;
static volatile uint32_t g_thp_frame_addr;
static volatile uint32_t g_thp_cmd_addr;
static volatile uint32_t g_thp_touch_addr;
static volatile uint32_t g_thp_bad_hdr;
static volatile uint32_t g_thp_batches;
static volatile uint32_t g_thp_keepalives;
static bool g_thp_block = true;
static uint32_t g_thp_timeout_ms = 1000u;
static struct nxthp_ring_state g_thp_ring;
static uint8_t *g_thp_ring_buf;         /* NX789J_THP_RING_TOTAL_BYTES (0x32000) */
static uint8_t *g_thp_copy_buf;         /* NX789J_THP_SLOT_BYTES (0x2800), protected by g_touch_getf_mtx */
static uint8_t *g_thp_frame_buf;        /* NX789J_THP_SLOT_BYTES (0x2800), touch thread private */
static uint8_t *g_thp_wire_tx;          /* 8 + NX789J_THP_SLOT_BYTES, touch thread private */
static uint8_t *g_thp_wire_rx;          /* 8 + NX789J_THP_SLOT_BYTES, touch thread private */
static bool g_thp_dev_registered;
static volatile uint32_t g_thp_last_frame_len;

static uint32_t g_touch_sleeping_shadow(void);
void hakios_nx789j_touch_panel_wake(void);

static bool
nxthp_spi_read_reg(uint32_t addr, uint8_t *dst, uint32_t len)
{
	bool ok;

	if (len == 0u || len > NX789J_THP_SLOT_BYTES || g_thp_wire_tx == NULL || g_thp_wire_rx == NULL) {
		return false;
	}
	lck_mtx_lock(&g_touch_spi_mtx);
	g_thp_wire_tx[0] = 0xf1u;
	g_thp_wire_tx[1] = (uint8_t)(addr >> 24);
	g_thp_wire_tx[2] = (uint8_t)(addr >> 16);
	g_thp_wire_tx[3] = (uint8_t)(addr >> 8);
	g_thp_wire_tx[4] = (uint8_t)addr;
	g_thp_wire_tx[5] = 0xffu;
	g_thp_wire_tx[6] = 0xffu;
	g_thp_wire_tx[7] = 0xffu;
	memset(g_thp_wire_tx + 8, 0, len);
	ok = spi_transfer(g_thp_wire_tx, g_thp_wire_rx, 8u + len);
	if (ok) {
		memcpy(dst, g_thp_wire_rx + 8, len);
	}
	lck_mtx_unlock(&g_touch_spi_mtx);
	return ok;
}

static bool
nxthp_capture_and_push_frame(void)
{
	uint32_t faddr = __atomic_load_n(&g_thp_frame_addr, __ATOMIC_ACQUIRE);
	uint32_t cached_len = __atomic_load_n(&g_thp_last_frame_len, __ATOMIC_RELAXED);
	uint32_t total_len = 0u;
	uint64_t ts_us;
	bool ok = false;

	if (faddr == 0u) {
		return false;
	}
	lck_mtx_lock(&g_touch_capture_mtx);
	if (__atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) == 0u ||
	    g_thp_frame_buf == NULL || g_thp_ring_buf == NULL) {
		lck_mtx_unlock(&g_touch_capture_mtx);
		return false;
	}
	if (cached_len > 14u && cached_len <= NX789J_THP_SLOT_MAX_PAYLOAD) {
		/* Single-burst 20 MHz GSI DMA read (~0.83 ms for 1,990 B, eliminating 2-burst tearing) */
		if (!nxthp_spi_read_reg(faddr, g_thp_frame_buf, cached_len)) {
			goto out;
		}
		if (!nxthp_validate_frame_hdr(g_thp_frame_buf, &total_len)) {
			(void)__atomic_add_fetch(&g_thp_bad_hdr, 1u, __ATOMIC_RELAXED);
			goto out;
		}
		if (total_len > cached_len) {
			if (!nxthp_spi_read_reg(faddr + cached_len, g_thp_frame_buf + cached_len,
			    total_len - cached_len)) {
				goto out;
			}
			__atomic_store_n(&g_thp_last_frame_len, total_len, __ATOMIC_RELAXED);
		} else if (total_len != cached_len) {
			__atomic_store_n(&g_thp_last_frame_len, total_len, __ATOMIC_RELAXED);
		}
	} else {
		if (!nxthp_spi_read_reg(faddr, g_thp_frame_buf, 14u)) {
			goto out;
		}
		if (!nxthp_validate_frame_hdr(g_thp_frame_buf, &total_len)) {
			(void)__atomic_add_fetch(&g_thp_bad_hdr, 1u, __ATOMIC_RELAXED);
			goto out;
		}
		if (total_len > 14u) {
			if (!nxthp_spi_read_reg(faddr + 14u, g_thp_frame_buf + 14u, total_len - 14u)) {
				goto out;
			}
			__atomic_store_n(&g_thp_last_frame_len, total_len, __ATOMIC_RELAXED);
		}
	}
	ts_us = micros_now();
	lck_mtx_lock(&g_touch_ring_mtx);
	if (__atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) != 0u && g_thp_ring_buf != NULL) {
		ok = nxthp_ring_put(&g_thp_ring, g_thp_ring_buf, NX789J_THP_TYPE_RAW_FRAME,
		    g_thp_frame_buf, total_len, ts_us);
		wakeup(&g_thp_ring_event);
	}
	lck_mtx_unlock(&g_touch_ring_mtx);
out:
	lck_mtx_unlock(&g_touch_capture_mtx);
	return ok;
}

static void
nx789j_touch_stationary_keepalive(uint64_t now_us, bool panel_dark)
{
	if (panel_dark) {
		return;
	}
	lck_mtx_lock(&g_touch_contact_mtx);
	for (uint32_t id = 0u; id < GOODIX_MAX_TOUCHES; id++) {
		if (nxthp_keepalive_due(contact[id].down, now_us, contact[id].last_post_us,
		    NXTHP_PURE_KEEPALIVE_US)) {
			redwood_touch_post_stationary(id, contact[id].x, contact[id].y);
			contact[id].last_post_us = now_us;
			(void)__atomic_add_fetch(&g_thp_keepalives, 1u, __ATOMIC_RELAXED);
		}
	}
	lck_mtx_unlock(&g_touch_contact_mtx);
}

static void
nxthp_apply_touch_batch(const struct nxthp_touch_batch *batch)
{
	extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
	static unsigned thp_shown;
	uint64_t now_us = micros_now();
	bool slot_seen[GOODIX_MAX_TOUCHES] = { false };
	bool panel_dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
	bool keepalive = !panel_dark && ((batch->flags & NXTHP_BATCH_KEEPALIVE) != 0u);
	uint32_t count = batch->count;

	if (count > NX789J_THP_MAX_CONTACTS) {
		count = NX789J_THP_MAX_CONTACTS;
	}
	lck_mtx_lock(&g_touch_contact_mtx);
	if (!batch->all_up) {
		for (uint32_t i = 0u; i < count; i++) {
			const struct nxthp_contact *pt = &batch->pts[i];
			uint32_t id = pt->slot;
			uint32_t raw_x, raw_y, px_x, px_y, x, y;

			if (!pt->active || id >= GOODIX_MAX_TOUCHES) {
				continue;
			}
			slot_seen[id] = true;
			raw_x = pt->x;
			raw_y = pt->y;
			seen.touches++;
			seen.last_x = raw_x;
			seen.last_y = raw_y;
			px_x = raw_x >= max_x ? fb_w - 1u : (uint32_t)((uint64_t)raw_x * fb_w / max_x);
			px_y = raw_y >= max_y ? fb_h - 1u : (uint32_t)((uint64_t)raw_y * fb_h / max_y);
			x = raw_x >= max_x ? 65535u : (uint32_t)((uint64_t)raw_x * 65535u / max_x);
			y = raw_y >= max_y ? 65535u : (uint32_t)((uint64_t)raw_y * 65535u / max_y);
			if (flip & 1u) {
				x = 65535u - x;
				px_x = (fb_w - 1u) - px_x;
			}
			if (flip & 2u) {
				y = 65535u - y;
				px_y = (fb_h - 1u) - px_y;
			}
			if (thp_shown < 12u) {
				thp_shown++;
				say("thp finger %u at %u,%u (raw %u,%u norm %u,%u)\n",
				    id, px_x, px_y, raw_x, raw_y, x, y);
			}
			contact[id].last_seen_us = now_us;
			contact[id].miss_frames = 0u;
			if (!contact[id].down) {
				redwood_touch_post(REDWOOD_TOUCH_DOWN, id, x, y);
				contact[id].last_post_us = now_us;
			} else if (contact[id].x != x || contact[id].y != y) {
				redwood_touch_post(REDWOOD_TOUCH_MOVE, id, x, y);
				contact[id].last_post_us = now_us;
			} else if (keepalive && nxthp_keepalive_due(true, now_us,
			    contact[id].last_post_us, NXTHP_PURE_KEEPALIVE_US)) {
				redwood_touch_post_stationary(id, x, y);
				contact[id].last_post_us = now_us;
				(void)__atomic_add_fetch(&g_thp_keepalives, 1u, __ATOMIC_RELAXED);
			}
			contact[id].down = true;
			contact[id].x = x;
			contact[id].y = y;
			contact[id].px_x = (uint16_t)px_x;
			contact[id].px_y = (uint16_t)px_y;
		}
	}
	for (uint32_t id = 0u; id < GOODIX_MAX_TOUCHES; id++) {
		if (contact[id].down && !slot_seen[id]) {
			contact[id].down = false;
			contact[id].miss_frames = 0u;
			redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
			contact[id].last_post_us = now_us;
		}
	}
	nx789j_touch_notify_ufp();
	lck_mtx_unlock(&g_touch_contact_mtx);
	(void)__atomic_add_fetch(&g_thp_batches, 1u, __ATOMIC_RELAXED);
}

static int
nxthp_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	uint8_t *ring_mem, *copy_mem, *frame_mem, *wire_tx, *wire_rx;

	lck_mtx_lock(&g_touch_ring_mtx);
	if (__atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) != 0u) {
		lck_mtx_unlock(&g_touch_ring_mtx);
		return EBUSY;
	}
	lck_mtx_unlock(&g_touch_ring_mtx);

	ring_mem = (uint8_t *)kalloc_data(NX789J_THP_RING_TOTAL_BYTES, Z_WAITOK | Z_ZERO);
	copy_mem = (uint8_t *)kalloc_data(NX789J_THP_SLOT_BYTES, Z_WAITOK | Z_ZERO);
	frame_mem = (uint8_t *)kalloc_data(NX789J_THP_SLOT_BYTES, Z_WAITOK | Z_ZERO);
	wire_tx = (uint8_t *)kalloc_data(8u + NX789J_THP_SLOT_BYTES, Z_WAITOK | Z_ZERO);
	wire_rx = (uint8_t *)kalloc_data(8u + NX789J_THP_SLOT_BYTES, Z_WAITOK | Z_ZERO);
	if (ring_mem == NULL || copy_mem == NULL || frame_mem == NULL ||
	    wire_tx == NULL || wire_rx == NULL) {
		if (ring_mem) kfree_data(ring_mem, NX789J_THP_RING_TOTAL_BYTES);
		if (copy_mem) kfree_data(copy_mem, NX789J_THP_SLOT_BYTES);
		if (frame_mem) kfree_data(frame_mem, NX789J_THP_SLOT_BYTES);
		if (wire_tx) kfree_data(wire_tx, 8u + NX789J_THP_SLOT_BYTES);
		if (wire_rx) kfree_data(wire_rx, 8u + NX789J_THP_SLOT_BYTES);
		return ENOMEM;
	}

	lck_mtx_lock(&g_touch_ring_mtx);
	if (__atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) != 0u) {
		lck_mtx_unlock(&g_touch_ring_mtx);
		kfree_data(ring_mem, NX789J_THP_RING_TOTAL_BYTES);
		kfree_data(copy_mem, NX789J_THP_SLOT_BYTES);
		kfree_data(frame_mem, NX789J_THP_SLOT_BYTES);
		kfree_data(wire_tx, 8u + NX789J_THP_SLOT_BYTES);
		kfree_data(wire_rx, 8u + NX789J_THP_SLOT_BYTES);
		return EBUSY;
	}
	g_thp_ring_buf = ring_mem;
	g_thp_copy_buf = copy_mem;
	g_thp_frame_buf = frame_mem;
	g_thp_wire_tx = wire_tx;
	g_thp_wire_rx = wire_rx;
	memset(&g_thp_ring, 0, sizeof(g_thp_ring));
	g_thp_block = true;
	g_thp_timeout_ms = 1000u;
	__atomic_store_n(&g_thp_ready, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_irq_en, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_in_reset, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_user_suspended, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_frame_addr, frame_address, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_cmd_addr, command_address, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_touch_addr, touch_address, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_last_frame_len, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_thp_reenter_legacy, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_open, 1u, __ATOMIC_RELEASE);
	lck_mtx_unlock(&g_touch_ring_mtx);

	release_all_contacts();
	hakios_nx789j_touch_panel_wake();
	say("thp: daemon opened /dev/nx789j-thp (backend=%s hz=%u frame=%#x)\n",
	    g_spi_backend_name, se_cur_spi_hz, frame_address);
	return 0;
}

static int
nxthp_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	uint8_t *ring_mem, *copy_mem, *frame_mem, *wire_tx, *wire_rx;

	/* Step 1: mark closed and wake any GET_FRAME waiter BEFORE taking getf_mtx (zero deadlock) */
	lck_mtx_lock(&g_touch_ring_mtx);
	__atomic_store_n(&g_thp_open, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_ready, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_irq_en, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_user_suspended, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_in_reset, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_thp_last_frame_len, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_thp_reenter_legacy, 1u, __ATOMIC_RELEASE);
	wakeup(&g_thp_ring_event);
	lck_mtx_unlock(&g_touch_ring_mtx);

	/* Step 2: drain any active GET_FRAME copyout and touch-thread capture, then detach buffers */
	lck_mtx_lock(&g_touch_getf_mtx);
	lck_mtx_lock(&g_touch_capture_mtx);
	lck_mtx_lock(&g_touch_ring_mtx);
	ring_mem = g_thp_ring_buf;
	copy_mem = g_thp_copy_buf;
	frame_mem = g_thp_frame_buf;
	wire_tx = g_thp_wire_tx;
	wire_rx = g_thp_wire_rx;
	g_thp_ring_buf = NULL;
	g_thp_copy_buf = NULL;
	g_thp_frame_buf = NULL;
	g_thp_wire_tx = NULL;
	g_thp_wire_rx = NULL;
	lck_mtx_unlock(&g_touch_ring_mtx);
	lck_mtx_unlock(&g_touch_capture_mtx);
	lck_mtx_unlock(&g_touch_getf_mtx);

	if (ring_mem) kfree_data(ring_mem, NX789J_THP_RING_TOTAL_BYTES);
	if (copy_mem) kfree_data(copy_mem, NX789J_THP_SLOT_BYTES);
	if (frame_mem) kfree_data(frame_mem, NX789J_THP_SLOT_BYTES);
	if (wire_tx) kfree_data(wire_tx, 8u + NX789J_THP_SLOT_BYTES);
	if (wire_rx) kfree_data(wire_rx, 8u + NX789J_THP_SLOT_BYTES);

	release_all_contacts();
	hakios_nx789j_touch_panel_wake();
	say("thp: daemon closed /dev/nx789j-thp; restoring legacy coordinate mode\n");
	return 0;
}

static int
nxthp_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int flags, __unused struct proc *p)
{
	switch (cmd) {
	case NXTHP_IOC_GET_FRAME: {
		struct nxthp_get_frame *req = (struct nxthp_get_frame *)data;
		uint32_t offset = 0u, copy_len = 0u;
		uint64_t ts_us = 0ULL;
		int err = 0;

		if (req->ring_base == 0ULL || req->ring_size < NX789J_THP_RING_TOTAL_BYTES) {
			return EINVAL;
		}
		lck_mtx_lock(&g_touch_getf_mtx);
		lck_mtx_lock(&g_touch_ring_mtx);
		while (nxthp_ring_count(&g_thp_ring) == 0u) {
			if (__atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) == 0u) {
				err = EBADF;
				break;
			}
			if (!g_thp_block) {
				err = ENODATA;
				break;
			}
			if (g_thp_timeout_ms > 0u) {
				struct timespec ts;
				ts.tv_sec = (long)(g_thp_timeout_ms / 1000u);
				ts.tv_nsec = (long)((g_thp_timeout_ms % 1000u) * 1000000u);
				err = msleep(&g_thp_ring_event, &g_touch_ring_mtx, PZERO | PCATCH,
				    "nxthp-frame", &ts);
				if (err == EWOULDBLOCK) {
					err = ETIMEDOUT;
					break;
				}
			} else {
				err = msleep(&g_thp_ring_event, &g_touch_ring_mtx, PZERO | PCATCH,
				    "nxthp-frame", NULL);
			}
			if (err != 0) {
				break;
			}
		}
		if (err == 0) {
			uint32_t ridx = g_thp_ring.ridx;
			offset = ridx * NX789J_THP_SLOT_BYTES;
			copy_len = g_thp_ring.slot_copy_len[ridx];
			ts_us = g_thp_ring.slot_ts_us[ridx];
			if (copy_len > NX789J_THP_SLOT_BYTES) {
				copy_len = NX789J_THP_SLOT_BYTES;
			}
			if (g_thp_ring_buf != NULL && g_thp_copy_buf != NULL && copy_len > 0u) {
				memcpy(g_thp_copy_buf, g_thp_ring_buf + offset, copy_len);
			} else {
				err = EIO;
			}
		}
		lck_mtx_unlock(&g_touch_ring_mtx);
		if (err == 0 && copy_len > 0u) {
			err = copyout(g_thp_copy_buf, (user_addr_t)(req->ring_base + offset), copy_len);
		}
		lck_mtx_unlock(&g_touch_getf_mtx);
		if (err == 0) {
			req->offset = offset;
			req->copy_len = copy_len;
			req->flags = 0u;
			req->ts_us = ts_us;
		}
		return err;
	}
	case NXTHP_IOC_SET_RESET: {
		uint32_t val = *(const uint32_t *)data;
		lck_mtx_lock(&g_touch_spi_mtx);
		if (val == 0u && g_gsi.ready && se_cur_spi_hz > 10000000u) {
			(void)se_apply_clock_locked(10000000u);
		}
		gpio_set(PIN_RESET, val != 0u);
		__atomic_store_n(&g_thp_in_reset, val == 0u ? 1u : 0u, __ATOMIC_RELEASE);
		if (val != 0u && int_latched) {
			wr(GPIO_INTR_STATUS(PIN_INT), 0u);
		}
		lck_mtx_unlock(&g_touch_spi_mtx);
		return 0;
	}
	case NXTHP_IOC_SET_TIMEOUT: {
		uint32_t val = *(const uint32_t *)data;
		if (val > 5000u) {
			val = 5000u;
		}
		lck_mtx_lock(&g_touch_ring_mtx);
		g_thp_timeout_ms = val;
		wakeup(&g_thp_ring_event);
		lck_mtx_unlock(&g_touch_ring_mtx);
		return 0;
	}
	case NXTHP_IOC_SPI_SYNC: {
		const struct nxthp_spi_sync *req = (const struct nxthp_spi_sync *)data;
		uint32_t len = req->len;
		uint8_t small_tx[256], small_rx[256];
		uint8_t *tx_buf = NULL, *rx_buf = NULL;
		bool heap = false, ok;
		int err = 0;

		if (g_touch_sleeping_shadow() != 0u) {
			return EAGAIN;
		}
		if (len == 0u || len > NX789J_THP_MAX_SPI_LEN) {
			return EINVAL;
		}
		if (len <= sizeof(small_tx)) {
			tx_buf = small_tx;
			rx_buf = small_rx;
		} else {
			tx_buf = (uint8_t *)kalloc_data(len, Z_WAITOK);
			rx_buf = (uint8_t *)kalloc_data(len, Z_WAITOK);
			if (tx_buf == NULL || rx_buf == NULL) {
				if (tx_buf) kfree_data(tx_buf, len);
				if (rx_buf) kfree_data(rx_buf, len);
				return ENOMEM;
			}
			heap = true;
		}
		if (req->tx_addr != 0ULL) {
			err = copyin((user_addr_t)req->tx_addr, tx_buf, len);
			if (err != 0) {
				goto spi_sync_out;
			}
		} else {
			memset(tx_buf, 0, len);
		}
		lck_mtx_lock(&g_touch_spi_mtx);
		if (g_touch_sleeping_shadow() != 0u) {
			lck_mtx_unlock(&g_touch_spi_mtx);
			err = EAGAIN;
			goto spi_sync_out;
		}
		ok = spi_transfer(tx_buf, req->rx_addr != 0ULL ? rx_buf : NULL, len);
		lck_mtx_unlock(&g_touch_spi_mtx);
		if (!ok) {
			err = EIO;
			goto spi_sync_out;
		}
		if (req->rx_addr != 0ULL) {
			err = copyout(rx_buf, (user_addr_t)req->rx_addr, len);
		}
spi_sync_out:
		if (heap) {
			kfree_data(tx_buf, len);
			kfree_data(rx_buf, len);
		}
		return err;
	}
	case NXTHP_IOC_FINISH_NOTIFY: {
		const struct nxthp_finish_notify *fn = (const struct nxthp_finish_notify *)data;
		if (fn->frame_addr != 0u) {
			__atomic_store_n(&g_thp_frame_addr, fn->frame_addr, __ATOMIC_RELEASE);
		}
		if (fn->cmd_addr != 0u) {
			__atomic_store_n(&g_thp_cmd_addr, fn->cmd_addr, __ATOMIC_RELEASE);
		}
		if (fn->touch_addr != 0u) {
			__atomic_store_n(&g_thp_touch_addr, fn->touch_addr, __ATOMIC_RELEASE);
		}
		say("thp: finish_notify frame=%#x cmd=%#x touch=%#x\n",
		    fn->frame_addr, fn->cmd_addr, fn->touch_addr);
		return 0;
	}
	case NXTHP_IOC_SET_BLOCK: {
		uint32_t val = *(const uint32_t *)data;
		lck_mtx_lock(&g_touch_ring_mtx);
		g_thp_block = (val != 0u);
		wakeup(&g_thp_ring_event);
		lck_mtx_unlock(&g_touch_ring_mtx);
		return 0;
	}
	case NXTHP_IOC_SET_IRQ: {
		uint32_t val = *(const uint32_t *)data;
		if (val != 0u && g_gsi.ready && se_cur_spi_hz < 20000000u) {
			/* Stock zte_tpd.ko streams 1,990 B THP raw frames at 20 MHz (~0.83 ms single burst) */
			lck_mtx_lock(&g_touch_spi_mtx);
			(void)se_apply_clock_locked(20000000u);
			lck_mtx_unlock(&g_touch_spi_mtx);
		}
		__atomic_store_n(&g_thp_irq_en, val != 0u ? 1u : 0u, __ATOMIC_RELEASE);
		if (val != 0u && !int_latched) {
			int_latch_on();
		} else if (val != 0u) {
			wr(GPIO_INTR_STATUS(PIN_INT), 0u);
		}
		hakios_nx789j_touch_panel_wake();
		return 0;
	}
	case NXTHP_IOC_GET_FRAME_COUNT: {
		uint32_t cnt;
		lck_mtx_lock(&g_touch_ring_mtx);
		cnt = nxthp_ring_count(&g_thp_ring);
		lck_mtx_unlock(&g_touch_ring_mtx);
		*(uint32_t *)data = cnt;
		return 0;
	}
	case NXTHP_IOC_CLEAR_RING: {
		lck_mtx_lock(&g_touch_ring_mtx);
		g_thp_ring.ridx = 0u;
		g_thp_ring.widx = 0u;
		lck_mtx_unlock(&g_touch_ring_mtx);
		return 0;
	}
	case NXTHP_IOC_GET_WORK_STATUS: {
		uint32_t suspended = (g_touch_sleeping_shadow() != 0u ||
		    __atomic_load_n(&g_thp_user_suspended, __ATOMIC_ACQUIRE) != 0u) ? 1u : 0u;
		*(uint32_t *)data = suspended;
		return 0;
	}
	case NXTHP_IOC_SET_SPI_SPEED: {
		uint32_t hz = *(const uint32_t *)data;
		lck_mtx_lock(&g_touch_spi_mtx);
		if (g_gsi.ready || spi_transfer == geni_transfer) {
			(void)se_apply_clock_locked(hz);
		}
		lck_mtx_unlock(&g_touch_spi_mtx);
		return 0;
	}
	case NXTHP_IOC_ENTER_SUSPEND: {
		uint32_t val = *(const uint32_t *)data;
		__atomic_store_n(&g_thp_user_suspended, val != 0u ? 1u : 0u, __ATOMIC_RELEASE);
		lck_mtx_lock(&g_touch_ring_mtx);
		wakeup(&g_thp_ring_event);
		lck_mtx_unlock(&g_touch_ring_mtx);
		return 0;
	}
	case NXTHP_IOC_ENTER_RESUME: {
		__atomic_store_n(&g_thp_user_suspended, 0u, __ATOMIC_RELEASE);
		if (g_gsi.ready && se_cur_spi_hz < 20000000u) {
			lck_mtx_lock(&g_touch_spi_mtx);
			(void)se_apply_clock_locked(20000000u);
			lck_mtx_unlock(&g_touch_spi_mtx);
		}
		__atomic_store_n(&g_thp_irq_en, 1u, __ATOMIC_RELEASE);
		if (!int_latched) {
			int_latch_on();
		} else {
			wr(GPIO_INTR_STATUS(PIN_INT), 0u);
		}
		hakios_nx789j_touch_panel_wake();
		return 0;
	}
	case NXTHP_IOC_SEND_TSC_MSG: {
		const struct nxthp_tsc_msg *msg = (const struct nxthp_tsc_msg *)data;
		if (msg->msg_type == NX789J_THP_MSG_ADVANCE_RING) {
			lck_mtx_lock(&g_touch_ring_mtx);
			nxthp_ring_advance(&g_thp_ring);
			lck_mtx_unlock(&g_touch_ring_mtx);
		} else if (msg->msg_type != NX789J_THP_MSG_LOG_20 &&
		    msg->msg_type != NX789J_THP_MSG_LOG_21 &&
		    msg->msg_type != NX789J_THP_MSG_LOG_22) {
			if (__atomic_exchange_n(&g_thp_ready, 1u, __ATOMIC_ACQ_REL) == 0u) {
				say("thp: TSC ready (msg=%#x frame=%#x)\n",
				    msg->msg_type, __atomic_load_n(&g_thp_frame_addr, __ATOMIC_ACQUIRE));
				hakios_nx789j_touch_panel_wake();
			}
		}
		return 0;
	}
	case NXTHP_IOC_GET_CHIP_TYPE: {
		*(uint32_t *)data = NX789J_THP_CHIP_BERLIN_D;
		return 0;
	}
	case NXTHP_IOC_POST_TOUCH: {
		const struct nxthp_touch_batch *batch = (const struct nxthp_touch_batch *)data;
		nxthp_apply_touch_batch(batch);
		return 0;
	}
	case NXTHP_IOC_GET_PANEL_INFO: {
		struct nxthp_panel_info *info = (struct nxthp_panel_info *)data;
		info->chip_type = NX789J_THP_CHIP_BERLIN_D;
		info->max_x = max_x;
		info->max_y = max_y;
		info->fb_w = fb_w;
		info->fb_h = fb_h;
		info->spi_hz = se_cur_spi_hz;
		info->gsi_ready = g_gsi.ready ? 1u : 0u;
		info->reserved = 0u;
		return 0;
	}
	default:
		return ENOTTY;
	}
}

static const struct cdevsw nxthp_cdevsw = {
	.d_open = nxthp_open,
	.d_close = nxthp_close,
	.d_read = eno_rdwrt,
	.d_write = eno_rdwrt,
	.d_ioctl = nxthp_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0
};

static void
nxthp_register_dev(void)
{
	if (g_thp_dev_registered) {
		return;
	}
	int major = cdevsw_add(-1, &nxthp_cdevsw);
	if (major < 0 || devfs_make_node(makedev(major, 0), DEVFS_CHAR,
	    UID_ROOT, GID_WHEEL, 0660, "nx789j-thp") == NULL) {
		say("thp: failed to create /dev/nx789j-thp\n");
		return;
	}
	g_thp_dev_registered = true;
	say("thp: created /dev/nx789j-thp (major=%d)\n", major);
}

static int
sysctl_nx789j_touch_gsi(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char buf[320];
	uint32_t xfers = g_gsi.xfers;
	uint32_t avg_us = xfers != 0u ? (uint32_t)(g_gsi.total_us / xfers) : 0u;
	uint32_t r_frames = 0u, r_drops = 0u, r_cnt = 0u;

	lck_mtx_lock(&g_touch_ring_mtx);
	r_frames = g_thp_ring.frames;
	r_drops = g_thp_ring.drops;
	r_cnt = nxthp_ring_count(&g_thp_ring);
	lck_mtx_unlock(&g_touch_ring_mtx);

	int len = snprintf(buf, sizeof(buf),
	    "backend=%s gsi_en=%u ready=%u gpii=%u hz=%u dfs=%u/%u div=%u smmu_rc=%d smmu_cb=%u(%u,%u) "
	    "xfers=%u errs=%u avg_us=%u last_us=%u thp_open=%u thp_rdy=%u thp_irq=%u "
	    "frames=%u q=%u drops=%u bad_hdr=%u batches=%u keepalives=%u",
	    g_spi_backend_name, g_gsi.enabled ? 1u : 0u, g_gsi.ready ? 1u : 0u, g_gsi.gpii,
	    se_cur_spi_hz, se_clock_select, se_source_hz / 1000u, se_cur_div,
	    g_gsi.smmu_rc, g_gsi.smmu_bank, g_gsi.smmu_slot_gpi, g_gsi.smmu_slot_qup,
	    xfers, g_gsi.errs, avg_us, g_gsi.last_us,
	    __atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&g_thp_ready, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&g_thp_irq_en, __ATOMIC_ACQUIRE),
	    r_frames, r_cnt, r_drops,
	    __atomic_load_n(&g_thp_bad_hdr, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_thp_batches, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_thp_keepalives, __ATOMIC_RELAXED));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_touch_gsi, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_touch_gsi, "A", "NX789J SE4 GSI DMA & Goodix THP telemetry");

/* ---- Pure v24 GT9916 dark-screen sleep/wake helpers (host-testable, FP_ARITH=0) ---- */
#define TOUCH_SLEEP_DEBOUNCE_US         500000ULL       /* 500 ms dark debounce before hardware sleep */
#define TOUCH_DARK_CONTACT_MAX_US       300000ULL       /* Wave-70: cap dark palm sleep deferral at 300 ms */
#define TOUCH_PRE_WAKE_GRACE_US         1000000ULL      /* 1 s grace window for parallel OLED wake */
#define TOUCH_ASLEEP_POLL_US            5000000u        /* 5 s (0.2 Hz) fallback while sleeping */

enum nx789j_touch_sleep_action {
	TOUCH_ACT_POLL = 0,
	TOUCH_ACT_DARK_WAIT = 1,
	TOUCH_ACT_ENTER_SLEEP = 2,
	TOUCH_ACT_WAKE = 3,
};

struct nx789j_touch_sleep_state {
	bool     sleeping;
	uint64_t dark_since_us;
	uint64_t pre_wake_until_us;
	uint64_t dark_contact_since_us;
};

static inline enum nx789j_touch_sleep_action
nx789j_touch_sleep_step(struct nx789j_touch_sleep_state *st, uint32_t sleep_mode,
    bool panel_dark, bool contact_down, bool pre_wake, uint64_t now_us,
    uint32_t *wait_us_out)
{
	if (!panel_dark) {
		st->dark_since_us = 0ULL;
		st->pre_wake_until_us = 0ULL;
		st->dark_contact_since_us = 0ULL;
		return st->sleeping ? TOUCH_ACT_WAKE : TOUCH_ACT_POLL;
	}
	if (pre_wake) {
		st->dark_since_us = 0ULL;
		st->dark_contact_since_us = 0ULL;
		st->pre_wake_until_us = now_us + TOUCH_PRE_WAKE_GRACE_US;
		return st->sleeping ? TOUCH_ACT_WAKE : TOUCH_ACT_POLL;
	}
	if (st->sleeping) {
		st->dark_contact_since_us = 0ULL;
		if (wait_us_out != NULL) {
			*wait_us_out = TOUCH_ASLEEP_POLL_US;
		}
		return TOUCH_ACT_DARK_WAIT;
	}
	if (contact_down) {
		if (st->dark_contact_since_us == 0ULL) {
			st->dark_contact_since_us = now_us;
			st->dark_since_us = 0ULL;
			return TOUCH_ACT_POLL;
		}
		if (now_us >= st->dark_contact_since_us &&
		    (now_us - st->dark_contact_since_us) < TOUCH_DARK_CONTACT_MAX_US) {
			st->dark_since_us = 0ULL;
			return TOUCH_ACT_POLL;
		}
		/* Wave-70: palm/edge grip stayed down >= 300 ms while panel is dark; stop
		 * deferring sleep indefinitely so goodix_hw_sleep() releases contacts & cuts AVDD. */
		if (st->pre_wake_until_us != 0ULL && now_us < st->pre_wake_until_us) {
			if (wait_us_out != NULL) {
				*wait_us_out = 100000u;
			}
			return TOUCH_ACT_DARK_WAIT;
		}
		st->pre_wake_until_us = 0ULL;
		if (sleep_mode == 0u) {
			if (wait_us_out != NULL) {
				*wait_us_out = 1000000u;
			}
			return TOUCH_ACT_DARK_WAIT;
		}
		return TOUCH_ACT_ENTER_SLEEP;
	}
	st->dark_contact_since_us = 0ULL;
	if (st->pre_wake_until_us != 0ULL && now_us < st->pre_wake_until_us) {
		if (wait_us_out != NULL) {
			*wait_us_out = 100000u;
		}
		return TOUCH_ACT_DARK_WAIT;
	}
	st->pre_wake_until_us = 0ULL;
	if (sleep_mode == 0u) {
		if (wait_us_out != NULL) {
			*wait_us_out = 1000000u;
		}
		return TOUCH_ACT_DARK_WAIT;
	}
	if (st->dark_since_us == 0ULL) {
		st->dark_since_us = now_us;
		if (wait_us_out != NULL) {
			*wait_us_out = (uint32_t)TOUCH_SLEEP_DEBOUNCE_US;
		}
		return TOUCH_ACT_DARK_WAIT;
	}
	{
		uint64_t elapsed = now_us >= st->dark_since_us ? (now_us - st->dark_since_us) : 0ULL;
		if (elapsed >= TOUCH_SLEEP_DEBOUNCE_US) {
			return TOUCH_ACT_ENTER_SLEEP;
		}
		uint32_t rem = (uint32_t)(TOUCH_SLEEP_DEBOUNCE_US - elapsed);
		if (rem < 10000u) {
			rem = 10000u;
		}
		if (wait_us_out != NULL) {
			*wait_us_out = rem;
		}
		return TOUCH_ACT_DARK_WAIT;
	}
}
/* ---- End pure v24 GT9916 dark-screen sleep/wake helpers ---- */

/*
 * Runtime GT9916 hardware sleep/wake (H6):
 *   - touch_sleep=2 (default): best-effort 0x84 sleep -> PIN_RESET=LOW -> 1 ms -> turn off
 *     exclusive 3.2 V AVDD rail ("ldob14") via mutex-serialized hakios_rpmh_regulator().
 *     NEVER disable the 1.8 V IOVDD rail (shared with DSI panel tvdd-supply).
 *   - touch_sleep=1: soft 0x84 + PIN_RESET=LOW only (AVDD stays ON).
 *   - touch_sleep=0: disabled (legacy 1 Hz dark wait).
 *   - Parallel pre-wake: hakios_dada_panel_power(true) fires hakios_nx789j_touch_panel_pre_wake()
 *     BEFORE 0x11 SLPOUT (~125 ms), overlapping GT9916 AVDD+boot (~70..110 ms) with OLED wake.
 */
static volatile uint32_t g_touch_sleep_mode = 2u;
static volatile uint32_t g_touch_sleeping;
static volatile uint32_t g_touch_avdd_off;
static volatile uint32_t g_touch_sleep_cnt;
static volatile uint32_t g_touch_wake_cnt;
static volatile uint32_t g_touch_pre_wake_cnt;
static volatile uint32_t g_touch_wake_fallback_cnt;
static volatile uint32_t g_touch_last_wake_ms;
static volatile uint32_t g_touch_last_sleep_us = 2000u; /* v58-w11: active touch loop cadence (us) */

static uint32_t
g_touch_sleeping_shadow(void)
{
	return __atomic_load_n(&g_touch_sleeping, __ATOMIC_ACQUIRE);
}

static void
int_latch_off(void)
{
	wr(GPIO_INTR_CFG(PIN_INT), rd(GPIO_INTR_CFG(PIN_INT)) & ~0x1fu);
	wr(GPIO_INTR_STATUS(PIN_INT), 0);
	int_latched = false;
}

static void
goodix_send_sleep_quick(void)
{
	uint8_t buffer[8];
	uint32_t sum;

	if (command_address == 0u) {
		return;
	}
	memset(buffer, 0, sizeof(buffer));
	buffer[2] = 6u;
	buffer[3] = GOODIX_CMD_SLEEP;
	sum = 6u + GOODIX_CMD_SLEEP;
	buffer[6] = (uint8_t)sum;
	buffer[7] = (uint8_t)(sum >> 8);
	if (!goodix_write(command_address, buffer, sizeof(buffer))) {
		return;
	}
	for (int look = 0; look < 4; look++) {
		uint8_t answer[8] = { 0 };
		if (!goodix_read(command_address, answer, sizeof(answer)) ||
		    answer[1] == GOODIX_ACK_OK) {
			break;
		}
		sleep_ms(5);
	}
}

static void
nxthp_push_event(uint8_t ev0, uint8_t ev1)
{
	uint8_t ev[2] = { ev0, ev1 };
	uint64_t ts_us = micros_now();

	lck_mtx_lock(&g_touch_ring_mtx);
	if (__atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) != 0u && g_thp_ring_buf != NULL) {
		(void)nxthp_ring_put(&g_thp_ring, g_thp_ring_buf, NX789J_THP_TYPE_EVENT,
		    ev, sizeof(ev), ts_us);
		wakeup(&g_thp_ring_event);
	}
	lck_mtx_unlock(&g_touch_ring_mtx);
}

static void
goodix_hw_sleep(uint32_t mode)
{
	bool avdd_off = false;
	bool thp_mode = __atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) != 0u;

	/* Notify stock libgdix_tsc.so with exact zte_tpd.ko suspend event (type=3, {0x01, 0x00})
	 * while GT9916 is still powered so it pauses its monitor watchdog & calls ENTER_SUSPEND. */
	if (thp_mode) {
		__atomic_store_n(&g_thp_irq_en, 0u, __ATOMIC_RELEASE);
		nxthp_push_event(0x01u, 0x00u);
		for (int i = 0; i < 30; i++) {
			if (__atomic_load_n(&g_thp_user_suspended, __ATOMIC_ACQUIRE) != 0u ||
			    __atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) == 0u) {
				break;
			}
			sleep_ms(5);
		}
	}

	__atomic_store_n(&g_touch_sleeping, 1u, __ATOMIC_RELEASE);
	/* Barrier against any in-flight userland SPI_SYNC before powering down */
	lck_mtx_lock(&g_touch_spi_mtx);
	lck_mtx_unlock(&g_touch_spi_mtx);
	lck_mtx_lock(&g_touch_ring_mtx);
	wakeup(&g_thp_ring_event);
	lck_mtx_unlock(&g_touch_ring_mtx);

	release_all_contacts();
	if (!thp_mode) {
		goodix_send_sleep_quick();
	}
	int_latch_off();
	gpio_set(PIN_RESET, false);
	sleep_ms(1);
	if (mode >= 2u) {
		/* Exclusive 3.2 V AVDD rail only; serialized under RPMh mutex. */
		avdd_off = hakios_rpmh_regulator("ldob14", 0u, false, 0u);
	}
	__atomic_store_n(&g_touch_avdd_off, avdd_off ? 1u : 0u, __ATOMIC_RELEASE);
	{
		uint32_t cnt = __atomic_add_fetch(&g_touch_sleep_cnt, 1u, __ATOMIC_RELAXED);
		if (cnt <= 4u || (cnt % 20u) == 0u) {
			say("sleep #%u (mode=%u, avdd_off=%u, thp=%u)\n", cnt, mode,
			    avdd_off ? 1u : 0u, thp_mode ? 1u : 0u);
		}
	}
}

static void
goodix_hw_wake(uint32_t target_rate)
{
	uint64_t t0 = micros_now();
	uint8_t version[28];
	bool ready = false;
	bool used_fb = false;
	bool thp_mode = __atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) != 0u;

	if (thp_mode && g_gsi.ready && se_cur_spi_hz > 10000000u) {
		lck_mtx_lock(&g_touch_spi_mtx);
		(void)se_apply_clock_locked(10000000u);
		lck_mtx_unlock(&g_touch_spi_mtx);
	}
	if (__atomic_load_n(&g_touch_avdd_off, __ATOMIC_ACQUIRE) != 0u) {
		bool on_ok = hakios_rpmh_regulator("ldob14", 3200u, true, VRM_MODE_LDO_HPM);
		if (!on_ok) {
			sleep_ms(2);
			on_ok = hakios_rpmh_regulator("ldob14", 3200u, true, VRM_MODE_LDO_HPM);
		}
		__atomic_store_n(&g_touch_avdd_off, on_ok ? 0u : 1u, __ATOMIC_RELEASE);
		sleep_ms(12);
	}
	gpio_set(PIN_RESET, true);
	sleep_ms(50);
	for (int tries = 0; tries < 15; tries++) {
		if (goodix_read(GOODIX_FW_VERSION, version, sizeof(version)) &&
		    goodix_checksum_ok(version, sizeof(version))) {
			ready = true;
			break;
		}
		sleep_ms(10);
	}
	if (!thp_mode) {
		if (ready) {
			goodix_enter_touch_mode_ex(false, 5u);
		}
		if (!ready || !sram_table_switched) {
			used_fb = true;
			(void)__atomic_add_fetch(&g_touch_wake_fallback_cnt, 1u, __ATOMIC_RELAXED);
			touch_reset();
			if (!goodix_read(GOODIX_FW_VERSION, version, sizeof(version)) ||
			    !goodix_checksum_ok(version, sizeof(version))) {
				(void)goodix_dev_confirm();
			}
			goodix_enter_touch_mode();
		}
		if (target_rate == 480u) {
			bool ack = goodix_command(GOODIX_CMD_HIGH_RATE, 1);
			report_rate = ack ? "480 (ack)" : "240 (480 nack)";
		}
	} else {
		if (!ready) {
			used_fb = true;
			(void)__atomic_add_fetch(&g_touch_wake_fallback_cnt, 1u, __ATOMIC_RELAXED);
			touch_reset();
			if (!goodix_read(GOODIX_FW_VERSION, version, sizeof(version)) ||
			    !goodix_checksum_ok(version, sizeof(version))) {
				(void)goodix_dev_confirm();
			}
		}
		/* Keep IRQ gated until stock libgdix_tsc.so handles RESUME event -> vendor_afe_start() -> SET_IRQ(1) */
		__atomic_store_n(&g_thp_irq_en, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&g_thp_last_frame_len, 0u, __ATOMIC_RELAXED);
	}
	int_latch_on();
	if (!thp_mode) {
		goodix_clear_latched();
	}
	__atomic_store_n(&g_touch_sleeping, 0u, __ATOMIC_RELEASE);
	if (thp_mode) {
		/* Exact zte_tpd.ko tpd_goodix_ts_resume event (type=3, {0x01, 0x01}) */
		nxthp_push_event(0x01u, 0x01u);
	} else {
		lck_mtx_lock(&g_touch_ring_mtx);
		wakeup(&g_thp_ring_event);
		lck_mtx_unlock(&g_touch_ring_mtx);
	}
	{
		uint32_t ms = (uint32_t)((micros_now() - t0) / 1000ULL);
		uint32_t cnt = __atomic_add_fetch(&g_touch_wake_cnt, 1u, __ATOMIC_RELAXED);
		__atomic_store_n(&g_touch_last_wake_ms, ms, __ATOMIC_RELAXED);
		if (cnt <= 8u || used_fb || (cnt % 20u) == 0u) {
			say("wake #%u in %u ms (sw=%u fb=%u pre=%u thp=%u)\n", cnt, ms,
			    sram_table_switched ? 1u : 0u, used_fb ? 1u : 0u,
			    __atomic_load_n(&g_touch_pre_wake_cnt, __ATOMIC_RELAXED),
			    thp_mode ? 1u : 0u);
		}
	}
}

static int
sysctl_nx789j_touch_power(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char buf[192];
	int len = snprintf(buf, sizeof(buf),
	    "mode=%u sleeping=%u avdd_off=%u sleeps=%u wakes=%u pre_wakes=%u fallbacks=%u last_wake_ms=%u poll_us=%u",
	    __atomic_load_n(&g_touch_sleep_mode, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_touch_sleeping, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&g_touch_avdd_off, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&g_touch_sleep_cnt, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_touch_wake_cnt, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_touch_pre_wake_cnt, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_touch_wake_fallback_cnt, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_touch_last_wake_ms, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_touch_last_sleep_us, __ATOMIC_RELAXED));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_touch_power, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_touch_power, "A", "NX789J Goodix GT9916 dark-screen sleep & wake telemetry");

static int g_touch_panel_event;
static int g_touch_idle_wait_event;
static volatile uint32_t g_touch_panel_wake;
static volatile uint32_t g_touch_panel_pre_wake;

void hakios_nx789j_touch_panel_wake(void);
void hakios_nx789j_touch_panel_pre_wake(void);

void
hakios_nx789j_touch_panel_wake(void)
{
	if (__atomic_exchange_n(&g_touch_panel_wake, 1u, __ATOMIC_ACQ_REL) == 0u) {
		thread_wakeup((event_t)&g_touch_panel_event);
	}
}

void
hakios_nx789j_touch_panel_pre_wake(void)
{
	__atomic_store_n(&g_touch_panel_pre_wake, 1u, __ATOMIC_RELEASE);
	(void)__atomic_add_fetch(&g_touch_pre_wake_cnt, 1u, __ATOMIC_RELAXED);
	hakios_nx789j_touch_panel_wake();
}

static void
touch_wait_dark_us(uint32_t sleep_us)
{
	uint64_t deadline = 0;

	if (__atomic_exchange_n(&g_touch_panel_wake, 0u, __ATOMIC_ACQ_REL) != 0u) {
		return;
	}
	clock_interval_to_deadline(sleep_us, NSEC_PER_USEC, &deadline);
	if (sleep_us >= 1000000u) {
		uint64_t leeway_abs = 0;
		nanoseconds_to_absolutetime(500ULL * NSEC_PER_MSEC, &leeway_abs);
		assert_wait_deadline_with_leeway((event_t)&g_touch_panel_event, THREAD_UNINT,
		    TIMEOUT_URGENCY_SYS_BACKGROUND | TIMEOUT_URGENCY_LEEWAY, deadline, leeway_abs);
	} else {
		assert_wait_deadline((event_t)&g_touch_panel_event, THREAD_UNINT, deadline);
	}
	if (__atomic_load_n(&g_touch_panel_wake, __ATOMIC_ACQUIRE) != 0u) {
		clear_wait(current_thread(), THREAD_AWAKENED);
		__atomic_store_n(&g_touch_panel_wake, 0u, __ATOMIC_RELEASE);
		return;
	}
	(void)thread_block(THREAD_CONTINUE_NULL);
	(void)__atomic_exchange_n(&g_touch_panel_wake, 0u, __ATOMIC_ACQ_REL);
}

static void
sleep_us_coalesced(uint32_t us, uint32_t leeway_us)
{
	if (leeway_us == 0u) {
		sleep_us(us);
		return;
	}
	uint64_t deadline = 0, leeway_abs = 0;
	clock_interval_to_deadline(us, NSEC_PER_USEC, &deadline);
	nanoseconds_to_absolutetime((uint64_t)leeway_us * NSEC_PER_USEC, &leeway_abs);
	assert_wait_deadline_with_leeway((event_t)&g_touch_idle_wait_event, THREAD_UNINT,
	    TIMEOUT_URGENCY_SYS_BACKGROUND | TIMEOUT_URGENCY_LEEWAY, deadline, leeway_abs);
	(void)thread_block(THREAD_CONTINUE_NULL);
}

/* Pure idle fallback cadence: 100 ms when TLMM edge-latch is armed (6.25x fewer idle bitbang SPI reads,
 * 0 ms added touch latency since first touch latches GPIO_INTR_STATUS immediately); 16 ms if unlatched. */
static inline uint32_t
nx789j_touch_idle_fallback_us(bool latched)
{
	return latched ? 100000u : 16000u;
}

/*
 * Pure adaptive touch loop sleep cadence (us):
 *   - Panel dark & no finger down: 1000 ms (1 Hz, v23 P0-B; screen-on wakes immediately via
 *     hakios_nx789j_touch_panel_wake() -> <1 ms wake latency).
 *   - Active finger down or within 2 s of touch (typing/scrolling/gaming): exact poll_us (default 2 ms / 500 Hz).
 *   - Bright idle 2..15 s (or unlatched): 6 ms (<1 frame at 120 Hz).
 *   - Bright deep idle >15 s with TLMM edge-latch armed: 12 ms (halves bright idle polling while
 *     hardware edge-latch still captures the first touch interrupt immediately without loss).
 */
static inline uint32_t
nx789j_touch_sleep_us(uint32_t poll_us, bool panel_dark, bool contact_down,
    bool int_latched, bool have_last_touch, uint64_t since_touch_ms)
{
	if (panel_dark && !contact_down) {
		return 1000000u;
	}
	if (contact_down) {
		return poll_us;
	}
	if (!have_last_touch || since_touch_ms > 15000ULL) {
		uint32_t target = int_latched ? 12000u : 6000u;
		return poll_us < target ? target : poll_us;
	}
	if (since_touch_ms > 2000ULL) {
		return poll_us < 6000u ? 6000u : poll_us;
	}
	return poll_us;
}

/* ---- Pure v58-w11 deep bright-idle touch cadence & coalescing leeway (host-testable, FP_ARITH=0) */
#define TOUCH_W11_DEEP_IDLE_AFTER_MS    30000ULL        /* >30 s without touch -> deep bright idle */
#define TOUCH_W11_DEEP_IDLE_US          20000u          /* 50 Hz (-40% vs 12 ms / -90% vs 2 ms; HW edge-latched) */
#define TOUCH_W11_QUIET_LEEWAY_US       2000u           /* 2 ms coalescing at 12 ms quiet idle */
#define TOUCH_W11_DEEP_LEEWAY_US        4000u           /* 4 ms coalescing at 20 ms deep bright idle */

static inline uint32_t __attribute__((unused))
nx789j_touch_sleep_w11_us(uint32_t poll_us, bool panel_dark, bool contact_down,
    bool int_latched_on, bool have_last_touch, uint64_t since_touch_ms)
{
	uint32_t base = nx789j_touch_sleep_us(poll_us, panel_dark, contact_down,
	    int_latched_on, have_last_touch, since_touch_ms);

	if (panel_dark || contact_down || !int_latched_on) {
		return base;
	}
	if (have_last_touch && since_touch_ms > TOUCH_W11_DEEP_IDLE_AFTER_MS) {
		return base < TOUCH_W11_DEEP_IDLE_US ? TOUCH_W11_DEEP_IDLE_US : base;
	}
	return base;
}

static inline uint32_t __attribute__((unused))
nx789j_touch_sleep_leeway_w11_us(uint32_t sleep_us, bool panel_dark, bool contact_down,
    bool int_latched_on)
{
	if (panel_dark || contact_down || !int_latched_on) {
		return 0u;
	}
	if (sleep_us >= TOUCH_W11_DEEP_IDLE_US) {
		return TOUCH_W11_DEEP_LEEWAY_US;
	}
	if (sleep_us >= 12000u) {
		return TOUCH_W11_QUIET_LEEWAY_US;
	}
	return 0u;
}
/* ---- End pure v58-w11 deep bright-idle touch cadence & coalescing leeway ----------------------- */

static void
nx789j_touch_thread(__unused void *parameter, __unused wait_result_t result)
{
	uint32_t poll_us = 2000, thp_poll_us = 250, latency = 0, start_s = 0, rate = 0, sleep_mode = 2;
	uint32_t stop = 99, reads = 0;
	uint64_t last_poll_us = 0, last_stat_us = 0, before = 0, reading = 0;
	struct nx789j_touch_sleep_state sleep_st = { 0 };

	PE_parse_boot_argn("touch_poll_us", &poll_us, sizeof(poll_us));
	PE_parse_boot_argn("touch_thp_poll_us", &thp_poll_us, sizeof(thp_poll_us));
	PE_parse_boot_argn("touch_sleep", &sleep_mode, sizeof(sleep_mode));
	if (sleep_mode > 2u) {
		sleep_mode = 2u;
	}
	__atomic_store_n(&g_touch_sleep_mode, sleep_mode, __ATOMIC_RELAXED);
	if (poll_us < 250 || poll_us > 100000) {
		poll_us = 2000;
	}
	if (thp_poll_us < 100 || thp_poll_us > 4000) {
		thp_poll_us = 250;
	}
	PE_parse_boot_argn("touch_lat", &latency, sizeof(latency));
	PE_parse_boot_argn("nx789jtouch_delay", &start_s, sizeof(start_s));
	PE_parse_boot_argn("nx789jtouch_step", &stop, sizeof(stop));
	PE_parse_boot_argn("fbwidth", &fb_w, sizeof(fb_w));
	PE_parse_boot_argn("fbheight", &fb_h, sizeof(fb_h));
	if (fb_w == 0) {
		fb_w = 1216;
	}
	if (fb_h == 0) {
		fb_h = 2688;
	}

	if (start_s) {
		say("waiting %u s before probe\n", start_s);
		sleep_ms(start_s * 1000);
	}
	tlmm = ml_io_map(TLMM_PHYS, TLMM_SIZE);
	gcc = ml_io_map(GCC_PHYS, GCC_SIZE);
	se = ml_io_map(SE_PHYS, SE_SIZE);
	rsc = ml_io_map(RSC_PHYS, RSC_SIZE);
	cmd_db = ml_io_map_wcomb(CMD_DB_PHYS, CMD_DB_SIZE);

	if (!bring_up()) {
		say("GT9916 not ready\n");
		thread_terminate(current_thread());
		return;
	}
	if (stop <= 6) {
		say("stopping before polling loop (nx789jtouch_step=%u)\n", stop);
		thread_terminate(current_thread());
		return;
	}
	goodix_enter_touch_mode();
	int_latch_on();
	if (PE_parse_boot_argn("touch_rate", &rate, sizeof(rate)) && rate == 480) {
		bool ack = goodix_command(GOODIX_CMD_HIGH_RATE, 1);

		report_rate = ack ? "480 (ack)" : "240 (480 nack)";
	}
	nxthp_register_dev();
	say("ready (%ux%u -> fb %ux%u, backend=%s %u Hz); poll %u us, fb %u/8 ms, latch=%u, rate %s Hz, sw %u\n",
	    max_x, max_y, fb_w, fb_h, g_spi_backend_name, se_cur_spi_hz, poll_us,
	    nx789j_touch_idle_fallback_us(int_latched) / 1000u,
	    int_latched ? 1U : 0U, report_rate, sram_table_switched ? 1U : 0U);
	last_stat_us = micros_now();

	for (;;) {
		extern uint64_t redwood_touch_last;
		extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
		bool panel_dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
		bool pre_wake = __atomic_exchange_n(&g_touch_panel_pre_wake, 0u, __ATOMIC_ACQ_REL) != 0u;
		uint32_t sleep_now, dark_wait_us = 1000000u;
		uint64_t now_us = micros_now();
		enum nx789j_touch_sleep_action act;

		act = nx789j_touch_sleep_step(&sleep_st, sleep_mode, panel_dark,
		    any_contact_down(), pre_wake, now_us, &dark_wait_us);
		if (act == TOUCH_ACT_ENTER_SLEEP) {
			goodix_hw_sleep(sleep_mode);
			sleep_st.sleeping = true;
			__atomic_store_n(&g_touch_last_sleep_us, TOUCH_ASLEEP_POLL_US, __ATOMIC_RELAXED);
			touch_wait_dark_us(TOUCH_ASLEEP_POLL_US);
			continue;
		}
		if (act == TOUCH_ACT_WAKE) {
			goodix_hw_wake(rate);
			sleep_st.sleeping = false;
			last_poll_us = 0ULL;
		} else if (act == TOUCH_ACT_DARK_WAIT) {
			if (!sleep_st.sleeping && sleep_mode == 0u && any_contact_down()) {
				release_all_contacts();
			}
			__atomic_store_n(&g_touch_last_sleep_us, dark_wait_us, __ATOMIC_RELAXED);
			touch_wait_dark_us(dark_wait_us);
			continue;
		}

		/* Stock Goodix THP daemon active on /dev/nx789j-thp */
		if (__atomic_load_n(&g_thp_open, __ATOMIC_ACQUIRE) != 0u) {
			bool thp_rdy = __atomic_load_n(&g_thp_ready, __ATOMIC_ACQUIRE) != 0u;
			bool thp_irq = __atomic_load_n(&g_thp_irq_en, __ATOMIC_ACQUIRE) != 0u;
			bool thp_rst = __atomic_load_n(&g_thp_in_reset, __ATOMIC_ACQUIRE) != 0u;
			bool thp_susp = __atomic_load_n(&g_thp_user_suspended, __ATOMIC_ACQUIRE) != 0u;

			if (thp_rdy && thp_irq && !thp_rst && !thp_susp) {
				bool lvl = !gpio_get(PIN_INT);
				bool edge = false;
				if (int_latched && (rd(GPIO_INTR_STATUS(PIN_INT)) & 1u)) {
					wr(GPIO_INTR_STATUS(PIN_INT), 0u);
					edge = true;
				}
				if (lvl || edge) {
					(void)nxthp_capture_and_push_frame();
				}
			}
			now_us = micros_now();
			nx789j_touch_stationary_keepalive(now_us, panel_dark);

			if (!thp_rdy || !thp_irq || thp_rst || thp_susp) {
				sleep_now = 1000u;
			} else {
				/* GT9916 THP streams 240 Hz (4.16 ms) raw frames continuously while awake;
				 * 250 us PIN_INT MMIO poll + 0.83 ms 20 MHz single-burst DMA keeps >3 ms margin
				 * and eliminates phase-beat frame tearing (uwFrameIndex error). */
				sleep_now = thp_poll_us;
			}
			__atomic_store_n(&g_touch_last_sleep_us, sleep_now, __ATOMIC_RELAXED);
			sleep_us(sleep_now);
			continue;
		}

		/* Daemon closed/crashed: cleanly restore legacy on-chip coordinate mode */
		if (__atomic_exchange_n(&g_thp_reenter_legacy, 0u, __ATOMIC_ACQ_REL) != 0u) {
			if (g_gsi.ready) {
				lck_mtx_lock(&g_touch_spi_mtx);
				(void)se_apply_clock_locked(10000000u);
				lck_mtx_unlock(&g_touch_spi_mtx);
			}
			goodix_enter_touch_mode_ex(true, 15u);
			int_latch_on();
			last_poll_us = 0ULL;
		}

		/* Wall-clock fallback: 100 ms idle when edge-latched (16 ms unlatched), 8 ms while touching. */
		nx789j_touch_poll_tick(nx789j_touch_idle_fallback_us(int_latched), 8000u,
		    &last_poll_us, &before, &reading, &reads, latency);
		now_us = micros_now();
		nx789j_touch_stationary_keepalive(now_us, panel_dark);
		if (now_us >= last_stat_us + 30000000ULL) {
			last_stat_us = now_us;
			say("30s(%s %uHz): %u rep in %u polls (edge %u/%uemp lvl %u fb %u; %u bad, %u heal), %u pts (last %u,%u), int %s, avg %llu us\n",
			    g_spi_backend_name, se_cur_spi_hz,
			    seen.reports, seen.polls, seen.trig_edge, seen.edge_empty, seen.trig_lvl, seen.trig_fb,
			    seen.bad, seen.healed_ups, seen.touches, seen.last_x, seen.last_y,
			    gpio_get(PIN_INT) ? "hi" : "lo", reads ? reading / reads : 0);
		}
		{
			bool down = any_contact_down();
			uint64_t since_ms = 0;

			if (!down && redwood_touch_last != 0) {
				uint64_t since_ns = 0;

				absolutetime_to_nanoseconds(mach_absolute_time() - redwood_touch_last, &since_ns);
				since_ms = since_ns / NSEC_PER_MSEC;
			}
			sleep_now = nx789j_touch_sleep_w11_us(poll_us, false, down, int_latched,
			    redwood_touch_last != 0, since_ms);
			uint32_t leeway_now = nx789j_touch_sleep_leeway_w11_us(sleep_now, false, down, int_latched);
			__atomic_store_n(&g_touch_last_sleep_us, sleep_now, __ATOMIC_RELAXED);
			sleep_us_coalesced(sleep_now, leeway_now);
		}
	}
}

void
hakios_nx789j_touch_init(void)
{
	uint32_t enabled = 0;
	bool has_arg;
	thread_t thread;

	has_arg = PE_parse_boot_argn("nx789jtouch", &enabled, sizeof(enabled));
	if (!nx789j_touch_should_enable(has_arg, enabled, touch_is_nx789j_board())) {
		return;
	}
	PE_parse_boot_argn("touch_flip", &flip, sizeof(flip));
	if (kernel_thread_start_priority((thread_continue_t)nx789j_touch_thread, NULL,
	    92 /* BASEPRI_PREEMPT */, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
#endif /* !HOST_TOUCH_TEST */
