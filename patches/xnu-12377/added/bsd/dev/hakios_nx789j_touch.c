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
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/hakios_rpmh.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern void redwood_fingerprint_on_touch(uint16_t x_px, uint16_t y_px, uint16_t major_px, bool touch_down)
    __attribute__((weak));
extern boolean_t ml_set_interrupts_enabled(boolean_t enable);
extern kern_return_t kernel_thread_start_priority(thread_continue_t continuation,
    void *parameter, integer_t priority, thread_t *new_thread);

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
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

#ifndef HOST_TOUCH_TEST

static vm_offset_t tlmm, gcc, se, rsc, cmd_db;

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

		if (slave->id == 0 || slave->header_offset >= CMD_DB_SIZE - 0x1000 || slave->count > 512) {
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

static uint32_t se_source_hz, se_clock_select;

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
	wr(GCC_VOTE, rd(GCC_VOTE) | VOTE_QUP1_CORE_2X | VOTE_QUP1_CORE | VOTE_QUP1_M_AHB | VOTE_QUP1_S_AHB);
	if (rd(GCC_QUP1_S4_DFSR) & 1) {
		se_source_hz = 0;
		for (uint32_t level = 0; level < 8; level++) {
			uint32_t hz = rcg_rate(rd(GCC_QUP1_S4_PERF_CFG(level)), rd(GCC_QUP1_S4_PERF_M(level)),
			    rd(GCC_QUP1_S4_PERF_N(level)));

			if (hz >= 4000000 && (se_source_hz == 0 || hz < se_source_hz)) {
				se_source_hz = hz;
				se_clock_select = level;
			}
		}
		if (se_source_hz == 0) {
			say("no usable S4 DFS preset rate\n");
			return false;
		}
	} else {
		wr(GCC_QUP1_S4_CFG, (rd(GCC_QUP1_S4_CFG) & ~0x371fu) | 1);
		wr(GCC_QUP1_S4_CMD, rd(GCC_QUP1_S4_CMD) | 1);
		for (int i = 0; i < 500 && (rd(GCC_QUP1_S4_CMD) & 1); i++) {
			sleep_us(10);
		}
		if (rd(GCC_QUP1_S4_CMD) & 1) {
			say("S4 RCG cmd did not clear (%#x)\n", rd(GCC_QUP1_S4_CMD));
			return false;
		}
		se_source_hz = XO_HZ;
		se_clock_select = 0;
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

static const char *
geni_spi_init(uint32_t hz)
{
	uint32_t divider;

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

	divider = (se_source_hz + hz - 1) / hz;
	wr(GENI_CLK_SEL, se_clock_select & 7);
	wr(GENI_SER_M_CLK_CFG, ((divider ? divider : 1) << 4) | 1);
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
	if (length > GOODIX_MAX_READ) {
		return false;
	}
	spi_tx[0] = 0xf1;
	spi_tx[1] = (uint8_t)(address >> 24);
	spi_tx[2] = (uint8_t)(address >> 16);
	spi_tx[3] = (uint8_t)(address >> 8);
	spi_tx[4] = (uint8_t)address;
	spi_tx[5] = spi_tx[6] = spi_tx[7] = 0xff;
	memset(spi_tx + 8, 0, length);
	if (!spi_transfer(spi_tx, spi_rx, 8 + length)) {
		return false;
	}
	memcpy(data, spi_rx + 8, length);
	return true;
}

static bool
goodix_write(uint32_t address, const uint8_t *data, uint32_t length)
{
	if (length > GOODIX_MAX_READ) {
		return false;
	}
	spi_tx[0] = 0xf0;
	spi_tx[1] = (uint8_t)(address >> 24);
	spi_tx[2] = (uint8_t)(address >> 16);
	spi_tx[3] = (uint8_t)(address >> 8);
	spi_tx[4] = (uint8_t)address;
	memcpy(spi_tx + 5, data, length);
	return spi_transfer(spi_tx, NULL, 5 + length);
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
		} else if (contact[id].x != x || contact[id].y != y) {
			redwood_touch_post(REDWOOD_TOUCH_MOVE, id, x, y);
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
			} else {
				/* Partial multi-touch dropout retention (UniXNU 897ea4f): tolerate up to 2 short misses */
				uint64_t gap = now_us >= contact[id].last_seen_us ? now_us - contact[id].last_seen_us : 0;

				contact[id].miss_frames++;
				if (contact[id].miss_frames > 2 || gap > 16000ULL) {
					contact[id].down = false;
					contact[id].miss_frames = 0;
					redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
				}
			}
		}
	}
	nx789j_touch_notify_ufp();
}

static void
release_all_contacts(void)
{
	for (uint32_t id = 0; id < GOODIX_MAX_TOUCHES; id++) {
		if (contact[id].down) {
			contact[id].down = false;
			contact[id].miss_frames = 0;
			redwood_touch_post(REDWOOD_TOUCH_UP, id, contact[id].x, contact[id].y);
		}
	}
	nx789j_touch_notify_ufp();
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
	uint32_t stop = 99, pause_ms = 0, spi_hz = 1000000;
	const char *problem = "S4 clocks failed";

	PE_parse_boot_argn("nx789jtouch_step", &stop, sizeof(stop));
	PE_parse_boot_argn("nx789jtouch_pause", &pause_ms, sizeof(pause_ms));
	PE_parse_boot_argn("touch_spi_hz", &spi_hz, sizeof(spi_hz));
	if (spi_hz < 100000 || spi_hz > 20000000) {
		spi_hz = 1000000;
	}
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
	if (clocks_on()) {
		say("SE4 fw %#x if_dis %#x hw %#x src %u Hz sel %u\n", rd(GENI_FW_REVISION_RO),
		    rd(GENI_IF_DISABLE_RO), rd(SE_HW_PARAM_0), se_source_hz, se_clock_select);
		problem = geni_spi_init(spi_hz);
	}

	if (!step_gate(5, stop, pause_ms, "SPI & GT9916 probe")) {
		return false;
	}
	if (problem == NULL) {
		gpio_configure(PIN_MISO, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		gpio_configure(PIN_MOSI, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		gpio_configure(PIN_CLK, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		gpio_configure(PIN_CS, PIN_FUNCTION_SPI, PULL_DOWN, 6, false);
		spi_transfer = geni_transfer;
		show_state("powered GENI");
		say("trying GENI SPI at %u Hz\n", spi_hz);
		if (goodix_probe(true)) {
			return true;
		}
		say("GT9916 did not answer over GENI; falling back to bitbang\n");
	} else {
		say("%s; falling back to bitbang (half %u ns)\n", problem, bitbang_half_ns);
	}

	spi_transfer = bitbang_transfer;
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

/* ---- Pure v24 GT9916 dark-screen sleep/wake helpers (host-testable, FP_ARITH=0) ---- */
#define TOUCH_SLEEP_DEBOUNCE_US         500000ULL       /* 500 ms dark debounce before hardware sleep */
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
};

static inline enum nx789j_touch_sleep_action
nx789j_touch_sleep_step(struct nx789j_touch_sleep_state *st, uint32_t sleep_mode,
    bool panel_dark, bool contact_down, bool pre_wake, uint64_t now_us,
    uint32_t *wait_us_out)
{
	if (!panel_dark) {
		st->dark_since_us = 0ULL;
		st->pre_wake_until_us = 0ULL;
		return st->sleeping ? TOUCH_ACT_WAKE : TOUCH_ACT_POLL;
	}
	if (pre_wake) {
		st->dark_since_us = 0ULL;
		st->pre_wake_until_us = now_us + TOUCH_PRE_WAKE_GRACE_US;
		return st->sleeping ? TOUCH_ACT_WAKE : TOUCH_ACT_POLL;
	}
	if (st->sleeping) {
		if (wait_us_out != NULL) {
			*wait_us_out = TOUCH_ASLEEP_POLL_US;
		}
		return TOUCH_ACT_DARK_WAIT;
	}
	if (contact_down) {
		st->dark_since_us = 0ULL;
		return TOUCH_ACT_POLL;
	}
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
goodix_hw_sleep(uint32_t mode)
{
	bool avdd_off = false;

	release_all_contacts();
	goodix_send_sleep_quick();
	int_latch_off();
	gpio_set(PIN_RESET, false);
	sleep_ms(1);
	if (mode >= 2u) {
		/* Exclusive 3.2 V AVDD rail only; serialized under RPMh mutex. */
		avdd_off = hakios_rpmh_regulator("ldob14", 0u, false, 0u);
	}
	__atomic_store_n(&g_touch_avdd_off, avdd_off ? 1u : 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_touch_sleeping, 1u, __ATOMIC_RELEASE);
	{
		uint32_t cnt = __atomic_add_fetch(&g_touch_sleep_cnt, 1u, __ATOMIC_RELAXED);
		if (cnt <= 4u || (cnt % 20u) == 0u) {
			say("sleep #%u (mode=%u, avdd_off=%u)\n", cnt, mode, avdd_off ? 1u : 0u);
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
	int_latch_on();
	goodix_clear_latched();
	__atomic_store_n(&g_touch_sleeping, 0u, __ATOMIC_RELEASE);
	{
		uint32_t ms = (uint32_t)((micros_now() - t0) / 1000ULL);
		uint32_t cnt = __atomic_add_fetch(&g_touch_wake_cnt, 1u, __ATOMIC_RELAXED);
		__atomic_store_n(&g_touch_last_wake_ms, ms, __ATOMIC_RELAXED);
		if (cnt <= 8u || used_fb || (cnt % 20u) == 0u) {
			say("wake #%u in %u ms (sw=%u fb=%u pre=%u)\n", cnt, ms,
			    sram_table_switched ? 1u : 0u, used_fb ? 1u : 0u,
			    __atomic_load_n(&g_touch_pre_wake_cnt, __ATOMIC_RELAXED));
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
	uint32_t poll_us = 2000, latency = 0, start_s = 0, rate = 0, sleep_mode = 2;
	uint32_t stop = 99, reads = 0;
	uint64_t last_poll_us = 0, last_stat_us = 0, before = 0, reading = 0;
	struct nx789j_touch_sleep_state sleep_st = { 0 };

	PE_parse_boot_argn("touch_poll_us", &poll_us, sizeof(poll_us));
	PE_parse_boot_argn("touch_sleep", &sleep_mode, sizeof(sleep_mode));
	if (sleep_mode > 2u) {
		sleep_mode = 2u;
	}
	__atomic_store_n(&g_touch_sleep_mode, sleep_mode, __ATOMIC_RELAXED);
	if (poll_us < 250 || poll_us > 100000) {
		poll_us = 2000;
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
	say("ready (%ux%u -> fb %ux%u); poll %u us, fb %u/8 ms, latch=%u, rate %s Hz, sw %u\n",
	    max_x, max_y, fb_w, fb_h, poll_us, nx789j_touch_idle_fallback_us(int_latched) / 1000u,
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
			__atomic_store_n(&g_touch_last_sleep_us, dark_wait_us, __ATOMIC_RELAXED);
			touch_wait_dark_us(dark_wait_us);
			continue;
		}
		/* Wall-clock fallback: 100 ms idle when edge-latched (16 ms unlatched), 8 ms while touching. */
		nx789j_touch_poll_tick(nx789j_touch_idle_fallback_us(int_latched), 8000u,
		    &last_poll_us, &before, &reading, &reads, latency);
		now_us = micros_now();
		if (now_us >= last_stat_us + 30000000ULL) {
			last_stat_us = now_us;
			say("30s: %u rep in %u polls (edge %u/%uemp lvl %u fb %u; %u bad, %u heal), %u pts (last %u,%u), int %s, avg %llu us\n",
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
