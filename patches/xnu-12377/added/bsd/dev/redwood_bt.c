/*
 * redwood_bt.c -- NX789J (SM8750) QCC2072 / WCN7851 Bluetooth Stage 2 Driver
 *
 * Hardware truth verified in trial-108 (hw.nx789j_bt_probe) + nx789j-stock.dts:
 *   - LUN 4 FAT16 /dev/rufs_bluetooth_b /image/ holds 138 firmware files
 *     (2,950,042 B, 0 B ramdisk), including gngbtfw10.tlv, gngbtfw20.mbn,
 *     gngbtnv10.b02..b25/bin, gngbtnv20.b11..b3e/bin, brhbtfw*, etc.
 *   - PM8550VE@5 GPIO3 = BT_EN (PPID 0x58a, APID 629, owner 0 APSS,
 *     type=0x10, sub=0x13, r41=0x02). DIG_VIN_CTL (0x41) MUST NOT be modified!
 *   - PM8550VE@5 GPIO6 = BT_FMD (PPID 0x58d, APID 632, owner 0, read-only).
 *   - TLMM gpio18 = sw_ctrl (READ-ONLY, shared with Wi-Fi CNSS);
 *     gpio24..27 = qup2_se6_l0..l3 (CTS, RFR, TX, RX; func 1).
 *   - GCC wrap2_s6 (vote 0x52010, RCG 0x1e77c, parent_map_5 GPLL0_OUT_EVEN=6
 *     300 MHz) feeds GENI se14@0x898000 (hsuart0, preloaded fw=0x206 proto=2 UART,
 *     TX/RX FIFO depth = 48 words = 192 B).
 *
 * ABSOLUTE HARDWARE SAFETY GUARANTEES:
 *   1. Stage 1 boot default: ZERO hardware writes at boot, 0 B cmdline overhead.
 *      Stage 2 runs ONLY when triggered via sysctl -w hw.nx789j_bt_ctl=1|2|3.
 *   2. ZERO shared-rail touches: s7i (smpi7) and all 7 Wi-Fi/BT shared RPMh
 *      power rails (ldof3, ldof2, smpd4, smpf5, smpg3, smpi7, ldok6) are NEVER
 *      disabled, lowered, reset, or voted here.
 *   3. SPMI writes strictly whitelisted to PPID 0x58a (APSS owner==0, GPIO
 *      type=0x10 sub=0x10..0x13) and registers {0x40, 0x42, 0x44, 0x46} ONLY
 *      (0x41 DIG_VIN_CTL excluded!), re-verifying ARB_CHANNEL(apid)==0x58a and
 *      readback on every write, serialized via redwood_spmi_lock().
 *   4. ZERO ml_io_unmap() calls.
 *   5. Strictly read-only UFS access limited to bluetooth_b / bluetooth_a via
 *      redwood_ufs_read_named(), streaming rampatch in 4 KiB chunks (0 B ramdisk).
 *   6. Clean power-down (hw.nx789j_bt_ctl=0) & orderly/panic shutdown hooks
 *      (redwood_bt_stop / redwood_bt_quiesce) pull ONLY BT_EN LOW without
 *      sleeping in IRQ-off/panic context.
 */

#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <machine/machine_routines.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/kern_control.h>
#include <sys/kpi_mbuf.h>
#include <sys/proc.h>
#include <sys/redwood_input.h>
#include <sys/select.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/ttycom.h>
#include <sys/uio.h>
#include <sys/vnode.h>

#include "redwood_bt.h"

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_putc(char c);
extern bool hakios_soc_is_sm8750(void);
extern int redwood_ufs_read_named(const char *name, uint64_t offset, void *buf, uint64_t len);
extern void RedwoodBTStart(const char *bsdname, const uint8_t *address);
extern void RedwoodBTSetAddress(const uint8_t *address);
extern void hakios_btsk_start(void);
extern bool hakios_btsk_uuid(uint8_t uuid[16]);
extern void hakios_btsk_kick(void);
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));

struct nw_wifi_stats {
	uint32_t stage, scans, frames, beacons, bss_seen;
	int      last_err;
};
extern struct nw_wifi_stats nw_wifi_stats __attribute__((weak));

/* ---- SPMI v7 arbiter registers (aligned with redwood_torch.c / redwood_rtc.c) ---- */

#define ARB_VERSION             0x000UL
#define ARB_VERSION_7           0x70000000u
#define ARB_VERSION_8           0x80000000u
#define ARB_FEATURES            0x004UL
#define ARB_CHANNEL(n)          (0x2000UL + 4UL * (uint32_t)(n))
#define ARB_OWNER(n)            (4UL * (uint32_t)(n))
#define ARB_MAX_CHANNELS        1024u

#define CH_COMMAND              0x00UL
#define CH_STATUS               0x08UL
#define CH_WDATA0               0x10UL
#define OBS_DATA0               0x18UL
#define OBS_DATA1               0x1cUL
#define STATUS_DONE             0x1u
#define STATUS_FAILURE          0x2u
#define STATUS_DENIED           0x4u
#define STATUS_DROPPED          0x8u
#define COMMAND_WRITE           (0u << 27)
#define COMMAND_READ            (1u << 27)
#define SPMI_TIMEOUT_US         2000u

/* ---- GENI SE14 UART registers (aligned with Linux qcom_geni_serial.c / qcom-geni-se.c) ---- */

#define SE_GENI_FORCE_DEFAULT   0x020UL
#define SE_GENI_OUTPUT_CTRL     0x024UL
#define SE_GENI_CGC_CTRL        0x028UL
#define SE_GENI_STATUS          0x040UL
#define SE_GENI_M_CLK_CFG       0x048UL
#define SE_GENI_S_CLK_CFG       0x04cUL
#define SE_GENI_IF_DISABLE_RO   0x064UL
#define SE_GENI_FW_REVISION_RO  0x068UL
#define SE_GENI_CLK_SEL         0x07cUL
#define SE_GENI_DFS_IF_CFG      0x080UL
#define SE_UART_LOOPBACK_CFG    0x22cUL
#define SE_GENI_BYTE_GRAN       0x254UL
#define SE_GENI_DMA_MODE_EN     0x258UL
#define SE_UART_TX_TRANS_CFG    0x25cUL
#define SE_GENI_TX_PACKING_CFG0 0x260UL
#define SE_GENI_TX_PACKING_CFG1 0x264UL
#define SE_UART_TX_WORD_LEN     0x268UL
#define SE_UART_TX_STOP_BIT_LEN 0x26cUL
#define SE_UART_TX_TRANS_LEN    0x270UL
#define SE_UART_RX_TRANS_CFG    0x280UL
#define SE_GENI_RX_PACKING_CFG0 0x284UL
#define SE_GENI_RX_PACKING_CFG1 0x288UL
#define SE_UART_RX_WORD_LEN     0x28cUL
#define SE_UART_RX_STALE_CNT    0x294UL
#define SE_UART_TX_PARITY_CFG   0x2a4UL
#define SE_UART_RX_PARITY_CFG   0x2a8UL
#define SE_UART_MANUAL_RFR      0x2acUL
#define SE_GENI_M_CMD0          0x600UL
#define SE_GENI_M_CMD_CTRL      0x604UL
#define SE_GENI_M_IRQ_STATUS    0x610UL
#define SE_GENI_M_IRQ_CLEAR     0x618UL
#define SE_GENI_S_CMD0          0x630UL
#define SE_GENI_S_CMD_CTRL      0x634UL
#define SE_GENI_S_IRQ_STATUS    0x640UL
#define SE_GENI_S_IRQ_CLEAR     0x648UL
#define SE_GENI_TX_FIFO         0x700UL
#define SE_GENI_RX_FIFO         0x780UL
#define SE_GENI_TX_FIFO_STATUS  0x800UL
#define SE_GENI_RX_FIFO_STATUS  0x804UL
#define SE_GENI_RX_WATERMARK    0x810UL
#define SE_GENI_RX_RFR_WM       0x814UL
#define SE_GSI_EVENT_EN         0xe18UL
#define SE_IRQ_EN               0xe1cUL
#define SE_HW_PARAM_0           0xe24UL
#define SE_HW_PARAM_1           0xe28UL
#define SE_DMA_GENERAL_CFG      0xe30UL

#define GENI_M_CMD_ACTIVE       (1u << 0)
#define GENI_S_CMD_ACTIVE       (1u << 12)
#define GENI_CMD_CANCEL         (1u << 2)
#define GENI_CMD_ABORT          (1u << 1)
#define GENI_IRQ_CMD_DONE       (1u << 0)
#define GENI_IRQ_CMD_CANCEL     (1u << 2)
#define GENI_IRQ_CMD_ABORT      (1u << 5)
#define GENI_S_IRQ_RX_FIFO_RD_ERR   (1u << 24)
#define GENI_S_IRQ_RX_FIFO_WR_ERR   (1u << 25)
#define GENI_S_IRQ_RX_FIFO_WM       (1u << 26)
#define GENI_S_IRQ_RX_FIFO_LAST     (1u << 27)
#define GENI_S_IRQ_RX_DRAIN_MASK    (GENI_S_IRQ_RX_FIFO_RD_ERR | GENI_S_IRQ_RX_FIFO_WR_ERR | \
                                     GENI_S_IRQ_RX_FIFO_WM | GENI_S_IRQ_RX_FIFO_LAST)
#define REDWOOD_BT_H4_CMD_MAX_LEN   259u /* 1 B H4 type + 2 B opcode + 1 B plen + 255 B payload */
#ifndef QCA_HCI_EVT_SYNC_CONN_CHANGED
#define QCA_HCI_EVT_SYNC_CONN_CHANGED   0x2du
#endif
#ifndef QCA_HCI_LE_SUB_ENH_CONN_COMP_V2
#define QCA_HCI_LE_SUB_ENH_CONN_COMP_V2 0x29u
#endif

#define UART_CTS_MASK           (1u << 1)
#define UART_MANUAL_RFR_EN      (1u << 31)
#define UART_RFR_NOT_READY      (1u << 1)
#define UART_PARAM_RFR_OPEN     (1u << 7)   /* Keep HW auto-RFR open during RX (Linux/QcaBluetooth) */
#define UART_START_TX_CMD       (1u << 27)
#define UART_START_READ_CMD     ((1u << 27) | UART_PARAM_RFR_OPEN)

#define GCC_QUP2_VOTE_BITS      ((1u << 0) | (1u << 1) | (1u << 2) | (1u << 3) | (1u << 10))

#define BT_COLD                 __attribute__((noinline, minsize))
#define BT_RX_BUF_CAP           2048u
#define BT_FAT_STREAM_BUF_SZ    16384u  /* Matches NX789J FAT16 cluster size (16 KiB -> -75% UFS reads, 0 B ramdisk) */
#define BT_NVM_MAX_FILE_SZ      (64u << 10)
#define BT_PATCH_MAX_FILE_SZ    (1u << 20)

/*
 * Wave-21 bounded console log budgets & QCC2072 cold-bringup pacing constants
 * (Zero new boot-args, FP_ARITH=0, preserves all error/retry/fallback/ready & zero-PII lines).
 */
#define REDWOOD_BT_LOG_LOCAL_CC_MAX     1u
#define REDWOOD_BT_LOG_SCAN_CMD_MAX     1u
#define REDWOOD_BT_LOG_INQ_CMD_MAX      2u
#define REDWOOD_BT_LOG_SCAN_EN_MAX      1u
#define REDWOOD_BT_LOG_LOCAL_NAME_MAX   2u
#define REDWOOD_BT_LOG_HCI_RESET_MAX    2u
#define REDWOOD_BT_LOG_CONN_CMD_MAX     2u
#define REDWOOD_BT_LOG_LE_ADV_MAX       4u
#define REDWOOD_BT_LOG_INQ_DISC_MAX     2u
#define REDWOOD_BT_LOG_INQ_COMP_MAX     2u
#define REDWOOD_BT_LOG_KCTL_CONN_MAX    2u
#define REDWOOD_BT_LOG_KCTL_DISC_MAX    2u
#define REDWOOD_BT_AUTO_WIFI_POLL_MS    100u
#define REDWOOD_BT_AUTO_WIFI_SETTLE_MS  150u
#define REDWOOD_BT_PERI_BAUD_SETTLE_MS  5u
#define REDWOOD_BT_POST_NVM_SETTLE_MS   30u
#define REDWOOD_BT_POST_DLOG_SETTLE_MS  5u
#define REDWOOD_BT_POST_DLOG_QUIET_MS   3u
#define REDWOOD_BT_PATCH_BATCH_MAX_SEGS 16u

/* ---- Logging & MMIO helpers ---- */

static volatile uint32_t g_bt_leaving;

static int BT_COLD say(const char *fmt, ...) __printflike(1, 2);

static int BT_COLD
say(const char *fmt, ...)
{
	char line[280];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	for (const char *c = line; *c != '\0'; c++) {
		loader_log_putc(*c);
	}
	if (!__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE) && ml_get_interrupts_enabled()) {
		printf("%s", line);
	}
	return n;
}

static size_t BT_COLD
buf_append(char *dst, size_t cap, size_t pos, const char *fmt, ...) __printflike(4, 5);

static size_t BT_COLD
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

static inline uint32_t
mmio_rd32(vm_offset_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void
mmio_wr32(vm_offset_t addr, uint32_t val)
{
	*(volatile uint32_t *)addr = val;
	__builtin_arm_dsb(0xf);
}

static void
bt_spin_us(uint32_t us)
{
	uint64_t until;

	nanoseconds_to_absolutetime((uint64_t)us * NSEC_PER_USEC, &until);
	until += mach_absolute_time();
	while (mach_absolute_time() < until) {
		__builtin_arm_yield();
	}
}

static void
bt_sleep_us(uint32_t us)
{
	if (__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE) || !ml_get_interrupts_enabled()) {
		bt_spin_us(us);
	} else {
		delay_for_interval(us, NSEC_PER_USEC);
	}
}

static void
bt_sleep_ms(uint32_t ms)
{
	if (__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE) || !ml_get_interrupts_enabled()) {
		bt_spin_us(ms * 1000u);
	} else {
		delay_for_interval(ms, NSEC_PER_MSEC);
	}
}

static inline uint16_t
bt_le16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t
bt_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ========================================================================== */
/* Pure protocol, clock math, firmware header, NVM & SPMI policy helpers      */
/* (Self-contained & unit-tested directly on host by test_bt_host.py)         */
/* ========================================================================== */

/*
 * Strict SPMI write whitelist policy:
 *   - ONLY PPID 0x58a (PM8550VE@5 GPIO3 = BT_EN) may ever be written.
 *   - Owner MUST be APSS (0), peripheral type MUST be PMIC GPIO (0x10),
 *     subtype in [0x10..0x13].
 *   - ONLY registers {0x40 MODE, 0x42 PULL, 0x44 OUT_SRC, 0x46 ENABLE} are
 *     writable; 0x41 (DIG_VIN_CTL = 0x02 on NX789J) is strictly READ-ONLY.
 *   - Explicitly forbids flash LED (0x1ee), RTC (0x061), SDAM (0x071), and
 *     all regulator PPIDs.
 */
static bool
redwood_bt_spmi_write_allowed(uint16_t ppid, uint8_t owner, uint8_t type, uint8_t subtype, uint8_t reg)
{
	if (ppid != REDWOOD_BT_PPID_BT_EN) {
		return false;
	}
	if (owner != REDWOOD_BT_ARB_SYSTEM) {
		return false;
	}
	if (type != REDWOOD_BT_PMIC_GPIO_TYPE ||
	    subtype < REDWOOD_BT_PMIC_GPIO_SUB_MIN ||
	    subtype > REDWOOD_BT_PMIC_GPIO_SUB_MAX) {
		return false;
	}
	return reg == REDWOOD_BT_PMIC_REG_MODE ||
	       reg == REDWOOD_BT_PMIC_REG_PULL ||
	       reg == REDWOOD_BT_PMIC_REG_OUT_SRC ||
	       reg == REDWOOD_BT_PMIC_REG_ENABLE;
}

/*
 * Check Qualcomm Peach / WCN786x ROM tuples (identified by SunUEFI SM8750 bring-up)
 * where sending 0xFC48 SetBaudRateReq before rampatch may leave the controller silent.
 */
static bool
redwood_bt_is_peach_no_fc48_tuple(uint32_t product_id, uint32_t soc_id, uint16_t rom_ver)
{
	bool soc_match = (soc_id == 0x40210100u && rom_ver == 0x0100u) ||
	                 (soc_id == 0x40210200u && rom_ver == 0x0200u);
	bool prod_match = (product_id == 0x1eu || product_id == 0x21u);

	return soc_match && prod_match;
}

/*
 * Compute exact SM8750 gcc_qupv3_wrap2_s6_clk_src M/N/D & GENI SE14 clock divider
 * from Linux mainline drivers/clk/qcom/gcc-sm8750.c ftbl_gcc_qupv3_wrap2_s6_clk_src.
 * GPLL0_OUT_EVEN (src_sel = 6 in gcc_parent_map_5) = 300,000,000 Hz.
 */
static bool
redwood_bt_calc_baud_cfg(uint32_t baud, uint32_t oversampling, struct redwood_bt_uart_clk_cfg *out)
{
	static const struct {
		uint32_t baud;
		uint32_t src_hz;
		uint8_t  src_sel;
		uint8_t  pre_div;
		uint16_t m;
		uint16_t n;
		uint8_t  qca_code;
	} tbl[] = {
		{  115200u,   7372800u, 6u, 1u,  384u, 15625u, QCA_BAUDRATE_115200  },
		{  921600u,  29491200u, 6u, 1u, 1536u, 15625u, QCA_BAUDRATE_921600  },
		{ 2000000u,  64000000u, 6u, 1u,   16u,    75u, QCA_BAUDRATE_2000000 },
		{ 3000000u,  96000000u, 6u, 1u,    8u,    25u, QCA_BAUDRATE_3000000 },
		{ 3200000u, 102400000u, 6u, 1u,  128u,   375u, QCA_BAUDRATE_3200000 },
	};

	if (out == NULL || (oversampling != 16u && oversampling != 32u)) {
		return false;
	}
	for (unsigned i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
		if (tbl[i].baud != baud) {
			continue;
		}
		uint64_t denom = (uint64_t)baud * (uint64_t)oversampling;
		if (denom == 0 || (tbl[i].src_hz % denom) != 0) {
			return false;
		}
		uint32_t div = (uint32_t)(tbl[i].src_hz / denom);
		if (div == 0 || div > 0xfffu) {
			return false;
		}
		uint32_t m = tbl[i].m;
		uint32_t n = tbl[i].n;
		uint32_t d = n;
		if (n != 0) {
			uint32_t two_nm = 2u * (n - m);
			if (d < m) {
				d = m;
			}
			if (d > two_nm) {
				d = two_nm;
			}
		}
		out->baud = baud;
		out->src_hz = tbl[i].src_hz;
		out->oversampling = oversampling;
		out->divider = div;
		out->src_sel = tbl[i].src_sel;
		out->pre_div = tbl[i].pre_div;
		out->m = (uint16_t)m;
		out->n = (uint16_t)n;
		out->d = (uint16_t)d;
		out->qca_baud_code = tbl[i].qca_code;
		return true;
	}
	return false;
}

/*
 * Parse QCA EDL_PATCH_VER_REQ (0xFC00, param 0x19) Command Complete event.
 * Wire layout (WCN3991 / WCN7850 / QCC2072):
 *   ev[0]=0x04, ev[1]=0x0e, ev[2]=plen, ev[3]=ncmd, ev[4]=0x00, ev[5]=0xfc,
 *   ev[6]=0x00 (EDL_CMD_REQ_RES_EVT), ev[7]=0x19 (EDL_PATCH_VER_REQ_CMD),
 *   ev[8]=status/extra, ev[9..12]=product_id, ev[13..14]=patch_ver,
 *   ev[15..16]=rom_ver, ev[17..20]=soc_id.
 */
static bool
redwood_bt_parse_edl_version(const uint8_t *ev, uint32_t len, struct redwood_bt_edl_version *out)
{
	if (ev == NULL || out == NULL || len < 21u) {
		return false;
	}
	if (ev[0] != QCA_HCI_PKT_EVT || ev[1] != QCA_HCI_EVT_CMD_COMPLETE ||
	    ev[4] != (uint8_t)(QCA_EDL_PATCH_CMD_OPCODE & 0xffu) ||
	    ev[5] != (uint8_t)(QCA_EDL_PATCH_CMD_OPCODE >> 8) ||
	    ev[6] != QCA_EDL_CMD_REQ_RES_EVT || ev[7] != QCA_EDL_PATCH_VER_REQ_CMD) {
		return false;
	}
	out->product_id = bt_le32(ev + 9);
	out->patch_ver  = bt_le16(ev + 13);
	out->rom_ver    = bt_le16(ev + 15);
	out->soc_id     = bt_le32(ev + 17);
	if (out->soc_id == 0 || out->rom_ver == 0) {
		return false;
	}
	out->soc_ver = (out->soc_id << 16) | (uint32_t)out->rom_ver;
	out->rom_ver_byte = (uint8_t)(((out->soc_ver & 0x00000f00u) >> 4) | (out->soc_ver & 0x0000000fu));
	out->peach_no_fc48 = redwood_bt_is_peach_no_fc48_tuple(out->product_id, out->soc_id, out->rom_ver);
	return out->rom_ver_byte != 0;
}

/*
 * Parse QCA EDL_GET_BID_REQ (0xFC00, param 0x23) Command Complete event.
 * Board ID is big-endian at ev[9..10] per Linux btqca.c qca_read_fw_board_id().
 */
static bool
redwood_bt_parse_edl_board_id(const uint8_t *ev, uint32_t len, uint16_t *bid_out)
{
	if (ev == NULL || bid_out == NULL || len < 11u) {
		return false;
	}
	if (ev[0] != QCA_HCI_PKT_EVT || ev[1] != QCA_HCI_EVT_CMD_COMPLETE ||
	    ev[4] != (uint8_t)(QCA_EDL_PATCH_CMD_OPCODE & 0xffu) ||
	    ev[5] != (uint8_t)(QCA_EDL_PATCH_CMD_OPCODE >> 8) ||
	    ev[6] != QCA_EDL_CMD_REQ_RES_EVT || ev[7] != QCA_EDL_GET_BID_REQ_CMD) {
		return false;
	}
	*bid_out = (uint16_t)(((uint16_t)ev[9] << 8) | (uint16_t)ev[10]);
	return true;
}

/* Parse QCA EDL_GET_BUILD_INFO (0xFC00, param 0x20) Command Complete event. */
static bool
redwood_bt_parse_edl_build_info(const uint8_t *ev, uint32_t len, char *dst, size_t dst_cap)
{
	if (ev == NULL || dst == NULL || dst_cap == 0 || len < 10u) {
		return false;
	}
	if (ev[0] != QCA_HCI_PKT_EVT || ev[1] != QCA_HCI_EVT_CMD_COMPLETE ||
	    ev[4] != (uint8_t)(QCA_EDL_PATCH_CMD_OPCODE & 0xffu) ||
	    ev[5] != (uint8_t)(QCA_EDL_PATCH_CMD_OPCODE >> 8) ||
	    ev[6] != QCA_EDL_CMD_REQ_RES_EVT || ev[7] != QCA_EDL_GET_BUILD_INFO_CMD) {
		return false;
	}
	uint32_t lbl_len = ev[8];
	uint32_t avail = len - 9u;
	if (lbl_len > avail) {
		lbl_len = avail;
	}
	if (lbl_len >= dst_cap) {
		lbl_len = (uint32_t)(dst_cap - 1u);
	}
	for (uint32_t i = 0; i < lbl_len; i++) {
		uint8_t c = ev[9u + i];
		dst[i] = (c >= 0x20u && c < 0x7fu && c != '"' && c != '\n' && c != '\r') ? (char)c : ' ';
	}
	dst[lbl_len] = '\0';
	return lbl_len > 0;
}

/* Parse HCI_Read_Local_Version_Info (0x1001) Command Complete event. */
static bool
redwood_bt_parse_hci_local_ver(const uint8_t *ev, uint32_t len, struct redwood_bt_hci_local_ver *out)
{
	if (ev == NULL || out == NULL || len < 15u) {
		return false;
	}
	if (ev[0] != QCA_HCI_PKT_EVT || ev[1] != QCA_HCI_EVT_CMD_COMPLETE ||
	    ev[4] != (uint8_t)(QCA_HCI_OP_READ_LOCAL_VER & 0xffu) ||
	    ev[5] != (uint8_t)(QCA_HCI_OP_READ_LOCAL_VER >> 8) ||
	    ev[6] != 0x00u) {
		return false;
	}
	out->hci_ver      = ev[7];
	out->hci_rev      = bt_le16(ev + 8);
	out->lmp_ver      = ev[10];
	out->manufacturer = bt_le16(ev + 11);
	out->lmp_subver   = bt_le16(ev + 13);
	return true;
}

/* Parse HCI_Read_BD_ADDR (0x1009) Command Complete event (returns display order MSB..LSB). */
static bool
redwood_bt_parse_hci_bdaddr(const uint8_t *ev, uint32_t len, uint8_t disp_out[6], bool *is_placeholder_out)
{
	static const uint8_t zero_addr[6] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	static const uint8_t ff_addr[6]   = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	static const uint8_t qca_def1[6]  = { 0x00, 0xbd, 0x00, 0x00, 0xbd, 0x00 };
	static const uint8_t qca_def2[6]  = { 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };

	if (ev == NULL || disp_out == NULL || len < 13u) {
		return false;
	}
	if (ev[0] != QCA_HCI_PKT_EVT || ev[1] != QCA_HCI_EVT_CMD_COMPLETE ||
	    ev[4] != (uint8_t)(QCA_HCI_OP_READ_BD_ADDR & 0xffu) ||
	    ev[5] != (uint8_t)(QCA_HCI_OP_READ_BD_ADDR >> 8) ||
	    ev[6] != 0x00u) {
		return false;
	}
	for (unsigned i = 0; i < 6u; i++) {
		disp_out[i] = ev[12u - i];
	}
	if (is_placeholder_out != NULL) {
		*is_placeholder_out =
		    (memcmp(disp_out, zero_addr, 6) == 0) ||
		    (memcmp(disp_out, ff_addr, 6) == 0) ||
		    (memcmp(disp_out, qca_def1, 6) == 0) ||
		    (memcmp(disp_out, qca_def2, 6) == 0);
	}
	return true;
}

/*
 * Validate QCA rampatch file header (TLV_TYPE_PATCH or ELF_TYPE_PATCH / .mbn)
 * and determine download acknowledgment mode (btqca.c qca_tlv_check_data).
 */
static int
redwood_bt_validate_patch_hdr(uint8_t fw_type, const uint8_t *hdr, size_t hdr_len,
    uint32_t file_size, uint8_t *dnld_mode_out)
{
	if (hdr == NULL || dnld_mode_out == NULL || file_size == 0 || file_size > BT_PATCH_MAX_FILE_SZ) {
		return EINVAL;
	}
	if (fw_type == QCA_ELF_TYPE_PATCH) {
		/* ELF32 header check (\x7fELF, class=1 32-bit, data=1 LSB, version=1) */
		if (file_size < 52u || hdr_len < 16u) {
			return EINVAL;
		}
		if (hdr[0] != 0x7fu || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
			return EFTYPE;
		}
		if (hdr[4] != 1u || hdr[5] != 1u || hdr[6] != 1u) {
			return EFTYPE;
		}
		*dnld_mode_out = QCA_SKIP_EVT_VSE_CC;
		return 0;
	}
	if (fw_type == QCA_TLV_TYPE_PATCH) {
		/* 4-byte tlv_type_hdr + 28-byte tlv_type_patch */
		if (file_size < 32u || hdr_len < 32u) {
			return EINVAL;
		}
		uint32_t type_len = bt_le32(hdr);
		uint8_t tlv_type = (uint8_t)(type_len & 0xffu);
		uint32_t tlv_len = type_len >> 8;
		if (tlv_type != QCA_TLV_TYPE_PATCH || tlv_len < 28u || (uint64_t)4u + tlv_len > file_size) {
			return EFTYPE;
		}
		uint8_t mode = hdr[14]; /* tlv_type_patch.download_mode at +4+10 */
		if (mode > QCA_SKIP_EVT_VSE_CC) {
			return EINVAL;
		}
		*dnld_mode_out = mode;
		return 0;
	}
	return EINVAL;
}

/*
 * Validate and patch QCA NVM TLV blob in-place (btqca.c qca_tlv_check_data).
 * Handles both direct TLV type 2 and wrapped TLV type 4 -> type 2 layouts.
 * Clears IBS (tag 17 bit 7) and deep sleep (tag 27 bit 0) for plain H4 Stage 2,
 * sets tag 17 UART baud rate byte (d[1]) to the active QCA baud code, and when
 * override_bdaddr_le is provided patches Tag 2 (BD_ADDR) in RAM so our derived
 * unicast MAC survives every subsequent HCI_Reset issued by iOS bluetoothd.
 */
static int
redwood_bt_patch_nvm_blob(uint8_t *buf, size_t size, uint8_t qca_baud_code,
    bool disable_ibs, bool disable_deep_sleep, const uint8_t *override_bdaddr_le,
    struct redwood_bt_nvm_info *info_out)
{
	struct redwood_bt_nvm_info info;
	size_t at = 0;
	uint32_t tl, length;
	uint8_t type;

	memset(&info, 0, sizeof(info));
	if (buf == NULL || size < 8u || size > BT_NVM_MAX_FILE_SZ) {
		return EINVAL;
	}
	tl = bt_le32(buf);
	type = (uint8_t)(tl & 0xffu);
	length = tl >> 8;
	if (type == QCA_TLV_TYPE_NVM_WRAP) {
		if (size < 12u) {
			return EINVAL;
		}
		at = 4u;
		tl = bt_le32(buf + 4u);
		type = (uint8_t)(tl & 0xffu);
		length = tl >> 8;
	}
	if (type != QCA_TLV_TYPE_NVM) {
		return EFTYPE;
	}
	if (length == 0 || (uint64_t)at + 4u + (uint64_t)length > (uint64_t)size) {
		return EINVAL;
	}

	uint8_t *tags = buf + at + 4u;
	uint32_t idx = 0;
	while (idx < length) {
		if (length - idx < 12u) {
			return EINVAL;
		}
		uint16_t tag_id = bt_le16(tags + idx);
		uint16_t tag_len = bt_le16(tags + idx + 2u);
		if (tag_len > length - idx - 12u) {
			return EINVAL;
		}
		uint8_t *d = tags + idx + 12u;
		info.total_tags++;

		if (tag_id == QCA_EDL_TAG_ID_BD_ADDR) {
			if (tag_len != 6u) {
				return EINVAL;
			}
			memcpy(info.nvm_bdaddr_le, d, 6u);
			info.has_bdaddr_tag = true;
			if (override_bdaddr_le != NULL) {
				memcpy(d, override_bdaddr_le, 6u);
				info.patched_bdaddr_tag = true;
			}
		} else if (tag_id == QCA_EDL_TAG_ID_HCI) {
			if (tag_len < 3u) {
				return EINVAL;
			}
			info.old_hci_flags = d[0];
			info.old_hci_baud = d[1];
			if (disable_ibs) {
				d[0] &= (uint8_t)~0x80u;
			}
			d[1] = qca_baud_code;
			info.new_hci_flags = d[0];
			info.new_hci_baud = d[1];
			info.patched_hci_tag = true;
		} else if (tag_id == QCA_EDL_TAG_ID_DEEP_SLEEP) {
			if (tag_len < 1u) {
				return EINVAL;
			}
			info.old_ds_flags = d[0];
			if (disable_deep_sleep) {
				d[0] &= (uint8_t)~0x01u;
			}
			info.new_ds_flags = d[0];
			info.patched_ds_tag = true;
		} else if (tag_id == QCA_EDL_TAG_ID_ELNA_ANT) {
			info.has_tag86 = true;
			if (tag_len >= 2u) {
				info.tag86_b0 = d[0];
				info.tag86_b1 = d[1];
			}
		} else if (tag_id == QCA_EDL_TAG_ID_RFFE_CTL) {
			info.has_tag222 = true;
			if (tag_len > 44u) {
				info.tag222_en = d[44];
			}
		} else if (tag_id == QCA_EDL_TAG_ID_RFFE_SEQ) {
			info.has_tag267 = true;
			info.tag267_len = tag_len;
			if (tag_len >= 14u) {
				info.tag267_op0 = (uint16_t)(((uint16_t)d[12] << 8) | (uint16_t)d[13]);
			}
		}
		idx += 12u + (uint32_t)tag_len;
	}
	if (info_out != NULL) {
		*info_out = info;
	}
	return 0;
}

/*
 * Pack a 1..243-byte firmware chunk into an H4 QCA EDL_PATCH_TLV_REQ packet:
 *   [0]=0x01 (CMD), [1]=0x00, [2]=0xFC, [3]=2+seg_len, [4]=0x1E, [5]=seg_len, [6..]=payload
 */
static int
redwood_bt_pack_tlv_segment(const uint8_t *payload, uint32_t payload_len,
    uint8_t *hci_pkt, uint32_t pkt_cap, uint32_t *pkt_len_out)
{
	if (payload == NULL || hci_pkt == NULL || pkt_len_out == NULL) {
		return EINVAL;
	}
	if (payload_len == 0 || payload_len > QCA_MAX_TLV_SEG_SIZE) {
		return EINVAL;
	}
	uint32_t total = 6u + payload_len;
	if (pkt_cap < total) {
		return ENOSPC;
	}
	hci_pkt[0] = QCA_HCI_PKT_CMD;
	hci_pkt[1] = (uint8_t)(QCA_EDL_PATCH_CMD_OPCODE & 0xffu);
	hci_pkt[2] = (uint8_t)(QCA_EDL_PATCH_CMD_OPCODE >> 8);
	hci_pkt[3] = (uint8_t)(2u + payload_len);
	hci_pkt[4] = QCA_EDL_PATCH_TLV_REQ_CMD;
	hci_pkt[5] = (uint8_t)payload_len;
	memcpy(hci_pkt + 6u, payload, payload_len);
	*pkt_len_out = total;
	return 0;
}

/* Format candidate QCA firmware filenames for Ganges (default) / Brahma stem. */
static void
redwood_bt_format_fw_names(const char *stem, uint8_t rom_ver_byte, uint16_t board_id,
    char *tlv_out, size_t tlv_cap, char *mbn_out, size_t mbn_cap,
    char *nvm_bid_out, size_t nvm_bid_cap, char *nvm_def_out, size_t nvm_def_cap)
{
	const char *s = (stem != NULL && stem[0] != '\0') ? stem : "gng";

	if (tlv_out != NULL && tlv_cap > 0) {
		snprintf(tlv_out, tlv_cap, "%sbtfw%02x.tlv", s, (unsigned)rom_ver_byte);
	}
	if (mbn_out != NULL && mbn_cap > 0) {
		snprintf(mbn_out, mbn_cap, "%sbtfw%02x.mbn", s, (unsigned)rom_ver_byte);
	}
	if (nvm_bid_out != NULL && nvm_bid_cap > 0) {
		if (board_id != 0 && board_id != 0xffffu) {
			snprintf(nvm_bid_out, nvm_bid_cap, "%sbtnv%02x.b%02x", s,
			    (unsigned)rom_ver_byte, (unsigned)board_id);
		} else {
			nvm_bid_out[0] = '\0';
		}
	}
	if (nvm_def_out != NULL && nvm_def_cap > 0) {
		snprintf(nvm_def_out, nvm_def_cap, "%sbtnv%02x.bin", s, (unsigned)rom_ver_byte);
	}
}

/*
 * Validate an explicit NVM filename extension override (from boot-arg
 * nx789j_bt_nvm=<ext> or sysctl hw.nx789j_bt_nvm): 1..8 lowercase ASCII
 * alphanumeric characters (e.g. "b24", "b2d", "b2e", "bin"), zero path chars.
 */
static bool
redwood_bt_nvm_ext_valid(const char *ext)
{
	if (ext == NULL || ext[0] == '\0') {
		return false;
	}
	size_t n = 0;
	while (ext[n] != '\0') {
		char c = ext[n];
		bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
		if (!ok || n >= 8u) {
			return false;
		}
		n++;
	}
	return n >= 1u;
}

/*
 * Select primary & fallback QCA NVM filenames for Stage 2 bring-up:
 *   1. Valid explicit override ext (e.g. "b24", "b2d", "b2e", "bin") ->
 *        primary = "<stem>btnv<rv>.<ext>", fallback = "<stem>btnv<rv>.bin"
 *        (empty fallback when ext is already "bin").
 *   2. Controller-reported valid OTP board_id (bid != 0 && bid != 0xffff) ->
 *        primary = "<stem>btnv<rv>.b<bid>", fallback = "<stem>btnv<rv>.bin".
 *   3. Peach/Ganges 2.0 (soc_id == 0x40210200, rom_ver_byte == 0x20, stem == "gng")
 *      with unprogrammed OTP board_id (0x0000/0xffff, verified on NX789J where
 *      ath12k QMI also reports board_id=0xff):
 *      gngbtnv20.bin is a QRD eval-board outlier (Tag 222[44]=0x00, Tag 86=01 02,
 *      Tag 267=42af...) causing ~35-45 dB RF attenuation (-91..-106 dBm BLE,
 *      2/174 Classic inquiries). 18/21 production board NVMs (b11, b24..b2c,
 *      b2f..b33, b3a..b3d) AND brhbtnv20.bin share the identical SM8750
 *      smartphone RF/eLNA/RFFE table (Tag 86=03 01, Tag 222[44]=0x01, Tag 267=440a...).
 *        primary = "gngbtnv20.b24", fallback = "gngbtnv20.bin".
 *   4. All other SoCs/ROMs ->
 *        primary = "<stem>btnv<rv>.bin", fallback = "".
 */
static void
redwood_bt_select_nvm_candidates(const char *stem, uint32_t soc_id, uint8_t rom_ver_byte,
    uint16_t board_id, const char *override_ext,
    char *primary_out, size_t primary_cap, char *fallback_out, size_t fallback_cap)
{
	const char *s = (stem != NULL && stem[0] != '\0') ? stem : "gng";

	if (primary_out != NULL && primary_cap > 0) {
		primary_out[0] = '\0';
	}
	if (fallback_out != NULL && fallback_cap > 0) {
		fallback_out[0] = '\0';
	}
	if (redwood_bt_nvm_ext_valid(override_ext)) {
		if (primary_out != NULL && primary_cap > 0) {
			snprintf(primary_out, primary_cap, "%sbtnv%02x.%s", s,
			    (unsigned)rom_ver_byte, override_ext);
		}
		if (fallback_out != NULL && fallback_cap > 0 && strcmp(override_ext, "bin") != 0) {
			snprintf(fallback_out, fallback_cap, "%sbtnv%02x.bin", s, (unsigned)rom_ver_byte);
		}
		return;
	}
	if (board_id != 0 && board_id != 0xffffu) {
		if (primary_out != NULL && primary_cap > 0) {
			snprintf(primary_out, primary_cap, "%sbtnv%02x.b%02x", s,
			    (unsigned)rom_ver_byte, (unsigned)board_id);
		}
		if (fallback_out != NULL && fallback_cap > 0) {
			snprintf(fallback_out, fallback_cap, "%sbtnv%02x.bin", s, (unsigned)rom_ver_byte);
		}
		return;
	}
	if (soc_id == 0x40210200u && rom_ver_byte == 0x20u && strcmp(s, "gng") == 0) {
		if (primary_out != NULL && primary_cap > 0) {
			snprintf(primary_out, primary_cap, "%sbtnv%02x.%s", s,
			    (unsigned)rom_ver_byte, REDWOOD_BT_PEACH_PROD_NVM_EXT);
		}
		if (fallback_out != NULL && fallback_cap > 0) {
			snprintf(fallback_out, fallback_cap, "%sbtnv%02x.bin", s, (unsigned)rom_ver_byte);
		}
		return;
	}
	if (primary_out != NULL && primary_cap > 0) {
		snprintf(primary_out, primary_cap, "%sbtnv%02x.bin", s, (unsigned)rom_ver_byte);
	}
}

/*
 * Derive a deterministic locally-administered unicast BD_ADDR (display order,
 * 02:78:9e:XX:YY:ZZ) if a controller ever reports an all-00 / placeholder MAC.
 */
static void
redwood_bt_derive_fallback_bdaddr(const struct redwood_bt_edl_version *ver, uint8_t out_disp[6])
{
	uint32_t h = 0x811c9dc5u;
	uint32_t words[4];

	words[0] = ver != NULL ? ver->soc_id : 0x40210200u;
	words[1] = ver != NULL ? ver->product_id : 0x21u;
	words[2] = ver != NULL ? ((uint32_t)ver->rom_ver << 16 | (uint32_t)ver->patch_ver) : 0x02000000u;
	words[3] = 0x4e583738u; /* "NX78" */
	for (unsigned i = 0; i < 4u; i++) {
		uint32_t w = words[i];
		for (unsigned b = 0; b < 4u; b++) {
			h ^= (w >> (8u * b)) & 0xffu;
			h *= 0x01000193u;
		}
	}
	out_disp[0] = 0x02u; /* locally administered (bit 1=1), unicast (bit 0=0) */
	out_disp[1] = 0x78u;
	out_disp[2] = 0x9eu;
	out_disp[3] = (uint8_t)((h >> 16) & 0xffu);
	out_disp[4] = (uint8_t)((h >> 8) & 0xffu);
	out_disp[5] = (uint8_t)(h & 0xffu);
	if (out_disp[3] == 0 && out_disp[4] == 0 && out_disp[5] == 0) {
		out_disp[5] = 0x01u;
	}
}

/*
 * Deterministic early MAC for Stage 1 RedwoodBTStart() before Wi-Fi stage 6 +
 * QCC2072 power-on completes (~15-25 s). Matches redwood_bt_derive_fallback_bdaddr()
 * on Peach 2.0 (02:78:9e:f2:ab:69) so iOS 26 bluetoothd passes FindLocalMacAddress
 * on its very first boot launch (0 exit(0) / 0 launchd 60 s throttle). If QCC2072
 * later reports a non-placeholder factory OTP BD_ADDR, bt_stage3_on_ready() updates
 * the IOKit property via RedwoodBTSetAddress().
 */
static void
redwood_bt_early_bdaddr(uint8_t out_disp[6])
{
	redwood_bt_derive_fallback_bdaddr(NULL, out_disp);
}

/*
 * Stage 3 Broadcom/Apple VSC & iOS 26 bluetoothd HCI compatibility shim:
 *   - Intercepts all Broadcom/Apple OGF 0x3f vendor commands (0xFC00..0xFFFF)
 *     so they are NEVER mis-interpreted as Qualcomm QCA vendor commands.
 *     Returns a 16-byte Command Complete event echoing param[0] + 8 zero bytes
 *     (required by bluetoothd aci_vsc.c:135 ByteStream_NumReadBytesAvail >= 1).
 *   - Intercepts standard commands QCC2072 refuses that iOS 26 23G90 bluetoothd
 *     requires for startup/scanning (verified on superboyyy dada w94z3):
 *       0x0c5a (Read Default Erroneous Data Reporting -> 8 B CC with 0x00)
 *       0x0c5b (Write Default Erroneous Data Reporting -> 7 B CC status=0)
 *       0x2074, 0x207d, 0x2031, 0x2024, 0x204a (-> 7 B CC status=0)
 *     plus optional extra_fake[] / short_ops[] overrides.
 */
static bool
redwood_bt_vsc_build_reply(const uint8_t *pkt, uint32_t len, bool pass_all_vsc,
    const uint16_t *extra_fake, uint32_t extra_fake_cnt,
    const uint16_t *short_ops, uint32_t short_ops_cnt,
    uint8_t ev_out[16], uint32_t *ev_len_out)
{
	static const uint16_t default_fake_ops[7] = {
		QCA_HCI_OP_WR_DEF_ERR_DATA_RPT,
		QCA_HCI_OP_RD_DEF_ERR_DATA_RPT,
		0x2074u, 0x207du, 0x2031u, 0x2024u, 0x204au,
	};

	if (ev_len_out != NULL) {
		*ev_len_out = 0;
	}
	if (pass_all_vsc || pkt == NULL || ev_out == NULL || len < 4u || pkt[0] != QCA_HCI_PKT_CMD) {
		return false;
	}
	uint16_t op = (uint16_t)((uint16_t)pkt[1] | ((uint16_t)pkt[2] << 8));
	bool is_vendor = (pkt[2] & 0xfcu) == 0xfcu;

	if (!is_vendor) {
		bool hit = false;
		for (unsigned i = 0; i < (unsigned)(sizeof(default_fake_ops) / sizeof(default_fake_ops[0])); i++) {
			if (default_fake_ops[i] == op) {
				hit = true;
				break;
			}
		}
		if (!hit && extra_fake != NULL) {
			for (uint32_t i = 0; i < extra_fake_cnt; i++) {
				if (extra_fake[i] != 0 && extra_fake[i] == op) {
					hit = true;
					break;
				}
			}
		}
		if (!hit) {
			return false;
		}
	} else if (short_ops != NULL) {
		for (uint32_t i = 0; i < short_ops_cnt; i++) {
			if (short_ops[i] != 0 && short_ops[i] == op) {
				is_vendor = false;
				break;
			}
		}
	}

	memset(ev_out, 0, 16u);
	ev_out[0] = QCA_HCI_PKT_EVT;
	ev_out[1] = QCA_HCI_EVT_CMD_COMPLETE;
	ev_out[3] = 0x01u;
	ev_out[4] = pkt[1];
	ev_out[5] = pkt[2];
	ev_out[6] = 0x00u; /* status = Success */

	uint32_t ev_len;
	if (is_vendor) {
		ev_out[7] = len > 4u ? pkt[4] : 0x00u;
		ev_len = 16u; /* 7-byte CC header + 1-byte echoed sub-op + 8 zero bytes */
	} else if (op == QCA_HCI_OP_RD_DEF_ERR_DATA_RPT || op == QCA_HCI_OP_LE_RD_PER_ADV_SZ) {
		ev_out[7] = 0x00u; /* erroneous data reporting=off (0x0c5a) / periodic adv list size=0 (0x204a) */
		ev_len = 8u;
	} else {
		ev_len = 7u;
	}
	ev_out[2] = (uint8_t)(ev_len - 3u);
	if (ev_len_out != NULL) {
		*ev_len_out = ev_len;
	}
	return true;
}

/*
 * Stage 3 UART -> H4 frame assembler (one byte at a time, zero allocation):
 * Returns true with *frame_len_out set when a complete H4 frame (EVT 0x04, ACL 0x02,
 * SCO 0x03, ISO 0x05) has been assembled in a->buf[0..*frame_len_out-1].
 * Drops stray QCA IBS bytes (0xFC/0xFD/0xFE) and garbage ONLY while idle between frames,
 * guaranteeing that synthetic VSC replies can never splice mid-packet at 115200 bps.
 */
static bool
redwood_bt_h4_rx_feed_byte(struct redwood_bt_h4_rx_asm *a, uint8_t b, uint32_t *frame_len_out)
{
	if (frame_len_out != NULL) {
		*frame_len_out = 0;
	}
	if (a == NULL) {
		return false;
	}
	if (a->have == 0) {
		if (b == QCA_HCI_PKT_EVT) {
			a->buf[0] = b;
			a->have = 1u;
			a->hdr_len = 3u;
			a->expect = 0;
		} else if (b == QCA_HCI_PKT_ACL || b == QCA_HCI_PKT_ISO) {
			a->buf[0] = b;
			a->have = 1u;
			a->hdr_len = 5u;
			a->expect = 0;
		} else if (b == QCA_HCI_PKT_SCO) {
			a->buf[0] = b;
			a->have = 1u;
			a->hdr_len = 4u;
			a->expect = 0;
		} else if (b == QCA_IBS_SLEEP_IND || b == QCA_IBS_WAKE_IND || b == QCA_IBS_WAKE_ACK) {
			a->ibs_dropped++;
		} else {
			a->resync_drops++;
		}
		return false;
	}

	if (a->have >= REDWOOD_BT_H4_MAX_FRAME) {
		a->resync_drops++;
		a->have = 0;
		a->expect = 0;
		a->hdr_len = 0;
		return false;
	}
	a->buf[a->have++] = b;

	if (a->expect == 0 && a->have == a->hdr_len) {
		uint32_t total = 0;
		if (a->buf[0] == QCA_HCI_PKT_EVT) {
			total = 3u + (uint32_t)a->buf[2];
		} else if (a->buf[0] == QCA_HCI_PKT_SCO) {
			total = 4u + (uint32_t)a->buf[3];
		} else if (a->buf[0] == QCA_HCI_PKT_ACL) {
			total = 5u + (uint32_t)bt_le16(a->buf + 3u);
		} else if (a->buf[0] == QCA_HCI_PKT_ISO) {
			total = 5u + (uint32_t)(bt_le16(a->buf + 3u) & 0x3fffu);
		}
		if (total < (uint32_t)a->hdr_len || total > REDWOOD_BT_H4_MAX_FRAME) {
			a->resync_drops++;
			a->have = 0;
			a->expect = 0;
			a->hdr_len = 0;
			return false;
		}
		a->expect = (uint16_t)total;
	}

	if (a->expect != 0 && a->have >= a->expect) {
		uint32_t flen = a->expect;
		a->have = 0;
		a->expect = 0;
		a->hdr_len = 0;
		a->frames_ok++;
		if (frame_len_out != NULL) {
			*frame_len_out = flen;
		}
		return true;
	}
	return false;
}

/*
 * Build QCA Peach/Ganges PERI generic set-baud command (7 bytes):
 *   [0x31 PERI_CMD, 0x00 host_id, 0xf1, 0xff opcode=0xfff1, 0x02 plen, 0x02 SET_BAUD, code]
 * Matches slwyts/Project-SunUEFI Linux 7.3 QCA_WCN7861 (SM8750 Peach) verified sequence.
 */
static void
redwood_bt_build_peri_baud_cmd(uint8_t qca_baud_code, uint8_t pkt_out[7])
{
	if (pkt_out == NULL) {
		return;
	}
	pkt_out[0] = QCA_PERI_PKT_CMD;
	pkt_out[1] = 0x00u;
	pkt_out[2] = (uint8_t)(QCA_PERI_OP_GENERIC & 0xffu);
	pkt_out[3] = (uint8_t)(QCA_PERI_OP_GENERIC >> 8);
	pkt_out[4] = 0x02u;
	pkt_out[5] = QCA_PERI_SUB_SET_BAUD;
	pkt_out[6] = qca_baud_code;
}

/*
 * Parse a complete QCA PERI event packet (0x34):
 *   [0x34, host_id, evt_code, plen, payload[plen]] -> total = 4 + plen.
 */
static bool
redwood_bt_parse_peri_event(const uint8_t *buf, uint32_t len,
    uint32_t *frame_len_out, uint8_t *status_out)
{
	if (frame_len_out != NULL) {
		*frame_len_out = 0;
	}
	if (status_out != NULL) {
		*status_out = 0xffu;
	}
	if (buf == NULL || len < 4u || buf[0] != QCA_PERI_PKT_EVT) {
		return false;
	}
	uint32_t total = 4u + (uint32_t)buf[3];
	if (len < total) {
		return false;
	}
	if (frame_len_out != NULL) {
		*frame_len_out = total;
	}
	if (status_out != NULL) {
		if (buf[2] == QCA_HCI_EVT_CMD_COMPLETE && buf[3] >= 4u) {
			*status_out = buf[7];
		} else {
			*status_out = 0x00u;
		}
	}
	return true;
}

/*
 * Stateful H4 TX framing step:
 * Advances by one bounded span (1..rem bytes), distinguishing complete 0x01 HCI
 * commands (eligible for Broadcom VSC interception) from ACL/SCO/ISO packets and
 * continuation chunks of split frames (which must ALWAYS pass verbatim to chip).
 */
static bool
redwood_bt_h4_tx_step(struct redwood_bt_h4_tx_state *st, const uint8_t *buf, uint32_t rem,
    uint32_t *span_len_out, bool *is_cmd_out)
{
	if (span_len_out != NULL) {
		*span_len_out = 0;
	}
	if (is_cmd_out != NULL) {
		*is_cmd_out = false;
	}
	if (st == NULL || buf == NULL || rem == 0) {
		return false;
	}
	if (st->rem_bytes > 0) {
		uint32_t take = rem < st->rem_bytes ? rem : st->rem_bytes;
		st->rem_bytes -= take;
		if (st->rem_type == QCA_HCI_PKT_ACL) {
			st->acl_bytes += take;
		} else if (st->rem_type == QCA_HCI_PKT_SCO) {
			st->sco_bytes += take;
		}
		if (st->rem_bytes == 0) {
			st->rem_type = 0;
		}
		if (span_len_out != NULL) {
			*span_len_out = take;
		}
		return true;
	}

	if (st->hdr_got > 0) {
		uint32_t need_more = (uint32_t)st->hdr_need - (uint32_t)st->hdr_got;
		if (rem < need_more) {
			memcpy(st->hdr_buf + st->hdr_got, buf, rem);
			st->hdr_got = (uint8_t)(st->hdr_got + rem);
			if (span_len_out != NULL) {
				*span_len_out = rem;
			}
			return true;
		}
		memcpy(st->hdr_buf + st->hdr_got, buf, need_more);
		uint8_t htype = st->hdr_buf[0];
		uint32_t flen = st->hdr_need;
		if (htype == QCA_HCI_PKT_CMD || htype == QCA_HCI_PKT_SCO) {
			flen = 4u + (uint32_t)st->hdr_buf[3];
		} else if (htype == QCA_HCI_PKT_ACL) {
			flen = 5u + (uint32_t)bt_le16(st->hdr_buf + 3u);
		} else if (htype == QCA_HCI_PKT_ISO) {
			flen = 5u + (uint32_t)(bt_le16(st->hdr_buf + 3u) & 0x3fffu);
		}
		uint32_t pay_len = flen > (uint32_t)st->hdr_need ? (flen - (uint32_t)st->hdr_need) : 0u;
		uint32_t rem_pay = rem - need_more;
		uint32_t take_pay = pay_len <= rem_pay ? pay_len : rem_pay;
		uint32_t take_cur = need_more + take_pay;
		uint32_t total_so_far = (uint32_t)st->hdr_got + take_cur;
		if (htype == QCA_HCI_PKT_ACL) {
			st->acl_pkts++;
			st->acl_bytes += total_so_far;
		} else if (htype == QCA_HCI_PKT_SCO) {
			st->sco_pkts++;
			st->sco_bytes += total_so_far;
		} else if (htype == QCA_HCI_PKT_ISO) {
			st->iso_pkts++;
		}
		st->hdr_got = 0;
		st->hdr_need = 0;
		if (pay_len > take_pay) {
			st->rem_bytes = pay_len - take_pay;
			st->rem_type = htype;
		}
		if (span_len_out != NULL) {
			*span_len_out = take_cur;
		}
		return true;
	}

	uint8_t ptype = buf[0];
	if (ptype == QCA_HCI_PKT_CMD && rem >= 4u) {
		uint32_t flen = 4u + (uint32_t)buf[3];
		if (flen <= rem) {
			if (span_len_out != NULL) {
				*span_len_out = flen;
			}
			if (is_cmd_out != NULL) {
				*is_cmd_out = true;
			}
		} else {
			st->rem_bytes = flen - rem;
			st->rem_type = QCA_HCI_PKT_CMD;
			if (span_len_out != NULL) {
				*span_len_out = rem;
			}
		}
		return true;
	}
	if (ptype == QCA_HCI_PKT_ACL && rem >= 5u) {
		uint32_t flen = 5u + (uint32_t)bt_le16(buf + 3u);
		uint32_t take = flen <= rem ? flen : rem;
		st->acl_pkts++;
		st->acl_bytes += take;
		if (flen > rem) {
			st->rem_bytes = flen - rem;
			st->rem_type = QCA_HCI_PKT_ACL;
		}
		if (span_len_out != NULL) {
			*span_len_out = take;
		}
		return true;
	}
	if (ptype == QCA_HCI_PKT_SCO && rem >= 4u) {
		uint32_t flen = 4u + (uint32_t)buf[3];
		uint32_t take = flen <= rem ? flen : rem;
		st->sco_pkts++;
		st->sco_bytes += take;
		if (flen > rem) {
			st->rem_bytes = flen - rem;
			st->rem_type = QCA_HCI_PKT_SCO;
		}
		if (span_len_out != NULL) {
			*span_len_out = take;
		}
		return true;
	}
	if (ptype == QCA_HCI_PKT_ISO && rem >= 5u) {
		uint32_t flen = 5u + (uint32_t)(bt_le16(buf + 3u) & 0x3fffu);
		uint32_t take = flen <= rem ? flen : rem;
		st->iso_pkts++;
		if (flen > rem) {
			st->rem_bytes = flen - rem;
			st->rem_type = QCA_HCI_PKT_ISO;
		}
		if (span_len_out != NULL) {
			*span_len_out = take;
		}
		return true;
	}
	if ((ptype == QCA_HCI_PKT_CMD || ptype == QCA_HCI_PKT_SCO) && rem < 4u) {
		memcpy(st->hdr_buf, buf, rem);
		st->hdr_got = (uint8_t)rem;
		st->hdr_need = 4u;
		if (span_len_out != NULL) {
			*span_len_out = rem;
		}
		return true;
	}
	if ((ptype == QCA_HCI_PKT_ACL || ptype == QCA_HCI_PKT_ISO) && rem < 5u) {
		memcpy(st->hdr_buf, buf, rem);
		st->hdr_got = (uint8_t)rem;
		st->hdr_need = 5u;
		if (span_len_out != NULL) {
			*span_len_out = rem;
		}
		return true;
	}
	if (span_len_out != NULL) {
		*span_len_out = rem;
	}
	return true;
}

/*
 * Wave-15 split-chunk H4 HCI command (0x01) reassembler:
 * Prevents bt_kctl_send()'s 512 B mbuf chunking from leaking the prefix of a split
 * Apple/Broadcom VSC (0xFCxx..0xFFxx) directly to QCC2072 or missing split HCI_Reset.
 * Non-command packets (ACL/SCO/ISO) and complete single-chunk commands take the
 * zero-copy redwood_bt_h4_tx_step() fast path untouched.
 */
struct redwood_bt_h4_cmd_reasm {
	uint8_t  buf[REDWOOD_BT_H4_CMD_MAX_LEN];
	uint16_t len;
	uint16_t need;
	bool     active;
};

static bool
redwood_bt_h4_tx_step_ex(struct redwood_bt_h4_tx_state *st,
    struct redwood_bt_h4_cmd_reasm *reasm,
    const uint8_t *buf, uint32_t rem,
    uint32_t *span_len_out, bool *is_cmd_out, bool *cmd_buffered_out,
    uint8_t *cmd_out, uint32_t *cmd_len_out)
{
	if (span_len_out != NULL) {
		*span_len_out = 0;
	}
	if (is_cmd_out != NULL) {
		*is_cmd_out = false;
	}
	if (cmd_buffered_out != NULL) {
		*cmd_buffered_out = false;
	}
	if (cmd_len_out != NULL) {
		*cmd_len_out = 0;
	}
	if (st == NULL || reasm == NULL || buf == NULL || rem == 0) {
		return false;
	}

	if (reasm->active) {
		uint32_t consumed = 0;

		if (reasm->len < 4u) {
			uint32_t need_hdr = 4u - (uint32_t)reasm->len;
			uint32_t take_hdr = need_hdr <= rem ? need_hdr : rem;
			memcpy(reasm->buf + reasm->len, buf, take_hdr);
			reasm->len = (uint16_t)(reasm->len + take_hdr);
			consumed += take_hdr;
			if (reasm->len == 4u) {
				reasm->need = (uint16_t)(4u + (uint32_t)reasm->buf[3]);
			}
		}
		if (reasm->len >= 4u && reasm->len < reasm->need && consumed < rem) {
			uint32_t need_pay = (uint32_t)(reasm->need - reasm->len);
			uint32_t avail = rem - consumed;
			uint32_t take_pay = need_pay <= avail ? need_pay : avail;
			memcpy(reasm->buf + reasm->len, buf + consumed, take_pay);
			reasm->len = (uint16_t)(reasm->len + take_pay);
			consumed += take_pay;
		}
		if (span_len_out != NULL) {
			*span_len_out = consumed;
		}
		if (reasm->len >= 4u && reasm->len == reasm->need) {
			uint32_t flen = reasm->need;
			if (cmd_out != NULL) {
				memcpy(cmd_out, reasm->buf, flen);
			}
			if (cmd_len_out != NULL) {
				*cmd_len_out = flen;
			}
			if (is_cmd_out != NULL) {
				*is_cmd_out = true;
			}
			reasm->active = false;
			reasm->len = 0;
			reasm->need = 0;
			return true;
		}
		if (cmd_buffered_out != NULL) {
			*cmd_buffered_out = true;
		}
		return true;
	}

	if (st->rem_bytes == 0u && st->hdr_got == 0u && buf[0] == QCA_HCI_PKT_CMD) {
		if (rem < 4u) {
			memcpy(reasm->buf, buf, rem);
			reasm->len = (uint16_t)rem;
			reasm->need = 4u;
			reasm->active = true;
			if (span_len_out != NULL) {
				*span_len_out = rem;
			}
			if (cmd_buffered_out != NULL) {
				*cmd_buffered_out = true;
			}
			return true;
		}
		uint32_t flen = 4u + (uint32_t)buf[3];
		if (flen > rem) {
			memcpy(reasm->buf, buf, rem);
			reasm->len = (uint16_t)rem;
			reasm->need = (uint16_t)flen;
			reasm->active = true;
			if (span_len_out != NULL) {
				*span_len_out = rem;
			}
			if (cmd_buffered_out != NULL) {
				*cmd_buffered_out = true;
			}
			return true;
		}
	}

	return redwood_bt_h4_tx_step(st, buf, rem, span_len_out, is_cmd_out);
}

/*
 * Wave-15 GENI SE14 secondary-engine IRQ clear & rearm policy:
 * Always clears latched RX_FIFO_LAST / WATERMARK / RD_ERR / WR_ERR status bits after
 * polling drain while keeping 4-byte RX FIFO packing (192 B depth) intact, and detects
 * hardware RX FIFO write overruns (WR_ERR).
 */
static inline uint32_t
redwood_bt_se14_s_irq_plan(uint32_t s_irq, bool rx_stalled, uint32_t rx_words_after,
    bool *rearm_read_out, bool *rx_overrun_out)
{
	bool rearm = (((s_irq & (GENI_IRQ_CMD_DONE | GENI_IRQ_CMD_CANCEL | GENI_IRQ_CMD_ABORT)) != 0u) ||
	    rx_stalled) && (rx_words_after == 0u);

	if (rx_overrun_out != NULL) {
		*rx_overrun_out = (s_irq & GENI_S_IRQ_RX_FIFO_WR_ERR) != 0u;
	}
	if (rearm_read_out != NULL) {
		*rearm_read_out = rearm;
	}
	return rearm ? 0xffffffffu : (s_irq & GENI_S_IRQ_RX_DRAIN_MASK);
}

/*
 * Wave-21 Stage 3 discovery log deduplicator & QCC2072 cold-bringup timing helpers (FP_ARITH=0):
 *   - redwood_bt_disc_log_should_emit(): bounds routine LE ADV console samples to <= 4 unique
 *     peer addresses (eliminating 6-8x same-peer serial spam while keeping full zero-PII coverage).
 *   - redwood_bt_tx_wait_us() / redwood_bt_rx_event_poll_us(): during high-baud (>= 921600 bps)
 *     Stage 2 rampatch/NVM download, uses bounded short spin-yield covering a full 192 B TX FIFO
 *     drain at 3.2 Mbps (48 * 15 us = 720 us vs 600 us wire time) and TLV ACK window (16 * 25 us
 *     = 400 us) before falling back to scheduler sleep so ~800 TLV segments are never serialized
 *     by ~1 ms XNU timer-wake jitter; never spins during Stage 3 runtime or 115200 bps mode.
 *   - redwood_bt_handshake_probe_ms(): polls ROM EDL_PATCH_VER_REQ starting at 60 ms post BT_EN
 *     HIGH across bounded probes (total window >= 560 ms) instead of blindly sleeping 200 ms.
 */
struct redwood_bt_disc_log_filter {
	uint8_t  seen_addrs[REDWOOD_BT_LOG_LE_ADV_MAX][6];
	uint8_t  seen_cnt;
	uint32_t total_logged;
};

static bool
redwood_bt_disc_log_would_emit(const struct redwood_bt_disc_log_filter *f,
    const uint8_t addr[6], uint32_t max_lines)
{
	if (f == NULL || addr == NULL || f->total_logged >= max_lines) {
		return false;
	}
	uint8_t n = f->seen_cnt < REDWOOD_BT_LOG_LE_ADV_MAX ? f->seen_cnt : REDWOOD_BT_LOG_LE_ADV_MAX;
	for (uint8_t i = 0; i < n; i++) {
		if (memcmp(f->seen_addrs[i], addr, 6u) == 0) {
			return false;
		}
	}
	return true;
}

static bool
redwood_bt_disc_log_record(struct redwood_bt_disc_log_filter *f,
    const uint8_t addr[6], uint32_t max_lines)
{
	if (!redwood_bt_disc_log_would_emit(f, addr, max_lines)) {
		return false;
	}
	if (f->seen_cnt < REDWOOD_BT_LOG_LE_ADV_MAX) {
		memcpy(f->seen_addrs[f->seen_cnt++], addr, 6u);
	}
	f->total_logged++;
	return true;
}

static inline uint32_t
redwood_bt_tx_wait_us(uint32_t baud, uint32_t iter, bool stage3_serving, bool *use_spin_out)
{
	/* Wave-22: 48 * 15 us = 720 us covers full 48-word (192 B) TX FIFO drain @ 3.2 Mbps (600 us) */
	bool fast_spin = (!stage3_serving && baud >= 921600u && iter < 48u);
	if (use_spin_out != NULL) {
		*use_spin_out = fast_spin;
	}
	return fast_spin ? 15u : 50u;
}

static inline uint32_t
redwood_bt_rx_event_poll_us(uint32_t baud, uint32_t iter, bool *use_spin_out)
{
	/* Wave-23: 48 * 25 us = 1200 us covers QCC2072 NVM/EDL ACK event turnaround @ >=921600 bps
	 * without dropping into ~1 ms XNU timer sleeps (115200 bps NEVER spins; Stage 3 never calls this) */
	bool fast_spin = (baud >= 921600u && iter < 48u);
	if (use_spin_out != NULL) {
		*use_spin_out = fast_spin;
	}
	return fast_spin ? 25u : 100u;
}

static inline uint32_t
redwood_bt_handshake_settle_ms(unsigned attempt)
{
	/* Wave-24: 40 ms initial settle (overlapped with ~15 ms read-only FAT16 mount -> ~25 ms
	 * net wait, preventing early-ROM Probe 0 misses while keeping cold boot fast); retry 20 ms */
	return (attempt == 0u) ? 40u : 20u;
}

static inline unsigned
redwood_bt_handshake_probe_count_w23(unsigned attempt)
{
	return (attempt == 0u) ? 4u : 1u;
}

static inline uint32_t
redwood_bt_handshake_probe_timeout_ms(unsigned attempt, unsigned probe_idx)
{
	/* Wave-24: 40 + 50 + 150 + 150 + 170 = 560 ms exact worst-case ROM boot window preserved */
	if (attempt == 0u) {
		if (probe_idx == 0u) {
			return 50u;
		}
		return (probe_idx <= 2u) ? 150u : 170u;
	}
	return 300u;
}

static inline uint32_t
redwood_bt_bten_reset_pulse_ms_w23(bool cold_already_low)
{
	/* Wave-23: True cold boot with BT_EN physically LOW/disabled (>15 s discharged) needs 10 ms;
	 * any warm reset, retry, fallback, or previously-HIGH rail keeps full 100 ms discharge pulse */
	return cold_already_low ? 10u : 100u;
}

static inline uint32_t
redwood_bt_remaining_settle_ms_w23(uint32_t target_ms, uint32_t elapsed_ms)
{
	return (elapsed_ms < target_ms) ? (target_ms - elapsed_ms) : 0u;
}

static inline uint32_t
redwood_bt_patch_batch_segs_w23(uint32_t baud, uint8_t dnld_mode)
{
	/* Wave-23: Pipeline up to 16 intermediate no-ACK TLV segments (<=3984 B < 4 KiB UART_XMIT_SIZE)
	 * per GENI TX burst at >=921600 bps in QCA_SKIP_EVT_VSE_CC mode; 115200 bps & non-m3 stay 1 seg */
	if (baud >= 921600u && dnld_mode == QCA_SKIP_EVT_VSE_CC) {
		return REDWOOD_BT_PATCH_BATCH_MAX_SEGS;
	}
	return 1u;
}

/*
 * Wave-24 Stage-2 HCI event header validator (FP_ARITH=0):
 * Only permits HCI event codes that QCC2072 can legitimately emit during Stage 2 bring-up
 * (and ctl=3 LE scan), rejecting impossible/mid-frame desync headers (notably ev1=0x00 and
 * ev1=0x01 with st=0x0c/0x20/0x40 observed on real silicon) so bt_hci_read_event() skips 1 byte
 * and immediately locks onto the real HCI Command Complete right behind it instead of swallowing
 * it under a bogus payload length and timing out 2000 ms!
 */
static inline bool
redwood_bt_stage2_evt_hdr_valid_w24(uint8_t ev_code, uint8_t plen)
{
	switch (ev_code) {
	case QCA_HCI_EVT_CMD_COMPLETE:
		return plen >= 3u;
	case QCA_HCI_EVT_CMD_STATUS:
		return plen == 4u;
	case QCA_HCI_EVT_HW_ERROR:
		return plen == 1u;
	case QCA_HCI_EVT_LE_META:
	case QCA_HCI_EVT_VENDOR:
		return plen >= 1u;
	default:
		return false;
	}
}

static inline uint32_t
redwood_bt_remaining_deadline_ms_w24(uint64_t wait_ns, uint64_t elapsed_ns)
{
	if (elapsed_ns >= wait_ns) {
		return 0u;
	}
	uint64_t rem_ns = wait_ns - elapsed_ns;
	uint64_t rem_ms = (rem_ns + 999999ULL) / 1000000ULL;
	return (rem_ms > 0xffffffffULL) ? 0xffffffffu : (uint32_t)rem_ms;
}

static inline uint32_t
redwood_bt_hci_reset_timeout_ms_w24(unsigned try_idx)
{
	return (try_idx == 0u) ? 400u : 1000u;
}

static inline uint32_t
redwood_bt_hci_reset_backoff_ms_w24(void)
{
	return 50u;
}

/*
 * Wave-20 LE Advertising Report admission & duplicate suppression (FP_ARITH=0, O(16) bounded):
 *   - ONLY applies to HCI Event 0x04 -> LE Meta 0x3e -> subevent 0x02 (Adv) or 0x0d (Ext Adv).
 *   - NEVER touches Command Complete/Status, Connection/Disconnection, Classic Inquiry,
 *     HW Error, or ACL/SCO/ISO data frames.
 *   - Level 1 (Ring headroom guard, always active): reserves 8 KiB headroom in g_h4_ring
 *     (and caps used ring at 4 KiB during active SCO/ISO voice calls) so BLE ADV bursts can
 *     NEVER evict A2DP/SCO/HCI control frames.
 *   - Level 2 (Dark-screen / active-audio duplicate window): bright non-audio discovery passes
 *     100% of ADV reports untouched (dedup_win_ticks == 0 -> zero pairing/discovery impact).
 *     Dark screen (1500 ms) and active audio (500 ms) suppress identical repeated single-report
 *     ADV frames from the same peer while immediately passing new peers or any AD payload change
 *     (e.g. SCAN_RSP or headset case-open status changes).
 */
#define REDWOOD_BT_ADV_CACHE_SLOTS      16u
#define REDWOOD_BT_ADV_RING_RESERVE     8192u
#define REDWOOD_BT_ADV_VOICE_USED_MAX   4096u
#define REDWOOD_BT_ADV_DEDUP_DARK_MS    1500u
#define REDWOOD_BT_ADV_DEDUP_AUDIO_MS   500u

struct redwood_bt_adv_cache_entry {
	uint8_t  valid;
	uint8_t  ev_type;
	uint8_t  addr_type;
	uint8_t  addr[6];
	uint32_t hash;
	uint64_t last_ticks;
};

struct redwood_bt_adv_cache {
	struct redwood_bt_adv_cache_entry entries[REDWOOD_BT_ADV_CACHE_SLOTS];
	uint32_t next_evict;
	uint32_t throttled_ring;
	uint32_t throttled_dedup;
};

static inline void
redwood_bt_adv_cache_clear_entries(struct redwood_bt_adv_cache *cache)
{
	if (cache != NULL) {
		memset(cache->entries, 0, sizeof(cache->entries));
		cache->next_evict = 0u;
	}
}

static bool
redwood_bt_rx_adv_admit(struct redwood_bt_adv_cache *cache, const uint8_t *frame, uint32_t flen,
    uint32_t ring_used, uint32_t ring_cap, bool dark, bool has_audio_active, bool has_voice_link,
    uint64_t now_ticks, uint64_t dark_win_ticks, uint64_t audio_win_ticks)
{
	if (frame == NULL || flen < 5u || frame[0] != QCA_HCI_PKT_EVT ||
	    frame[1] != QCA_HCI_EVT_LE_META) {
		return true;
	}
	uint8_t sub = frame[3];
	if (sub != QCA_HCI_LE_SUB_ADV_REPORT && sub != QCA_HCI_LE_SUB_EXT_ADV_REPORT) {
		return true;
	}

	uint32_t ring_free = (ring_cap > ring_used) ? (ring_cap - ring_used) : 0u;
	if (ring_free < flen + REDWOOD_BT_ADV_RING_RESERVE ||
	    (has_voice_link && ring_used >= REDWOOD_BT_ADV_VOICE_USED_MAX)) {
		if (cache != NULL) {
			cache->throttled_ring++;
		}
		return false;
	}

	uint64_t dedup_win = dark ? dark_win_ticks : (has_audio_active ? audio_win_ticks : 0ULL);
	if (dedup_win == 0ULL || cache == NULL) {
		return true;
	}

	/* Parse single-report ADV / Ext-ADV payload; fail-open on multi-report or unknown layout */
	uint8_t ev_type = 0u;
	uint8_t addr_type = 0u;
	const uint8_t *addr = NULL;
	const uint8_t *pay = NULL;
	uint32_t plen = 0u;
	if (sub == QCA_HCI_LE_SUB_ADV_REPORT) {
		if (flen < 15u || frame[4] != 1u) {
			return true;
		}
		uint32_t dlen = frame[13];
		if (15u + dlen > flen) {
			return true;
		}
		ev_type = frame[5];
		addr_type = frame[6];
		addr = frame + 7u;
		pay = frame + 14u;
		plen = dlen;
	} else {
		if (flen < 29u || frame[4] != 1u) {
			return true;
		}
		uint32_t dlen = frame[28];
		if (29u + dlen > flen) {
			return true;
		}
		ev_type = (uint8_t)(frame[5] ^ frame[6]);
		addr_type = frame[7];
		addr = frame + 8u;
		pay = frame + 29u;
		plen = dlen;
	}

	/* FNV-1a 32-bit hash over AD payload (excluding RSSI so +/-1 dBm jitter stays deduped) */
	uint32_t h = 0x811c9dc5u ^ (uint32_t)sub ^ (plen << 8);
	for (uint32_t i = 0; i < plen; i++) {
		h ^= (uint32_t)pay[i];
		h *= 0x01000193u;
	}

	int free_idx = -1;
	for (uint32_t i = 0; i < REDWOOD_BT_ADV_CACHE_SLOTS; i++) {
		struct redwood_bt_adv_cache_entry *e = &cache->entries[i];
		if (!e->valid) {
			if (free_idx < 0) {
				free_idx = (int)i;
			}
			continue;
		}
		if (e->ev_type == ev_type && e->addr_type == addr_type &&
		    memcmp(e->addr, addr, 6u) == 0) {
			if (e->hash == h && now_ticks >= e->last_ticks &&
			    (now_ticks - e->last_ticks) < dedup_win) {
				cache->throttled_dedup++;
				return false;
			}
			e->hash = h;
			e->last_ticks = now_ticks;
			return true;
		}
	}

	uint32_t slot = (free_idx >= 0) ? (uint32_t)free_idx :
	    (cache->next_evict++ & (REDWOOD_BT_ADV_CACHE_SLOTS - 1u));
	struct redwood_bt_adv_cache_entry *dst = &cache->entries[slot];
	dst->valid = 1u;
	dst->ev_type = ev_type;
	dst->addr_type = addr_type;
	memcpy(dst->addr, addr, 6u);
	dst->hash = h;
	dst->last_ticks = now_ticks;
	return true;
}

/*
 * Wave-20 H4 ring two-segment memcpy push & frame-aligned consumer (FP_ARITH=0):
 *   - redwood_bt_h4_ring_push(): writes a complete H4 frame across wrap-around without per-byte loop.
 *   - redwood_bt_h4_ring_take_aligned(): packs as many COMPLETE H4 frames as fit into `most`
 *     bytes without splitting a trailing frame across Skywalk RX slots, while tracking any
 *     in-flight split frame remainder (in_frame_rem_io) when a small reader (< frame_len) reads
 *     in chunks, guaranteeing strict forward progress and 100% compatibility with small-buffer reads.
 */
static inline void
redwood_bt_h4_ring_push(uint8_t *ring, uint32_t cap, uint32_t *in_idx_io,
    const uint8_t *src, uint32_t len)
{
	if (ring == NULL || in_idx_io == NULL || src == NULL || len == 0u ||
	    cap == 0u || (cap & (cap - 1u)) != 0u || len > cap) {
		return;
	}
	uint32_t mask = cap - 1u;
	uint32_t idx = *in_idx_io & mask;
	uint32_t first = cap - idx;
	if (first > len) {
		first = len;
	}
	memcpy(ring + idx, src, first);
	if (len > first) {
		memcpy(ring, src + first, len - first);
	}
	*in_idx_io += len;
}

static uint32_t
redwood_bt_h4_ring_peek_frame_len(const uint8_t *ring, uint32_t mask, uint32_t base, uint32_t avail)
{
	if (avail == 0u) {
		return 0u;
	}
	uint8_t b0 = ring[base & mask];
	if (b0 == QCA_HCI_PKT_EVT) {
		if (avail < 3u) {
			return 0u;
		}
		return 3u + (uint32_t)ring[(base + 2u) & mask];
	}
	if (b0 == QCA_HCI_PKT_SCO) {
		if (avail < 4u) {
			return 0u;
		}
		return 4u + (uint32_t)ring[(base + 3u) & mask];
	}
	if (b0 == QCA_HCI_PKT_ACL) {
		if (avail < 5u) {
			return 0u;
		}
		uint32_t pay = (uint32_t)ring[(base + 3u) & mask] |
		    ((uint32_t)ring[(base + 4u) & mask] << 8);
		return 5u + pay;
	}
	if (b0 == QCA_HCI_PKT_ISO) {
		if (avail < 5u) {
			return 0u;
		}
		uint32_t pay = ((uint32_t)ring[(base + 3u) & mask] |
		    ((uint32_t)ring[(base + 4u) & mask] << 8)) & 0x3fffu;
		return 5u + pay;
	}
	return 0u;
}

static uint32_t
redwood_bt_h4_ring_take_aligned(const uint8_t *ring, uint32_t cap, uint32_t in_idx,
    uint32_t *out_idx_io, uint32_t *in_frame_rem_io, uint8_t *dst, uint32_t most)
{
	if (ring == NULL || out_idx_io == NULL || dst == NULL || most == 0u ||
	    cap == 0u || (cap & (cap - 1u)) != 0u) {
		return 0u;
	}
	uint32_t out = *out_idx_io;
	uint32_t avail = in_idx - out;
	if (avail == 0u) {
		if (in_frame_rem_io != NULL) {
			*in_frame_rem_io = 0u;
		}
		return 0u;
	}
	if (avail > cap) {
		avail = cap;
	}
	uint32_t mask = cap - 1u;
	uint32_t rem = (in_frame_rem_io != NULL) ? *in_frame_rem_io : 0u;
	uint32_t take = 0u;

	if (rem > avail) {
		rem = 0u;
	}
	if (rem > 0u) {
		/* Finish an already-split oversized frame before aligning subsequent frames */
		if (rem >= most) {
			take = most;
			rem -= most;
		} else {
			uint32_t pos = rem;
			uint32_t aligned = rem;
			while (pos < avail) {
				uint32_t flen = redwood_bt_h4_ring_peek_frame_len(ring, mask,
				    out + pos, avail - pos);
				if (flen == 0u || flen > REDWOOD_BT_H4_MAX_FRAME || pos + flen > avail) {
					break;
				}
				if (pos + flen > most) {
					break;
				}
				pos += flen;
				aligned = pos;
			}
			take = aligned;
			rem = 0u;
		}
	} else if (avail <= most) {
		take = avail;
	} else {
		uint32_t pos = 0u;
		uint32_t aligned = 0u;
		while (pos < avail) {
			uint32_t flen = redwood_bt_h4_ring_peek_frame_len(ring, mask,
			    out + pos, avail - pos);
			if (flen == 0u || flen > REDWOOD_BT_H4_MAX_FRAME || pos + flen > avail) {
				break;
			}
			if (pos + flen > most) {
				if (aligned == 0u) {
					/* First frame exceeds reader buffer: take `most` & track remainder */
					take = most;
					rem = flen - most;
				}
				break;
			}
			pos += flen;
			aligned = pos;
		}
		if (take == 0u) {
			take = (aligned > 0u) ? aligned : most;
		}
	}

	uint32_t idx = out & mask;
	uint32_t first = cap - idx;
	if (first > take) {
		first = take;
	}
	memcpy(dst, ring + idx, first);
	if (take > first) {
		memcpy(dst + first, ring, take - first);
	}
	*out_idx_io = out + take;
	if (in_frame_rem_io != NULL) {
		*in_frame_rem_io = rem;
	}
	return take;
}

/*
 * Non-mutating A2DP media frame detector over H4 HCI ACL TX packets:
 *   HCI ACL (5 B) -> L2CAP header (4 B, dynamic CID >= 0x0040) -> RTP v2 (>= 12 B,
 *   dynamic PT 96..127) -> AVDTP SBC (syncword 0x9c) or AAC (LATM/ADTS).
 * Strictly ignores L2CAP signaling/ATT/SMP fixed CIDs (< 0x0040) and ACL
 * continuation fragments (PB == 0x01) so HID/GATT/SDP never trigger false positives.
 */
static bool
redwood_bt_inspect_acl_audio(const uint8_t *acl, uint32_t len, uint8_t *codec_out)
{
	if (codec_out != NULL) {
		*codec_out = REDWOOD_BT_A2DP_CODEC_NONE;
	}
	if (acl == NULL || len < 23u || acl[0] != QCA_HCI_PKT_ACL) {
		return false;
	}
	uint8_t pb_flag = (uint8_t)((acl[2] >> 4) & 0x03u);
	if (pb_flag != 0x00u && pb_flag != 0x02u) {
		return false; /* continuation fragment */
	}
	uint16_t hci_len = bt_le16(acl + 3u);
	uint16_t l2cap_len = bt_le16(acl + 5u);
	uint16_t l2cap_cid = bt_le16(acl + 7u);
	if (l2cap_cid < 0x0040u || hci_len < 18u || l2cap_len < 14u) {
		return false;
	}

	const uint8_t *rtp = acl + 9u;
	if ((rtp[0] & 0xc0u) != 0x80u) {
		return false; /* not RTP v2 */
	}
	uint8_t pt = (uint8_t)(rtp[1] & 0x7fu);
	if (pt < 96u) {
		return false; /* A2DP AVDTP always uses dynamic RTP payload types 96..127 */
	}
	uint32_t csrc_cnt = (uint32_t)(rtp[0] & 0x0fu);
	uint32_t rtp_hdr = 12u + csrc_cnt * 4u;
	if (9u + rtp_hdr > len) {
		return false;
	}
	if ((rtp[0] & 0x10u) != 0) {
		if (9u + rtp_hdr + 4u > len) {
			return false;
		}
		uint32_t ext_words = (uint32_t)(((uint32_t)acl[9u + rtp_hdr + 2u] << 8) |
		    (uint32_t)acl[9u + rtp_hdr + 3u]);
		if (ext_words > 64u) {
			return false;
		}
		rtp_hdr += 4u + ext_words * 4u;
	}
	uint32_t pay_off = 9u + rtp_hdr;
	if (pay_off + 2u > len) {
		return false;
	}
	uint32_t pay_len = len - pay_off;
	uint8_t b0 = acl[pay_off];
	uint8_t b1 = acl[pay_off + 1u];

	/* SBC: 1-byte AVDTP fragmentation/count header + SBC frame syncword 0x9c */
	if ((b0 & 0x10u) == 0 && ((b0 & 0x0fu) >= 1u || (b0 & 0x80u) != 0) && b1 == 0x9cu) {
		if (codec_out != NULL) {
			*codec_out = REDWOOD_BT_A2DP_CODEC_SBC;
		}
		return true;
	}
	/* AAC: RFC 3016 LATM AudioMuxElement (0x47 / 0x20 common iOS/BT header) or ADTS (0xfffx) */
	if (pay_len >= 12u &&
	    (b0 == 0x47u || (b0 == 0xffu && (b1 & 0xf0u) == 0xf0u) || (b0 == 0x20u && pay_len >= 16u))) {
		if (codec_out != NULL) {
			*codec_out = REDWOOD_BT_A2DP_CODEC_AAC;
		}
		return true;
	}
	/* Other dynamic-PT AVDTP media codecs (e.g. vendor AAC framing / LDAC) with large media payload */
	if (l2cap_len >= 80u && pay_len >= 48u) {
		if (codec_out != NULL) {
			*codec_out = REDWOOD_BT_A2DP_CODEC_OTHER;
		}
		return true;
	}
	return false;
}

static uint8_t
redwood_bt_compute_hfp_codec(uint8_t sco_cnt, uint8_t air_mode)
{
	if (sco_cnt == 0) {
		return REDWOOD_BT_HFP_CODEC_NONE;
	}
	return (air_mode == 3u) ? REDWOOD_BT_HFP_CODEC_MSBC : REDWOOD_BT_HFP_CODEC_CVSD;
}

static uint8_t
redwood_bt_compute_route_hint(uint8_t serving, uint8_t sco_cnt, uint8_t a2dp_active)
{
	if (!serving) {
		return REDWOOD_BT_ROUTE_HINT_LOCAL;
	}
	if (sco_cnt > 0) {
		return REDWOOD_BT_ROUTE_HINT_HFP;
	}
	if (a2dp_active != 0) {
		return REDWOOD_BT_ROUTE_HINT_A2DP;
	}
	return REDWOOD_BT_ROUTE_HINT_LOCAL;
}

static inline bool
bt_ascii_ieq_at(const char *s, size_t len, size_t pos, const char *kw, size_t kw_len)
{
	if (pos + kw_len > len) {
		return false;
	}
	for (size_t i = 0; i < kw_len; i++) {
		char a = s[pos + i];
		if (a >= 'A' && a <= 'Z') {
			a = (char)(a + ('a' - 'A'));
		}
		if (a != kw[i]) {
			return false;
		}
	}
	return true;
}

/*
 * Zero-PII diagnostic name sanitizer for kernel COM6 logs ONLY.
 * NEVER alters raw HCI / Skywalk payloads delivered to bluetoothd userland.
 *   - Replaces non-printable ASCII, '"', and '\\' with '?'.
 *   - Redacts emails ('@'), MAC-like hex strings, and subscriber PII tokens
 *     (imei/imsi/iccid/msisdn/aid/appleid/apple_id/subscriber_id followed by ':'/'=')
 *     to "[redacted]".
 *   - Masks any contiguous run of >= 6 decimal digits (or all digits when >= 8
 *     total digits appear) with '*' so nearby BLE/Classic IMEI/IMSI/ICCID/phone
 *     broadcasts (e.g. 15-digit 86... names seen on v58-wave11 COM6) never trip
 *     fleet zero-PII gates.
 */
static void
redwood_bt_sanitize_log_name(const uint8_t *raw, uint32_t raw_len, char *out, size_t out_cap)
{
	if (out == NULL || out_cap == 0) {
		return;
	}
	out[0] = '\0';
	if (raw == NULL || raw_len == 0 || out_cap <= 1u) {
		return;
	}
	uint32_t scan = raw_len < 256u ? raw_len : 256u;
	uint32_t copy = raw_len < (uint32_t)(out_cap - 1u) ? raw_len : (uint32_t)(out_cap - 1u);
	uint32_t total_digits = 0;
	uint32_t colon_cnt = 0;
	uint32_t dash_cnt = 0;
	uint32_t hex_cnt = 0;
	bool redact_all = false;

	for (uint32_t k = 0; k < scan; k++) {
		uint8_t c = raw[k];
		char ch = (c >= 0x20u && c < 0x7fu && c != '"' && c != '\\') ? (char)c : '?';
		if (k < copy) {
			out[k] = ch;
		}
		if (ch >= '0' && ch <= '9') {
			total_digits++;
			hex_cnt++;
		} else if ((ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			hex_cnt++;
		} else if (ch == ':') {
			colon_cnt++;
		} else if (ch == '-') {
			dash_cnt++;
		} else if (ch == '@') {
			redact_all = true;
		}
	}
	out[copy] = '\0';

	if ((colon_cnt >= 4u || dash_cnt >= 5u) && hex_cnt >= 10u) {
		redact_all = true;
	}

	if (!redact_all) {
		static const char *const kws[] = {
			"imei", "imsi", "iccid", "msisdn", "aid", "appleid", "apple_id", "subscriber_id"
		};
		static const size_t kw_lens[] = { 4u, 4u, 5u, 6u, 3u, 7u, 8u, 13u };
		for (size_t i = 0; i < (size_t)scan && !redact_all; i++) {
			if (i > 0) {
				char prev = (char)raw[i - 1u];
				bool prev_alnum = (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
				    (prev >= '0' && prev <= '9') || prev == '_';
				if (prev_alnum) {
					continue;
				}
			}
			for (size_t w = 0; w < sizeof(kws) / sizeof(kws[0]); w++) {
				if (bt_ascii_ieq_at((const char *)raw, (size_t)scan, i, kws[w], kw_lens[w])) {
					size_t p = i + kw_lens[w];
					while (p < (size_t)scan && (raw[p] == ' ' || raw[p] == '\t')) {
						p++;
					}
					if (p < (size_t)scan && (raw[p] == ':' || raw[p] == '=')) {
						redact_all = true;
						break;
					}
				}
			}
		}
	}

	if (redact_all) {
		static const char tag[] = "[redacted]";
		size_t n = sizeof(tag) - 1u;
		if (n >= out_cap) {
			n = out_cap - 1u;
		}
		memcpy(out, tag, n);
		out[n] = '\0';
		return;
	}

	if (total_digits >= 8u) {
		for (uint32_t k = 0; k < copy; k++) {
			if (out[k] >= '0' && out[k] <= '9') {
				out[k] = '*';
			}
		}
	} else {
		uint32_t k = 0;
		while (k < copy) {
			if (out[k] >= '0' && out[k] <= '9') {
				uint32_t start = k;
				while (k < copy && out[k] >= '0' && out[k] <= '9') {
					k++;
				}
				if (k - start >= 6u) {
					for (uint32_t j = start; j < k; j++) {
						out[j] = '*';
					}
				}
			} else {
				k++;
			}
		}
	}
}

/*
 * Non-mutating AD / EIR parser for bounded Stage 3 discovery diagnostics:
 * Extracts zero-PII sanitized Shortened/Complete Local Name (AD types 0x08/0x09),
 * raw name byte length, and first 16-bit Service UUID (0x02/0x03) or Company ID (0xff).
 */
static void
redwood_bt_parse_ad_summary(const uint8_t *ad, uint32_t ad_len,
    char *name_out, size_t name_cap, uint32_t *name_len_out,
    uint16_t *uuid16_out, uint16_t *mfg_out)
{
	if (name_out != NULL && name_cap > 0) {
		name_out[0] = '\0';
	}
	if (name_len_out != NULL) {
		*name_len_out = 0;
	}
	if (uuid16_out != NULL) {
		*uuid16_out = 0;
	}
	if (mfg_out != NULL) {
		*mfg_out = 0;
	}
	if (ad == NULL || ad_len < 2u) {
		return;
	}
	uint32_t i = 0;
	bool got_name = false;
	while (i + 1u < ad_len) {
		uint32_t flen = ad[i];
		if (flen == 0 || i + 1u + flen > ad_len) {
			break;
		}
		uint8_t ftype = ad[i + 1u];
		const uint8_t *fval = ad + i + 2u;
		uint32_t vlen = flen - 1u;

		if ((ftype == 0x08u || ftype == 0x09u) && vlen > 0 && !got_name) {
			got_name = true;
			if (name_len_out != NULL) {
				*name_len_out = vlen;
			}
			if (name_out != NULL && name_cap > 1u) {
				redwood_bt_sanitize_log_name(fval, vlen, name_out, name_cap);
			}
		} else if ((ftype == 0x02u || ftype == 0x03u) && vlen >= 2u &&
		    uuid16_out != NULL && *uuid16_out == 0) {
			*uuid16_out = bt_le16(fval);
		} else if (ftype == 0xffu && vlen >= 2u && mfg_out != NULL && *mfg_out == 0) {
			*mfg_out = bt_le16(fval);
		}
		i += 1u + flen;
	}
}

static bool
bt_handle_list_contains(const uint16_t *list, uint8_t cnt, uint8_t cap, uint16_t handle)
{
	if (list == NULL) {
		return false;
	}
	uint8_t n = cnt < cap ? cnt : cap;
	for (uint8_t i = 0; i < n; i++) {
		if (list[i] == handle) {
			return true;
		}
	}
	return false;
}

static void
bt_handle_list_add(uint16_t *list, uint8_t *cnt, uint8_t cap, uint16_t handle)
{
	if (list == NULL || cnt == NULL) {
		return;
	}
	for (uint8_t i = 0; i < *cnt && i < cap; i++) {
		if (list[i] == handle) {
			return;
		}
	}
	if (*cnt < cap) {
		list[(*cnt)++] = handle;
	}
}

static bool
bt_handle_list_remove(uint16_t *list, uint8_t *cnt, uint8_t cap, uint16_t handle)
{
	if (list == NULL || cnt == NULL) {
		return false;
	}
	uint8_t n = *cnt < cap ? *cnt : cap;
	for (uint8_t i = 0; i < n; i++) {
		if (list[i] == handle) {
			for (uint8_t j = i; j + 1u < n; j++) {
				list[j] = list[j + 1u];
			}
			*cnt = (uint8_t)(n - 1u);
			list[*cnt] = 0;
			return true;
		}
	}
	return false;
}

/*
 * Wave-16 per-SCO attribute + multi-disconnect burst tracker (internal to redwood_bt.c;
 * keeps redwood_bt.h struct redwood_bt_rx_filter_state ABI 100% unchanged):
 *   - Tracks per-slot SCO air_mode / link_type so dual-SCO handoff/reconnection preserves
 *     the surviving SCO codec when the older handle disconnects.
 *   - Records every Disconnection Complete handle seen in a single RX burst so a same-burst
 *     [Disconn A2DP][Disconn BLE] or [Disconn A2DP][Reconn same handle] NEVER misses A2DP teardown.
 */
#define REDWOOD_BT_BURST_DISCONN_CAP    8u

struct redwood_bt_link_tracker {
	uint8_t  sco_air_modes[REDWOOD_BT_MAX_SCO_HANDLES];
	uint8_t  sco_link_types[REDWOOD_BT_MAX_SCO_HANDLES];
	uint16_t burst_disconn[REDWOOD_BT_BURST_DISCONN_CAP];
	uint8_t  burst_disconn_cnt;
};

static void
redwood_bt_link_tracker_clear_links(struct redwood_bt_link_tracker *tr)
{
	if (tr == NULL) {
		return;
	}
	memset(tr->sco_air_modes, 0, sizeof(tr->sco_air_modes));
	memset(tr->sco_link_types, 0, sizeof(tr->sco_link_types));
}

static bool
redwood_bt_link_tracker_saw_disconn(const struct redwood_bt_link_tracker *tr, uint16_t handle)
{
	if (tr == NULL) {
		return false;
	}
	uint8_t n = tr->burst_disconn_cnt < REDWOOD_BT_BURST_DISCONN_CAP ?
	    tr->burst_disconn_cnt : REDWOOD_BT_BURST_DISCONN_CAP;
	for (uint8_t i = 0; i < n; i++) {
		if (tr->burst_disconn[i] == handle) {
			return true;
		}
	}
	return false;
}

static void
redwood_bt_sco_slot_upsert(struct redwood_bt_rx_filter_state *st,
    struct redwood_bt_link_tracker *tr, uint16_t handle, uint8_t link_type, uint8_t air_mode)
{
	if (st == NULL) {
		return;
	}
	uint8_t n = st->sco_handle_cnt < REDWOOD_BT_MAX_SCO_HANDLES ?
	    st->sco_handle_cnt : REDWOOD_BT_MAX_SCO_HANDLES;
	for (uint8_t i = 0; i < n; i++) {
		if (st->sco_handles[i] == handle) {
			if (tr != NULL) {
				tr->sco_link_types[i] = link_type;
				tr->sco_air_modes[i] = air_mode;
			}
			st->sco_link_type = link_type;
			st->sco_air_mode = air_mode;
			return;
		}
	}
	if (n < REDWOOD_BT_MAX_SCO_HANDLES) {
		st->sco_handles[n] = handle;
		st->sco_handle_cnt = (uint8_t)(n + 1u);
		if (tr != NULL) {
			tr->sco_link_types[n] = link_type;
			tr->sco_air_modes[n] = air_mode;
		}
	}
	st->sco_link_type = link_type;
	st->sco_air_mode = air_mode;
}

static bool
redwood_bt_sco_slot_remove(struct redwood_bt_rx_filter_state *st,
    struct redwood_bt_link_tracker *tr, uint16_t handle)
{
	if (st == NULL) {
		return false;
	}
	uint8_t n = st->sco_handle_cnt < REDWOOD_BT_MAX_SCO_HANDLES ?
	    st->sco_handle_cnt : REDWOOD_BT_MAX_SCO_HANDLES;
	for (uint8_t i = 0; i < n; i++) {
		if (st->sco_handles[i] == handle) {
			for (uint8_t j = i; j + 1u < n; j++) {
				st->sco_handles[j] = st->sco_handles[j + 1u];
				if (tr != NULL) {
					tr->sco_link_types[j] = tr->sco_link_types[j + 1u];
					tr->sco_air_modes[j] = tr->sco_air_modes[j + 1u];
				}
			}
			st->sco_handle_cnt = (uint8_t)(n - 1u);
			st->sco_handles[st->sco_handle_cnt] = 0;
			if (tr != NULL) {
				tr->sco_link_types[st->sco_handle_cnt] = 0;
				tr->sco_air_modes[st->sco_handle_cnt] = 0;
			}
			if (st->sco_handle_cnt == 0u) {
				st->sco_air_mode = 0u;
				st->sco_link_type = 0u;
			} else if (tr != NULL) {
				st->sco_link_type = tr->sco_link_types[0];
				st->sco_air_mode = tr->sco_air_modes[0];
			}
			return true;
		}
	}
	return false;
}

static void
redwood_bt_rx_filter_clear_links(struct redwood_bt_rx_filter_state *st)
{
	if (st == NULL) {
		return;
	}
	memset(st->acl_handles, 0, sizeof(st->acl_handles));
	st->acl_handle_cnt = 0;
	memset(st->sco_handles, 0, sizeof(st->sco_handles));
	st->sco_handle_cnt = 0;
	st->sco_air_mode = 0;
	st->sco_link_type = 0;
	memset(st->iso_handles, 0, sizeof(st->iso_handles));
	st->iso_handle_cnt = 0;
}

/*
 * Stateful H4-frame-aware RX stream filter (safe across arbitrary chunk splits):
 *   1. Patches Read Local Supported Commands (0x1002) Command Complete payload
 *      octet 18 |= 0x0c (Read/Write Default Erroneous Data Reporting), which
 *      iOS 26 bluetoothd requires to avoid aborting with status 628.
 *   2. Tracks exact H4 frame boundaries (EVT 0x04, ACL 0x02, SCO 0x03, ISO 0x05)
 *      so payload bytes in ACL/SCO/ISO frames never desync event telemetry, and
 *      observes refused HCI commands, LE Advertising Reports (0x3e/0x02,0x0d),
 *      Classic Inquiry Results (0x02/0x22/0x2f), and live ACL/SCO/ISO link handles
 *      (0x03/0x05/0x2c/0x2d/0x3e:0x01,0x0a,0x19,0x29) with ZERO payload mutation.
 */
static void
redwood_bt_filter_rx_stream_ex(struct redwood_bt_rx_filter_state *st,
    struct redwood_bt_link_tracker *tr, uint8_t *buf, uint32_t len)
{
	static const uint8_t supp_hdr[7] = {
		QCA_HCI_PKT_EVT, QCA_HCI_EVT_CMD_COMPLETE, 0x44u, 0x01u, 0x02u, 0x10u, 0x00u
	};

	if (tr != NULL) {
		tr->burst_disconn_cnt = 0u;
	}
	if (st == NULL || buf == NULL || len == 0) {
		return;
	}
	for (uint32_t i = 0; i < len; i++) {
		uint8_t b = buf[i];

		/* 1. Patch 0x1002 octet 18 |= 0x0c (only outside non-EVT payload bodies) */
		if (st->supp_after != 0) {
			if (st->supp_after == 19u) {
				buf[i] = (uint8_t)(b | 0x0cu);
				b = buf[i];
				st->supp_patched++;
				st->supp_after = 0;
			} else {
				st->supp_after++;
			}
		} else if (st->h4_type == 0 || st->h4_type == QCA_HCI_PKT_EVT) {
			if (b == supp_hdr[st->supp_matched]) {
				st->supp_matched++;
				if (st->supp_matched == (uint8_t)sizeof(supp_hdr)) {
					st->supp_matched = 0;
					st->supp_after = 1u; /* next byte is octet 0 */
				}
			} else {
				st->supp_matched = (b == supp_hdr[0]) ? 1u : 0u;
			}
		} else {
			st->supp_matched = 0;
		}

		/* 2. H4-frame-aware telemetry observer (zero byte mutation) */
		if (st->h4_type == 0) {
			if (b == QCA_HCI_PKT_EVT) {
				st->h4_type = b;
				st->h4_hdr_need = 2u;
				st->h4_hdr_got = 0;
				st->h4_pay_rem = 0;
			} else if (b == QCA_HCI_PKT_ACL || b == QCA_HCI_PKT_ISO) {
				st->h4_type = b;
				st->h4_hdr_need = 4u;
				st->h4_hdr_got = 0;
				st->h4_pay_rem = 0;
			} else if (b == QCA_HCI_PKT_SCO) {
				st->h4_type = b;
				st->h4_hdr_need = 3u;
				st->h4_hdr_got = 0;
				st->h4_pay_rem = 0;
			}
			continue;
		}
		if (st->h4_hdr_got < st->h4_hdr_need) {
			st->h4_hdr[st->h4_hdr_got++] = b;
			if (st->h4_hdr_got == st->h4_hdr_need) {
				uint16_t plen = 0;
				if (st->h4_type == QCA_HCI_PKT_EVT) {
					st->evt_code = st->h4_hdr[0];
					st->evt_plen = st->h4_hdr[1];
					st->evt_idx = 0;
					plen = st->evt_plen;
				} else if (st->h4_type == QCA_HCI_PKT_ACL) {
					plen = bt_le16(st->h4_hdr + 2u);
				} else if (st->h4_type == QCA_HCI_PKT_ISO) {
					plen = (uint16_t)(bt_le16(st->h4_hdr + 2u) & 0x3fffu);
				} else if (st->h4_type == QCA_HCI_PKT_SCO) {
					plen = st->h4_hdr[2];
				}
				st->h4_pay_rem = plen;
				if (plen == 0) {
					if (st->h4_type == QCA_HCI_PKT_ACL) {
						st->acl_rx_pkts++;
					} else if (st->h4_type == QCA_HCI_PKT_SCO) {
						st->sco_rx_pkts++;
					} else if (st->h4_type == QCA_HCI_PKT_ISO) {
						st->iso_rx_pkts++;
					}
					st->h4_type = 0;
				}
			}
			continue;
		}
		if (st->h4_type == QCA_HCI_PKT_EVT) {
			if (st->evt_idx < sizeof(st->evt_hdr)) {
				st->evt_hdr[st->evt_idx] = b;
			}
			if (st->evt_idx == 14u) {
				st->evt_b14 = b;
			}
			st->evt_last = b;
			st->evt_idx++;
		}
		if (st->h4_pay_rem > 0) {
			st->h4_pay_rem--;
		}
		if (st->h4_pay_rem == 0) {
			if (st->h4_type == QCA_HCI_PKT_EVT) {
				if (st->evt_code == QCA_HCI_EVT_CMD_COMPLETE && st->evt_plen >= 4u &&
				    st->evt_hdr[3] != 0x00u) {
					st->refused_cnt++;
					st->last_refused_op = (uint16_t)((uint16_t)st->evt_hdr[1] |
					    ((uint16_t)st->evt_hdr[2] << 8));
					st->last_refused_st = st->evt_hdr[3];
				} else if (st->evt_code == QCA_HCI_EVT_CMD_STATUS && st->evt_plen >= 4u &&
				    st->evt_hdr[0] != 0x00u) {
					st->refused_cnt++;
					st->last_refused_op = (uint16_t)((uint16_t)st->evt_hdr[2] |
					    ((uint16_t)st->evt_hdr[3] << 8));
					st->last_refused_st = st->evt_hdr[0];
				} else if (st->evt_code == QCA_HCI_EVT_LE_META && st->evt_plen >= 1u) {
					uint8_t sub = st->evt_hdr[0];
					if (sub == QCA_HCI_LE_SUB_ADV_REPORT || sub == QCA_HCI_LE_SUB_EXT_ADV_REPORT) {
						st->le_adv_evts++;
						if (sub == QCA_HCI_LE_SUB_ADV_REPORT && st->evt_plen >= 12u) {
							int8_t rssi = (int8_t)st->evt_last;
							if (rssi >= -127 && rssi <= 20) {
								st->last_adv_rssi = rssi;
								if (!st->has_adv_rssi || rssi > st->best_adv_rssi) {
									st->best_adv_rssi = rssi;
									st->has_adv_rssi = true;
								}
							}
						}
					} else if ((sub == QCA_HCI_LE_SUB_CONN_COMPLETE ||
					    sub == QCA_HCI_LE_SUB_ENH_CONN_COMP ||
					    sub == QCA_HCI_LE_SUB_ENH_CONN_COMP_V2) &&
					    st->evt_plen >= 4u && st->evt_hdr[1] == 0x00u) {
						uint16_t h = (uint16_t)(bt_le16(st->evt_hdr + 2u) & 0x0fffu);
						bt_handle_list_add(st->acl_handles, &st->acl_handle_cnt,
						    REDWOOD_BT_MAX_ACL_HANDLES, h);
						st->conn_comp_evts++;
					} else if (sub == QCA_HCI_LE_SUB_CIS_ESTABLISHED &&
					    st->evt_plen >= 4u && st->evt_hdr[1] == 0x00u) {
						uint16_t h = (uint16_t)(bt_le16(st->evt_hdr + 2u) & 0x0fffu);
						bt_handle_list_add(st->iso_handles, &st->iso_handle_cnt,
						    REDWOOD_BT_MAX_ISO_HANDLES, h);
					}
				} else if (st->evt_code == QCA_HCI_EVT_CONN_COMPLETE &&
				    st->evt_plen >= 11u && st->evt_hdr[0] == 0x00u) {
					uint16_t h = (uint16_t)(bt_le16(st->evt_hdr + 1u) & 0x0fffu);
					uint8_t ltype = st->evt_hdr[9];
					if (ltype == 0x00u) {
						/* Legacy SCO uses CVSD/PCM (never stale mSBC air_mode=3 from prior eSCO). */
						redwood_bt_sco_slot_upsert(st, tr, h, 0u, 0u);
						st->sync_conn_evts++;
					} else {
						bt_handle_list_add(st->acl_handles, &st->acl_handle_cnt,
						    REDWOOD_BT_MAX_ACL_HANDLES, h);
						st->conn_comp_evts++;
					}
				} else if (st->evt_code == QCA_HCI_EVT_SYNC_CONN_COMPLETE &&
				    st->evt_plen >= 17u && st->evt_hdr[0] == 0x00u) {
					uint16_t h = (uint16_t)(bt_le16(st->evt_hdr + 1u) & 0x0fffu);
					redwood_bt_sco_slot_upsert(st, tr, h, st->evt_hdr[9], st->evt_hdr[16]);
					st->sync_conn_evts++;
				} else if (st->evt_code == QCA_HCI_EVT_SYNC_CONN_CHANGED &&
				    st->evt_plen >= 9u && st->evt_hdr[0] == 0x00u) {
					uint16_t h = (uint16_t)(bt_le16(st->evt_hdr + 1u) & 0x0fffu);
					if (!bt_handle_list_contains(st->sco_handles, st->sco_handle_cnt,
					    REDWOOD_BT_MAX_SCO_HANDLES, h)) {
						redwood_bt_sco_slot_upsert(st, tr, h, 2u, st->sco_air_mode);
					}
				} else if (st->evt_code == QCA_HCI_EVT_DISCONN_COMPLETE &&
				    st->evt_plen >= 4u && st->evt_hdr[0] == 0x00u) {
					uint16_t h = (uint16_t)(bt_le16(st->evt_hdr + 1u) & 0x0fffu);
					st->last_disconn_handle = h;
					if (tr != NULL && tr->burst_disconn_cnt < REDWOOD_BT_BURST_DISCONN_CAP) {
						tr->burst_disconn[tr->burst_disconn_cnt++] = h;
					}
					(void)bt_handle_list_remove(st->acl_handles, &st->acl_handle_cnt,
					    REDWOOD_BT_MAX_ACL_HANDLES, h);
					(void)redwood_bt_sco_slot_remove(st, tr, h);
					(void)bt_handle_list_remove(st->iso_handles, &st->iso_handle_cnt,
					    REDWOOD_BT_MAX_ISO_HANDLES, h);
					st->disconn_evts++;
				} else if (st->evt_code == QCA_HCI_EVT_INQ_RESULT ||
				    st->evt_code == QCA_HCI_EVT_INQ_RSSI ||
				    st->evt_code == QCA_HCI_EVT_EXT_INQ_RESULT) {
					st->inq_evts++;
					if ((st->evt_code == QCA_HCI_EVT_INQ_RSSI ||
					     st->evt_code == QCA_HCI_EVT_EXT_INQ_RESULT) &&
					    st->evt_plen >= 15u && st->evt_hdr[0] == 1u) {
						int8_t rssi = (int8_t)st->evt_b14;
						if (rssi >= -127 && rssi <= 20) {
							st->last_inq_rssi = rssi;
							if (!st->has_inq_rssi || rssi > st->best_inq_rssi) {
								st->best_inq_rssi = rssi;
								st->has_inq_rssi = true;
							}
						}
					}
				} else if (st->evt_code == QCA_HCI_EVT_INQ_COMPLETE) {
					st->inq_comp_evts++;
				} else if (st->evt_code == QCA_HCI_EVT_HW_ERROR && st->evt_plen >= 1u) {
					st->hw_err_evts++;
					st->last_hw_err = st->evt_hdr[0];
					/* Controller fault drops all live links: never strand local audio muted on dead BT handle */
					redwood_bt_rx_filter_clear_links(st);
					redwood_bt_link_tracker_clear_links(tr);
				}
			} else if (st->h4_type == QCA_HCI_PKT_ACL) {
				st->acl_rx_pkts++;
			} else if (st->h4_type == QCA_HCI_PKT_SCO) {
				st->sco_rx_pkts++;
			} else if (st->h4_type == QCA_HCI_PKT_ISO) {
				st->iso_rx_pkts++;
			}
			st->h4_type = 0;
		}
	}
}

__attribute__((unused)) static void
redwood_bt_filter_rx_stream(struct redwood_bt_rx_filter_state *st, uint8_t *buf, uint32_t len)
{
	redwood_bt_filter_rx_stream_ex(st, NULL, buf, len);
}

/* ========================================================================== */
/* Read-only FAT12/16/32 streaming reader over /dev/rufs_bluetooth_b /image/  */
/* ========================================================================== */

static struct {
	bool     probed;
	bool     ready;
	bool     has_image_dir;
	char     part[16];
	uint32_t bits;
	uint32_t bps;
	uint32_t csz;
	uint32_t entries;
	uint32_t fat_bytes;
	uint64_t data_off;
	uint8_t *fat_raw;
	uint8_t *dir_buf;
	size_t   dir_len;
} g_bt_fat;

struct bt_fat_stream {
	uint32_t first_clus;
	uint32_t cur_clus;
	uint32_t cur_idx;
	uint32_t size;
	uint32_t max_clusters;
	uint32_t buf_off;       /* file offset cached in buf[] */
	uint32_t buf_len;       /* valid bytes cached in buf[] */
	uint8_t *buf;           /* BT_FAT_STREAM_BUF_SZ staging buffer */
};

static char
bt_lower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool
bt_name_eq(const char *a, const char *b)
{
	while (*a != '\0' && *b != '\0') {
		if (bt_lower(*a) != bt_lower(*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static bool
bt_fat_part_is_allowed_ro(const char *part)
{
	return part != NULL && (strcmp(part, "bluetooth_b") == 0 || strcmp(part, "bluetooth_a") == 0);
}

static uint32_t BT_COLD
bt_fat_next_clus(uint32_t clus)
{
	if (g_bt_fat.fat_raw == NULL || clus < 2u) {
		return 0x0fffffffu;
	}
	if (g_bt_fat.bits == 12u) {
		uint32_t off = clus + (clus >> 1);
		if (off + 1u >= g_bt_fat.fat_bytes) {
			return 0x0fffffffu;
		}
		uint32_t raw = (uint32_t)g_bt_fat.fat_raw[off] | ((uint32_t)g_bt_fat.fat_raw[off + 1u] << 8);
		uint32_t val = (clus & 1u) ? (raw >> 4) : (raw & 0xfffu);
		return val >= 0xff8u ? 0x0fffffffu : val;
	}
	if (g_bt_fat.bits == 16u) {
		uint32_t off = clus * 2u;
		if (off + 1u >= g_bt_fat.fat_bytes) {
			return 0x0fffffffu;
		}
		uint32_t val = bt_le16(g_bt_fat.fat_raw + off);
		return val >= 0xfff8u ? 0x0fffffffu : val;
	}
	{
		uint32_t off = clus * 4u;
		if (off + 3u >= g_bt_fat.fat_bytes) {
			return 0x0fffffffu;
		}
		uint32_t val = bt_le32(g_bt_fat.fat_raw + off) & 0x0fffffffu;
		return val >= 0x0ffffff8u ? 0x0fffffffu : val;
	}
}

static bool BT_COLD
bt_fat_dir_find(const uint8_t *dir_buf, size_t dir_len, const char *want, bool want_dir,
    bool is_fat32, uint32_t *out_clus, uint32_t *out_size)
{
	static const uint8_t lfn_offs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
	char lfn[260];
	bool have_lfn = false;

	if (dir_buf == NULL || dir_len < 32u || want == NULL || want[0] == '\0') {
		return false;
	}
	memset(lfn, 0, sizeof(lfn));
	for (size_t off = 0; off + 32u <= dir_len; off += 32u) {
		const uint8_t *e = dir_buf + off;
		uint8_t attr = e[11];

		if (e[0] == 0x00u) {
			break;
		}
		if (e[0] == 0xe5u) {
			have_lfn = false;
			continue;
		}
		if (attr == 0x0fu) {
			uint32_t ord = e[0] & 0x1fu;
			if ((e[0] & 0x40u) != 0) {
				memset(lfn, 0, sizeof(lfn));
			}
			if (ord >= 1u && ord <= 19u) {
				uint32_t base = (ord - 1u) * 13u;
				for (uint32_t k = 0; k < 13u && base + k < sizeof(lfn) - 1u; k++) {
					uint16_t ch = bt_le16(e + lfn_offs[k]);
					if (ch == 0 || ch == 0xffffu) {
						lfn[base + k] = '\0';
						break;
					}
					lfn[base + k] = ch < 0x80u ? (char)ch : '?';
				}
				have_lfn = true;
			}
			continue;
		}
		if ((attr & 0x08u) != 0) {
			have_lfn = false;
			continue;
		}
		char sfn[16];
		unsigned p = 0;
		for (unsigned k = 0; k < 8u && e[k] != ' '; k++) {
			sfn[p++] = bt_lower((char)e[k]);
		}
		if (e[8] != ' ') {
			sfn[p++] = '.';
			for (unsigned k = 8u; k < 11u && e[k] != ' '; k++) {
				sfn[p++] = bt_lower((char)e[k]);
			}
		}
		sfn[p] = '\0';
		const char *cand = (have_lfn && lfn[0] != '\0') ? lfn : sfn;
		bool is_dir = (attr & 0x10u) != 0;
		uint32_t fsize = bt_le32(e + 28);
		uint32_t clus = (uint32_t)bt_le16(e + 26);
		if (is_fat32) {
			clus |= ((uint32_t)bt_le16(e + 20) << 16);
		}
		have_lfn = false;

		if (is_dir == want_dir && bt_name_eq(cand, want)) {
			*out_clus = clus;
			*out_size = fsize;
			return true;
		}
	}
	return false;
}

static uint8_t * BT_COLD
bt_fat_read_dir_chain(uint32_t first_clus, size_t *out_len)
{
	uint32_t scan = first_clus, clusters = 0, cur = first_clus, guard = 0;
	uint32_t cap;
	uint8_t *buf;
	size_t pos = 0;

	if (!bt_fat_part_is_allowed_ro(g_bt_fat.part) ||
	    first_clus < 2u || first_clus >= g_bt_fat.entries || g_bt_fat.csz == 0) {
		return NULL;
	}
	while (scan >= 2u && scan < g_bt_fat.entries && clusters < 256u) {
		clusters++;
		scan = bt_fat_next_clus(scan);
	}
	if (clusters == 0 || (uint64_t)clusters * g_bt_fat.csz > (4u << 20)) {
		return NULL;
	}
	cap = clusters * g_bt_fat.csz;
	buf = kalloc_data((vm_size_t)cap, Z_WAITOK);
	if (buf == NULL) {
		return NULL;
	}
	while (cur >= 2u && cur < g_bt_fat.entries && pos < cap && guard++ < 256u) {
		uint32_t run_start = cur, run_clus = 1u;
		cur = bt_fat_next_clus(cur);
		while (pos + (size_t)run_clus * g_bt_fat.csz < cap && run_clus < 64u &&
		    cur == run_start + run_clus && cur < g_bt_fat.entries) {
			run_clus++;
			cur = bt_fat_next_clus(cur);
		}
		uint64_t byte_off = g_bt_fat.data_off + (uint64_t)(run_start - 2u) * g_bt_fat.csz;
		size_t take = (size_t)run_clus * g_bt_fat.csz;
		if (pos + take > cap) {
			take = cap - pos;
		}
		if (redwood_ufs_read_named(g_bt_fat.part, byte_off, buf + pos, take) != 0) {
			kfree_data(buf, (vm_size_t)cap);
			return NULL;
		}
		pos += take;
	}
	if (pos < cap) {
		memset(buf + pos, 0, cap - pos);
	}
	*out_len = cap;
	return buf;
}

static bool BT_COLD
bt_fat_ensure_mounted(void)
{
	static const char *const parts[2] = { "bluetooth_b", "bluetooth_a" };
	uint8_t bpb[512];

	if (g_bt_fat.ready) {
		return true;
	}
	if (g_bt_fat.probed) {
		return false;
	}
	g_bt_fat.probed = true;

	for (unsigned c = 0; c < 2u; c++) {
		uint32_t bps, spc, res, nfats, rde, tot16, spf16, tot32, spf32, spf, tot_sec;
		uint32_t root_sec, first_data_sec, clusters, fat_bytes, bits;
		uint64_t fat_off, root_off;
		uint8_t *root_buf = NULL;
		size_t root_len = 0;
		uint32_t img_clus = 0, dummy_sz = 0;

		if (!bt_fat_part_is_allowed_ro(parts[c])) {
			continue;
		}
		if (redwood_ufs_read_named(parts[c], 0, bpb, sizeof(bpb)) != 0) {
			continue;
		}
		bps = bt_le16(bpb + 11);
		spc = bpb[13];
		res = bt_le16(bpb + 14);
		nfats = bpb[16];
		rde = bt_le16(bpb + 17);
		tot16 = bt_le16(bpb + 19);
		spf16 = bt_le16(bpb + 22);
		tot32 = bt_le32(bpb + 32);
		spf32 = bt_le32(bpb + 36);
		spf = spf16 != 0 ? spf16 : spf32;
		tot_sec = tot16 != 0 ? tot16 : tot32;

		if (bpb[510] != 0x55u || bpb[511] != 0xaau || bps < 512u || bps > 16384u ||
		    (bps & (bps - 1u)) != 0 || spc == 0 || res == 0 || nfats == 0 || spf == 0 ||
		    (uint64_t)spf * bps > (2u << 20)) {
			continue;
		}
		root_sec = (rde * 32u + bps - 1u) / bps;
		first_data_sec = res + nfats * spf + root_sec;
		if (tot_sec > first_data_sec) {
			clusters = (tot_sec - first_data_sec) / spc;
			if (spf16 == 0 && rde == 0) {
				bits = 32u;
			} else if (clusters < 4085u) {
				bits = 12u;
			} else if (clusters < 65525u) {
				bits = 16u;
			} else {
				bits = 32u;
			}
		} else {
			bits = (spf16 == 0 && rde == 0) ? 32u : 16u;
			clusters = 0;
		}

		fat_off = (uint64_t)res * bps;
		fat_bytes = spf * bps;
		root_off = fat_off + (uint64_t)nfats * fat_bytes;

		strlcpy(g_bt_fat.part, parts[c], sizeof(g_bt_fat.part));
		g_bt_fat.bits = bits;
		g_bt_fat.bps = bps;
		g_bt_fat.csz = bps * spc;
		g_bt_fat.fat_bytes = fat_bytes;
		g_bt_fat.entries = (bits == 12u) ? ((fat_bytes * 2u) / 3u) :
		                   (bits == 16u) ? (fat_bytes / 2u) : (fat_bytes / 4u);
		if (clusters != 0 && clusters + 2u < g_bt_fat.entries) {
			g_bt_fat.entries = clusters + 2u;
		}
		g_bt_fat.data_off = root_off + (uint64_t)root_sec * bps;

		g_bt_fat.fat_raw = kalloc_data((vm_size_t)fat_bytes, Z_WAITOK);
		if (g_bt_fat.fat_raw == NULL ||
		    redwood_ufs_read_named(g_bt_fat.part, fat_off, g_bt_fat.fat_raw, fat_bytes) != 0) {
			if (g_bt_fat.fat_raw != NULL) {
				kfree_data(g_bt_fat.fat_raw, (vm_size_t)fat_bytes);
				g_bt_fat.fat_raw = NULL;
			}
			continue;
		}

		if (bits == 32u && rde == 0) {
			uint32_t root_clus = bt_le32(bpb + 44) & 0x0fffffffu;
			root_buf = bt_fat_read_dir_chain(root_clus, &root_len);
		} else {
			uint32_t root_sz = rde * 32u;
			if (root_sz >= 32u && root_sz <= (2u << 20)) {
				root_buf = kalloc_data((vm_size_t)root_sz, Z_WAITOK);
				if (root_buf != NULL &&
				    redwood_ufs_read_named(g_bt_fat.part, root_off, root_buf, root_sz) == 0) {
					root_len = root_sz;
				} else if (root_buf != NULL) {
					kfree_data(root_buf, (vm_size_t)root_sz);
					root_buf = NULL;
				}
			}
		}
		if (root_buf == NULL) {
			kfree_data(g_bt_fat.fat_raw, (vm_size_t)fat_bytes);
			g_bt_fat.fat_raw = NULL;
			continue;
		}

		if (bt_fat_dir_find(root_buf, root_len, "image", true, bits == 32u, &img_clus, &dummy_sz)) {
			g_bt_fat.dir_buf = bt_fat_read_dir_chain(img_clus, &g_bt_fat.dir_len);
			if (g_bt_fat.dir_buf != NULL) {
				g_bt_fat.has_image_dir = true;
				kfree_data(root_buf, (vm_size_t)root_len);
			}
		}
		if (g_bt_fat.dir_buf == NULL) {
			g_bt_fat.has_image_dir = false;
			g_bt_fat.dir_buf = root_buf;
			g_bt_fat.dir_len = root_len;
		}
		g_bt_fat.ready = true;
		return true;
	}
	return false;
}

static int BT_COLD
bt_fat_stream_open(const char *name, struct bt_fat_stream *s, uint32_t max_size)
{
	uint32_t clus = 0, fsize = 0;

	if (name == NULL || name[0] == '\0' || s == NULL) {
		return EINVAL;
	}
	memset(s, 0, sizeof(*s));
	if (!bt_fat_ensure_mounted()) {
		return ENOENT;
	}
	if (!bt_fat_dir_find(g_bt_fat.dir_buf, g_bt_fat.dir_len, name, false,
	    g_bt_fat.bits == 32u, &clus, &fsize)) {
		return ENOENT;
	}
	if (fsize == 0 || fsize > max_size) {
		return EFBIG;
	}
	if (clus < 2u || clus >= g_bt_fat.entries) {
		return EIO;
	}
	uint32_t max_clus = (uint32_t)(((uint64_t)fsize + g_bt_fat.csz - 1ull) / g_bt_fat.csz);
	if (max_clus == 0 || max_clus > g_bt_fat.entries) {
		return EIO;
	}
	s->buf = kalloc_data(BT_FAT_STREAM_BUF_SZ, Z_WAITOK);
	if (s->buf == NULL) {
		return ENOMEM;
	}
	s->first_clus = clus;
	s->cur_clus = clus;
	s->cur_idx = 0;
	s->size = fsize;
	s->max_clusters = max_clus;
	s->buf_off = 0;
	s->buf_len = 0;
	return 0;
}

static void BT_COLD
bt_fat_stream_close(struct bt_fat_stream *s)
{
	if (s != NULL && s->buf != NULL) {
		kfree_data(s->buf, BT_FAT_STREAM_BUF_SZ);
		s->buf = NULL;
	}
}

static int BT_COLD
bt_fat_stream_read_raw(struct bt_fat_stream *s, uint32_t offset, uint8_t *dst, uint32_t len, uint32_t *got_out)
{
	uint32_t done = 0;

	if (got_out != NULL) {
		*got_out = 0;
	}
	if (s == NULL || dst == NULL || !g_bt_fat.ready || !bt_fat_part_is_allowed_ro(g_bt_fat.part)) {
		return EINVAL;
	}
	if (offset > s->size) {
		return EINVAL;
	}
	uint32_t want = len;
	if (want > s->size - offset) {
		want = s->size - offset;
	}
	if (want == 0) {
		return 0;
	}
	uint32_t target_idx = offset / g_bt_fat.csz;
	if (target_idx >= s->max_clusters) {
		return EINVAL;
	}
	if (target_idx < s->cur_idx) {
		s->cur_clus = s->first_clus;
		s->cur_idx = 0;
	}
	while (s->cur_idx < target_idx) {
		if (s->cur_clus < 2u || s->cur_clus >= g_bt_fat.entries) {
			return EIO;
		}
		s->cur_clus = bt_fat_next_clus(s->cur_clus);
		s->cur_idx++;
	}
	while (done < want) {
		uint32_t in_clus = (offset + done) % g_bt_fat.csz;
		uint32_t remain = want - done;
		uint32_t run_start, run_clus = 1u, take;
		uint64_t byte_off;
		int err;

		if (s->cur_idx >= s->max_clusters || s->cur_clus < 2u || s->cur_clus >= g_bt_fat.entries) {
			return EIO;
		}
		run_start = s->cur_clus;
		if (in_clus != 0) {
			take = g_bt_fat.csz - in_clus;
			if (take > remain) {
				take = remain;
			}
			byte_off = g_bt_fat.data_off + (uint64_t)(run_start - 2u) * g_bt_fat.csz + in_clus;
			err = redwood_ufs_read_named(g_bt_fat.part, byte_off, dst + done, take);
			if (err != 0) {
				return err;
			}
			done += take;
			if (in_clus + take == g_bt_fat.csz) {
				s->cur_clus = bt_fat_next_clus(run_start);
				s->cur_idx++;
			}
		} else {
			uint32_t next_c = bt_fat_next_clus(run_start);
			while ((uint64_t)run_clus * g_bt_fat.csz < remain && run_clus < 64u &&
			    s->cur_idx + run_clus < s->max_clusters &&
			    next_c == run_start + run_clus && next_c < g_bt_fat.entries) {
				run_clus++;
				next_c = bt_fat_next_clus(next_c);
			}
			take = run_clus * g_bt_fat.csz;
			if (take > remain) {
				take = remain;
			}
			byte_off = g_bt_fat.data_off + (uint64_t)(run_start - 2u) * g_bt_fat.csz;
			err = redwood_ufs_read_named(g_bt_fat.part, byte_off, dst + done, take);
			if (err != 0) {
				return err;
			}
			done += take;
			if (take == run_clus * g_bt_fat.csz) {
				s->cur_clus = next_c;
				s->cur_idx += run_clus;
			} else {
				uint32_t full = take / g_bt_fat.csz;
				s->cur_clus = run_start + full;
				s->cur_idx += full;
			}
		}
	}
	if (got_out != NULL) {
		*got_out = done;
	}
	return 0;
}

/* Buffered 4 KiB read-ahead streaming read for 243-byte TLV segments. */
static int BT_COLD
bt_fat_stream_read(struct bt_fat_stream *s, uint32_t offset, uint8_t *dst, uint32_t len, uint32_t *got_out)
{
	uint32_t done = 0;

	if (got_out != NULL) {
		*got_out = 0;
	}
	if (s == NULL || s->buf == NULL || dst == NULL || offset > s->size) {
		return EINVAL;
	}
	while (done < len && offset + done < s->size) {
		uint32_t pos = offset + done;
		if (s->buf_len == 0 || pos < s->buf_off || pos >= s->buf_off + s->buf_len) {
			uint32_t fill_want = s->size - pos;
			uint32_t fill_got = 0;
			int err;

			if (fill_want > BT_FAT_STREAM_BUF_SZ) {
				fill_want = BT_FAT_STREAM_BUF_SZ;
			}
			err = bt_fat_stream_read_raw(s, pos, s->buf, fill_want, &fill_got);
			if (err != 0 || fill_got == 0) {
				return err != 0 ? err : EIO;
			}
			s->buf_off = pos;
			s->buf_len = fill_got;
		}
		uint32_t off_in_buf = pos - s->buf_off;
		uint32_t take = s->buf_len - off_in_buf;
		if (take > len - done) {
			take = len - done;
		}
		memcpy(dst + done, s->buf + off_in_buf, take);
		done += take;
	}
	if (got_out != NULL) {
		*got_out = done;
	}
	return 0;
}

/* ========================================================================== */
/* Driver global state (__bss, zero boot overhead)                            */
/* ========================================================================== */

static LCK_GRP_DECLARE(g_bt_lck_grp, "nx789j-bt");
static LCK_MTX_DECLARE(g_bt_lock, &g_bt_lck_grp);
static LCK_MTX_DECLARE(g_h4_lock, &g_bt_lck_grp); /* strict lock order: g_bt_lock -> g_h4_lock */

static vm_offset_t g_arb_core, g_arb_cnfg, g_arb_obs, g_arb_chnl_bten;
static vm_offset_t g_tlmm, g_gcc, g_se14;
static uint32_t g_arb_version, g_arb_channels;
static bool g_arb_ready;

static volatile uint32_t g_bt_busy;
static volatile uint32_t g_bt_abort;
static volatile uint32_t g_bt_ever_powered;
static volatile uint32_t g_bt_serving;
static volatile uint32_t g_bt_kctl_up;
static volatile uint32_t g_bt_s3_owned;
static volatile uint64_t g_bt_last_io_at;
static volatile uint64_t g_bt_a2dp_last_at;

#define BT_H4_RING_CAP          (32u << 10)
static uint8_t  g_h4_ring[BT_H4_RING_CAP];
static uint32_t g_h4_in;
static uint32_t g_h4_out;
static uint32_t g_h4_out_in_frame_rem;
static struct redwood_bt_rx_filter_state g_h4_rx_filter;
static struct redwood_bt_link_tracker g_h4_link_tracker;
static struct redwood_bt_h4_rx_asm g_h4_rx_asm;
static struct redwood_bt_h4_tx_state g_h4_tx_state;
static struct redwood_bt_h4_cmd_reasm g_h4_tx_cmd_reasm;
static struct redwood_bt_adv_cache g_h4_adv_cache;
static volatile uint32_t g_bt_rx_fifo_overruns;
#ifndef KERNEL
static volatile uint32_t g_bt_mock_dark;
#endif

static inline bool
bt_panel_is_dark(void)
{
#ifdef KERNEL
	return hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
#else
	return __atomic_load_n(&g_bt_mock_dark, __ATOMIC_ACQUIRE) != 0u;
#endif
}

static struct {
	enum redwood_bt_state          state;
	int                            last_err;
	uint32_t                       last_mode;
	char                           phase[32];

	/* BT_EN SPMI target (ONLY 0x58a writable) */
	bool                           bten_found;
	bool                           bten_writable;
	bool                           spmi_broken;
	uint16_t                       bten_apid;
	uint8_t                        bten_owner;
	uint8_t                        bten_type;
	uint8_t                        bten_subtype;
	uint8_t                        bten_r41_saved;
	bool                           bten_on;
	uint32_t                       power_up_cnt;
	uint32_t                       power_dn_cnt;
	uint32_t                       bringup_retries;
	uint32_t                       bringup_ms;
	uint32_t                       bringup_hs_ms;
	uint32_t                       bringup_fw_ms;
	uint32_t                       bringup_nvm_ms;
	uint32_t                       bringup_post_ms;
	uint32_t                       s2_rx_resyncs;
	uint32_t                       shared_rails_touched; /* INVARIANT: ALWAYS 0 */

	/* TLMM saved pre-bringup configs for gpio24..27 */
	bool                           pins_saved;
	uint32_t                       pins_orig_cfg[4];
	uint32_t                       sw_ctrl_level;

	/* GENI SE14 UART state */
	bool                           se14_mapped;
	uint32_t                       se14_fw;
	uint32_t                       se14_proto;
	uint32_t                       tx_fifo_depth;
	uint32_t                       rx_fifo_depth;
	uint32_t                       baud_active;
	uint32_t                       oversampling;
	uint32_t                       clk_div;
	bool                           peri_baud_ok;
	bool                           baud_fallback_115200;

	/* QCA chip & firmware telemetry */
	struct redwood_bt_edl_version  ver;
	bool                           ver_ok;
	uint16_t                       board_id;
	bool                           bid_ok;
	uint8_t                        bid_raw[6];
	uint32_t                       bid_raw_len;
	char                           nvm_override[16];
	char                           patch_name[32];
	uint32_t                       patch_bytes;
	uint32_t                       patch_segs;
	uint8_t                        patch_dnld_mode;
	char                           nvm_name[32];
	uint32_t                       nvm_bytes;
	uint32_t                       nvm_segs;
	struct redwood_bt_nvm_info     nvm_info;
	bool                           hci_reset_ok;
	bool                           local_ver_ok;
	struct redwood_bt_hci_local_ver local_ver;
	bool                           bdaddr_ok;
	bool                           bdaddr_is_default;
	bool                           bdaddr_derived;
	uint8_t                        bdaddr_disp[6];
	char                           build_info[96];

	/* RX & optional LE scan counters */
	uint32_t                       rx_bytes_total;
	uint32_t                       rx_lost;
	uint32_t                       rx_ibs_dropped;
	uint32_t                       le_reports;
	uint32_t                       le_devices;

	/* Stage 3 bluetoothd / Skywalk / VSC shim telemetry */
	bool                           s3_enabled;
	bool                           s3_node_made;
	bool                           s3_kctl_reg;
	bool                           s3_pump_started;
	uint32_t                       s3_kctl_conns;
	uint32_t                       s3_cdev_opens;
	uint32_t                       s3_sk_tx_pkts;
	uint32_t                       s3_sk_tx_bytes;
	uint32_t                       s3_sk_rx_bytes;
	uint32_t                       s3_vsc_answered;
	uint32_t                       s3_lpcore_vsc;
	uint32_t                       s3_scan_cmds;
	uint8_t                        s3_scan_enabled;
	uint32_t                       s3_inq_cmds;
	uint8_t                        s3_inq_active;
	uint8_t                        s3_scan_en_mode;
	uint32_t                       s3_adv_filtered;
	uint32_t                       s3_h4_ring_hwm;
	uint32_t                       s3_last_pull_committed;
	uint32_t                       s3_h4_dropped;
	uint32_t                       s3_hci_resets;
	uint32_t                       s3_hid_policy_cmds;
	uint32_t                       s3_audio_cmds;
	uint32_t                       s3_tx_not_ready;
	uint32_t                       s3_kctl_waits;
} g_bt;

static uint8_t  g_rx_buf[BT_RX_BUF_CAP];
static uint32_t g_rx_len;

/* ========================================================================== */
/* SPMI v7 safe access (strictly redwood_spmi_lock() + 0x58a whitelist)       */
/* ========================================================================== */

static inline void
bt_spmi_lock(void)
{
	if (!__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE)) {
		redwood_spmi_lock();
	}
}

static inline void
bt_spmi_unlock(void)
{
	if (!__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE)) {
		redwood_spmi_unlock();
	}
}

static int
bt_spmi_wait_done(vm_offset_t ch)
{
	uint64_t start = mach_absolute_time(), interval;
	uint32_t st;

	nanoseconds_to_absolutetime((uint64_t)SPMI_TIMEOUT_US * NSEC_PER_USEC, &interval);
	do {
		st = mmio_rd32(ch + CH_STATUS);
	} while (!(st & STATUS_DONE) && mach_absolute_time() - start < interval);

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
	return 0;
}

static void
bt_spmi_wait_idle(vm_offset_t ch)
{
	uint64_t start = mach_absolute_time(), interval;
	uint32_t st;

	nanoseconds_to_absolutetime((uint64_t)SPMI_TIMEOUT_US * NSEC_PER_USEC, &interval);
	while (mach_absolute_time() - start < interval) {
		st = mmio_rd32(ch + CH_STATUS);
		if (st == 0 || (st & (STATUS_DONE | STATUS_DROPPED | STATUS_FAILURE | STATUS_DENIED))) {
			break;
		}
		__builtin_arm_yield();
	}
}

static int BT_COLD
bt_spmi_read_once(uint16_t apid, uint8_t reg, uint8_t *bytes, uint32_t count)
{
	vm_offset_t ch;
	uint32_t d0, d1 = 0;
	int err;

	if (!g_arb_ready || apid >= g_arb_channels || count == 0 || count > 8u || bytes == NULL) {
		return EINVAL;
	}
	ch = g_arb_obs + 0x8000UL * REDWOOD_BT_ARB_SYSTEM + 0x20UL * (uint32_t)apid;
	bt_spmi_lock();
	bt_spmi_wait_idle(ch);
	mmio_wr32(ch + CH_COMMAND, COMMAND_READ | ((uint32_t)reg << 4) | ((count - 1u) & 0x7u));
	err = bt_spmi_wait_done(ch);
	d0 = mmio_rd32(ch + OBS_DATA0);
	if (count > 4u) {
		d1 = mmio_rd32(ch + OBS_DATA1);
	}
	bt_spmi_unlock();

	if (err != 0) {
		return err;
	}
	for (uint32_t i = 0; i < count; i++) {
		bytes[i] = (uint8_t)((i < 4u ? d0 : d1) >> (8u * (i & 3u)));
	}
	return 0;
}

static int BT_COLD
bt_spmi_read(uint16_t apid, uint8_t reg, uint8_t *bytes, uint32_t count)
{
	int err = EIO;

	for (unsigned tries = 0; tries < 10u; tries++) {
		err = bt_spmi_read_once(apid, reg, bytes, count);
		if (err != EAGAIN && err != ETIMEDOUT) {
			break;
		}
		bt_spin_us(150u);
	}
	return err;
}

static bool BT_COLD
bt_spmi_init(void)
{
	if (g_arb_ready && g_bt.bten_found) {
		return true;
	}
	if (g_arb_core == 0) {
		g_arb_core = ml_io_map(REDWOOD_BT_ARB_CORE_PHYS, REDWOOD_BT_ARB_CORE_SIZE);
		g_arb_cnfg = ml_io_map(REDWOOD_BT_ARB_CNFG_PHYS, REDWOOD_BT_ARB_CNFG_SIZE);
		g_arb_obs  = ml_io_map(REDWOOD_BT_ARB_OBSERVER_PHYS, REDWOOD_BT_ARB_OBSERVER_SIZE);
	}
	if (g_arb_core == 0 || g_arb_cnfg == 0 || g_arb_obs == 0) {
		return false;
	}
	g_arb_version = mmio_rd32(g_arb_core + ARB_VERSION);
	g_arb_channels = mmio_rd32(g_arb_core + ARB_FEATURES) & 0x7ffu;
	if (g_arb_channels == 0 || g_arb_channels > ARB_MAX_CHANNELS) {
		g_arb_channels = ARB_MAX_CHANNELS;
	}
	if (g_arb_version < ARB_VERSION_7 || g_arb_version >= ARB_VERSION_8) {
		say("bt: unsupported SPMI arbiter version %#x\n", g_arb_version);
		return false;
	}
	g_arb_ready = true;

	bool found = false;
	uint16_t best_apid = 0;
	uint8_t best_owner = 0xffu;
	for (uint32_t n = 0; n < g_arb_channels; n++) {
		uint32_t map = mmio_rd32(g_arb_core + ARB_CHANNEL(n));
		if (map == 0 || ((map >> 8) & 0xfffu) != REDWOOD_BT_PPID_BT_EN) {
			continue;
		}
		uint8_t owner = (uint8_t)(mmio_rd32(g_arb_cnfg + ARB_OWNER(n)) & 7u);
		if (!found || owner == REDWOOD_BT_ARB_SYSTEM) {
			found = true;
			best_apid = (uint16_t)n;
			best_owner = owner;
		}
	}
	if (!found) {
		say("bt: PPID 0x%03x (BT_EN) not found in SPMI arbiter\n", REDWOOD_BT_PPID_BT_EN);
		return false;
	}

	uint8_t id[2] = { 0, 0 }, r41 = 0;
	if (bt_spmi_read(best_apid, 0x04u, id, 2u) != 0) {
		return false;
	}
	(void)bt_spmi_read(best_apid, REDWOOD_BT_PMIC_REG_VIN_RO, &r41, 1u);

	g_bt.bten_found = true;
	g_bt.bten_apid = best_apid;
	g_bt.bten_owner = best_owner;
	g_bt.bten_type = id[0];
	g_bt.bten_subtype = id[1];
	g_bt.bten_r41_saved = r41;
	g_bt.bten_writable = redwood_bt_spmi_write_allowed(
	    REDWOOD_BT_PPID_BT_EN, best_owner, id[0], id[1], REDWOOD_BT_PMIC_REG_OUT_SRC);

	if (g_bt.bten_writable && g_arb_chnl_bten == 0) {
		/* Map ONLY the single 4 KiB write channel belonging to BT_EN (0x58a). */
		g_arb_chnl_bten = ml_io_map(
		    REDWOOD_BT_ARB_CHNLS_PHYS + REDWOOD_BT_ARB_CHNL_STRIDE * (uint32_t)best_apid,
		    REDWOOD_BT_ARB_CHNL_STRIDE);
	}
	say("bt: BT_EN(0x%03x) apid=%u owner=%u type=%#x sub=%#x r41=%#04x writable=%u\n",
	    REDWOOD_BT_PPID_BT_EN, (unsigned)best_apid, (unsigned)best_owner,
	    (unsigned)id[0], (unsigned)id[1], (unsigned)r41,
	    (g_bt.bten_writable && g_arb_chnl_bten != 0) ? 1u : 0u);
	return g_bt.bten_writable && g_arb_chnl_bten != 0;
}

static int BT_COLD
bt_bten_write_reg(uint8_t reg, uint8_t value, bool verify_readback)
{
	int err = EIO;
	uint8_t back = 0xffu;

	if (g_bt.spmi_broken || !g_arb_ready || !g_bt.bten_found || g_arb_chnl_bten == 0) {
		return EACCES;
	}
	if (!redwood_bt_spmi_write_allowed(REDWOOD_BT_PPID_BT_EN, g_bt.bten_owner,
	    g_bt.bten_type, g_bt.bten_subtype, reg)) {
		say("bt: BLOCKED disallowed SPMI write reg=%#04x\n", (unsigned)reg);
		return EPERM;
	}
	/* Re-verify arbiter APID->PPID mapping before every single write */
	if (((mmio_rd32(g_arb_core + ARB_CHANNEL(g_bt.bten_apid)) >> 8) & 0xfffu) != REDWOOD_BT_PPID_BT_EN) {
		g_bt.spmi_broken = true;
		say("bt: arbiter APID %u no longer maps to 0x58a!\n", (unsigned)g_bt.bten_apid);
		return EACCES;
	}
	for (unsigned tries = 0; tries < 10u; tries++) {
		bt_spmi_lock();
		bt_spmi_wait_idle(g_arb_chnl_bten);
		mmio_wr32(g_arb_chnl_bten + CH_WDATA0, value);
		mmio_wr32(g_arb_chnl_bten + CH_COMMAND, COMMAND_WRITE | ((uint32_t)reg << 4));
		err = bt_spmi_wait_done(g_arb_chnl_bten);
		bt_spmi_unlock();
		if (err != EAGAIN && err != ETIMEDOUT) {
			break;
		}
		bt_spin_us(150u);
	}
	if (err != 0) {
		say("bt: BT_EN write %#04x <- %#04x failed (%d)\n", (unsigned)reg, (unsigned)value, err);
		return err;
	}
	if (verify_readback) {
		if (bt_spmi_read(g_bt.bten_apid, reg, &back, 1u) != 0) {
			return EIO;
		}
		if (back != value) {
			bt_sleep_ms(1u);
			(void)bt_spmi_read(g_bt.bten_apid, reg, &back, 1u);
			if (back != value) {
				g_bt.spmi_broken = true;
				say("bt: BT_EN readback mismatch %#04x wrote %#04x got %#04x\n",
				    (unsigned)reg, (unsigned)value, (unsigned)back);
				return EIO;
			}
		}
	}
	return 0;
}

/* Drive BT_EN (0x58a) HIGH or LOW; NEVER touches 0x41 (DIG_VIN_CTL) or s7i! */
static int BT_COLD
bt_bten_set(bool high)
{
	int err;
	bool verify = !__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE);

	if (!bt_spmi_init()) {
		return ENXIO;
	}
	/* Preserve 0x41 (DIG_VIN_CTL = 0x02) untouched! Only configure 0x40, 0x42, 0x44, 0x46. */
	err = bt_bten_write_reg(REDWOOD_BT_PMIC_REG_MODE, 0x01u, verify);       /* digital output */
	if (err == 0 && high) {
		err = bt_bten_write_reg(REDWOOD_BT_PMIC_REG_PULL, 0x05u, verify);   /* bias-disable per DTS */
	}
	if (err == 0) {
		err = bt_bten_write_reg(REDWOOD_BT_PMIC_REG_OUT_SRC, high ? 0x80u : 0x00u, verify);
	}
	if (err == 0) {
		err = bt_bten_write_reg(REDWOOD_BT_PMIC_REG_ENABLE, 0x80u, verify); /* peripheral enable */
	}
	if (err == 0) {
		g_bt.bten_on = high;
		if (high) {
			__atomic_store_n(&g_bt_ever_powered, 1u, __ATOMIC_RELEASE);
			g_bt.power_up_cnt++;
		} else {
			g_bt.power_dn_cnt++;
		}
	}
	return err;
}

/* ========================================================================== */
/* TLMM gpio24..27 & GCC wrap2_s6 & GENI se14@0x898000                        */
/* ========================================================================== */

static bool BT_COLD
bt_map_soc_regs(void)
{
	if (g_tlmm == 0) {
		g_tlmm = ml_io_map(REDWOOD_BT_TLMM_PHYS, REDWOOD_BT_TLMM_SIZE);
	}
	if (g_gcc == 0) {
		g_gcc = ml_io_map(REDWOOD_BT_GCC_PHYS, REDWOOD_BT_GCC_SIZE);
	}
	return g_tlmm != 0 && g_gcc != 0;
}

static void
bt_tlmm_set_pin(uint16_t gpio, uint32_t cfg)
{
	vm_offset_t base = g_tlmm + 0x1000UL * (uint32_t)gpio;
	uint32_t old = mmio_rd32(base);

	if (old & (1u << 11)) {
		cfg |= (1u << 12); /* preserve eGPIO ownership bit */
	}
	mmio_wr32(base, cfg);
}

static void BT_COLD
bt_pins_activate(void)
{
	static const uint16_t gpios[4] = {
		REDWOOD_BT_GPIO_CTS, REDWOOD_BT_GPIO_RFR, REDWOOD_BT_GPIO_TX, REDWOOD_BT_GPIO_RX
	};

	if (!g_bt.pins_saved) {
		for (unsigned i = 0; i < 4u; i++) {
			g_bt.pins_orig_cfg[i] = mmio_rd32(g_tlmm + 0x1000UL * (uint32_t)gpios[i]);
		}
		g_bt.pins_saved = true;
	}
	/* Read-only snapshot of shared SW_CTRL (gpio18); NEVER written! */
	g_bt.sw_ctrl_level = mmio_rd32(g_tlmm + 0x1000UL * REDWOOD_BT_GPIO_SW_CTRL + 4UL) & 1u;

	/* NX789J stock DTS qupv3_se14_4uart_pins active state (func 1, 2mA):
	 * CTS=gpio24 bias-disable, RFR=gpio25 pull-down, TX=gpio26 pull-up, RX=gpio27 pull-up. */
	bt_tlmm_set_pin(REDWOOD_BT_GPIO_CTS, (1u << 2) | 0u);
	bt_tlmm_set_pin(REDWOOD_BT_GPIO_RFR, (1u << 2) | 1u);
	bt_tlmm_set_pin(REDWOOD_BT_GPIO_TX,  (1u << 2) | 3u);
	bt_tlmm_set_pin(REDWOOD_BT_GPIO_RX,  (1u << 2) | 3u);
}

static void BT_COLD
bt_pins_park(void)
{
	static const uint16_t gpios[4] = {
		REDWOOD_BT_GPIO_CTS, REDWOOD_BT_GPIO_RFR, REDWOOD_BT_GPIO_TX, REDWOOD_BT_GPIO_RX
	};

	if (g_tlmm == 0 || !g_bt.pins_saved) {
		return;
	}
	for (unsigned i = 0; i < 4u; i++) {
		mmio_wr32(g_tlmm + 0x1000UL * (uint32_t)gpios[i], g_bt.pins_orig_cfg[i]);
	}
}

static bool BT_COLD
bt_gcc_vote_wrap2_on(void)
{
	uint32_t vote = mmio_rd32(g_gcc + REDWOOD_BT_GCC_QUP_VOTE);
	mmio_wr32(g_gcc + REDWOOD_BT_GCC_QUP_VOTE, vote | GCC_QUP2_VOTE_BITS);
	bt_sleep_us(100u);

	/* Clock-gate guard: verify wrap2 s_ahb & m_ahb CLK_OFF (bit 31) == 0 before SE14 MMIO */
	for (unsigned i = 0; i < 100u; i++) {
		uint32_t sa = mmio_rd32(g_gcc + REDWOOD_BT_GCC_QUP2_S_AHB_CBCR);
		uint32_t ma = mmio_rd32(g_gcc + REDWOOD_BT_GCC_QUP2_M_AHB_CBCR);
		if (((sa | ma) & (1u << 31)) == 0) {
			return true;
		}
		bt_spin_us(10u);
	}
	say("bt: GCC wrap2 AHB clocks still gated (sahb=%#x mahb=%#x)\n",
	    mmio_rd32(g_gcc + REDWOOD_BT_GCC_QUP2_S_AHB_CBCR),
	    mmio_rd32(g_gcc + REDWOOD_BT_GCC_QUP2_M_AHB_CBCR));
	return false;
}

static bool BT_COLD
bt_gcc_set_s6_rcg(const struct redwood_bt_uart_clk_cfg *cfg)
{
	vm_offset_t r = g_gcc + REDWOOD_BT_GCC_QUP2_S6_RCG;
	uint32_t hid_div = (2u * (uint32_t)cfg->pre_div - 1u) & 0x1fu;
	uint32_t mode = cfg->n != 0 ? 2u : 0u; /* dual-edge MND when n != 0 */

	if (cfg->n != 0) {
		mmio_wr32(r + 0x08UL, (uint32_t)cfg->m & 0xffffu);
		mmio_wr32(r + 0x0cUL, (~((uint32_t)cfg->n - (uint32_t)cfg->m)) & 0xffffu);
		mmio_wr32(r + 0x10UL, (~(uint32_t)cfg->d) & 0xffffu);
	}
	/* Preserve bit 20 (HW_CLK_CTRL) observed set (0x100000) in trial-108 */
	uint32_t old_cfg = mmio_rd32(r + 0x04UL);
	uint32_t new_cfg = (old_cfg & (1u << 20)) | hid_div | ((uint32_t)cfg->src_sel << 8) | (mode << 12);
	mmio_wr32(r + 0x04UL, new_cfg);
	mmio_wr32(r + 0x00UL, mmio_rd32(r + 0x00UL) | 1u);

	for (unsigned i = 0; i < 1000u; i++) {
		if ((mmio_rd32(r + 0x00UL) & 1u) == 0) {
			return true;
		}
		bt_spin_us(1u);
	}
	say("bt: GCC wrap2_s6 RCG update timed out (cmd=%#x cfg=%#x)\n",
	    mmio_rd32(r + 0x00UL), mmio_rd32(r + 0x04UL));
	return false;
}

static void BT_COLD
bt_se14_stop_m_cmd(void)
{
	if (g_se14 == 0) {
		return;
	}
	if ((mmio_rd32(g_se14 + SE_GENI_STATUS) & GENI_M_CMD_ACTIVE) == 0) {
		return;
	}
	mmio_wr32(g_se14 + SE_GENI_M_CMD_CTRL, GENI_CMD_CANCEL);
	for (unsigned i = 0; i < 200u; i++) {
		if (mmio_rd32(g_se14 + SE_GENI_M_IRQ_STATUS) & (GENI_IRQ_CMD_CANCEL | GENI_IRQ_CMD_DONE)) {
			break;
		}
		bt_spin_us(10u);
	}
	if (mmio_rd32(g_se14 + SE_GENI_STATUS) & GENI_M_CMD_ACTIVE) {
		mmio_wr32(g_se14 + SE_GENI_M_CMD_CTRL, GENI_CMD_ABORT);
		for (unsigned i = 0; i < 200u; i++) {
			if (mmio_rd32(g_se14 + SE_GENI_M_IRQ_STATUS) & GENI_IRQ_CMD_ABORT) {
				break;
			}
			bt_spin_us(10u);
		}
	}
	mmio_wr32(g_se14 + SE_GENI_M_IRQ_CLEAR, 0xffffffffu);
}

static void BT_COLD
bt_se14_stop_s_cmd(void)
{
	if (g_se14 == 0) {
		return;
	}
	if ((mmio_rd32(g_se14 + SE_GENI_STATUS) & GENI_S_CMD_ACTIVE) == 0) {
		return;
	}
	mmio_wr32(g_se14 + SE_GENI_S_CMD_CTRL, GENI_CMD_CANCEL);
	for (unsigned i = 0; i < 200u; i++) {
		if (mmio_rd32(g_se14 + SE_GENI_S_IRQ_STATUS) & (GENI_IRQ_CMD_CANCEL | GENI_IRQ_CMD_DONE)) {
			break;
		}
		bt_spin_us(10u);
	}
	if (mmio_rd32(g_se14 + SE_GENI_STATUS) & GENI_S_CMD_ACTIVE) {
		mmio_wr32(g_se14 + SE_GENI_S_CMD_CTRL, GENI_CMD_ABORT);
		for (unsigned i = 0; i < 200u; i++) {
			if (mmio_rd32(g_se14 + SE_GENI_S_IRQ_STATUS) & GENI_IRQ_CMD_ABORT) {
				break;
			}
			bt_spin_us(10u);
		}
	}
	/* Drain any stale FIFO words after cancel */
	uint32_t words = mmio_rd32(g_se14 + SE_GENI_RX_FIFO_STATUS) & 0x1ffffffu;
	for (uint32_t i = 0; i < words && i < 128u; i++) {
		(void)mmio_rd32(g_se14 + SE_GENI_RX_FIFO);
	}
	mmio_wr32(g_se14 + SE_GENI_S_IRQ_CLEAR, 0xffffffffu);
}

static void
bt_se14_set_flow_control(bool disable_flow)
{
	if (g_se14 == 0) {
		return;
	}
	uint32_t tx_cfg = mmio_rd32(g_se14 + SE_UART_TX_TRANS_CFG);
	if (disable_flow) {
		mmio_wr32(g_se14 + SE_UART_TX_TRANS_CFG, tx_cfg | UART_CTS_MASK);
		mmio_wr32(g_se14 + SE_UART_MANUAL_RFR, UART_MANUAL_RFR_EN | UART_RFR_NOT_READY);
	} else {
		mmio_wr32(g_se14 + SE_UART_TX_TRANS_CFG, tx_cfg & ~UART_CTS_MASK);
		mmio_wr32(g_se14 + SE_UART_MANUAL_RFR, 0u);
	}
}

static void BT_COLD
bt_se14_config_packing(void)
{
	uint32_t cfg[4];

	/* 8 bits per word, 4 words per FIFO entry, LSB first (geni_se_config_packing) */
	for (unsigned i = 0; i < 4u; i++) {
		cfg[i] = ((8u * i) << 5) | (7u << 1);
	}
	cfg[3] |= 1u; /* PACKING_STOP_BIT */
	mmio_wr32(g_se14 + SE_GENI_TX_PACKING_CFG0, cfg[0] | (cfg[1] << 10));
	mmio_wr32(g_se14 + SE_GENI_TX_PACKING_CFG1, cfg[2] | (cfg[3] << 10));
	mmio_wr32(g_se14 + SE_GENI_RX_PACKING_CFG0, cfg[0] | (cfg[1] << 10));
	mmio_wr32(g_se14 + SE_GENI_RX_PACKING_CFG1, cfg[2] | (cfg[3] << 10));
	mmio_wr32(g_se14 + SE_GENI_BYTE_GRAN, 0u);
}

static int BT_COLD
bt_se14_setup(const struct redwood_bt_uart_clk_cfg *clk_cfg)
{
	if (!bt_gcc_vote_wrap2_on()) {
		return EIO;
	}
	if (!bt_gcc_set_s6_rcg(clk_cfg)) {
		return ETIMEDOUT;
	}
	if (g_se14 == 0) {
		g_se14 = ml_io_map(REDWOOD_BT_SE14_PHYS, REDWOOD_BT_SE14_SIZE);
	}
	if (g_se14 == 0) {
		return ENOMEM;
	}
	g_bt.se14_mapped = true;
	g_bt.se14_fw = mmio_rd32(g_se14 + SE_GENI_FW_REVISION_RO);
	g_bt.se14_proto = (g_bt.se14_fw >> 8) & 0xffu;
	if (g_bt.se14_proto != 2u) {
		say("bt: se14@898000 unexpected protocol %u (fw=%#x)\n", g_bt.se14_proto, g_bt.se14_fw);
		return ENXIO;
	}

	bt_se14_stop_m_cmd();
	bt_se14_stop_s_cmd();

	uint32_t p0 = mmio_rd32(g_se14 + SE_HW_PARAM_0);
	uint32_t p1 = mmio_rd32(g_se14 + SE_HW_PARAM_1);
	uint32_t txd = (p0 >> 16) & 0x3fu;
	uint32_t rxd = (p1 >> 16) & 0x3fu;
	g_bt.tx_fifo_depth = txd != 0 ? txd : 16u;
	g_bt.rx_fifo_depth = rxd != 0 ? rxd : 16u;

	mmio_wr32(g_se14 + SE_GSI_EVENT_EN, 0u);
	mmio_wr32(g_se14 + SE_GENI_M_IRQ_CLEAR, 0xffffffffu);
	mmio_wr32(g_se14 + SE_GENI_S_IRQ_CLEAR, 0xffffffffu);
	mmio_wr32(g_se14 + SE_GENI_CGC_CTRL, mmio_rd32(g_se14 + SE_GENI_CGC_CTRL) | 0x7fu);
	mmio_wr32(g_se14 + SE_DMA_GENERAL_CFG, mmio_rd32(g_se14 + SE_DMA_GENERAL_CFG) | 0xfu);
	mmio_wr32(g_se14 + SE_GENI_OUTPUT_CTRL, 0x7fu);
	mmio_wr32(g_se14 + SE_GENI_FORCE_DEFAULT, 1u);
	mmio_wr32(g_se14 + SE_IRQ_EN, mmio_rd32(g_se14 + SE_IRQ_EN) | 0xfu);
	mmio_wr32(g_se14 + SE_GENI_DMA_MODE_EN, mmio_rd32(g_se14 + SE_GENI_DMA_MODE_EN) & ~1u);
	bt_se14_config_packing();

	uint32_t rfr_wm = g_bt.rx_fifo_depth > 4u ? (g_bt.rx_fifo_depth - 2u) : 14u;
	mmio_wr32(g_se14 + SE_GENI_RX_WATERMARK, 2u);
	mmio_wr32(g_se14 + SE_GENI_RX_RFR_WM, rfr_wm);

	/* 8N1, auto HW CTS/RFR flow control, stale timeout = 10 * 16 bit times */
	mmio_wr32(g_se14 + SE_UART_LOOPBACK_CFG, 0u);
	mmio_wr32(g_se14 + SE_UART_TX_TRANS_CFG, 0u);
	mmio_wr32(g_se14 + SE_UART_TX_PARITY_CFG, 0u);
	mmio_wr32(g_se14 + SE_UART_RX_TRANS_CFG, 0u);
	mmio_wr32(g_se14 + SE_UART_RX_PARITY_CFG, 0u);
	mmio_wr32(g_se14 + SE_UART_TX_WORD_LEN, 8u);
	mmio_wr32(g_se14 + SE_UART_RX_WORD_LEN, 8u);
	mmio_wr32(g_se14 + SE_UART_TX_STOP_BIT_LEN, 0u);
	mmio_wr32(g_se14 + SE_UART_RX_STALE_CNT, 10u * 16u);
	mmio_wr32(g_se14 + SE_UART_MANUAL_RFR, 0u);

	mmio_wr32(g_se14 + SE_GENI_CLK_SEL, 0u);
	mmio_wr32(g_se14 + SE_GENI_M_CLK_CFG, (clk_cfg->divider << 4) | 1u);
	mmio_wr32(g_se14 + SE_GENI_S_CLK_CFG, (clk_cfg->divider << 4) | 1u);

	g_bt.baud_active = clk_cfg->baud;
	g_bt.oversampling = clk_cfg->oversampling;
	g_bt.clk_div = clk_cfg->divider;
	g_rx_len = 0;

	/* Arm receiver (UART_START_READ) */
	mmio_wr32(g_se14 + SE_GENI_S_CMD0, UART_START_READ_CMD);
	return 0;
}

static int BT_COLD
bt_se14_reconfig_baud(const struct redwood_bt_uart_clk_cfg *clk_cfg)
{
	if (g_se14 == 0) {
		return ENXIO;
	}
	/* Stop both M (TX) and S (RX) GENI engines cleanly before switching the GCC clock divider. */
	bt_se14_stop_m_cmd();
	bt_se14_stop_s_cmd();
	if (!bt_gcc_set_s6_rcg(clk_cfg)) {
		return ETIMEDOUT;
	}
	mmio_wr32(g_se14 + SE_GENI_CLK_SEL, 0u);
	mmio_wr32(g_se14 + SE_GENI_M_CLK_CFG, (clk_cfg->divider << 4) | 1u);
	mmio_wr32(g_se14 + SE_GENI_S_CLK_CFG, (clk_cfg->divider << 4) | 1u);

	g_bt.baud_active = clk_cfg->baud;
	g_bt.oversampling = clk_cfg->oversampling;
	g_bt.clk_div = clk_cfg->divider;
	g_rx_len = 0;

	mmio_wr32(g_se14 + SE_GENI_M_IRQ_CLEAR, 0xffffffffu);
	mmio_wr32(g_se14 + SE_GENI_S_IRQ_CLEAR, 0xffffffffu);
	mmio_wr32(g_se14 + SE_GENI_S_CMD0, UART_START_READ_CMD);
	return 0;
}

/* Drain hardware RX FIFO into g_h4_ring (Stage 3, atomic complete H4 frames) or g_rx_buf[] (Stage 2).
 * Caller holds g_bt_lock. Never calls say() while holding g_h4_lock. */
static uint32_t
bt_se14_pull(void)
{
	static struct redwood_bt_disc_log_filter le_disc_log_flt;
	static uint32_t inq_disc_logged;
	static uint32_t inq_comp_logged;
	static uint32_t hw_err_logged;
	struct {
		uint8_t  kind;      /* 0=none, 1=le_adv, 2=classic_inq, 3=inq_complete, 4=hw_error */
		uint8_t  ev_type;
		uint8_t  addr_type;
		int8_t   rssi;
		uint8_t  addr[6];
		uint32_t cod;
		uint16_t uuid16;
		uint16_t mfg;
		uint32_t name_len;
		char     name[24];
	} dlog;
	uint32_t got = 0;
	uint32_t committed = 0;

	g_bt.s3_last_pull_committed = 0u;
	if (g_se14 == 0) {
		return 0;
	}
	dlog.kind = 0;
	uint32_t st = mmio_rd32(g_se14 + SE_GENI_RX_FIFO_STATUS);
	uint32_t words = st & 0x1ffffffu;
	bool last_valid = (st & (1u << 31)) != 0;
	uint32_t last_bytes = (st >> 28) & 7u;
	bool to_h4 = __atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) != 0;
	bool dark_now = false;
	uint64_t now_ticks = 0ULL;
	uint64_t a2dp_win_ticks = 0ULL;
	uint64_t dark_dedup_ticks = 0ULL;
	uint64_t audio_dedup_ticks = 0ULL;
	uint64_t last_a2dp = 0ULL;

	if (words != 0 && to_h4) {
		dark_now = bt_panel_is_dark();
		now_ticks = mach_absolute_time();
		last_a2dp = __atomic_load_n(&g_bt_a2dp_last_at, __ATOMIC_ACQUIRE);
		nanoseconds_to_absolutetime(2000000000ULL, &a2dp_win_ticks);
		nanoseconds_to_absolutetime((uint64_t)REDWOOD_BT_ADV_DEDUP_DARK_MS * NSEC_PER_MSEC,
		    &dark_dedup_ticks);
		nanoseconds_to_absolutetime((uint64_t)REDWOOD_BT_ADV_DEDUP_AUDIO_MS * NSEC_PER_MSEC,
		    &audio_dedup_ticks);
		lck_mtx_lock(&g_h4_lock);
	}
	for (uint32_t i = 0; i < words; i++) {
		uint32_t w = mmio_rd32(g_se14 + SE_GENI_RX_FIFO);
		uint32_t nbytes = 4u;
		if (last_valid && i + 1u == words) {
			nbytes = last_bytes != 0 ? last_bytes : 4u;
		}
		for (uint32_t k = 0; k < nbytes; k++) {
			uint8_t b = (uint8_t)(w >> (8u * k));
			if (to_h4) {
				uint32_t ibs_before = g_h4_rx_asm.ibs_dropped;
				uint32_t flen = 0;
				bool done = redwood_bt_h4_rx_feed_byte(&g_h4_rx_asm, b, &flen);
				if (g_h4_rx_asm.ibs_dropped != ibs_before) {
					g_bt.rx_ibs_dropped += (g_h4_rx_asm.ibs_dropped - ibs_before);
				}
				if (done) {
					uint32_t ring_used = g_h4_in - g_h4_out;
					bool has_voice = (g_h4_rx_filter.sco_handle_cnt != 0u ||
					    g_h4_rx_filter.iso_handle_cnt != 0u);
					bool has_a2dp = (g_h4_rx_filter.acl_handle_cnt != 0u &&
					    last_a2dp != 0ULL && now_ticks >= last_a2dp &&
					    (now_ticks - last_a2dp) <= a2dp_win_ticks);
					bool admitted = redwood_bt_rx_adv_admit(&g_h4_adv_cache,
					    g_h4_rx_asm.buf, flen, ring_used, BT_H4_RING_CAP,
					    dark_now, has_voice || has_a2dp, has_voice,
					    now_ticks, dark_dedup_ticks, audio_dedup_ticks);
					if (!admitted) {
						__atomic_add_fetch(&g_bt.s3_adv_filtered, 1u, __ATOMIC_RELAXED);
					} else if ((BT_H4_RING_CAP - ring_used) >= flen) {
						redwood_bt_h4_ring_push(g_h4_ring, BT_H4_RING_CAP,
						    &g_h4_in, g_h4_rx_asm.buf, flen);
						committed += flen;
						uint32_t used_after = g_h4_in - g_h4_out;
						if (used_after > g_bt.s3_h4_ring_hwm) {
							g_bt.s3_h4_ring_hwm = used_after;
						}
					} else {
						g_bt.s3_h4_dropped += flen;
						g_bt.rx_lost += flen;
					}
					if (g_h4_rx_asm.buf[0] == QCA_HCI_PKT_EVT && flen >= 4u) {
						uint8_t ec_ctl = g_h4_rx_asm.buf[1];
						if (ec_ctl == QCA_HCI_EVT_INQ_COMPLETE) {
							__atomic_store_n(&g_bt.s3_inq_active, 0u, __ATOMIC_RELEASE);
						} else if (ec_ctl == QCA_HCI_EVT_HW_ERROR) {
							__atomic_store_n(&g_bt.s3_scan_enabled, 0u, __ATOMIC_RELEASE);
							__atomic_store_n(&g_bt.s3_inq_active, 0u, __ATOMIC_RELEASE);
						}
					}
					if (admitted && dlog.kind == 0 &&
					    g_h4_rx_asm.buf[0] == QCA_HCI_PKT_EVT && flen >= 4u) {
						const uint8_t *f = g_h4_rx_asm.buf;
						uint8_t ec = f[1];
						if (ec == QCA_HCI_EVT_LE_META && flen >= 15u &&
						    f[3] == QCA_HCI_LE_SUB_ADV_REPORT && f[4] >= 1u) {
							uint32_t dlen = f[13];
							if (15u + dlen <= flen &&
							    redwood_bt_disc_log_would_emit(&le_disc_log_flt,
							        f + 7u, REDWOOD_BT_LOG_LE_ADV_MAX)) {
								char tmp_name[24];
								uint32_t tmp_nlen = 0;
								uint16_t u16 = 0, mfg = 0;
								redwood_bt_parse_ad_summary(f + 14u, dlen,
								    tmp_name, sizeof(tmp_name), &tmp_nlen, &u16, &mfg);
								dlog.kind = 1u;
								dlog.ev_type = f[5];
								dlog.addr_type = f[6];
								memcpy(dlog.addr, f + 7u, 6u);
								dlog.rssi = (int8_t)f[14u + dlen];
								dlog.cod = 0;
								dlog.uuid16 = u16;
								dlog.mfg = mfg;
								dlog.name_len = tmp_nlen;
								memcpy(dlog.name, tmp_name, sizeof(dlog.name));
							}
						} else if ((ec == QCA_HCI_EVT_INQ_RESULT ||
						    ec == QCA_HCI_EVT_INQ_RSSI ||
						    ec == QCA_HCI_EVT_EXT_INQ_RESULT) &&
						    flen >= 18u && f[3] >= 1u &&
						    inq_disc_logged < REDWOOD_BT_LOG_INQ_DISC_MAX) {
							dlog.kind = 2u;
							dlog.ev_type = ec;
							dlog.addr_type = 0;
							memcpy(dlog.addr, f + 4u, 6u);
							if (ec == QCA_HCI_EVT_INQ_RESULT) {
								dlog.cod = (uint32_t)f[13] |
								    ((uint32_t)f[14] << 8) |
								    ((uint32_t)f[15] << 16);
								dlog.rssi = 0;
								dlog.uuid16 = 0;
								dlog.mfg = 0;
								dlog.name_len = 0;
								dlog.name[0] = '\0';
							} else {
								dlog.cod = (uint32_t)f[12] |
								    ((uint32_t)f[13] << 8) |
								    ((uint32_t)f[14] << 16);
								dlog.rssi = (int8_t)f[17];
								if (ec == QCA_HCI_EVT_EXT_INQ_RESULT && flen > 18u) {
									redwood_bt_parse_ad_summary(f + 18u,
									    flen - 18u, dlog.name, sizeof(dlog.name),
									    &dlog.name_len, &dlog.uuid16, &dlog.mfg);
								} else {
									dlog.uuid16 = 0;
									dlog.mfg = 0;
									dlog.name_len = 0;
									dlog.name[0] = '\0';
								}
							}
						} else if (ec == QCA_HCI_EVT_INQ_COMPLETE &&
						    inq_comp_logged < REDWOOD_BT_LOG_INQ_COMP_MAX) {
							dlog.kind = 3u;
							dlog.ev_type = f[3];
						} else if (ec == QCA_HCI_EVT_HW_ERROR &&
						    hw_err_logged < 8u) {
							dlog.kind = 4u;
							dlog.ev_type = f[3];
						}
					}
				}
			} else {
				if (g_rx_len < BT_RX_BUF_CAP) {
					g_rx_buf[g_rx_len++] = b;
				} else {
					g_bt.rx_lost++;
				}
			}
			g_bt.rx_bytes_total++;
			got++;
		}
	}
	if (words != 0 && to_h4) {
		lck_mtx_unlock(&g_h4_lock);
	}
	if (dlog.kind == 1u) {
		if (redwood_bt_disc_log_record(&le_disc_log_flt, dlog.addr, REDWOOD_BT_LOG_LE_ADV_MAX)) {
			say("bt: s3 rx LE adv %02x:%02x:xx:xx:%02x:%02x (ev=%u,at=%u,rssi=%d,u16=0x%04x,mfg=0x%04x,nm_len=%u,nm=\"%s\")\n",
			    dlog.addr[5], dlog.addr[4], dlog.addr[1], dlog.addr[0],
			    (unsigned)dlog.ev_type, (unsigned)dlog.addr_type, (int)dlog.rssi,
			    (unsigned)dlog.uuid16, (unsigned)dlog.mfg, (unsigned)dlog.name_len, dlog.name);
		}
	} else if (dlog.kind == 2u) {
		inq_disc_logged++;
		say("bt: s3 rx Classic inq(%#04x) %02x:%02x:xx:xx:%02x:%02x (cod=%#08x,rssi=%d,u16=0x%04x,nm_len=%u,nm=\"%s\")\n",
		    (unsigned)dlog.ev_type,
		    dlog.addr[5], dlog.addr[4], dlog.addr[1], dlog.addr[0],
		    dlog.cod, (int)dlog.rssi, (unsigned)dlog.uuid16, (unsigned)dlog.name_len, dlog.name);
	} else if (dlog.kind == 3u) {
		inq_comp_logged++;
		say("bt: s3 rx Inquiry_Complete (status=%#04x)\n", (unsigned)dlog.ev_type);
	} else if (dlog.kind == 4u) {
		hw_err_logged++;
		say("bt: s3 rx HCI Hardware Error (0x10, code=%#04x)\n", (unsigned)dlog.ev_type);
	}
	uint32_t s_irq = mmio_rd32(g_se14 + SE_GENI_S_IRQ_STATUS);
	bool rx_stalled = (__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) != 0 &&
	    (mmio_rd32(g_se14 + SE_GENI_STATUS) & GENI_S_CMD_ACTIVE) == 0);
	uint32_t rx_words_after = mmio_rd32(g_se14 + SE_GENI_RX_FIFO_STATUS) & 0x01ffffffu;
	bool rearm_read = false;
	bool rx_overrun = false;
	uint32_t s_clr = redwood_bt_se14_s_irq_plan(s_irq, rx_stalled, rx_words_after,
	    &rearm_read, &rx_overrun);

	if (rx_overrun) {
		uint32_t ov = __atomic_add_fetch(&g_bt_rx_fifo_overruns, 1u, __ATOMIC_RELAXED);
		if (ov <= 8u) {
			say("bt: SE14 RX FIFO overrun #%u (s_irq=%#x, words=%u)\n", ov, s_irq, rx_words_after);
		}
	}
	if (s_clr != 0u) {
		mmio_wr32(g_se14 + SE_GENI_S_IRQ_CLEAR, s_clr);
	}
	if (rearm_read) {
		mmio_wr32(g_se14 + SE_GENI_S_CMD0, UART_START_READ_CMD);
	}
	g_bt.s3_last_pull_committed = committed;
	return got;
}

static bool
bt_se14_send(const uint8_t *pkt, uint32_t len)
{
	uint64_t deadline, span;
	uint32_t depth;
	bool stage3_serving;

	if (g_se14 == 0 || pkt == NULL || len == 0) {
		return false;
	}
	depth = g_bt.tx_fifo_depth != 0 ? g_bt.tx_fifo_depth : 16u;
	stage3_serving = __atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) != 0u;
	mmio_wr32(g_se14 + SE_GENI_M_IRQ_CLEAR, 0xffffffffu);
	mmio_wr32(g_se14 + SE_UART_TX_TRANS_LEN, len);
	mmio_wr32(g_se14 + SE_GENI_M_CMD0, UART_START_TX_CMD);

	nanoseconds_to_absolutetime(500ULL * NSEC_PER_MSEC, &span);
	deadline = mach_absolute_time() + span;

	for (uint32_t i = 0; i < len; ) {
		uint32_t wait_iter = 0u;
		uint32_t wc = mmio_rd32(g_se14 + SE_GENI_TX_FIFO_STATUS) & 0x0fffffffu;
		while (wc + 1u >= depth) {
			if (mach_absolute_time() > deadline || __atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
				say("bt: TX FIFO stalled (CTS? wc=%u)\n", wc);
				bt_se14_stop_m_cmd();
				return false;
			}
			if (stage3_serving || (mmio_rd32(g_se14 + SE_GENI_RX_FIFO_STATUS) & 0x01ffffffu) != 0u) {
				(void)bt_se14_pull();
			}
			bool use_spin = false;
			uint32_t w_us = redwood_bt_tx_wait_us(g_bt.baud_active, wait_iter++,
			    stage3_serving, &use_spin);
			if (use_spin) {
				bt_spin_us(w_us);
			} else {
				bt_sleep_us(w_us);
			}
			wc = mmio_rd32(g_se14 + SE_GENI_TX_FIFO_STATUS) & 0x0fffffffu;
		}
		uint32_t avail_words = depth - 1u - wc;
		while (avail_words > 0u && i < len) {
			uint32_t w = 0u;
			for (uint32_t k = 0; k < 4u && i + k < len; k++) {
				w |= (uint32_t)pkt[i + k] << (8u * k);
			}
			mmio_wr32(g_se14 + SE_GENI_TX_FIFO, w);
			i += 4u;
			avail_words--;
		}
	}
	uint32_t done_iter = 0u;
	while (mach_absolute_time() <= deadline) {
		if (mmio_rd32(g_se14 + SE_GENI_M_IRQ_STATUS) & GENI_IRQ_CMD_DONE) {
			mmio_wr32(g_se14 + SE_GENI_M_IRQ_CLEAR, GENI_IRQ_CMD_DONE);
			return true;
		}
		if (__atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
			break;
		}
		if (stage3_serving || (mmio_rd32(g_se14 + SE_GENI_RX_FIFO_STATUS) & 0x01ffffffu) != 0u) {
			(void)bt_se14_pull();
		}
		bool use_spin = false;
		uint32_t w_us = redwood_bt_tx_wait_us(g_bt.baud_active, done_iter++,
		    stage3_serving, &use_spin);
		if (use_spin) {
			bt_spin_us(w_us);
		} else {
			bt_sleep_us(w_us);
		}
	}
	bt_se14_stop_m_cmd();
	return false;
}

/* ========================================================================== */
/* QCA HCI H4 command / event exchange & firmware download                    */
/* ========================================================================== */

static uint32_t
bt_hci_read_event(uint8_t *ev, uint32_t max_len, uint32_t wait_ms)
{
	uint64_t end, span;
	uint32_t poll_iter = 0u;

	nanoseconds_to_absolutetime((uint64_t)wait_ms * NSEC_PER_MSEC, &span);
	end = mach_absolute_time() + span;

	for (;;) {
		uint32_t skip = 0;
		while (skip < g_rx_len && g_rx_buf[skip] != QCA_HCI_PKT_EVT) {
			uint8_t b = g_rx_buf[skip];
			if (b == QCA_IBS_SLEEP_IND || b == QCA_IBS_WAKE_IND || b == QCA_IBS_WAKE_ACK) {
				g_bt.rx_ibs_dropped++;
			}
			skip++;
		}
		if (skip != 0) {
			memmove(g_rx_buf, g_rx_buf + skip, g_rx_len - skip);
			g_rx_len -= skip;
		}
		if (g_rx_len >= 3u) {
			if (!redwood_bt_stage2_evt_hdr_valid_w24(g_rx_buf[1], g_rx_buf[2])) {
				/* Wave-24: discard bogus interior 0x04 byte (e.g. ev1=0x00/0x01) and resync */
				g_bt.s2_rx_resyncs++;
				memmove(g_rx_buf, g_rx_buf + 1u, g_rx_len - 1u);
				g_rx_len -= 1u;
				continue;
			}
			uint32_t total = 3u + (uint32_t)g_rx_buf[2];
			if (g_rx_len >= total) {
				uint32_t copy = total < max_len ? total : max_len;
				memcpy(ev, g_rx_buf, copy);
				memmove(g_rx_buf, g_rx_buf + total, g_rx_len - total);
				g_rx_len -= total;
				return copy;
			}
		}
		if (mach_absolute_time() > end || __atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
			return 0;
		}
		if (bt_se14_pull() == 0) {
			bool use_spin = false;
			uint32_t w_us = redwood_bt_rx_event_poll_us(g_bt.baud_active, poll_iter++, &use_spin);
			if (use_spin) {
				bt_spin_us(w_us);
			} else {
				bt_sleep_us(w_us);
			}
		} else {
			poll_iter = 0u;
		}
	}
}

/*
 * Wave-24 quiescent RX drain: waits until SE14 RX has been completely silent for quiet_ms
 * (bounded by max_ms) before clearing g_rx_len at an idle wire boundary. Prevents mid-packet
 * header truncation of QCC2072 post-NVM boot/log VSE bursts before QCA_DISABLE_LOGGING / HCI_RESET.
 */
static uint32_t BT_COLD
bt_hci_drain_quiet_w24(uint32_t quiet_ms, uint32_t max_ms)
{
	uint64_t now = mach_absolute_time();
	uint64_t max_span, quiet_span, max_end, quiet_end;
	uint32_t drained = 0u, iter = 0u;

	nanoseconds_to_absolutetime((uint64_t)max_ms * NSEC_PER_MSEC, &max_span);
	nanoseconds_to_absolutetime((uint64_t)quiet_ms * NSEC_PER_MSEC, &quiet_span);
	max_end = now + max_span;
	quiet_end = now + quiet_span;

	for (;;) {
		uint32_t got = bt_se14_pull();
		if (got != 0u) {
			drained += got;
			g_rx_len = 0;
			now = mach_absolute_time();
			quiet_end = now + quiet_span;
		} else {
			now = mach_absolute_time();
		}
		if (now >= quiet_end || now >= max_end || __atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
			break;
		}
		if (g_bt.baud_active >= 921600u && iter < 16u) {
			bt_spin_us(250u);
		} else {
			bt_sleep_us(500u);
		}
		iter++;
	}
	(void)bt_se14_pull();
	g_rx_len = 0;
	return drained;
}

static uint32_t
bt_hci_cmd(uint16_t opcode, const uint8_t *param, uint32_t plen,
    uint8_t *ev, uint32_t max_len, uint32_t wait_ms)
{
	uint8_t pkt[4 + 255];

	if (plen > 255u) {
		return 0;
	}
	pkt[0] = QCA_HCI_PKT_CMD;
	pkt[1] = (uint8_t)(opcode & 0xffu);
	pkt[2] = (uint8_t)(opcode >> 8);
	pkt[3] = (uint8_t)plen;
	if (plen != 0 && param != NULL) {
		memcpy(pkt + 4u, param, plen);
	}
	if (!bt_se14_send(pkt, 4u + plen)) {
		return 0;
	}
	if (wait_ms == 0 || ev == NULL || max_len == 0) {
		return 0;
	}
	uint64_t start = mach_absolute_time();
	uint64_t wait_ns = (uint64_t)wait_ms * NSEC_PER_MSEC;
	for (unsigned others = 0; others < 64u; others++) {
		uint64_t now = mach_absolute_time();
		uint64_t elapsed_ns = 0ULL;
		if (now > start) {
			absolutetime_to_nanoseconds(now - start, &elapsed_ns);
		}
		uint32_t rem_ms = redwood_bt_remaining_deadline_ms_w24(wait_ns, elapsed_ns);
		if (rem_ms == 0u) {
			return 0;
		}
		uint32_t got = bt_hci_read_event(ev, max_len, rem_ms);
		if (got == 0) {
			return 0;
		}
		if ((ev[1] == QCA_HCI_EVT_CMD_COMPLETE && got >= 6u && bt_le16(ev + 4) == opcode) ||
		    (ev[1] == QCA_HCI_EVT_CMD_STATUS && got >= 7u && bt_le16(ev + 5) == opcode)) {
			return got;
		}
	}
	return 0;
}

static bool BT_COLD
bt_qca_read_version_timeout(struct redwood_bt_edl_version *out, uint32_t wait_ms)
{
	uint8_t sub = QCA_EDL_PATCH_VER_REQ_CMD;
	uint8_t ev[64];
	uint32_t n = bt_hci_cmd(QCA_EDL_PATCH_CMD_OPCODE, &sub, 1u, ev, sizeof(ev), wait_ms);

	return redwood_bt_parse_edl_version(ev, n, out);
}

static bool BT_COLD
bt_qca_read_version(struct redwood_bt_edl_version *out)
{
	return bt_qca_read_version_timeout(out, 500u);
}

static bool BT_COLD
bt_qca_read_board_id(uint16_t *bid_out, uint8_t raw_out[6], uint32_t *raw_len_out)
{
	uint8_t sub = QCA_EDL_GET_BID_REQ_CMD;
	uint8_t ev[64];
	uint32_t n = bt_hci_cmd(QCA_EDL_PATCH_CMD_OPCODE, &sub, 1u, ev, sizeof(ev), 500u);

	if (raw_len_out != NULL) {
		*raw_len_out = 0;
	}
	if (raw_out != NULL && n > 6u) {
		uint32_t copy = n - 6u;
		if (copy > 6u) {
			copy = 6u;
		}
		memcpy(raw_out, ev + 6u, copy);
		if (raw_len_out != NULL) {
			*raw_len_out = copy;
		}
	}
	return redwood_bt_parse_edl_board_id(ev, n, bid_out);
}

/*
 * Switch controller + host SE14 from 115200 bps -> target_baud (3.2 Mbps).
 * Follows Linux hci_qca.c qca_set_speed():
 *   disable HW flow control -> send 0xFC48(code) -> wait 5 ms ->
 *   reprogram host GCC RCG + SE14 divider -> re-enable HW flow control ->
 *   verify controller answers EDL_PATCH_VER_REQ at the new rate.
 */
static bool BT_COLD
bt_qca_switch_baud(uint32_t target_baud, uint32_t oversampling)
{
	struct redwood_bt_uart_clk_cfg cfg;
	struct redwood_bt_edl_version check_ver;

	if (!redwood_bt_calc_baud_cfg(target_baud, oversampling, &cfg)) {
		return false;
	}
	uint8_t pkt[5] = {
		QCA_HCI_PKT_CMD,
		(uint8_t)(QCA_SET_BAUDRATE_OPCODE & 0xffu),
		(uint8_t)(QCA_SET_BAUDRATE_OPCODE >> 8),
		0x01u,
		cfg.qca_baud_code
	};

	bt_se14_set_flow_control(true);
	bool sent = bt_se14_send(pkt, sizeof(pkt));
	if (!sent) {
		bt_se14_set_flow_control(false);
		return false;
	}
	bt_sleep_ms(5u);
	if (bt_se14_reconfig_baud(&cfg) != 0) {
		bt_se14_set_flow_control(false);
		return false;
	}
	bt_se14_set_flow_control(false);
	bt_sleep_ms(5u);

	/* Drain any vendor baudrate event emitted at new rate before verifying */
	(void)bt_se14_pull();
	g_rx_len = 0;

	if (!bt_qca_read_version(&check_ver)) {
		say("bt: 3.2 Mbps probe silent after 0xFC48 (code=%#x)\n", (unsigned)cfg.qca_baud_code);
		return false;
	}
	return true;
}

static uint32_t BT_COLD
bt_peri_read_event(uint8_t *ev, uint32_t max_len, uint32_t wait_ms, uint8_t *status_out)
{
	uint64_t end, span;
	uint32_t poll_iter = 0u;

	if (status_out != NULL) {
		*status_out = 0xffu;
	}
	nanoseconds_to_absolutetime((uint64_t)wait_ms * NSEC_PER_MSEC, &span);
	end = mach_absolute_time() + span;

	for (;;) {
		uint32_t skip = 0;
		while (skip < g_rx_len && g_rx_buf[skip] != QCA_PERI_PKT_EVT) {
			uint8_t b = g_rx_buf[skip];
			if (b == QCA_IBS_SLEEP_IND || b == QCA_IBS_WAKE_IND || b == QCA_IBS_WAKE_ACK) {
				g_bt.rx_ibs_dropped++;
			}
			skip++;
		}
		if (skip != 0) {
			memmove(g_rx_buf, g_rx_buf + skip, g_rx_len - skip);
			g_rx_len -= skip;
		}
		uint32_t total = 0;
		uint8_t st = 0xffu;
		if (redwood_bt_parse_peri_event(g_rx_buf, g_rx_len, &total, &st)) {
			uint32_t copy = total < max_len ? total : max_len;
			if (ev != NULL && copy != 0) {
				memcpy(ev, g_rx_buf, copy);
			}
			memmove(g_rx_buf, g_rx_buf + total, g_rx_len - total);
			g_rx_len -= total;
			if (status_out != NULL) {
				*status_out = st;
			}
			return copy;
		}
		if (mach_absolute_time() > end || __atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
			return 0;
		}
		if (bt_se14_pull() == 0) {
			bool use_spin = false;
			uint32_t w_us = redwood_bt_rx_event_poll_us(g_bt.baud_active, poll_iter++, &use_spin);
			if (use_spin) {
				bt_spin_us(w_us);
			} else {
				bt_sleep_us(w_us);
			}
		} else {
			poll_iter = 0u;
		}
	}
}

/*
 * Switch Peach/Ganges (soc=0x40210200, QCA_WCN7861) UART from 115200 bps -> target_baud
 * via PERI generic set-baud command (0x31 00 f1 ff 02 02 <baud_code>):
 *   disable HW flow -> send 7 B PERI cmd -> wait 10 ms -> reprogram host GCC RCG + SE14 ->
 *   re-enable HW flow -> receive 0x34 PERI reply at new rate -> verify EDL_PATCH_VER_REQ.
 */
static bool BT_COLD
bt_qca_switch_baud_peri(uint32_t target_baud, uint32_t oversampling)
{
	struct redwood_bt_uart_clk_cfg cfg;
	struct redwood_bt_edl_version check_ver;
	uint8_t pkt[7];
	uint8_t ev[64];
	uint8_t peri_st = 0xffu;

	if (!redwood_bt_calc_baud_cfg(target_baud, oversampling, &cfg)) {
		return false;
	}
	redwood_bt_build_peri_baud_cmd(cfg.qca_baud_code, pkt);

	bt_se14_set_flow_control(true);
	bool sent = bt_se14_send(pkt, sizeof(pkt));
	if (!sent) {
		bt_se14_set_flow_control(false);
		return false;
	}
	bt_sleep_ms(REDWOOD_BT_PERI_BAUD_SETTLE_MS);
	if (bt_se14_reconfig_baud(&cfg) != 0) {
		bt_se14_set_flow_control(false);
		return false;
	}
	bt_se14_set_flow_control(false);

	uint32_t n = bt_peri_read_event(ev, sizeof(ev), 1000u, &peri_st);
	if (n == 0 || peri_st != 0x00u) {
		say("bt: Peach PERI set-baud %u failed (code=%#x, n=%u, st=%#x)\n",
		    cfg.baud, (unsigned)cfg.qca_baud_code, n, (unsigned)peri_st);
		return false;
	}
	(void)bt_se14_pull();
	g_rx_len = 0;

	if (!bt_qca_read_version(&check_ver)) {
		say("bt: Peach PERI %u bps reply ok, but EDL_PATCH_VER_REQ silent at new rate\n",
		    cfg.baud);
		return false;
	}
	return true;
}

/* Stream rampatch (.tlv or .mbn) directly from /dev/rufs_bluetooth_b /image/ in 4 KiB chunks. */
static int BT_COLD
bt_stream_download_patch(const char *name, uint8_t fw_type)
{
	struct bt_fat_stream st;
	uint8_t hdr[64];
	uint8_t seg_payload[QCA_MAX_TLV_SEG_SIZE];
	uint8_t hci_pkt[6u + QCA_MAX_TLV_SEG_SIZE];
	uint8_t ev[64];
	uint8_t dnld_mode = QCA_SKIP_EVT_NONE;
	uint32_t got = 0, sent = 0, segs = 0;
	int err;

	err = bt_fat_stream_open(name, &st, BT_PATCH_MAX_FILE_SZ);
	if (err != 0) {
		return err;
	}
	uint32_t hdr_want = st.size < sizeof(hdr) ? st.size : (uint32_t)sizeof(hdr);
	err = bt_fat_stream_read(&st, 0, hdr, hdr_want, &got);
	if (err == 0) {
		err = redwood_bt_validate_patch_hdr(fw_type, hdr, got, st.size, &dnld_mode);
	}
	if (err != 0) {
		say("bt: invalid patch %s (%u B, type=%u, err=%d)\n", name, st.size, (unsigned)fw_type, err);
		bt_fat_stream_close(&st);
		return err;
	}

	uint32_t max_batch = redwood_bt_patch_batch_segs_w23(g_bt.baud_active, dnld_mode);
	uint8_t *batch_buf = NULL;
	uint32_t batch_cap = 0u;
	if (max_batch > 1u) {
		batch_cap = max_batch * (6u + QCA_MAX_TLV_SEG_SIZE);
		batch_buf = kalloc_data((vm_size_t)batch_cap, Z_WAITOK);
		if (batch_buf == NULL) {
			max_batch = 1u;
			batch_cap = 0u;
		}
	}

	while (sent < st.size) {
		if (__atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
			err = ECANCELED;
			break;
		}
		if (max_batch > 1u) {
			uint32_t batch_len = 0u;
			uint32_t batch_bytes = 0u;
			uint32_t batch_segs = 0u;

			while (batch_segs < max_batch && sent + batch_bytes < st.size) {
				uint32_t piece = st.size - (sent + batch_bytes);
				if (piece > QCA_MAX_TLV_SEG_SIZE) {
					piece = QCA_MAX_TLV_SEG_SIZE;
				}
				bool is_last = (sent + batch_bytes + piece == st.size) || (piece < QCA_MAX_TLV_SEG_SIZE);
				if (is_last) {
					break;
				}
				uint32_t pkt_len = 0u;
				err = bt_fat_stream_read(&st, sent + batch_bytes, seg_payload, piece, &got);
				if (err != 0 || got != piece) {
					err = err != 0 ? err : EIO;
					break;
				}
				err = redwood_bt_pack_tlv_segment(seg_payload, piece,
				    batch_buf + batch_len, batch_cap - batch_len, &pkt_len);
				if (err != 0) {
					break;
				}
				batch_len += pkt_len;
				batch_bytes += piece;
				batch_segs++;
			}
			if (err != 0) {
				break;
			}
			if (batch_segs > 0u) {
				if (!bt_se14_send(batch_buf, batch_len)) {
					err = EIO;
					break;
				}
				sent += batch_bytes;
				segs += batch_segs;
				continue;
			}
		}
		uint32_t piece = st.size - sent;
		if (piece > QCA_MAX_TLV_SEG_SIZE) {
			piece = QCA_MAX_TLV_SEG_SIZE;
		}
		bool last = (sent + piece == st.size) || (piece < QCA_MAX_TLV_SEG_SIZE);
		bool want_ack = (dnld_mode == QCA_SKIP_EVT_NONE) || last;
		uint32_t pkt_len = 0;

		err = bt_fat_stream_read(&st, sent, seg_payload, piece, &got);
		if (err != 0 || got != piece) {
			err = err != 0 ? err : EIO;
			break;
		}
		err = redwood_bt_pack_tlv_segment(seg_payload, piece, hci_pkt, sizeof(hci_pkt), &pkt_len);
		if (err != 0) {
			break;
		}
		if (!bt_se14_send(hci_pkt, pkt_len)) {
			err = EIO;
			break;
		}
		if (want_ack) {
			uint32_t n = 0;
			for (unsigned tries = 0; tries < 16u; tries++) {
				n = bt_hci_read_event(ev, sizeof(ev), 2000u);
				if (n == 0) {
					break;
				}
				if (ev[1] == QCA_HCI_EVT_CMD_COMPLETE && n >= 8u &&
				    bt_le16(ev + 4) == QCA_EDL_PATCH_CMD_OPCODE) {
					break;
				}
			}
			if (n < 8u || ev[6] != QCA_EDL_CMD_REQ_RES_EVT || ev[7] != QCA_EDL_PATCH_TLV_REQ_CMD) {
				say("bt: %s seg %u @%u ack fail (n=%u)\n", name, segs, sent, n);
				err = n == 0 ? ETIMEDOUT : EIO;
				break;
			}
		}
		sent += piece;
		segs++;
	}

	if (batch_buf != NULL) {
		kfree_data(batch_buf, (vm_size_t)batch_cap);
	}
	bt_fat_stream_close(&st);
	if (err == 0) {
		strlcpy(g_bt.patch_name, name, sizeof(g_bt.patch_name));
		g_bt.patch_bytes = sent;
		g_bt.patch_segs = segs;
		g_bt.patch_dnld_mode = dnld_mode;
	}
	return err;
}

/* Read NVM (.bXX / .bin) from /dev/rufs_bluetooth_b /image/, patch tags, and send. */
static int BT_COLD
bt_download_nvm(const char *name, uint8_t qca_baud_code)
{
	struct bt_fat_stream st;
	struct redwood_bt_nvm_info ninfo;
	uint8_t *blob = NULL;
	uint8_t hci_pkt[6u + QCA_MAX_TLV_SEG_SIZE];
	uint8_t ev[64];
	uint32_t got = 0, sent = 0, segs = 0;
	int err;

	err = bt_fat_stream_open(name, &st, BT_NVM_MAX_FILE_SZ);
	if (err != 0) {
		return err;
	}
	blob = kalloc_data((vm_size_t)st.size, Z_WAITOK);
	if (blob == NULL) {
		bt_fat_stream_close(&st);
		return ENOMEM;
	}
	err = bt_fat_stream_read(&st, 0, blob, st.size, &got);
	bt_fat_stream_close(&st);
	if (err != 0 || got != st.size) {
		kfree_data(blob, (vm_size_t)st.size);
		return err != 0 ? err : EIO;
	}

	uint8_t derived[6], derived_le[6];
	redwood_bt_derive_fallback_bdaddr(&g_bt.ver, derived);
	for (unsigned i = 0; i < 6u; i++) {
		derived_le[i] = derived[5u - i];
	}

	err = redwood_bt_patch_nvm_blob(blob, st.size, qca_baud_code, true, true, derived_le, &ninfo);
	if (err != 0) {
		say("bt: NVM %s invalid TLV header/tags (err=%d)\n", name, err);
		kfree_data(blob, (vm_size_t)st.size);
		return err;
	}

	while (sent < st.size) {
		if (__atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
			err = ECANCELED;
			break;
		}
		uint32_t piece = st.size - sent;
		if (piece > QCA_MAX_TLV_SEG_SIZE) {
			piece = QCA_MAX_TLV_SEG_SIZE;
		}
		uint32_t pkt_len = 0;
		err = redwood_bt_pack_tlv_segment(blob + sent, piece, hci_pkt, sizeof(hci_pkt), &pkt_len);
		if (err != 0) {
			break;
		}
		if (!bt_se14_send(hci_pkt, pkt_len)) {
			err = EIO;
			break;
		}
		uint32_t n = 0;
		for (unsigned tries = 0; tries < 16u; tries++) {
			n = bt_hci_read_event(ev, sizeof(ev), 2000u);
			if (n == 0) {
				break;
			}
			if (ev[1] == QCA_HCI_EVT_CMD_COMPLETE && n >= 8u &&
			    bt_le16(ev + 4) == QCA_EDL_PATCH_CMD_OPCODE) {
				break;
			}
		}
		if (n < 8u || ev[6] != QCA_EDL_CMD_REQ_RES_EVT || ev[7] != QCA_EDL_PATCH_TLV_REQ_CMD) {
			say("bt: NVM %s seg %u @%u ack fail (n=%u)\n", name, segs, sent, n);
			err = n == 0 ? ETIMEDOUT : EIO;
			break;
		}
		sent += piece;
		segs++;
	}

	kfree_data(blob, (vm_size_t)st.size);
	if (err == 0) {
		strlcpy(g_bt.nvm_name, name, sizeof(g_bt.nvm_name));
		g_bt.nvm_bytes = sent;
		g_bt.nvm_segs = segs;
		g_bt.nvm_info = ninfo;
	}
	return err;
}

static void BT_COLD
bt_run_le_scan(uint32_t seconds)
{
	static const uint8_t mask[8] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f };
	static const uint8_t params[7] = { 0x01, 0x30, 0x00, 0x30, 0x00, 0x00, 0x00 };
	uint8_t on[2] = { 1, 0 }, ev[260], seen[16][6];
	uint32_t n, unique = 0, reports = 0;
	uint64_t end, span;

	(void)bt_hci_cmd(QCA_HCI_OP_SET_EVENT_MASK, mask, sizeof(mask), ev, sizeof(ev), 500u);
	n = bt_hci_cmd(QCA_HCI_OP_LE_SET_SCAN_PARAM, params, sizeof(params), ev, sizeof(ev), 500u);
	if (n < 7u || ev[6] != 0) {
		return;
	}
	n = bt_hci_cmd(QCA_HCI_OP_LE_SET_SCAN_ENABLE, on, sizeof(on), ev, sizeof(ev), 500u);
	if (n < 7u || ev[6] != 0) {
		return;
	}
	nanoseconds_to_absolutetime((uint64_t)seconds * NSEC_PER_SEC, &span);
	end = mach_absolute_time() + span;
	while (mach_absolute_time() < end && !__atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
		uint32_t got = bt_hci_read_event(ev, sizeof(ev), 200u);
		if (got < 5u || ev[1] != QCA_HCI_EVT_LE_META || ev[3] != 0x02u) {
			continue;
		}
		uint32_t count = ev[4], at = 5u;
		for (uint32_t r = 0; r < count && at + 9u <= got; r++) {
			const uint8_t *addr = ev + at + 2u;
			uint32_t dlen = ev[at + 8u];
			bool known = false;

			reports++;
			for (uint32_t k = 0; k < unique; k++) {
				if (memcmp(seen[k], addr, 6u) == 0) {
					known = true;
					break;
				}
			}
			if (!known && unique < 16u) {
				memcpy(seen[unique++], addr, 6u);
			}
			at += 10u + dlen;
		}
	}
	on[0] = 0;
	(void)bt_hci_cmd(QCA_HCI_OP_LE_SET_SCAN_ENABLE, on, sizeof(on), ev, sizeof(ev), 500u);
	g_bt.le_reports = reports;
	g_bt.le_devices = unique;
	say("bt: LE scan (%u s): %u reports, %u unique devices\n", seconds, reports, unique);
}

/* ========================================================================== */
/* Stage 2 state machine: bring-up, clean power-down, shutdown/panic quiesce  */
/* ========================================================================== */

static void BT_COLD
bt_set_phase(const char *phase)
{
	strlcpy(g_bt.phase, phase, sizeof(g_bt.phase));
}

static void bt_stage3_notify_rx(void);
static void bt_stage3_on_ready(void);
static void bt_stage3_setup_plumbing(void);
static void bt_stage3_spawn_auto(void);
static void bt_stage3_parse_boot_overrides(bool *pass_all_vsc,
    uint16_t extra_fake[8], uint32_t *extra_fake_cnt,
    uint16_t short_ops[8], uint32_t *short_ops_cnt);

static void
bt_h4_ring_reset_locked(void)
{
	g_h4_in = 0;
	g_h4_out = 0;
	g_h4_out_in_frame_rem = 0;
	memset(&g_h4_rx_filter, 0, sizeof(g_h4_rx_filter));
	memset(&g_h4_link_tracker, 0, sizeof(g_h4_link_tracker));
	memset(&g_h4_rx_asm, 0, sizeof(g_h4_rx_asm));
	memset(&g_h4_tx_state, 0, sizeof(g_h4_tx_state));
	memset(&g_h4_tx_cmd_reasm, 0, sizeof(g_h4_tx_cmd_reasm));
	redwood_bt_adv_cache_clear_entries(&g_h4_adv_cache);
}

static void
bt_h4_ring_reset(void)
{
	lck_mtx_lock(&g_h4_lock);
	bt_h4_ring_reset_locked();
	lck_mtx_unlock(&g_h4_lock);
	__atomic_store_n(&g_bt_a2dp_last_at, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt.s3_scan_enabled, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt.s3_inq_active, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt.s3_scan_en_mode, 0u, __ATOMIC_RELEASE);
}

static void
bt_h4_push_synthetic(const uint8_t *ev, uint32_t ev_len)
{
	lck_mtx_lock(&g_h4_lock);
	if ((BT_H4_RING_CAP - (g_h4_in - g_h4_out)) >= ev_len) {
		redwood_bt_h4_ring_push(g_h4_ring, BT_H4_RING_CAP, &g_h4_in, ev, ev_len);
		uint32_t used_after = g_h4_in - g_h4_out;
		if (used_after > g_bt.s3_h4_ring_hwm) {
			g_bt.s3_h4_ring_hwm = used_after;
		}
	} else {
		g_bt.s3_h4_dropped += ev_len;
	}
	__atomic_add_fetch(&g_bt.s3_vsc_answered, 1u, __ATOMIC_RELAXED);
	lck_mtx_unlock(&g_h4_lock);
	__atomic_store_n(&g_bt_last_io_at, mach_absolute_time(), __ATOMIC_RELEASE);
	bt_stage3_notify_rx();
}

static bool
bt_vsc_try_answer(const uint8_t *pkt, uint32_t len)
{
	static bool parsed;
	static bool pass_all;
	static uint16_t extra_fake[8];
	static uint32_t extra_fake_cnt;
	static uint16_t short_ops[8];
	static uint32_t short_ops_cnt;
	static uint32_t logged;
	uint8_t ev[16];
	uint32_t ev_len = 0;

	if (!parsed) {
		parsed = true;
		bt_stage3_parse_boot_overrides(&pass_all, extra_fake, &extra_fake_cnt,
		    short_ops, &short_ops_cnt);
	}
	if (!redwood_bt_vsc_build_reply(pkt, len, pass_all,
	    extra_fake, extra_fake_cnt, short_ops, short_ops_cnt, ev, &ev_len)) {
		return false;
	}
	uint16_t op = (uint16_t)((uint16_t)pkt[1] | ((uint16_t)pkt[2] << 8));
	if (op == 0xff3eu || op == 0xff42u || op == 0xfff0u) {
		__atomic_add_fetch(&g_bt.s3_lpcore_vsc, 1u, __ATOMIC_RELAXED);
	}
	bt_h4_push_synthetic(ev, ev_len);
	if (logged++ < REDWOOD_BT_LOG_LOCAL_CC_MAX) {
		say("bt: s3 local CC for %#06x (plen=%u -> %u B)\n",
		    (unsigned)op, (unsigned)pkt[3], ev_len);
	}
	return true;
}

static void
bt_h4_observe_tx_cmd(const uint8_t *cmd, uint32_t len)
{
	static uint32_t scan_logged;
	static uint32_t inq_cmd_logged;
	static uint32_t scan_en_logged;
	static uint32_t name_logged;
	static uint32_t conn_logged;
	uint16_t op;
	uint8_t plen;

	if (cmd == NULL || len < 4u || cmd[0] != QCA_HCI_PKT_CMD) {
		return;
	}
	op = (uint16_t)((uint16_t)cmd[1] | ((uint16_t)cmd[2] << 8));
	plen = cmd[3];

	if (op == QCA_HCI_OP_LE_SET_SCAN_PARAM || op == QCA_HCI_OP_LE_SET_SCAN_ENABLE ||
	    op == QCA_HCI_OP_LE_SET_EXT_SCAN_PRM || op == QCA_HCI_OP_LE_SET_EXT_SCAN_ENA) {
		__atomic_add_fetch(&g_bt.s3_scan_cmds, 1u, __ATOMIC_RELAXED);
		if ((op == QCA_HCI_OP_LE_SET_SCAN_ENABLE || op == QCA_HCI_OP_LE_SET_EXT_SCAN_ENA) &&
		    len >= 5u) {
			__atomic_store_n(&g_bt.s3_scan_enabled, cmd[4], __ATOMIC_RELEASE);
			if (cmd[4] != 0u) {
				/* Fresh LE scan start: flush dedup table so every nearby peer reports immediately */
				lck_mtx_lock(&g_h4_lock);
				redwood_bt_adv_cache_clear_entries(&g_h4_adv_cache);
				lck_mtx_unlock(&g_h4_lock);
			}
		}
		if (scan_logged < REDWOOD_BT_LOG_SCAN_CMD_MAX) {
			scan_logged++;
			say("bt: s3 std LE scan cmd %#06x (plen=%u, p0=%#x, p1=%#x)\n",
			    (unsigned)op, (unsigned)plen,
			    len >= 5u ? (unsigned)cmd[4] : 0u,
			    len >= 6u ? (unsigned)cmd[5] : 0u);
		}
	} else if (op == QCA_HCI_OP_INQUIRY || op == QCA_HCI_OP_INQUIRY_CANCEL) {
		__atomic_add_fetch(&g_bt.s3_inq_cmds, 1u, __ATOMIC_RELAXED);
		__atomic_store_n(&g_bt.s3_inq_active, (op == QCA_HCI_OP_INQUIRY) ? 1u : 0u, __ATOMIC_RELEASE);
		if (inq_cmd_logged < REDWOOD_BT_LOG_INQ_CMD_MAX) {
			inq_cmd_logged++;
			if (op == QCA_HCI_OP_INQUIRY && len >= 9u) {
				say("bt: s3 Classic Inquiry (0x0401): lap=%02x%02x%02x len=%u nresp=%u\n",
				    (unsigned)cmd[6], (unsigned)cmd[5], (unsigned)cmd[4],
				    (unsigned)cmd[7], (unsigned)cmd[8]);
			} else {
				say("bt: s3 Classic Inquiry cmd %#06x (plen=%u)\n",
				    (unsigned)op, (unsigned)plen);
			}
		}
	} else if (op == QCA_HCI_OP_WRITE_SCAN_ENABLE && len >= 5u) {
		__atomic_store_n(&g_bt.s3_scan_en_mode, cmd[4], __ATOMIC_RELEASE);
		if (scan_en_logged < REDWOOD_BT_LOG_SCAN_EN_MAX) {
			scan_en_logged++;
			say("bt: s3 Write_Scan_Enable (0x0c1a): mode=%#x\n", (unsigned)cmd[4]);
		}
	} else if (op == QCA_HCI_OP_WRITE_LOCAL_NAME && len > 4u && name_logged < REDWOOD_BT_LOG_LOCAL_NAME_MAX) {
		char nm[48];
		uint32_t raw_n = 0;
		while (4u + raw_n < len && cmd[4u + raw_n] != '\0') {
			raw_n++;
		}
		redwood_bt_sanitize_log_name(cmd + 4u, raw_n, nm, sizeof(nm));
		name_logged++;
		say("bt: s3 Write_Local_Name (0x0c13): nm_len=%u nm=\"%s\"\n", (unsigned)raw_n, nm);
	} else if (op == QCA_HCI_OP_RESET) {
		uint32_t resets = __atomic_add_fetch(&g_bt.s3_hci_resets, 1u, __ATOMIC_RELAXED);
		lck_mtx_lock(&g_h4_lock);
		redwood_bt_rx_filter_clear_links(&g_h4_rx_filter);
		redwood_bt_link_tracker_clear_links(&g_h4_link_tracker);
		g_h4_tx_state.a2dp_codec = REDWOOD_BT_A2DP_CODEC_NONE;
		g_h4_tx_state.has_a2dp_handle = 0u;
		g_h4_tx_state.a2dp_acl_handle = 0u;
		redwood_bt_adv_cache_clear_entries(&g_h4_adv_cache);
		lck_mtx_unlock(&g_h4_lock);
		__atomic_store_n(&g_bt_a2dp_last_at, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bt.s3_scan_enabled, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bt.s3_inq_active, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bt.s3_scan_en_mode, 0u, __ATOMIC_RELEASE);
		if (resets <= REDWOOD_BT_LOG_HCI_RESET_MAX) {
			say("bt: s3 host HCI_Reset (0x0c03) #%u (cleared active ACL/SCO/ISO handles)\n",
			    resets);
		}
	} else if (op == QCA_HCI_OP_SNIFF_MODE || op == QCA_HCI_OP_WR_LINK_POLICY ||
	    op == QCA_HCI_OP_WR_DEF_LINK_POLICY) {
		__atomic_add_fetch(&g_bt.s3_hid_policy_cmds, 1u, __ATOMIC_RELAXED);
	} else if (op == QCA_HCI_OP_CREATE_CONN || op == QCA_HCI_OP_DISCONNECT ||
	    op == QCA_HCI_OP_SETUP_SYNC_CONN || op == QCA_HCI_OP_ACCEPT_SYNC_CONN ||
	    op == QCA_HCI_OP_ENH_SETUP_SYNC || op == QCA_HCI_OP_ENH_ACCEPT_SYNC ||
	    op == QCA_HCI_OP_WR_SCO_FLOW_CTL || op == QCA_HCI_OP_LE_CREATE_CONN ||
	    op == QCA_HCI_OP_LE_EXT_CREATE_CONN || op == QCA_HCI_OP_LE_CREATE_CIS) {
		if (op == QCA_HCI_OP_SETUP_SYNC_CONN || op == QCA_HCI_OP_ACCEPT_SYNC_CONN ||
		    op == QCA_HCI_OP_ENH_SETUP_SYNC || op == QCA_HCI_OP_ENH_ACCEPT_SYNC ||
		    op == QCA_HCI_OP_WR_SCO_FLOW_CTL || op == QCA_HCI_OP_LE_CREATE_CIS) {
			__atomic_add_fetch(&g_bt.s3_audio_cmds, 1u, __ATOMIC_RELAXED);
		}
		if (conn_logged < REDWOOD_BT_LOG_CONN_CMD_MAX) {
			conn_logged++;
			say("bt: s3 conn/audio HCI cmd %#06x (plen=%u)\n", (unsigned)op, (unsigned)plen);
		}
	}
}

static bool
bt_h4_send_chip(const uint8_t *p, uint32_t n)
{
	bool ok = false;
	bool rx_pulled = false;

	if (p == NULL || n == 0) {
		return false;
	}
	if (!__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE)) {
		__atomic_add_fetch(&g_bt.s3_tx_not_ready, 1u, __ATOMIC_RELAXED);
		return false;
	}
	lck_mtx_lock(&g_bt_lock);
	if (__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) &&
	    g_bt.state == REDWOOD_BT_STATE_READY && g_se14 != 0) {
		lck_mtx_lock(&g_h4_lock);
		uint32_t f_before = g_h4_rx_asm.frames_ok;
		lck_mtx_unlock(&g_h4_lock);

		ok = bt_se14_send(p, n);

		lck_mtx_lock(&g_h4_lock);
		rx_pulled = (g_h4_rx_asm.frames_ok != f_before) && (g_h4_in != g_h4_out);
		lck_mtx_unlock(&g_h4_lock);
	}
	lck_mtx_unlock(&g_bt_lock);
	__atomic_store_n(&g_bt_last_io_at, mach_absolute_time(), __ATOMIC_RELEASE);
	if (rx_pulled) {
		bt_stage3_notify_rx();
	}
	return ok;
}

/*
 * Dispatch H4 TX bytes from iOS bluetoothd (Skywalk kpipe, kctl socket, or cdev):
 *   - Uses stateful redwood_bt_h4_tx_step() across all 4 TX H4 types (0x01/0x02/0x03/0x05)
 *     so coalesced [ACL][VSC] writes still intercept the VSC cleanly while multi-chunk
 *     split A2DP/HID ACL payloads starting with 0x01 are NEVER falsely intercepted.
 *   - Forwards all standard HCI commands and ACL/SCO/ISO frames verbatim to QCC2072.
 */
static int g_bt_pump_event;
static volatile uint32_t g_bt_pump_wake_pending;

static void
bt_pump_wake(void)
{
	if (!ml_get_interrupts_enabled()) {
		return;
	}
	if (__atomic_exchange_n(&g_bt_pump_wake_pending, 1u, __ATOMIC_ACQ_REL) == 0u) {
#ifdef KERNEL
		thread_wakeup((event_t)&g_bt_pump_event);
#else
		(void)g_bt_pump_event;
#endif
	}
}

static bool
bt_h4_dispatch_tx(const uint8_t *p, uint32_t n)
{
	uint32_t off = 0;
	bool all_ok = true;

	if (p == NULL || n == 0) {
		return false;
	}
	while (off < n) {
		const uint8_t *cur = p + off;
		uint32_t rem = n - off;
		uint32_t span = 0;
		bool is_cmd = false;
		bool cmd_buffered = false;
		bool was_cont = false;
		uint8_t reasm_cmd[REDWOOD_BT_H4_CMD_MAX_LEN];
		uint32_t reasm_len = 0;

		lck_mtx_lock(&g_h4_lock);
		was_cont = (g_h4_tx_state.rem_bytes > 0 || g_h4_tx_state.hdr_got > 0 || g_h4_tx_cmd_reasm.active);
		bool stepped = redwood_bt_h4_tx_step_ex(&g_h4_tx_state, &g_h4_tx_cmd_reasm, cur, rem,
		    &span, &is_cmd, &cmd_buffered, reasm_cmd, &reasm_len);
		lck_mtx_unlock(&g_h4_lock);
		if (!stepped || span == 0) {
			break;
		}
		if (cmd_buffered) {
			off += span;
			continue;
		}
		if (is_cmd) {
			const uint8_t *cmd_ptr = (reasm_len > 0u) ? reasm_cmd : cur;
			uint32_t cmd_n = (reasm_len > 0u) ? reasm_len : span;
			if (!bt_vsc_try_answer(cmd_ptr, cmd_n)) {
				bt_h4_observe_tx_cmd(cmd_ptr, cmd_n);
				if (!bt_h4_send_chip(cmd_ptr, cmd_n)) {
					all_ok = false;
				}
			}
		} else {
			uint8_t a2dp_codec = REDWOOD_BT_A2DP_CODEC_NONE;
			if (!was_cont && cur[0] == QCA_HCI_PKT_ACL &&
			    redwood_bt_inspect_acl_audio(cur, span, &a2dp_codec)) {
				uint16_t acl_h = bt_le16(cur + 1u) & 0x0fffu;
				lck_mtx_lock(&g_h4_lock);
				g_h4_tx_state.a2dp_pkts++;
				g_h4_tx_state.a2dp_codec = a2dp_codec;
				if (bt_handle_list_contains(g_h4_rx_filter.acl_handles,
				    g_h4_rx_filter.acl_handle_cnt, REDWOOD_BT_MAX_ACL_HANDLES, acl_h)) {
					g_h4_tx_state.a2dp_acl_handle = acl_h;
					g_h4_tx_state.has_a2dp_handle = 1u;
				} else {
					g_h4_tx_state.has_a2dp_handle = 0u;
				}
				lck_mtx_unlock(&g_h4_lock);
				__atomic_store_n(&g_bt_a2dp_last_at, mach_absolute_time(), __ATOMIC_RELEASE);
			}
			if (!bt_h4_send_chip(cur, span)) {
				all_ok = false;
			}
		}
		off += span;
	}
	__atomic_store_n(&g_bt_last_io_at, mach_absolute_time(), __ATOMIC_RELEASE);
	bt_pump_wake();
	return all_ok;
}

bool
redwood_bt_sk_active(void)
{
	return __atomic_load_n(&g_bt_s3_owned, __ATOMIC_ACQUIRE) != 0;
}

void
redwood_bt_sk_put(const uint8_t *p, uint32_t n)
{
	if (p == NULL || n == 0) {
		return;
	}
	__atomic_add_fetch(&g_bt.s3_sk_tx_pkts, 1u, __ATOMIC_RELAXED);
	__atomic_add_fetch(&g_bt.s3_sk_tx_bytes, n, __ATOMIC_RELAXED);
	(void)bt_h4_dispatch_tx(p, n);
}

uint32_t
redwood_bt_sk_take(uint8_t *p, uint32_t most)
{
	static uint32_t refused_logged;
	uint32_t taken = 0;
	uint32_t ref_before, ref_after;
	uint16_t ref_op = 0;
	uint8_t ref_st = 0;

	if (p == NULL || most == 0) {
		return 0;
	}
	lck_mtx_lock(&g_h4_lock);
	taken = redwood_bt_h4_ring_take_aligned(g_h4_ring, BT_H4_RING_CAP, g_h4_in,
	    &g_h4_out, &g_h4_out_in_frame_rem, p, most);
	ref_before = g_h4_rx_filter.refused_cnt;
	uint32_t disconn_before = g_h4_rx_filter.disconn_evts;
	uint32_t hwe_before = g_h4_rx_filter.hw_err_evts;
	bool clear_a2dp = false;
	if (taken != 0) {
		redwood_bt_filter_rx_stream_ex(&g_h4_rx_filter, &g_h4_link_tracker, p, taken);
		bool hwe_fired = (g_h4_rx_filter.hw_err_evts != hwe_before);
		bool same_burst_a2dp_disc = (g_h4_rx_filter.disconn_evts != disconn_before &&
		    g_h4_tx_state.has_a2dp_handle != 0u &&
		    (g_h4_rx_filter.last_disconn_handle == g_h4_tx_state.a2dp_acl_handle ||
		     redwood_bt_link_tracker_saw_disconn(&g_h4_link_tracker, g_h4_tx_state.a2dp_acl_handle)));
		bool a2dp_gone = hwe_fired || same_burst_a2dp_disc ||
		    (g_h4_rx_filter.acl_handle_cnt == 0) ||
		    (g_h4_tx_state.has_a2dp_handle != 0u &&
		     !bt_handle_list_contains(g_h4_rx_filter.acl_handles,
		         g_h4_rx_filter.acl_handle_cnt, REDWOOD_BT_MAX_ACL_HANDLES,
		         g_h4_tx_state.a2dp_acl_handle));
		if (a2dp_gone && (g_h4_tx_state.a2dp_codec != REDWOOD_BT_A2DP_CODEC_NONE ||
		    g_h4_tx_state.has_a2dp_handle != 0u)) {
			g_h4_tx_state.a2dp_codec = REDWOOD_BT_A2DP_CODEC_NONE;
			g_h4_tx_state.has_a2dp_handle = 0u;
			g_h4_tx_state.a2dp_acl_handle = 0u;
			clear_a2dp = true;
		}
	}
	ref_after = g_h4_rx_filter.refused_cnt;
	if (ref_after != ref_before) {
		ref_op = g_h4_rx_filter.last_refused_op;
		ref_st = g_h4_rx_filter.last_refused_st;
	}
	lck_mtx_unlock(&g_h4_lock);
	if (clear_a2dp) {
		__atomic_store_n(&g_bt_a2dp_last_at, 0ULL, __ATOMIC_RELEASE);
	}

	if (taken != 0) {
		__atomic_add_fetch(&g_bt.s3_sk_rx_bytes, taken, __ATOMIC_RELAXED);
		__atomic_store_n(&g_bt_last_io_at, mach_absolute_time(), __ATOMIC_RELEASE);
	}
	if (ref_after != ref_before && refused_logged < 40u) {
		refused_logged++;
		say("bt: s3 chip refused HCI cmd %#06x (status=%#04x, total=%u)\n",
		    (unsigned)ref_op, (unsigned)ref_st, ref_after);
	}
	return taken;
}

/* Cleanly lower BT_EN (0x58a), stop SE14, park TLMM gpio24..27; NEVER touches s7i! */
static int BT_COLD
bt_power_down_locked(bool send_preshutdown)
{
	int err = 0;

	/* Stop Stage 3 pump/Skywalk traffic before touching SE14 or BT_EN. */
	__atomic_store_n(&g_bt_serving, 0u, __ATOMIC_RELEASE);

	if (send_preshutdown && g_bt.state == REDWOOD_BT_STATE_READY && g_se14 != 0 &&
	    !__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE)) {
		uint8_t ev[32];
		(void)bt_hci_cmd(QCA_PRE_SHUTDOWN_CMD_OPCODE, NULL, 0, ev, sizeof(ev), 100u);
		bt_sleep_ms(10u);
	}
	bt_se14_stop_m_cmd();
	bt_se14_stop_s_cmd();
	if (g_bt.bten_found && g_bt.bten_writable) {
		err = bt_bten_set(false);
	}
	bt_pins_park();
	g_rx_len = 0;
	bt_h4_ring_reset();
	if (err == 0) {
		g_bt.state = REDWOOD_BT_STATE_OFF;
		g_bt.last_err = 0;
		bt_set_phase("off");
	} else {
		g_bt.last_err = err;
		bt_set_phase("off_err");
	}
	say("bt: powered down (BT_EN=0 only, s7i/shared_rails untouched, err=%d)\n", err);
	return err;
}

static bool BT_COLD
bt_power_on_and_handshake_115200(uint32_t *os_out, struct redwood_bt_edl_version *ver_out)
{
	static const uint32_t os_list[2] = { 16u, 32u };
	uint8_t ev[64];

	/* Wave-23: True cold boot where BT_EN (0x58a) is already physically LOW/disabled (>15 s
	 * discharged) uses a 10 ms pulse; warm resets/retries/fallback keep full 100 ms discharge.
	 * Read-only SPMI observer check; NEVER touches s7i or 0x41. */
	bool cold_already_low = false;
	if (g_bt.power_up_cnt == 0u && bt_spmi_init()) {
		uint8_t cur_out = 0xffu, cur_en = 0xffu;
		if (bt_spmi_read(g_bt.bten_apid, REDWOOD_BT_PMIC_REG_OUT_SRC, &cur_out, 1u) == 0 &&
		    bt_spmi_read(g_bt.bten_apid, REDWOOD_BT_PMIC_REG_ENABLE, &cur_en, 1u) == 0) {
			if ((cur_out & 0x80u) == 0u || (cur_en & 0x80u) == 0u) {
				cold_already_low = true;
			}
		}
	}
	if (bt_bten_set(false) != 0) {
		return false;
	}
	bt_sleep_ms(redwood_bt_bten_reset_pulse_ms_w23(cold_already_low));
	if (bt_bten_set(true) != 0) {
		return false;
	}
	bt_pins_activate();

	for (unsigned attempt = 0; attempt < 2u; attempt++) {
		struct redwood_bt_uart_clk_cfg cfg;
		uint32_t os = os_list[attempt];
		unsigned max_probes = redwood_bt_handshake_probe_count_w23(attempt);
		uint32_t settle_ms = redwood_bt_handshake_settle_ms(attempt);

		if (!redwood_bt_calc_baud_cfg(115200u, os, &cfg)) {
			continue;
		}
		if (bt_se14_setup(&cfg) != 0) {
			return false;
		}
		if (attempt == 0u && !g_bt_fat.ready && !g_bt_fat.probed) {
			/* Overlap read-only /dev/rufs_bluetooth_b FAT16 mount with ROM boot settle */
			uint64_t t_mount0 = mach_absolute_time();
			(void)bt_fat_ensure_mounted();
			uint64_t t_mount1 = mach_absolute_time();
			uint64_t mount_ns = 0ULL;
			if (t_mount1 > t_mount0) {
				absolutetime_to_nanoseconds(t_mount1 - t_mount0, &mount_ns);
			}
			settle_ms = redwood_bt_remaining_settle_ms_w23(settle_ms,
			    (uint32_t)(mount_ns / NSEC_PER_MSEC));
		}
		if (settle_ms != 0u) {
			bt_sleep_ms(settle_ms);
		}
		(void)bt_se14_pull();
		g_rx_len = 0;

		for (unsigned p = 0; p < max_probes; p++) {
			if (bt_qca_read_version_timeout(ver_out,
			    redwood_bt_handshake_probe_timeout_ms(attempt, p))) {
				*os_out = os;
				return true;
			}
			if (__atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
				return false;
			}
		}
		/* Retry after HCI_RESET in case ROM requires an initial reset */
		(void)bt_hci_cmd(QCA_HCI_OP_RESET, NULL, 0, ev, sizeof(ev), 300u);
		if (bt_qca_read_version(ver_out)) {
			*os_out = os;
			return true;
		}
	}
	return false;
}

static void BT_COLD
bt_stage2_worker(void *param, __unused wait_result_t wres)
{
	uint32_t mode = (uint32_t)(uintptr_t)param;
	uint32_t os = 16u;
	uint32_t target_baud = 3200000u;
	uint8_t active_baud_code = QCA_BAUDRATE_115200;
	uint8_t ev[260];
	char name_tlv[32], name_mbn[32], name_bid[32], name_def[32];
	struct redwood_bt_uart_clk_cfg chk_cfg;
	unsigned max_attempts = (mode == REDWOOD_BT_CTL_RO_REFRESH ||
	    mode == REDWOOD_BT_CTL_FORCE_3200K) ? 1u : 2u;
	unsigned attempt = 0;
	int err = 0;

	uint64_t bringup_start = mach_absolute_time();

	if (PE_parse_boot_argn("nx789j_bt_baud", &target_baud, sizeof(target_baud))) {
		if (!redwood_bt_calc_baud_cfg(target_baud, 16u, &chk_cfg)) {
			target_baud = 3200000u;
		}
	}

	lck_mtx_lock(&g_bt_lock);
	__atomic_store_n(&g_bt_serving, 0u, __ATOMIC_RELEASE);
	g_bt.last_mode = mode;

retry_attempt:
	err = 0;
	os = 16u;
	active_baud_code = QCA_BAUDRATE_115200;
	g_bt.state = REDWOOD_BT_STATE_PROBING;
	g_bt.last_err = 0;
	g_bt.ver_ok = false;
	g_bt.bid_ok = false;
	g_bt.hci_reset_ok = false;
	g_bt.local_ver_ok = false;
	g_bt.bdaddr_ok = false;
	g_bt.bdaddr_derived = false;
	g_bt.peri_baud_ok = false;
	g_bt.baud_fallback_115200 = false;
	g_bt.build_info[0] = '\0';
	g_bt.patch_name[0] = '\0';
	g_bt.nvm_name[0] = '\0';
	g_bt.bringup_hs_ms = 0u;
	g_bt.bringup_fw_ms = 0u;
	g_bt.bringup_nvm_ms = 0u;
	g_bt.bringup_post_ms = 0u;
	g_bt.s2_rx_resyncs = 0u;
	bt_set_phase("init");

	if (!bt_map_soc_regs() || !bt_spmi_init()) {
		err = ENXIO;
		bt_set_phase("spmi_init");
		goto fail;
	}

	if (mode == REDWOOD_BT_CTL_RO_REFRESH) {
		(void)bt_fat_ensure_mounted();
		g_bt.sw_ctrl_level = mmio_rd32(g_tlmm + 0x1000UL * REDWOOD_BT_GPIO_SW_CTRL + 4UL) & 1u;
		g_bt.state = REDWOOD_BT_STATE_IDLE;
		bt_set_phase("ro_done");
		goto out;
	}

	/* Phase 1: Power on BT_EN + 115200 handshake + EDL_PATCH_VER_REQ */
	bt_set_phase("handshake_115200");
	if (!bt_power_on_and_handshake_115200(&os, &g_bt.ver)) {
		err = ETIMEDOUT;
		goto fail;
	}
	g_bt.ver_ok = true;

	/*
	 * Phase 2: Baudrate policy (A2DP/HFP requires >115200 bps; zero-regression fallback):
	 *   - ctl=2, nx789j_bt_baud=115200, or retry attempt > 0: stay at proven 115200 bps.
	 *   - Peach/Ganges silicon (soc=0x40210200 rom=0x200 prod=0x21, ctl!=5): switch UART
	 *     to target_baud (default 3.2 Mbps) via PERI generic set-baud (0x31 00 f1 ff 02 02)
	 *     with automatic BT_EN-only (zero s7i) 115200 bps fallback on silence or error.
	 *   - Non-Peach silicon (or diagnostic ctl=5): switch via legacy 0xFC48 with automatic
	 *     BT_EN-only 115200 bps fallback on silence.
	 */
	if (mode == REDWOOD_BT_CTL_UP_115200 || target_baud == 115200u || attempt > 0u) {
		if (attempt > 0u) {
			say("bt: Stage 2 retry attempt %u -> forcing safe 115200 bps\n", attempt + 1u);
			g_bt.baud_fallback_115200 = true;
		}
		active_baud_code = QCA_BAUDRATE_115200;
	} else if (g_bt.ver.peach_no_fc48 && mode != REDWOOD_BT_CTL_FORCE_3200K) {
		bt_set_phase("baud_peri");
		if (redwood_bt_calc_baud_cfg(target_baud, os, &chk_cfg) &&
		    bt_qca_switch_baud_peri(target_baud, os)) {
			g_bt.peri_baud_ok = true;
			active_baud_code = chk_cfg.qca_baud_code;
		} else {
			/* Safe recovery: cycle ONLY BT_EN (never s7i!) and continue at 115200 bps */
			say("bt: Peach PERI %u bps silent -> recovering at 115200 bps (BT_EN cycle only)\n",
			    target_baud);
			g_bt.baud_fallback_115200 = true;
			bt_set_phase("baud_fallback_115200");
			if (!bt_power_on_and_handshake_115200(&os, &g_bt.ver)) {
				err = ETIMEDOUT;
				goto fail;
			}
			active_baud_code = QCA_BAUDRATE_115200;
		}
	} else {
		uint32_t probe_baud = (mode == REDWOOD_BT_CTL_FORCE_3200K) ? 3200000u : target_baud;
		bt_set_phase("baud_3200000");
		if (redwood_bt_calc_baud_cfg(probe_baud, os, &chk_cfg) &&
		    bt_qca_switch_baud(probe_baud, os)) {
			active_baud_code = chk_cfg.qca_baud_code;
		} else {
			/* Safe recovery: cycle ONLY BT_EN (never s7i!) and continue at 115200 bps */
			say("bt: recovering at 115200 bps after 3.2M mismatch (BT_EN cycle only)\n");
			g_bt.baud_fallback_115200 = true;
			bt_set_phase("baud_fallback_115200");
			if (!bt_power_on_and_handshake_115200(&os, &g_bt.ver)) {
				err = ETIMEDOUT;
				goto fail;
			}
			active_baud_code = QCA_BAUDRATE_115200;
		}
	}

	/* Phase 3: Zero-ramdisk streaming rampatch download from /dev/rufs_bluetooth_b /image/ */
	uint64_t t_fw0 = mach_absolute_time();
	{
		uint64_t hs_ns = 0ULL;
		if (t_fw0 >= bringup_start) {
			absolutetime_to_nanoseconds(t_fw0 - bringup_start, &hs_ns);
		}
		g_bt.bringup_hs_ms = (uint32_t)(hs_ns / NSEC_PER_MSEC);
	}
	bt_set_phase("fw_patch");
	redwood_bt_format_fw_names("gng", g_bt.ver.rom_ver_byte, 0,
	    name_tlv, sizeof(name_tlv), name_mbn, sizeof(name_mbn), NULL, 0, NULL, 0);
	err = bt_stream_download_patch(name_tlv, QCA_TLV_TYPE_PATCH);
	if (err == ENOENT) {
		err = bt_stream_download_patch(name_mbn, QCA_ELF_TYPE_PATCH);
	}
	if (err != 0) {
		goto fail;
	}
	bt_sleep_ms(10u);
	uint64_t t_nvm0 = mach_absolute_time();
	{
		uint64_t fw_ns = 0ULL;
		if (t_nvm0 >= t_fw0) {
			absolutetime_to_nanoseconds(t_nvm0 - t_fw0, &fw_ns);
		}
		g_bt.bringup_fw_ms = (uint32_t)(fw_ns / NSEC_PER_MSEC);
	}

	/* Phase 4: Read board ID + download matched NVM (override -> bid -> Peach prod b24 -> .bin) */
	bt_set_phase("fw_board_id");
	memset(g_bt.bid_raw, 0, sizeof(g_bt.bid_raw));
	g_bt.bid_raw_len = 0;
	g_bt.bid_ok = bt_qca_read_board_id(&g_bt.board_id, g_bt.bid_raw, &g_bt.bid_raw_len);

	bt_set_phase("fw_nvm");
	{
		char nvm_ov[16];
		nvm_ov[0] = '\0';
		if (g_bt.nvm_override[0] != '\0') {
			strlcpy(nvm_ov, g_bt.nvm_override, sizeof(nvm_ov));
		} else {
			char ba_ov[16];
			memset(ba_ov, 0, sizeof(ba_ov));
			if (PE_parse_boot_argn("nx789j_bt_nvm", ba_ov, sizeof(ba_ov) - 1u) &&
			    redwood_bt_nvm_ext_valid(ba_ov)) {
				strlcpy(nvm_ov, ba_ov, sizeof(nvm_ov));
			}
		}
		redwood_bt_select_nvm_candidates("gng", g_bt.ver.soc_id, g_bt.ver.rom_ver_byte,
		    g_bt.bid_ok ? g_bt.board_id : 0u, nvm_ov[0] != '\0' ? nvm_ov : NULL,
		    name_bid, sizeof(name_bid), name_def, sizeof(name_def));
	}
	err = ENOENT;
	if (name_bid[0] != '\0') {
		err = bt_download_nvm(name_bid, active_baud_code);
	}
	if (err == ENOENT && name_def[0] != '\0') {
		err = bt_download_nvm(name_def, active_baud_code);
	}
	if (err != 0) {
		goto fail;
	}
	uint64_t t_post0 = mach_absolute_time();
	{
		uint64_t nvm_ns = 0ULL;
		if (t_post0 >= t_nvm0) {
			absolutetime_to_nanoseconds(t_post0 - t_nvm0, &nvm_ns);
		}
		g_bt.bringup_nvm_ms = (uint32_t)(nvm_ns / NSEC_PER_MSEC);
	}

	/* Phase 5: Post-NVM settle + quiescent VSE drain + Disable SoC logging + HCI_RESET (Wave-24) */
	bt_set_phase("hci_post");
	{
		static const uint8_t disable_log[2] = { QCA_DISABLE_LOGGING_SUB_OP, 0x00u };
		bt_sleep_ms(REDWOOD_BT_POST_NVM_SETTLE_MS);
		(void)bt_hci_drain_quiet_w24(REDWOOD_BT_POST_DLOG_QUIET_MS, 25u);
		uint32_t dlog_n = bt_hci_cmd(QCA_DISABLE_LOGGING_OPCODE, disable_log, sizeof(disable_log),
		    ev, sizeof(ev), 200u);
		if (dlog_n == 0u && !__atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
			bt_sleep_ms(15u);
			(void)bt_hci_drain_quiet_w24(REDWOOD_BT_POST_DLOG_QUIET_MS, 20u);
			(void)bt_hci_cmd(QCA_DISABLE_LOGGING_OPCODE, disable_log, sizeof(disable_log),
			    ev, sizeof(ev), 200u);
		}
		(void)bt_hci_drain_quiet_w24(REDWOOD_BT_POST_DLOG_QUIET_MS, 20u);
	}
	{
		uint32_t n = 0;
		for (unsigned r = 0; r < 2u; r++) {
			memset(ev, 0, 16u);
			n = bt_hci_cmd(QCA_HCI_OP_RESET, NULL, 0, ev, sizeof(ev),
			    redwood_bt_hci_reset_timeout_ms_w24(r));
			if (n >= 7u && ev[6] == 0x00u) {
				break;
			}
			say("bt: HCI_RESET try %u/%u failed (n=%u ev1=%#x st=%#x)\n",
			    r + 1u, 2u, n, (unsigned)ev[1], (unsigned)ev[6]);
			if (r == 0 && !__atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE)) {
				bt_sleep_ms(redwood_bt_hci_reset_backoff_ms_w24());
				(void)bt_hci_drain_quiet_w24(REDWOOD_BT_POST_DLOG_QUIET_MS, 20u);
			}
		}
		if (n < 7u || ev[6] != 0x00u) {
			err = EIO;
			bt_set_phase("hci_reset");
			goto fail;
		}
		g_bt.hci_reset_ok = true;
	}
	{
		uint8_t sub = QCA_EDL_GET_BUILD_INFO_CMD;
		uint32_t n = bt_hci_cmd(QCA_EDL_PATCH_CMD_OPCODE, &sub, 1u, ev, sizeof(ev), 500u);
		(void)redwood_bt_parse_edl_build_info(ev, n, g_bt.build_info, sizeof(g_bt.build_info));
	}
	{
		uint32_t n = bt_hci_cmd(QCA_HCI_OP_READ_LOCAL_VER, NULL, 0, ev, sizeof(ev), 500u);
		if (!redwood_bt_parse_hci_local_ver(ev, n, &g_bt.local_ver)) {
			err = EIO;
			bt_set_phase("hci_local_ver");
			goto fail;
		}
		g_bt.local_ver_ok = true;
	}
	{
		uint32_t n = bt_hci_cmd(QCA_HCI_OP_READ_BD_ADDR, NULL, 0, ev, sizeof(ev), 500u);
		bool is_ph = false;
		if (!redwood_bt_parse_hci_bdaddr(ev, n, g_bt.bdaddr_disp, &is_ph)) {
			err = EIO;
			bt_set_phase("hci_bdaddr");
			goto fail;
		}
		uint8_t derived[6];
		redwood_bt_derive_fallback_bdaddr(&g_bt.ver, derived);
		if (!is_ph && g_bt.nvm_info.has_bdaddr_tag) {
			uint8_t nvm_disp[6];
			for (unsigned i = 0; i < 6u; i++) {
				nvm_disp[i] = g_bt.nvm_info.nvm_bdaddr_le[5u - i];
			}
			if (memcmp(g_bt.bdaddr_disp, nvm_disp, 6u) == 0) {
				is_ph = true;
			}
		}
		g_bt.bdaddr_ok = true;
		g_bt.bdaddr_is_default = is_ph;
		if (g_bt.nvm_info.patched_bdaddr_tag && memcmp(g_bt.bdaddr_disp, derived, 6u) == 0) {
			g_bt.bdaddr_derived = true;
			g_bt.bdaddr_is_default = false;
		} else if (is_ph) {
			/* Fallback: program deterministic unicast MAC via QCA 0xFC14 if NVM lacked Tag 2 */
			uint8_t mac_le[6];
			for (unsigned i = 0; i < 6u; i++) {
				mac_le[i] = derived[5u - i];
			}
			uint32_t wn = bt_hci_cmd(QCA_WRITE_BD_ADDR_OPCODE, mac_le, sizeof(mac_le),
			    ev, sizeof(ev), 500u);
			if (wn >= 7u && ev[6] == 0x00u) {
				memcpy(g_bt.bdaddr_disp, derived, 6u);
				g_bt.bdaddr_derived = true;
				g_bt.bdaddr_is_default = false;
			}
		}
		say("bt: BD_ADDR %02x:%02x:%02x:%02x:%02x:%02x (nvm_default=%u, derived=%u)\n",
		    g_bt.bdaddr_disp[0], g_bt.bdaddr_disp[1], g_bt.bdaddr_disp[2],
		    g_bt.bdaddr_disp[3], g_bt.bdaddr_disp[4], g_bt.bdaddr_disp[5],
		    g_bt.bdaddr_is_default ? 1u : 0u, g_bt.bdaddr_derived ? 1u : 0u);
	}

	g_bt.state = REDWOOD_BT_STATE_READY;
	g_bt.last_err = 0;
	{
		uint64_t elapsed_abs = mach_absolute_time();
		uint64_t elapsed_ns = 0ULL, post_ns = 0ULL;
		if (elapsed_abs >= bringup_start) {
			absolutetime_to_nanoseconds(elapsed_abs - bringup_start, &elapsed_ns);
		}
		if (elapsed_abs >= t_post0) {
			absolutetime_to_nanoseconds(elapsed_abs - t_post0, &post_ns);
		}
		g_bt.bringup_ms = (uint32_t)(elapsed_ns / NSEC_PER_MSEC);
		g_bt.bringup_post_ms = (uint32_t)(post_ns / NSEC_PER_MSEC);
	}
	bt_set_phase("ready");
	if (mode == REDWOOD_BT_CTL_UP_AND_SCAN) {
		bt_set_phase("le_scan");
		bt_run_le_scan(3u);
		bt_set_phase("ready");
	}
	say("bt: Stage 2 READY (baud=%u, patch=%s, nvm=%s, shared_rails_touched=%u)\n",
	    g_bt.baud_active, g_bt.patch_name, g_bt.nvm_name, g_bt.shared_rails_touched);
	/* Hand off to Stage 3 (RedwoodBTSetAddress + Skywalk kpipe + bt-uart-pump) */
	bt_stage3_on_ready();
	goto out;

fail:
	/* On failure, safely drop ONLY BT_EN LOW without touching s7i */
	__atomic_store_n(&g_bt_serving, 0u, __ATOMIC_RELEASE);
	bt_se14_stop_m_cmd();
	bt_se14_stop_s_cmd();
	if (g_bt.bten_found && g_bt.bten_writable) {
		(void)bt_bten_set(false);
	}
	bt_pins_park();
	if (attempt + 1u < max_attempts &&
	    !__atomic_load_n(&g_bt_abort, __ATOMIC_ACQUIRE) &&
	    !__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE) &&
	    g_bt.bten_found && g_bt.bten_writable) {
		attempt++;
		g_bt.bringup_retries++;
		say("bt: Stage 2 attempt 1 failed at phase=%s err=%d -> clean BT_EN 100ms reset & retry %u/%u\n",
		    g_bt.phase, err, attempt + 1u, max_attempts);
		bt_sleep_ms(100u);
		goto retry_attempt;
	}
	say("bt: Stage 2 FAILED at phase=%s err=%d -> clean BT_EN power-off\n", g_bt.phase, err);
	g_bt.state = REDWOOD_BT_STATE_ERROR;
	g_bt.last_err = err;

out:
	lck_mtx_unlock(&g_bt_lock);
	__atomic_store_n(&g_bt_abort, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt_busy, 0u, __ATOMIC_RELEASE);
	thread_terminate(current_thread());
}

/* ========================================================================== */
/* Sysctls: hw.nx789j_bt_ctl (RW) & hw.nx789j_bt_stats (RO) + Stage 3 XNU     */
/* ========================================================================== */

static struct selinfo g_h4_sel;
static kern_ctl_ref g_bt_kctl;
static uint32_t g_bt_kctl_unit;

static void
bt_stage3_notify_rx(void)
{
	if (__atomic_load_n(&g_bt_kctl_up, __ATOMIC_ACQUIRE) != 0) {
		hakios_btsk_kick();
	}
	wakeup(&g_h4_in);
	selwakeup(&g_h4_sel);
}

static void BT_COLD
bt_stage3_parse_boot_overrides(bool *pass_all_vsc,
    uint16_t extra_fake[8], uint32_t *extra_fake_cnt,
    uint16_t short_ops[8], uint32_t *short_ops_cnt)
{
	uint32_t vsc = 1u;
	char list[96];

	*pass_all_vsc = false;
	*extra_fake_cnt = 0;
	*short_ops_cnt = 0;
	if (PE_parse_boot_argn("dadabt_vsc", &vsc, sizeof(vsc)) && vsc == 0) {
		*pass_all_vsc = true;
	}
	memset(list, 0, sizeof(list));
	if (PE_parse_boot_arg_str("dadabt_fake", list, sizeof(list))) {
		const char *q = list;
		while (*q != '\0' && *extra_fake_cnt < 8u) {
			extra_fake[(*extra_fake_cnt)++] = (uint16_t)strtoul(q, (char **)&q, 0);
			while (*q == ',') {
				q++;
			}
		}
	}
	memset(list, 0, sizeof(list));
	if (PE_parse_boot_arg_str("dadabt_short", list, sizeof(list))) {
		const char *q = list;
		while (*q != '\0' && *short_ops_cnt < 8u) {
			short_ops[(*short_ops_cnt)++] = (uint16_t)strtoul(q, (char **)&q, 0);
			while (*q == ',') {
				q++;
			}
		}
	}
}

/* Darwin arm64 72-byte struct termios ABI for TIOCGETA / TIOCSETA* */
struct bt_termios64 {
	uint64_t c_iflag;
	uint64_t c_oflag;
	uint64_t c_cflag;
	uint64_t c_lflag;
	uint8_t  c_cc[20];
	uint32_t _pad;
	uint64_t c_ispeed;
	uint64_t c_ospeed;
};
_Static_assert(sizeof(struct bt_termios64) == 72u, "Darwin arm64 struct termios must be 72 bytes");

#define BT_TIOCGETA             0x40487413UL
#define BT_TIOCSETA             0x80487414UL
#define BT_TIOCSETAW            0x80487415UL
#define BT_TIOCSETAF            0x80487416UL
#define BT_TERMIOS_CFLAG_8N1_HW 0x00038b00ULL /* CS8|CREAD|CLOCAL|CCTS_OFLOW|CRTS_IFLOW */

static struct bt_termios64 g_bt_termios;
static bool g_bt_termios_set;

static void
bt_termios_get(struct bt_termios64 *out)
{
	uint64_t rate = g_bt.baud_active != 0 ? (uint64_t)g_bt.baud_active : 3200000ULL;

	if (g_bt_termios_set) {
		*out = g_bt_termios;
		if (g_bt.baud_active != 0) {
			out->c_ispeed = rate;
			out->c_ospeed = rate;
		}
		return;
	}
	bzero(out, sizeof(*out));
	out->c_cflag = BT_TERMIOS_CFLAG_8N1_HW;
	out->c_ispeed = rate;
	out->c_ospeed = rate;
}

void redwood_bt_panel_wake(void);
void
redwood_bt_panel_wake(void)
{
	bt_pump_wake();
}

static void
bt_pump_wait_us(uint32_t us, uint32_t leeway_us)
{
	uint64_t deadline = 0;

	if (__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE) || !ml_get_interrupts_enabled()) {
		bt_spin_us(us);
		return;
	}
	if (__atomic_exchange_n(&g_bt_pump_wake_pending, 0u, __ATOMIC_ACQ_REL) != 0u) {
		return;
	}
	clock_interval_to_deadline(us, NSEC_PER_USEC, &deadline);
	if (leeway_us != 0u) {
		uint64_t leeway_abs = 0;
		nanoseconds_to_absolutetime((uint64_t)leeway_us * NSEC_PER_USEC, &leeway_abs);
		assert_wait_deadline_with_leeway((event_t)&g_bt_pump_event, THREAD_UNINT,
		    TIMEOUT_URGENCY_SYS_BACKGROUND | TIMEOUT_URGENCY_LEEWAY, deadline, leeway_abs);
	} else {
		assert_wait_deadline((event_t)&g_bt_pump_event, THREAD_UNINT, deadline);
	}
	if (__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&g_bt_pump_wake_pending, __ATOMIC_ACQUIRE) != 0u) {
		clear_wait(current_thread(), THREAD_AWAKENED);
		__atomic_store_n(&g_bt_pump_wake_pending, 0u, __ATOMIC_RELEASE);
		return;
	}
	(void)thread_block(THREAD_CONTINUE_NULL);
	__atomic_store_n(&g_bt_pump_wake_pending, 0u, __ATOMIC_RELEASE);
}

/* ---- Pure BT pump idle poll cadence (host-testable, FP_ARITH=0) ---- */
static inline uint32_t
bt_pump_sleep_us(uint32_t pulled, bool recent_io, bool client_attached, bool dark)
{
	if (pulled >= 64u) {
		return 500u;
	}
	if (recent_io) {
		return 1000u;
	}
	if (client_attached) {
		return dark ? 45000u : 8000u;   /* v22 P1-6: dark quiet 16 -> 45 ms (~22 Hz); bright 8 ms unchanged */
	}
	return dark ? 100000u : 25000u;         /* detached standby: 100 ms dark / 25 ms bright */
}
/* ---- End pure BT pump idle poll cadence ---- */

/* ---- Pure v26 BT dark detached-link cadence & coalescing leeway (host-testable, FP_ARITH=0) ---- */
#define BT_DARK_IDLE_DEFAULT_MS 200u
#define BT_DARK_IDLE_MIN_MS     45u
#define BT_DARK_IDLE_MAX_MS     500u

static inline uint32_t
bt_pump_sleep_us_v26(uint32_t base_us, uint32_t pulled, bool recent_io, bool client_attached,
    bool dark, bool has_active_link, uint32_t dark_idle_ms)
{
	if (pulled >= 64u || recent_io || !dark) {
		return base_us;
	}
	if (client_attached && !has_active_link && base_us == 45000u) {
		uint32_t ms = dark_idle_ms;
		if (ms < BT_DARK_IDLE_MIN_MS) {
			ms = BT_DARK_IDLE_MIN_MS;
		} else if (ms > BT_DARK_IDLE_MAX_MS) {
			ms = BT_DARK_IDLE_MAX_MS;
		}
		return ms * 1000u;
	}
	return base_us;
}

static inline uint32_t
bt_pump_dark_leeway_us(uint32_t sleep_us, bool dark, bool coalesce)
{
	if (!dark || !coalesce || sleep_us < 45000u) {
		return 0u;
	}
	uint32_t lw = sleep_us / 4u;
	return (lw > 50000u) ? 50000u : lw;
}
/* ---- End pure v26 BT dark detached-link cadence & coalescing leeway ---- */

/* Cap pump wait to 4 ms (0 leeway) whenever HFP SCO or LE Audio ISO is active, even screen-off. */
static inline uint32_t
bt_pump_voice_cap_us(uint32_t sleep_us, bool has_voice_link)
{
	return (has_voice_link && sleep_us > 4000u) ? 4000u : sleep_us;
}

/*
 * Wave-14 bright-idle & detached BT pump backoff (layered atop v26 without altering v26 invariants):
 *   - Active voice (HFP SCO / LE Audio ISO): strictly capped <= 4 ms (0 leeway).
 *   - Active RX burst, recent I/O (< 250 ms), active ACL/HID/A2DP link, or active LE scan: unchanged.
 *   - Bright screen + bluetoothd attached + ZERO connected links + NOT scanning: 8 ms -> 50 ms (20 Hz, -84% wakeups;
 *     event-woken in < 0.1 ms by bt_pump_wake() on any TX HCI command or scan start).
 *   - Detached standby (bluetoothd disconnected): 100 ms bright / 250 ms dark.
 */
static inline uint32_t
bt_pump_sleep_us_w14(uint32_t v26_us, uint32_t pulled, bool recent_io, bool client_attached,
    bool dark, bool has_active_link, bool scan_active, bool has_voice_link)
{
	uint32_t out = v26_us;

	if (has_voice_link) {
		return bt_pump_voice_cap_us(out, true);
	}
	if (pulled >= 64u || recent_io || has_active_link || scan_active) {
		return out;
	}
	if (client_attached) {
		if (!dark && out < 50000u) {
			out = 50000u;
		}
	} else {
		uint32_t det = dark ? 250000u : 100000u;
		if (out < det) {
			out = det;
		}
	}
	return out;
}

/*
 * Wave-18 H4BC detached standby backoff (layered atop Wave-14 without altering v26/w14 invariants):
 *   - When bluetoothd is detached (BT switch OFF / H4BC stopStack completed) with ZERO active links,
 *     ZERO scanning, ZERO recent I/O and ZERO pulled UART bytes, back off to 500 ms bright (2 Hz) /
 *     2000 ms dark (0.5 Hz); bt_kctl_connect() / bt_dev_open() / TX still calls bt_pump_wake() for
 *     <0.1 ms instant wakeup on BT toggle ON.
 *   - Never alters attached, active-link, voice (HFP/ISO <= 4 ms), scan, or recent-I/O latency.
 */
static inline uint32_t
bt_pump_sleep_us_w18(uint32_t w14_us, uint32_t pulled, bool recent_io, bool client_attached,
    bool dark, bool has_active_link, bool scan_active, bool has_voice_link)
{
	if (has_voice_link) {
		return bt_pump_voice_cap_us(w14_us, true);
	}
	if (client_attached || pulled != 0u || recent_io || has_active_link || scan_active) {
		return w14_us;
	}
	uint32_t standby = dark ? 2000000u : 500000u;
	return (w14_us < standby) ? standby : w14_us;
}

/*
 * Wave-20 audio anti-jitter & dark-screen LE scan power policy (layered atop w18 without
 * altering base / v26 / w14 / w18 invariants):
 *   1. Active voice (HFP SCO / LE Audio ISO): tighten ceiling to 2500 us (2.5 ms, 0 leeway)
 *      so both 3.75 ms HV3 SCO and 7.5 ms 2-EV3 eSCO intervals drain >= 1.5x per T_sco.
 *   2. Pending RX backlog in g_h4_ring while client attached (Skywalk slots temporarily full):
 *      cap sleep to 2000 us (2 ms, 0 leeway) so buffered H4 frames never stall 45-200 ms.
 *   3. Active A2DP media streaming (including screen-off playback): cap sleep to 8000 us
 *      (8 ms, 0 leeway) so Number-Of-Completed-Packets (0x13) credits return promptly instead
 *      of stalling 45-56 ms under dark-screen backoff.
 *   4. Dark screen + no active links + scanning + zero newly committed bytes in this burst:
 *      converge low-rate background scan recent_io from 1 ms spin to 16 ms (-94% wakeups)
 *      before dropping to v26 200 ms dark idle.
 */
static inline uint32_t
bt_pump_sleep_us_w20(uint32_t w18_us, uint32_t committed_bytes, bool recent_io, bool client_attached,
    bool dark, bool has_active_link, bool scan_active, bool has_voice_link, bool a2dp_active,
    bool has_rx_backlog)
{
	uint32_t out = w18_us;

	if (has_voice_link) {
		return (out > 2500u) ? 2500u : out;
	}
	if (has_rx_backlog && client_attached) {
		return (out > 2000u) ? 2000u : out;
	}
	if (a2dp_active && has_active_link && client_attached) {
		return (out > 8000u) ? 8000u : out;
	}
	if (dark && client_attached && !has_active_link && scan_active &&
	    committed_bytes == 0u && recent_io && out < 16000u) {
		return 16000u;
	}
	return out;
}

static volatile uint32_t g_bt_cdev_active;

static void
bt_pump_thread(__unused void *arg, __unused wait_result_t wres)
{
	uint64_t active_window;
	uint64_t a2dp_window;
	uint32_t dark_idle_ms = BT_DARK_IDLE_DEFAULT_MS;
	uint32_t v26_coal = 1u;

	(void)PE_parse_boot_argn("bt_dark_idle_ms", &dark_idle_ms, sizeof(dark_idle_ms));
	(void)PE_parse_boot_argn("v26_dark_coalesce", &v26_coal, sizeof(v26_coal));
	nanoseconds_to_absolutetime(250ULL * NSEC_PER_MSEC, &active_window);
	nanoseconds_to_absolutetime(2000ULL * NSEC_PER_MSEC, &a2dp_window);
	while (!__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE)) {
		if (!__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE)) {
			bt_pump_wait_us(500000u, 100000u);
			continue;
		}
		uint32_t pulled = 0;
		uint32_t committed = 0;
		bool has_data = false;
		bool has_active_link = false;
		bool has_voice_link = false;

		if (lck_mtx_try_lock(&g_bt_lock)) {
			if (__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) &&
			    g_bt.state == REDWOOD_BT_STATE_READY && g_se14 != 0) {
				for (unsigned burst = 0; burst < 32u && pulled < 8192u; burst++) {
					uint32_t got = bt_se14_pull();
					if (got == 0) {
						break;
					}
					pulled += got;
					committed += g_bt.s3_last_pull_committed;
				}
			}
			lck_mtx_unlock(&g_bt_lock);
		}
		lck_mtx_lock(&g_h4_lock);
		has_data = (g_h4_in != g_h4_out);
		has_voice_link = (g_h4_rx_filter.sco_handle_cnt != 0u ||
		    g_h4_rx_filter.iso_handle_cnt != 0u);
		has_active_link = (g_h4_rx_filter.acl_handle_cnt != 0u || has_voice_link);
		lck_mtx_unlock(&g_h4_lock);

		if (committed != 0u) {
			__atomic_store_n(&g_bt_last_io_at, mach_absolute_time(), __ATOMIC_RELEASE);
		}
		if (has_data && (__atomic_load_n(&g_bt_kctl_up, __ATOMIC_ACQUIRE) != 0 ||
		    __atomic_load_n(&g_bt_cdev_active, __ATOMIC_ACQUIRE) != 0)) {
			bt_stage3_notify_rx();
		}

		uint64_t now = mach_absolute_time();
		uint64_t last_io = __atomic_load_n(&g_bt_last_io_at, __ATOMIC_ACQUIRE);
		uint64_t last_a2dp = __atomic_load_n(&g_bt_a2dp_last_at, __ATOMIC_ACQUIRE);
		bool recent_io = (committed != 0u) || (now >= last_io && (now - last_io) < active_window);
		bool a2dp_active = has_active_link && last_a2dp != 0ULL &&
		    now >= last_a2dp && (now - last_a2dp) <= a2dp_window;
		bool client_attached = (__atomic_load_n(&g_bt_kctl_up, __ATOMIC_ACQUIRE) != 0 ||
		    __atomic_load_n(&g_bt_cdev_active, __ATOMIC_ACQUIRE) != 0);
		bool dark = bt_panel_is_dark();
		bool scan_active = (__atomic_load_n(&g_bt.s3_scan_enabled, __ATOMIC_ACQUIRE) != 0u ||
		    __atomic_load_n(&g_bt.s3_inq_active, __ATOMIC_ACQUIRE) != 0u);
		bool coalesce = (v26_coal != 0u);
		uint32_t base_us = bt_pump_sleep_us(committed, recent_io, client_attached, dark);
		uint32_t sleep_us = bt_pump_sleep_us_v26(base_us, committed, recent_io, client_attached,
		    dark, has_active_link, dark_idle_ms);
		sleep_us = bt_pump_sleep_us_w14(sleep_us, committed, recent_io, client_attached,
		    dark, has_active_link, scan_active, has_voice_link);
		sleep_us = bt_pump_sleep_us_w18(sleep_us, committed, recent_io, client_attached,
		    dark, has_active_link, scan_active, has_voice_link);
		sleep_us = bt_pump_sleep_us_w20(sleep_us, committed, recent_io, client_attached,
		    dark, has_active_link, scan_active, has_voice_link, a2dp_active, has_data);
		if (sleep_us <= 1000u) {
			bt_sleep_us(sleep_us);
		} else {
			bt_pump_wait_us(sleep_us, bt_pump_dark_leeway_us(sleep_us, dark, coalesce));
		}
	}
	thread_terminate(current_thread());
}

static errno_t
bt_kctl_connect(__unused kern_ctl_ref ref, struct sockaddr_ctl *sac, void **unitinfo)
{
	/*
	 * Ensure QCC2072 bring-up has completed before admitting bluetoothd onto
	 * com.apple.uart.sk.bluetooth so its initial HCI_Reset (0x0c03) is never
	 * dropped during the post-Wi-Fi bring-up window.
	 */
	if (!__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE)) {
		__atomic_add_fetch(&g_bt.s3_kctl_waits, 1u, __ATOMIC_RELAXED);
		say("bt: s3 kctl connect waiting for QCC2072 ready (state=%u)\n", (unsigned)g_bt.state);
		for (uint32_t waited = 0; !__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) && waited < 35000u; waited += 50u) {
			if (__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE) ||
			    g_bt.state == REDWOOD_BT_STATE_ERROR) {
				return ENXIO;
			}
			bt_sleep_ms(50u);
		}
		if (!__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE)) {
			say("bt: s3 kctl connect timed out waiting for QCC2072 (state=%u)\n", (unsigned)g_bt.state);
			return ENXIO;
		}
	}
	/*
	 * Wave-16: acquire g_bt_lock -> g_h4_lock (strict lock order) to reliably drain
	 * stale UART RX FIFO bytes AND atomically reset H4 state + kctl unit ownership,
	 * preventing a concurrent bt_pump_thread pull from splicing prior-session fragments.
	 */
	lck_mtx_lock(&g_bt_lock);
	if (__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) &&
	    g_bt.state == REDWOOD_BT_STATE_READY && g_se14 != 0) {
		for (uint32_t d = 0; d < 256u; d++) {
			if ((mmio_rd32(g_se14 + SE_GENI_RX_FIFO_STATUS) & 0x01ffffffu) == 0) {
				break;
			}
			(void)mmio_rd32(g_se14 + SE_GENI_RX_FIFO);
		}
		mmio_wr32(g_se14 + SE_GENI_S_IRQ_CLEAR, GENI_S_IRQ_RX_DRAIN_MASK);
	}
	lck_mtx_lock(&g_h4_lock);
	g_bt_kctl_unit = sac->sc_unit;
	bt_h4_ring_reset_locked();
	__atomic_store_n(&g_bt_a2dp_last_at, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt.s3_scan_enabled, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt.s3_inq_active, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt.s3_scan_en_mode, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt_kctl_up, 1u, __ATOMIC_RELEASE);
	lck_mtx_unlock(&g_h4_lock);
	lck_mtx_unlock(&g_bt_lock);

	*unitinfo = NULL;
	__atomic_store_n(&g_bt_last_io_at, mach_absolute_time(), __ATOMIC_RELEASE);
	bt_pump_wake();
	uint32_t conns = __atomic_add_fetch(&g_bt.s3_kctl_conns, 1u, __ATOMIC_RELAXED);
	if (conns <= REDWOOD_BT_LOG_KCTL_CONN_MAX) {
		say("bt: s3 bluetoothd connected to com.apple.uart.sk.bluetooth (unit %u, conn #%u)\n",
		    sac->sc_unit, conns);
	}
	return 0;
}

static errno_t
bt_kctl_disconnect(__unused kern_ctl_ref ref, u_int32_t unit, __unused void *unitinfo)
{
	static uint32_t disc_logged;
	bool cleared = false;

	lck_mtx_lock(&g_h4_lock);
	if (unit == g_bt_kctl_unit) {
		g_bt_kctl_unit = 0;
		__atomic_store_n(&g_bt_kctl_up, 0u, __ATOMIC_RELEASE);
		bt_h4_ring_reset_locked();
		cleared = true;
	}
	lck_mtx_unlock(&g_h4_lock);
	if (cleared) {
		__atomic_store_n(&g_bt_a2dp_last_at, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bt_last_io_at, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bt.s3_scan_enabled, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bt.s3_inq_active, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bt.s3_scan_en_mode, 0u, __ATOMIC_RELEASE);
	}
	if (disc_logged++ < REDWOOD_BT_LOG_KCTL_DISC_MAX) {
		say("bt: s3 bluetoothd disconnected from com.apple.uart.sk.bluetooth (unit %u)\n", unit);
	}
	return 0;
}

static errno_t
bt_kctl_send(__unused kern_ctl_ref ref, __unused u_int32_t unit, __unused void *unitinfo,
    mbuf_t m, __unused int flags)
{
	uint8_t buf[512];
	size_t total = mbuf_pkthdr_len(m);
	size_t off = 0;

	while (off < total) {
		size_t chunk = total - off;
		if (chunk > sizeof(buf)) {
			chunk = sizeof(buf);
		}
		if (mbuf_copydata(m, off, chunk, buf) != 0) {
			break;
		}
		redwood_bt_sk_put(buf, (uint32_t)chunk);
		off += chunk;
	}
	mbuf_freem(m);
	return 0;
}

static errno_t
bt_kctl_setopt(__unused kern_ctl_ref ref, __unused u_int32_t unit, __unused void *unitinfo,
    int opt, void *data, size_t len)
{
	uint32_t uopt = (uint32_t)opt;

	if ((uopt == (uint32_t)BT_TIOCSETA || uopt == (uint32_t)BT_TIOCSETAW ||
	     uopt == (uint32_t)BT_TIOCSETAF) && data != NULL && len >= sizeof(g_bt_termios)) {
		memcpy(&g_bt_termios, data, sizeof(g_bt_termios));
		g_bt_termios_set = true;
	}
	return 0;
}

static errno_t
bt_kctl_getopt(__unused kern_ctl_ref ref, __unused u_int32_t unit, __unused void *unitinfo,
    int opt, void *data, size_t *len)
{
	uint32_t uopt = (uint32_t)opt;

	if (data != NULL && len != NULL) {
		bzero(data, *len);
		if ((opt & 0xffff) == 0x5412 && *len >= 16u) {
			(void)hakios_btsk_uuid(data);
		} else if (uopt == (uint32_t)BT_TIOCGETA && *len >= sizeof(struct bt_termios64)) {
			struct bt_termios64 t;
			bt_termios_get(&t);
			memcpy(data, &t, sizeof(t));
		}
	}
	return 0;
}

static int
bt_dev_open(__unused dev_t dev, int flags, __unused int devtype, __unused struct proc *p)
{
	if (g_bt.s3_cdev_opens < 8u) {
		say("bt: s3 /dev/uart.bluetooth open (flags=%#x, serving=%u)\n",
		    flags, __atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE));
	}
	g_bt.s3_cdev_opens++;
	for (uint32_t waited = 0; !__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) && waited < 40000u; waited += 50u) {
		if (__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE)) {
			return ENXIO;
		}
		bt_sleep_ms(50u);
	}
	if (!__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE)) {
		return ENXIO;
	}
	__atomic_add_fetch(&g_bt_cdev_active, 1u, __ATOMIC_ACQ_REL);
	return 0;
}

static int
bt_dev_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	uint32_t cur = __atomic_load_n(&g_bt_cdev_active, __ATOMIC_ACQUIRE);
	uint32_t next = cur;
	while (cur > 0u) {
		next = cur - 1u;
		if (__atomic_compare_exchange_n(&g_bt_cdev_active, &cur, next, false,
		    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			break;
		}
	}
	if (next == 0u && __atomic_load_n(&g_bt_kctl_up, __ATOMIC_ACQUIRE) == 0u) {
		/* No kctl or cdev owner remains: clear any stranded ACL/SCO/ISO handles. */
		bt_h4_ring_reset();
	}
	return 0;
}

static int
bt_dev_read(__unused dev_t dev, struct uio *uio, int ioflag)
{
	uint8_t chunk[1024];
	int error = 0;

	lck_mtx_lock(&g_h4_lock);
	while (g_h4_in == g_h4_out) {
		if (ioflag & IO_NDELAY) {
			lck_mtx_unlock(&g_h4_lock);
			return EWOULDBLOCK;
		}
		error = msleep(&g_h4_in, &g_h4_lock, PCATCH, "rbtread", NULL);
		if (error != 0) {
			lck_mtx_unlock(&g_h4_lock);
			return error == ERESTART ? 0 : error;
		}
	}
	lck_mtx_unlock(&g_h4_lock);

	while (uio_resid(uio) > 0 && error == 0) {
		uint32_t want = uio_resid(uio) > (user_ssize_t)sizeof(chunk) ?
		    (uint32_t)sizeof(chunk) : (uint32_t)uio_resid(uio);
		uint32_t got = redwood_bt_sk_take(chunk, want);
		if (got == 0) {
			break;
		}
		error = uiomove((caddr_t)chunk, (int)got, uio);
	}
	return error;
}

static int
bt_dev_write(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	uint8_t buf[1024];
	int error = 0;

	while (uio_resid(uio) > 0 && error == 0) {
		user_ssize_t want = uio_resid(uio);
		uint32_t n = want > (user_ssize_t)sizeof(buf) ? (uint32_t)sizeof(buf) : (uint32_t)want;
		error = uiomove((caddr_t)buf, (int)n, uio);
		if (error != 0) {
			break;
		}
		if (!bt_h4_dispatch_tx(buf, n)) {
			error = EIO;
		}
	}
	return error;
}

static int
bt_dev_select(__unused dev_t dev, int which, void *wql, struct proc *p)
{
	int ready = 0;

	if (which == FREAD) {
		lck_mtx_lock(&g_h4_lock);
		if (g_h4_in != g_h4_out) {
			ready = 1;
		} else {
			selrecord(p, &g_h4_sel, wql);
		}
		lck_mtx_unlock(&g_h4_lock);
	} else if (which == FWRITE) {
		ready = 1;
	}
	return ready;
}

static int
bt_dev_ioctl(__unused dev_t dev, u_long command, caddr_t data,
    __unused int flags, __unused struct proc *p)
{
	if (command == BT_TIOCGETA && data != NULL) {
		struct bt_termios64 t;
		bt_termios_get(&t);
		memcpy(data, &t, sizeof(t));
	} else if ((command == BT_TIOCSETA || command == BT_TIOCSETAW ||
	    command == BT_TIOCSETAF) && data != NULL) {
		memcpy(&g_bt_termios, data, sizeof(g_bt_termios));
		g_bt_termios_set = true;
	}
	return 0;
}

static const struct cdevsw g_bt_cdevsw = {
	.d_open = bt_dev_open,
	.d_close = bt_dev_close,
	.d_read = bt_dev_read,
	.d_write = bt_dev_write,
	.d_ioctl = bt_dev_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_select = bt_dev_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0,
};

/* Early software-only Stage 3 plumbing: ZERO hardware writes! */
static void BT_COLD
bt_stage3_setup_plumbing(void)
{
	if (!g_bt.s3_node_made) {
		int major = cdevsw_add(-1, &g_bt_cdevsw);
		if (major >= 0) {
			uint8_t early_mac[6];

			(void)devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "cu.bluetooth");
			(void)devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "uart.bluetooth");
			g_bt.s3_node_made = true;
			/*
			 * Publish deterministic unicast MAC immediately at boot so RunAtLoad
			 * bluetoothd passes FindLocalMacAddress on launch #1 (zero 60s throttle),
			 * then waits cleanly in BlueTool/kctl until QCC2072 finishes bring-up.
			 */
			redwood_bt_early_bdaddr(early_mac);
			RedwoodBTStart("uart.bluetooth", early_mac);
		}
	}
	if (!g_bt.s3_kctl_reg) {
		struct kern_ctl_reg reg;
		bzero(&reg, sizeof(reg));
		strlcpy(reg.ctl_name, "com.apple.uart.sk.bluetooth", sizeof(reg.ctl_name));
		reg.ctl_flags = CTL_FLAG_REG_SOCK_STREAM;
		reg.ctl_sendsize = 64u * 1024u;
		reg.ctl_recvsize = 64u * 1024u;
		reg.ctl_connect = bt_kctl_connect;
		reg.ctl_disconnect = bt_kctl_disconnect;
		reg.ctl_send = bt_kctl_send;
		reg.ctl_setopt = bt_kctl_setopt;
		reg.ctl_getopt = bt_kctl_getopt;

		hakios_btsk_start();
		errno_t err = ctl_register(&reg, &g_bt_kctl);
		if (err == 0) {
			g_bt.s3_kctl_reg = true;
			__atomic_store_n(&g_bt_s3_owned, 1u, __ATOMIC_RELEASE);
		}
		if (!g_bt.s3_node_made || err != 0) {
			say("bt: s3 plumbing node=%u kctl(com.apple.uart.sk.bluetooth)=%d\n",
			    g_bt.s3_node_made ? 1u : 0u, err);
		}
	}
}

static void BT_COLD
bt_stage3_on_ready(void)
{
	if (!g_bt.s3_enabled) {
		return;
	}
	bt_stage3_setup_plumbing();
	if (g_bt.bdaddr_ok) {
		RedwoodBTSetAddress(g_bt.bdaddr_disp);
	}
	bt_h4_ring_reset();
	__atomic_store_n(&g_bt_last_io_at, mach_absolute_time(), __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt_serving, 1u, __ATOMIC_RELEASE);
	if (!g_bt.s3_pump_started) {
		thread_t th;
		if (kernel_thread_start(bt_pump_thread, NULL, &th) == KERN_SUCCESS) {
			thread_set_thread_name(th, "nx789j-bt-pump");
			thread_deallocate(th);
			g_bt.s3_pump_started = true;
		}
	} else {
		bt_pump_wake();
	}
	say("bt: Stage 3 serving bluetoothd (com.apple.uart.sk.bluetooth + /dev/uart.bluetooth)\n");
}

/*
 * Wait until Wi-Fi (dadawifi=4) has completed link_up() + ath12k firmware boot
 * (nw_wifi_stats.stage >= 6) so BT_EN bring-up never races with Wi-Fi's WLAN_EN
 * or shared RPMh rails, then trigger Stage 2+3 bring-up automatically.
 */
static void BT_COLD
bt_auto_bringup_thread(__unused void *arg, __unused wait_result_t wres)
{
	uint32_t dadawifi = 0;
	bool wait_wifi = PE_parse_boot_argn("dadawifi", &dadawifi, sizeof(dadawifi)) && dadawifi >= 4u;

	if (wait_wifi && &nw_wifi_stats != NULL) {
		for (uint32_t ms_waited = 0; ms_waited < 35000u; ms_waited += REDWOOD_BT_AUTO_WIFI_POLL_MS) {
			if (__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE) ||
			    __atomic_load_n(&g_bt_busy, __ATOMIC_ACQUIRE) ||
			    g_bt.state != REDWOOD_BT_STATE_IDLE) {
				goto done;
			}
			if (nw_wifi_stats.stage >= 6u) {
				bt_sleep_ms(REDWOOD_BT_AUTO_WIFI_SETTLE_MS);
				break;
			}
			bt_sleep_ms(REDWOOD_BT_AUTO_WIFI_POLL_MS);
		}
	} else {
		bt_sleep_ms(2000u);
	}

	if (__atomic_load_n(&g_bt_leaving, __ATOMIC_ACQUIRE) ||
	    g_bt.state != REDWOOD_BT_STATE_IDLE) {
		goto done;
	}
	if (__atomic_exchange_n(&g_bt_busy, 1u, __ATOMIC_ACQ_REL) == 0) {
		__atomic_store_n(&g_bt_abort, 0u, __ATOMIC_RELEASE);
		thread_t th;
		if (kernel_thread_start(bt_stage2_worker, (void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, &th) == KERN_SUCCESS) {
			thread_set_thread_name(th, "nx789j-bt-s2");
			thread_deallocate(th);
		} else {
			__atomic_store_n(&g_bt_busy, 0u, __ATOMIC_RELEASE);
		}
	}

done:
	thread_terminate(current_thread());
}

static void BT_COLD
bt_stage3_spawn_auto(void)
{
	thread_t th;
	if (kernel_thread_start(bt_auto_bringup_thread, NULL, &th) == KERN_SUCCESS) {
		thread_set_thread_name(th, "nx789j-bt-auto");
		thread_deallocate(th);
	}
}

static int BT_COLD
sysctl_nx789j_bt_ctl(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	int val;
	int err;

	lck_mtx_lock(&g_bt_lock);
	if (__atomic_load_n(&g_bt_busy, __ATOMIC_ACQUIRE)) {
		val = 2;
	} else if (g_bt.state == REDWOOD_BT_STATE_READY) {
		val = 1;
	} else if (g_bt.state == REDWOOD_BT_STATE_ERROR) {
		val = -g_bt.last_err;
	} else {
		val = 0;
	}
	lck_mtx_unlock(&g_bt_lock);

	err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (!hakios_soc_is_sm8750()) {
		return ENODEV;
	}
	if (val < REDWOOD_BT_CTL_OFF || val > REDWOOD_BT_CTL_FORCE_3200K) {
		return EINVAL;
	}
	if (val == REDWOOD_BT_CTL_OFF) {
		__atomic_store_n(&g_bt_serving, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bt_abort, 1u, __ATOMIC_RELEASE);
		lck_mtx_lock(&g_bt_lock);
		err = bt_power_down_locked(true);
		lck_mtx_unlock(&g_bt_lock);
		__atomic_store_n(&g_bt_abort, 0u, __ATOMIC_RELEASE);
		return err;
	}
	if (__atomic_exchange_n(&g_bt_busy, 1u, __ATOMIC_ACQ_REL) != 0) {
		return EBUSY;
	}
	__atomic_store_n(&g_bt_abort, 0u, __ATOMIC_RELEASE);
	thread_t th;
	if (kernel_thread_start(bt_stage2_worker, (void *)(uintptr_t)(uint32_t)val, &th) != KERN_SUCCESS) {
		__atomic_store_n(&g_bt_busy, 0u, __ATOMIC_RELEASE);
		return ENOMEM;
	}
	thread_set_thread_name(th, "nx789j-bt-s2");
	thread_deallocate(th);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_ctl, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bt_ctl, "I", "NX789J QCC2072 BT Stage 2/3 control (0=off,1=up,2=115200,3=scan,4=ro,5=force3.2M)");

static int BT_COLD
sysctl_nx789j_bt_nvm(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char val[16];
	int err;

	lck_mtx_lock(&g_bt_lock);
	strlcpy(val, g_bt.nvm_override[0] ? g_bt.nvm_override : "auto", sizeof(val));
	lck_mtx_unlock(&g_bt_lock);

	err = sysctl_handle_string(oidp, val, sizeof(val), req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (!hakios_soc_is_sm8750()) {
		return ENODEV;
	}
	if (val[0] == '\0' || strcmp(val, "auto") == 0) {
		lck_mtx_lock(&g_bt_lock);
		g_bt.nvm_override[0] = '\0';
		lck_mtx_unlock(&g_bt_lock);
		return 0;
	}
	if (!redwood_bt_nvm_ext_valid(val)) {
		return EINVAL;
	}
	lck_mtx_lock(&g_bt_lock);
	strlcpy(g_bt.nvm_override, val, sizeof(g_bt.nvm_override));
	lck_mtx_unlock(&g_bt_lock);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_nvm, CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bt_nvm, "A", "NX789J QCC2072 BT NVM extension override (auto|b24|b2d|b2e|bin)");

size_t BT_COLD
redwood_bt_format_stats(char *buf, size_t cap)
{
	static const char *const state_names[5] = { "idle", "probing", "ready", "off", "error" };
	size_t pos = 0;
	uint32_t supp_p = 0, ref_cnt = 0, adv_cnt = 0, inq_cnt = 0, inq_comp = 0;
	uint32_t h4_ok = 0, h4_resync = 0, h4_hwm = 0;
	uint32_t acl_tx = 0, acl_rx = 0, sco_tx = 0, sco_rx = 0, iso_tx = 0, iso_rx = 0, hwe_cnt = 0;
	uint8_t acl_cnt = 0, sco_cnt = 0, iso_cnt = 0, sco_am = 0;
	uint16_t ref_op = 0;
	uint8_t ref_st = 0;
	int adv_best = -127, adv_last = -127, inq_best = -127, inq_last = -127;

	if (buf == NULL || cap == 0) {
		return 0;
	}
	buf[0] = '\0';

	lck_mtx_lock(&g_bt_lock);
	lck_mtx_lock(&g_h4_lock);
	supp_p = g_h4_rx_filter.supp_patched;
	ref_cnt = g_h4_rx_filter.refused_cnt;
	ref_op = g_h4_rx_filter.last_refused_op;
	ref_st = g_h4_rx_filter.last_refused_st;
	adv_cnt = g_h4_rx_filter.le_adv_evts;
	inq_cnt = g_h4_rx_filter.inq_evts;
	inq_comp = g_h4_rx_filter.inq_comp_evts;
	acl_rx = g_h4_rx_filter.acl_rx_pkts;
	sco_rx = g_h4_rx_filter.sco_rx_pkts;
	iso_rx = g_h4_rx_filter.iso_rx_pkts;
	acl_cnt = g_h4_rx_filter.acl_handle_cnt;
	sco_cnt = g_h4_rx_filter.sco_handle_cnt;
	iso_cnt = g_h4_rx_filter.iso_handle_cnt;
	sco_am = g_h4_rx_filter.sco_air_mode;
	hwe_cnt = g_h4_rx_filter.hw_err_evts;
	if (g_h4_rx_filter.has_adv_rssi) {
		adv_best = (int)g_h4_rx_filter.best_adv_rssi;
		adv_last = (int)g_h4_rx_filter.last_adv_rssi;
	}
	if (g_h4_rx_filter.has_inq_rssi) {
		inq_best = (int)g_h4_rx_filter.best_inq_rssi;
		inq_last = (int)g_h4_rx_filter.last_inq_rssi;
	}
	h4_ok = g_h4_rx_asm.frames_ok;
	h4_resync = g_h4_rx_asm.resync_drops;
	h4_hwm = g_bt.s3_h4_ring_hwm;
	acl_tx = g_h4_tx_state.acl_pkts;
	sco_tx = g_h4_tx_state.sco_pkts;
	iso_tx = g_h4_tx_state.iso_pkts;
	lck_mtx_unlock(&g_h4_lock);

	const char *st_s = (g_bt.state <= REDWOOD_BT_STATE_ERROR) ? state_names[g_bt.state] : "unk";
	pos = buf_append(buf, cap, pos,
	    "state=%s mode=%u err=%d phase=%s "
	    "bt_en(f=%u,a=%u,o=%u,r41=%#04x,on=%u,up=%u,dn=%u,rt=%u,brk=%u) sw_ctrl=%u ",
	    st_s, g_bt.last_mode, g_bt.last_err, g_bt.phase[0] ? g_bt.phase : "idle",
	    g_bt.bten_found ? 1u : 0u, (unsigned)g_bt.bten_apid, (unsigned)g_bt.bten_owner,
	    (unsigned)g_bt.bten_r41_saved, g_bt.bten_on ? 1u : 0u, g_bt.power_up_cnt,
	    g_bt.power_dn_cnt, g_bt.bringup_retries, g_bt.spmi_broken ? 1u : 0u, g_bt.sw_ctrl_level);
	pos = buf_append(buf, cap, pos,
	    "se14(map=%u,fw=%#x,p=%u,txd=%u,rxd=%u,baud=%u,os=%u,div=%u,peri=%u,fb=%u) "
	    "chip(ok=%u,prod=%#x,soc=%#x,rom=%#x,patch=%#x,sv=%#x,rv=%02x,pq=%u,bid=%#x/%u) ",
	    g_bt.se14_mapped ? 1u : 0u, g_bt.se14_fw, g_bt.se14_proto, g_bt.tx_fifo_depth,
	    g_bt.rx_fifo_depth, g_bt.baud_active, g_bt.oversampling, g_bt.clk_div,
	    g_bt.peri_baud_ok ? 1u : 0u, g_bt.baud_fallback_115200 ? 1u : 0u,
	    g_bt.ver_ok ? 1u : 0u, g_bt.ver.product_id, g_bt.ver.soc_id,
	    (unsigned)g_bt.ver.rom_ver, (unsigned)g_bt.ver.patch_ver, g_bt.ver.soc_ver,
	    (unsigned)g_bt.ver.rom_ver_byte, g_bt.ver.peach_no_fc48 ? 1u : 0u,
	    (unsigned)g_bt.board_id, g_bt.bid_ok ? 1u : 0u);
	pos = buf_append(buf, cap, pos,
	    "fw(part=%s,patch=%s/%uB/%us/m%u,nvm=%s/%uB/%us,rf=86:%02x%02x/222:%u/267:%u:%04x) "
	    "hci(rst=%u,ver=%u,rev=%#x,lmp=%u,mfg=%#06x,sub=%#x) ",
	    g_bt_fat.ready ? g_bt_fat.part : "none",
	    g_bt.patch_name[0] ? g_bt.patch_name : "none", g_bt.patch_bytes, g_bt.patch_segs,
	    (unsigned)g_bt.patch_dnld_mode,
	    g_bt.nvm_name[0] ? g_bt.nvm_name : "none", g_bt.nvm_bytes, g_bt.nvm_segs,
	    (unsigned)g_bt.nvm_info.tag86_b0, (unsigned)g_bt.nvm_info.tag86_b1,
	    (unsigned)g_bt.nvm_info.tag222_en, (unsigned)g_bt.nvm_info.tag267_len,
	    (unsigned)g_bt.nvm_info.tag267_op0,
	    g_bt.hci_reset_ok ? 1u : 0u,
	    (unsigned)g_bt.local_ver.hci_ver, (unsigned)g_bt.local_ver.hci_rev,
	    (unsigned)g_bt.local_ver.lmp_ver, (unsigned)g_bt.local_ver.manufacturer,
	    (unsigned)g_bt.local_ver.lmp_subver);
	pos = buf_append(buf, cap, pos,
	    "bdaddr=%02x:%02x:%02x:%02x:%02x:%02x(ok=%u,def=%u,drv=%u) "
	    "rx(tot=%u,lost=%u,ibs=%u) le(rep=%u,dev=%u) "
	    "rssi(adv=%d/%d,inq=%d/%d) ",
	    g_bt.bdaddr_disp[0], g_bt.bdaddr_disp[1], g_bt.bdaddr_disp[2],
	    g_bt.bdaddr_disp[3], g_bt.bdaddr_disp[4], g_bt.bdaddr_disp[5],
	    g_bt.bdaddr_ok ? 1u : 0u, g_bt.bdaddr_is_default ? 1u : 0u, g_bt.bdaddr_derived ? 1u : 0u,
	    g_bt.rx_bytes_total, g_bt.rx_lost, g_bt.rx_ibs_dropped,
	    g_bt.le_reports, g_bt.le_devices,
	    adv_best, adv_last, inq_best, inq_last);
	pos = buf_append(buf, cap, pos,
	    "s3(en=%u,srv=%u,kctl=%u/%u,tx=%u/%uB,rx=%uB,vsc=%u,lp=%u,sc=%u/%u,iq=%u/%u,se=%u,",
	    g_bt.s3_enabled ? 1u : 0u, __atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&g_bt_kctl_up, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&g_bt.s3_kctl_conns, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_sk_tx_pkts, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_sk_tx_bytes, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_sk_rx_bytes, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_vsc_answered, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_lpcore_vsc, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_scan_cmds, __ATOMIC_RELAXED),
	    (unsigned)__atomic_load_n(&g_bt.s3_scan_enabled, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&g_bt.s3_inq_cmds, __ATOMIC_RELAXED), inq_comp,
	    (unsigned)__atomic_load_n(&g_bt.s3_scan_en_mode, __ATOMIC_ACQUIRE));
	pos = buf_append(buf, cap, pos,
	    "adv=%u,advf=%u,inq=%u,h4=%u/%u,hwm=%u,acl=%u/%u,sco=%u/%u,iso=%u/%u,hwe=%u,p18=%u,ref=%u/%#x:%#x) "
	    "aud(acl=%u,sco=%u,iso=%u,am=%u,cmd=%u,rst=%u,hid=%u,nrdy=%u,kw=%u) "
	    "shared_rails_touched=%u bringup_ms=%u bphase=%u/%u/%u/%u s2r=%u",
	    adv_cnt, __atomic_load_n(&g_bt.s3_adv_filtered, __ATOMIC_RELAXED),
	    inq_cnt, h4_ok, h4_resync, h4_hwm,
	    acl_tx, acl_rx, sco_tx, sco_rx, iso_tx, iso_rx, hwe_cnt,
	    supp_p, ref_cnt, (unsigned)ref_op, (unsigned)ref_st,
	    (unsigned)acl_cnt, (unsigned)sco_cnt, (unsigned)iso_cnt, (unsigned)sco_am,
	    __atomic_load_n(&g_bt.s3_audio_cmds, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_hci_resets, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_hid_policy_cmds, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_tx_not_ready, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_bt.s3_kctl_waits, __ATOMIC_RELAXED),
	    g_bt.shared_rails_touched, g_bt.bringup_ms,
	    g_bt.bringup_hs_ms, g_bt.bringup_fw_ms, g_bt.bringup_nvm_ms, g_bt.bringup_post_ms,
	    g_bt.s2_rx_resyncs);
	if (g_bt.build_info[0] != '\0') {
		pos = buf_append(buf, cap, pos, " build=\"%s\"", g_bt.build_info);
	}
	lck_mtx_unlock(&g_bt_lock);
	return pos;
}

static int BT_COLD
sysctl_nx789j_bt_stats(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char buf[1280];
	size_t pos = redwood_bt_format_stats(buf, sizeof(buf));
	return SYSCTL_OUT(req, buf, pos + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bt_stats, "A", "NX789J QCC2072 BT Stage 2/3 status & telemetry");

size_t
redwood_bt_format_audio_link(const struct redwood_bt_audio_link *lnk, char *buf, size_t cap)
{
	int len;

	if (lnk == NULL || buf == NULL || cap == 0) {
		return 0;
	}
	len = snprintf(buf, cap,
	    "srv=%u acl=%u sco=%u iso=%u a2dp=%u a2dp_codec=%u hfp_codec=%u hint=%u "
	    "acl_tx=%u sco_tx=%u a2dp_tx=%u",
	    (unsigned)lnk->serving, (unsigned)lnk->acl_active_cnt,
	    (unsigned)lnk->sco_active_cnt, (unsigned)lnk->iso_active_cnt,
	    (unsigned)lnk->a2dp_active, (unsigned)lnk->a2dp_codec,
	    (unsigned)lnk->hfp_codec, (unsigned)lnk->route_hint,
	    lnk->acl_tx_pkts, lnk->sco_tx_pkts, lnk->a2dp_tx_pkts);
	if (len < 0) {
		buf[0] = '\0';
		return 0;
	}
	return ((size_t)len >= cap) ? (cap - 1u) : (size_t)len;
}

static int
sysctl_nx789j_bt_audio_link SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp, arg1, arg2)
	struct redwood_bt_audio_link lnk;
	char buf[224];
	size_t len;

	redwood_bt_get_audio_link(&lnk);
	len = redwood_bt_format_audio_link(&lnk, buf, sizeof(buf));
	return SYSCTL_OUT(req, buf, len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_audio_link, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bt_audio_link, "A", "NX789J BT A2DP/HFP live audio transport snapshot");

/* ========================================================================== */
/* Lifecycle hooks & Stage 3 transport exports                                */
/* ========================================================================== */

bool
redwood_bt_stage3_enabled(void)
{
	static int cached = -1;

	if (cached < 0) {
		uint32_t en = 1u, dadabt = 0u;
		if (!hakios_soc_is_sm8750()) {
			cached = 0;
		} else {
			(void)PE_parse_boot_argn("nx789j_bt", &en, sizeof(en));
			(void)PE_parse_boot_argn("dadabt", &dadabt, sizeof(dadabt));
			cached = (en != 0 && dadabt == 0) ? 1 : 0;
		}
	}
	return cached != 0;
}

void
redwood_bt_init(void)
{
	if (!hakios_soc_is_sm8750()) {
		return;
	}
	/* Strictly ZERO hardware writes at boot (0 B cmdline, zero SPMI/TLMM/GCC/SE14 writes). */
	g_bt.state = REDWOOD_BT_STATE_IDLE;
	g_bt.s3_enabled = redwood_bt_stage3_enabled();
	bt_set_phase("idle");
	if (g_bt.s3_enabled) {
		bt_stage3_setup_plumbing();
		bt_stage3_spawn_auto();
		say("bt: NX789J QCC2072 Stage 3 armed (0 boot hw writes; auto post-Wi-Fi + bluetoothd)\n");
	} else {
		say("bt: NX789J QCC2072 Stage 2 armed (0 boot hw writes; trigger via hw.nx789j_bt_ctl=1)\n");
	}
}

/* Orderly multi-CPU shutdown hook (interrupts enabled, holds redwood_spmi_lock). */
void
redwood_bt_stop(void)
{
	__atomic_store_n(&g_bt_serving, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt_abort, 1u, __ATOMIC_RELEASE);
	bt_pump_wake();
	if (!__atomic_load_n(&g_bt_ever_powered, __ATOMIC_ACQUIRE)) {
		return;
	}
	if (lck_mtx_try_lock(&g_bt_lock)) {
		(void)bt_power_down_locked(true);
		lck_mtx_unlock(&g_bt_lock);
	}
}

/* Panic / single-CPU IRQ-off quiesce hook (NO sleeping, NO blocking mutex/spinlock). */
void
redwood_bt_quiesce(void)
{
	__atomic_store_n(&g_bt_serving, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt_abort, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bt_leaving, 1u, __ATOMIC_RELEASE);
	if (!__atomic_load_n(&g_bt_ever_powered, __ATOMIC_ACQUIRE)) {
		return;
	}
	bt_se14_stop_m_cmd();
	bt_se14_stop_s_cmd();
	if (g_bt.bten_found && g_bt.bten_writable && g_arb_chnl_bten != 0) {
		(void)bt_bten_set(false);
	}
	bt_pins_park();
	g_bt.state = REDWOOD_BT_STATE_OFF;
}

bool
redwood_bt_sk_is_serving(void)
{
	return __atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) != 0;
}

void
redwood_bt_get_audio_link(struct redwood_bt_audio_link *out)
{
	uint64_t a2dp_win_ticks = 0;
	uint64_t last_a2dp;
	uint64_t now;
	bool a2dp_live;

	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->serving = __atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE) ? 1u : 0u;
	out->sco_handle = REDWOOD_BT_HANDLE_NONE;
	nanoseconds_to_absolutetime(2000000000ULL, &a2dp_win_ticks);
	last_a2dp = __atomic_load_n(&g_bt_a2dp_last_at, __ATOMIC_ACQUIRE);
	now = mach_absolute_time();

	lck_mtx_lock(&g_h4_lock);
#ifdef KERNEL
	bool client_up = (__atomic_load_n(&g_bt_kctl_up, __ATOMIC_ACQUIRE) != 0 ||
	    __atomic_load_n(&g_bt_cdev_active, __ATOMIC_ACQUIRE) != 0);
#else
	bool client_up = true;
#endif
	out->acl_active_cnt = client_up ? g_h4_rx_filter.acl_handle_cnt : 0u;
	out->sco_active_cnt = client_up ? g_h4_rx_filter.sco_handle_cnt : 0u;
	out->iso_active_cnt = client_up ? g_h4_rx_filter.iso_handle_cnt : 0u;
	if (out->sco_active_cnt > 0) {
		out->sco_handle = g_h4_rx_filter.sco_handles[0];
		out->sco_air_mode = g_h4_rx_filter.sco_air_mode;
		out->sco_link_type = g_h4_rx_filter.sco_link_type;
	}
	bool a2dp_handle_alive = (g_h4_tx_state.has_a2dp_handle == 0u) ||
	    bt_handle_list_contains(g_h4_rx_filter.acl_handles,
	        g_h4_rx_filter.acl_handle_cnt, REDWOOD_BT_MAX_ACL_HANDLES,
	        g_h4_tx_state.a2dp_acl_handle);
	a2dp_live = (client_up && out->serving != 0 && out->acl_active_cnt > 0 && a2dp_handle_alive &&
	    last_a2dp != 0 && now >= last_a2dp && (now - last_a2dp) <= a2dp_win_ticks);
	out->a2dp_active = a2dp_live ? 1u : 0u;
	out->a2dp_codec = a2dp_live ? g_h4_tx_state.a2dp_codec : REDWOOD_BT_A2DP_CODEC_NONE;
	out->hfp_codec = redwood_bt_compute_hfp_codec(out->sco_active_cnt, out->sco_air_mode);
	out->route_hint = redwood_bt_compute_route_hint(out->serving, out->sco_active_cnt,
	    out->a2dp_active);
	out->acl_tx_pkts = g_h4_tx_state.acl_pkts;
	out->acl_rx_pkts = g_h4_rx_filter.acl_rx_pkts;
	out->a2dp_tx_pkts = g_h4_tx_state.a2dp_pkts;
	out->sco_tx_pkts = g_h4_tx_state.sco_pkts;
	out->sco_rx_pkts = g_h4_rx_filter.sco_rx_pkts;
	out->iso_tx_pkts = g_h4_tx_state.iso_pkts;
	out->iso_rx_pkts = g_h4_rx_filter.iso_rx_pkts;
	lck_mtx_unlock(&g_h4_lock);
}

bool
redwood_bt_is_ready(void)
{
	return g_bt.state == REDWOOD_BT_STATE_READY && g_bt.bten_on && g_se14 != 0;
}

bool
redwood_bt_get_bdaddr(uint8_t out_display[6])
{
	if (out_display == NULL || !g_bt.bdaddr_ok) {
		return false;
	}
	memcpy(out_display, g_bt.bdaddr_disp, 6u);
	return true;
}

int
redwood_bt_hci_send_raw(const uint8_t *pkt, uint32_t len)
{
	if (!redwood_bt_is_ready() || pkt == NULL || len == 0 || len > REDWOOD_BT_H4_MAX_FRAME) {
		return EINVAL;
	}
	lck_mtx_lock(&g_bt_lock);
	bool ok = redwood_bt_is_ready() && bt_se14_send(pkt, len);
	lck_mtx_unlock(&g_bt_lock);
	return ok ? 0 : EIO;
}

uint32_t
redwood_bt_hci_recv_raw(uint8_t *dst, uint32_t max_len)
{
	uint32_t take = 0;

	if (!redwood_bt_is_ready() || dst == NULL || max_len == 0) {
		return 0;
	}
	if (__atomic_load_n(&g_bt_serving, __ATOMIC_ACQUIRE)) {
		lck_mtx_lock(&g_bt_lock);
		(void)bt_se14_pull();
		lck_mtx_unlock(&g_bt_lock);
		return redwood_bt_sk_take(dst, max_len);
	}
	lck_mtx_lock(&g_bt_lock);
	(void)bt_se14_pull();
	if (g_rx_len != 0) {
		take = g_rx_len < max_len ? g_rx_len : max_len;
		memcpy(dst, g_rx_buf, take);
		if (take < g_rx_len) {
			memmove(g_rx_buf, g_rx_buf + take, g_rx_len - take);
		}
		g_rx_len -= take;
	}
	lck_mtx_unlock(&g_bt_lock);
	return take;
}
