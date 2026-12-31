/*
 * The Xiaomi 15's (dada) Wi-Fi: Qualcomm's "peach" (FastConnect 7900, PCI 17cb:110e) on the SoC's PCIe 0, step by
 * step, from what Android's device tree for dada says (pcie@1c00000 "qcom,pci-msm", cnss "qcom,cnss-peach") and
 * the order Linux brings such a link up in (pcie-qcom.c, phy-qcom-qmp-pcie.c; UniXNU did the same for SM8650's
 * WCN7850: UniXNU-sheng WifiProbe.cpp). Registers of SM8750 from Linux's gcc-sm8750.c and tcsrcc-sm8750.c.
 *
 *   dadawifi=1  a look only: the PCIe 0 power domains and clocks, the pins
 *   dadawifi=2  the link: the chip's supplies through RPMh (the cnss node's vdd-wlan-*), WLAN_EN (gpio16) up, the
 *               controller's and PHY's power domains and clocks, their resets, the PHY's own table (the device
 *               tree's qcom,phy-sequence), the controller's PARF, PERST# (gpio102) released, the link trained
 *               (LTSSM), and the endpoint's configuration space read through the iATU: its vendor and device ID.
 *   dadawifi=3  ... and the firmware: the chip's own power-up (ath12k_pci_power_up), its MSI pointed into our memory,
 *               then the MHI boot (UniXNU's MhiBoot, hakios_mhi_boot.c): the secondary boot loader (amss.bin's first
 *               512 KiB) through BHI, the MHI contexts at READY, M0, the whole image through BHIe, mission mode. The chip
 *               takes 32-bit addresses only: everything it reads or writes is in the loader's memory below 4 GB
 *               (lowdma=, lowdma_mb=), past the sound's first 4 MB, and its SMMU stream (0x1401) passes through.
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/systm.h>
#include <sys/vnode.h>
#include <sys/vnode_internal.h>
#include <kern/kalloc.h>
#include "hakios_mhi_boot.h"

#define say(...) redwood_tl("dwifi: " __VA_ARGS__)
extern void redwood_tl(const char *format, ...) __printflike(1, 2);
int hakios_dada_wifi_verbose(void);
#define say_v(...) do { if (hakios_dada_wifi_verbose() != 0) say(__VA_ARGS__); } while (0)
extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern lck_mtx_t redwood_smmu_lock;
extern uint64_t hakios_normal_nc_lo, hakios_normal_nc_hi;   /* osfmk/arm/pmap/pmap.c */
extern bool hakios_rpmh_regulator(const char *name, uint32_t mv, bool enable, uint32_t mode);
extern bool hakios_rpmh_level(const char *name, uint32_t level);
extern bool hakios_aop_send(const char *text);

#define GCC_PHYS                0x100000UL
#define GCC_SIZE                0x200000UL
#define TLMM_PHYS               0x0f100000UL
#define TCSR_CLKREF_PHYS        0x0f204000UL    /* tcsrcc "qcom,sun-tcsrcc" at 0xf204008: pcie_0_clkref_en at +0 */
#define PARF_PHYS               0x01c00000UL
#define PHY_PHYS                0x01c06000UL
#define DBI_PHYS                0x40000000UL
#define ATU_PHYS                0x40001000UL
#define CONF_PHYS               0x40100000UL

/* gcc-sm8750.c */
#define GCC_VOTE0               0x52000         /* aggre_noc_pcie_axi 12, qmip_pcie_ahb 11, ddrss_pcie_sf_qtb 19, phy_rchng 22 */
#define GCC_VOTE8               0x52008         /* slv_axi 0, mstr_axi 1, cfg_ahb 2, aux 3, pipe 4, slv_q2a 5, cnoc_pcie_sf 6 */
#define GCC_COLLAPSE            0x5214c         /* PCIe 0 GDSC bit 0, its PHY's bit 2 */
#define GCC_PCIE0_GDSC          0x6b004
#define GCC_PCIE0_PHY_GDSC      0x6c000
#define GCC_PCIE0_BCR           0x6b000
#define GCC_PCIE0_PHY_BCR       0x6c01c
#define GCC_PIPE_MUX            0x6b080         /* 0 the PHY's pipe clock, 2 TCXO */
#define GCC_AUX_RCG             0x6b084
#define GCC_RCHNG_RCG           0x6b068
#define VOTE8_BITS              0x7fu
#define VOTE0_BITS              (1u << 11 | 1u << 12 | 1u << 19 | 1u << 22)

static const struct {
	const char *name;
	uint32_t halt;
} branches[] = {
	{ "slv_axi", 0x6b020 }, { "mstr_axi", 0x6b030 }, { "cfg_ahb", 0x6b040 }, { "aux", 0x6b044 }, { "pipe", 0x6b054 },
	{ "slv_q2a", 0x6b01c }, { "cnoc_sf", 0x10058 }, { "aggre_noc", 0x10068 }, { "ddrss_qtb", 0x1007c }, { "rchng", 0x6b064 },
	{ "qmip_ahb", 0x6b018 },
};
#define NEEDED                  0xfu            /* slv_axi, mstr_axi, cfg_ahb, aux: the controller's registers answer */

/* pcie-qcom.c */
#define PARF_SYS_CTRL           0x00
#define PARF_PM_CTRL            0x20
#define PARF_PHY_CTRL           0x40
#define PARF_MHI_CLOCK_RESET    0x174
#define PARF_AXI_HALT           0x1a8
#define PARF_LTSSM              0x1b0
#define PARF_DBI_BASE           0x350
#define PARF_SLV_SPACE          0x358
#define PARF_ATU_BASE           0x634
#define PARF_DEVICE_TYPE        0x1000
/* pcie-designware.h */
#define DBI_COMMAND             0x04
#define DBI_BUS_NUMBERS         0x18
#define DBI_LINK_CAP            0x7c            /* (the root port's PCIe capability is at 0x70) */
#define DBI_LINK_CONTROL        0x80
#define DBI_LINK_CONTROL2       0xa0
#define DBI_MISC_CONTROL_1      0x8bc           /* bit 0: read-only registers writable */
#define DBI_PORT_DEBUG0         0x728
#define DBI_PORT_DEBUG1         0x72c
/* the PHY (the device tree's qcom,phy-status-offset / -bit) */
#define PHY_STATUS              0x414
#define PHY_STATUS_BIT          (1u << 6)

#define PIN_WLAN_EN             16
#define PIN_SW_CTRL             18
#define PIN_WL_CX               19
#define PIN_PERST               102
#define PIN_CLKREQ              103
#define PIN_WAKE                104

/* pcie0 qcom,phy-sequence of dada's device tree: offset in the PHY (0x1c06000), value, delay (us) */
static const uint32_t phy_sequence[][3] = {
	{ 0x440, 0x3, 0 },
	{ 0xc0, 0x1, 0 },
	{ 0xcc, 0x62, 0 },
	{ 0xd0, 0x2, 0 },
	{ 0x60, 0xf8, 0 },
	{ 0x64, 0x1, 0 },
	{ 0x0, 0x93, 0 },
	{ 0x4, 0x1, 0 },
	{ 0xe0, 0x90, 0 },
	{ 0xe4, 0x82, 0 },
	{ 0xf4, 0x7, 0 },
	{ 0x70, 0x2, 0 },
	{ 0x10, 0x2, 0 },
	{ 0x74, 0x16, 0 },
	{ 0x14, 0x16, 0 },
	{ 0x78, 0x36, 0 },
	{ 0x18, 0x36, 0 },
	{ 0x110, 0x8, 0 },
	{ 0xbc, 0xa, 0 },
	{ 0x120, 0x42, 0 },
	{ 0x80, 0x4, 0 },
	{ 0x84, 0xd, 0 },
	{ 0x20, 0xa, 0 },
	{ 0x24, 0x1a, 0 },
	{ 0x88, 0x41, 0 },
	{ 0x28, 0x34, 0 },
	{ 0x90, 0xab, 0 },
	{ 0x94, 0xaa, 0 },
	{ 0x98, 0x1, 0 },
	{ 0x30, 0x55, 0 },
	{ 0x34, 0x55, 0 },
	{ 0x38, 0x1, 0 },
	{ 0x140, 0x14, 0 },
	{ 0x164, 0x34, 0 },
	{ 0x3c, 0x1, 0 },
	{ 0x1c, 0x4, 0 },
	{ 0x174, 0x16, 0 },
	{ 0x1bc, 0xf, 0 },
	{ 0x170, 0xa0, 0 },
	{ 0x13a4, 0x38, 0 },
	{ 0x12dc, 0x11, 0 },
	{ 0x1360, 0xbf, 0 },
	{ 0x1364, 0xbf, 0 },
	{ 0x1368, 0xb7, 0 },
	{ 0x136c, 0xea, 0 },
	{ 0x135c, 0x3f, 0 },
	{ 0x1374, 0x9, 0 },
	{ 0x1378, 0x49, 0 },
	{ 0x137c, 0x1b, 0 },
	{ 0x1380, 0x8f, 0 },
	{ 0x1370, 0xd1, 0 },
	{ 0x1388, 0x9, 0 },
	{ 0x138c, 0x49, 0 },
	{ 0x1390, 0x1b, 0 },
	{ 0x1394, 0x8f, 0 },
	{ 0x1384, 0xd1, 0 },
	{ 0x12c4, 0x3e, 0 },
	{ 0x12c8, 0x1e, 0 },
	{ 0x12cc, 0xd2, 0 },
	{ 0x1208, 0x9, 0 },
	{ 0x1214, 0x5, 0 },
	{ 0x124c, 0x8, 0 },
	{ 0x1250, 0x8, 0 },
	{ 0x12d8, 0x9, 0 },
	{ 0x1318, 0x1c, 0 },
	{ 0x131c, 0x60, 0 },
	{ 0x12f8, 0x7, 0 },
	{ 0x13f8, 0x8, 0 },
	{ 0x1800, 0x0, 0 },
	{ 0x1084, 0x35, 0 },
	{ 0x108c, 0x10, 0 },
	{ 0x1090, 0x31, 0 },
	{ 0x1094, 0x7f, 0 },
	{ 0x10e4, 0x2, 0 },
	{ 0x1040, 0x8, 0 },
	{ 0x103c, 0x14, 0 },
	{ 0x1ba4, 0x38, 0 },
	{ 0x1adc, 0x11, 0 },
	{ 0x1b60, 0xbf, 0 },
	{ 0x1b64, 0xbf, 0 },
	{ 0x1b68, 0xb7, 0 },
	{ 0x1b6c, 0xea, 0 },
	{ 0x1b5c, 0x3f, 0 },
	{ 0x1b74, 0x9, 0 },
	{ 0x1b78, 0x49, 0 },
	{ 0x1b7c, 0x1b, 0 },
	{ 0x1b80, 0x8f, 0 },
	{ 0x1b70, 0xd1, 0 },
	{ 0x1b88, 0x9, 0 },
	{ 0x1b8c, 0x49, 0 },
	{ 0x1b90, 0x1b, 0 },
	{ 0x1b94, 0x8f, 0 },
	{ 0x1b84, 0xd1, 0 },
	{ 0x1ac4, 0x3e, 0 },
	{ 0x1ac8, 0x1e, 0 },
	{ 0x1acc, 0xd2, 0 },
	{ 0x1a08, 0x9, 0 },
	{ 0x1a14, 0x5, 0 },
	{ 0x1a4c, 0x8, 0 },
	{ 0x1a50, 0x8, 0 },
	{ 0x1ad8, 0x9, 0 },
	{ 0x1b18, 0x1c, 0 },
	{ 0x1b1c, 0x60, 0 },
	{ 0x1af8, 0x7, 0 },
	{ 0x1bf8, 0x8, 0 },
	{ 0x1884, 0x35, 0 },
	{ 0x188c, 0x10, 0 },
	{ 0x1890, 0x31, 0 },
	{ 0x1894, 0x7f, 0 },
	{ 0x18e4, 0x2, 0 },
	{ 0x1840, 0x8, 0 },
	{ 0x183c, 0x14, 0 },
	{ 0x4dc, 0x5, 0 },
	{ 0x588, 0x77, 0 },
	{ 0x598, 0xb, 0 },
	{ 0x8a4, 0x1e, 0 },
	{ 0x8f4, 0x27, 0 },
	{ 0x5e4, 0xf, 0 },
	{ 0x80c, 0x1d, 0 },
	{ 0x814, 0x7, 0 },
	{ 0x820, 0xc1, 0 },
	{ 0x894, 0x0, 0 },
	{ 0x8f8, 0x1f, 0 },
	{ 0x5d0, 0x8c, 0 },
	{ 0x568, 0x17, 0 },
	{ 0x570, 0x2e, 0 },
	{ 0x400, 0x0, 0 },
	{ 0x444, 0x3, 0 },
};

static vm_offset_t gcc, tlmm;

static inline uint32_t
rd(vm_offset_t a)
{
	return *(volatile uint32_t *)a;
}

static inline void
wr(vm_offset_t a, uint32_t v)
{
	*(volatile uint32_t *)a = v;
	__builtin_arm_dsb(0xf);
}

static void
us(uint32_t n)
{
	delay_for_interval(n, NSEC_PER_USEC);
}

static void
ms(uint32_t n)
{
	delay_for_interval(n, NSEC_PER_MSEC);
}

/* boot-arg dadawifi_slow=MS: a pause of `times` MS, so that a run whose phone stops answering (the whole SoC, the
 * loader's core too: runs wifi3/wifi7) still has the steps before it in the last live log */
static void
wifi_slow(uint32_t times)
{
	static int32_t slow = -1;

	if (slow < 0 && !PE_parse_boot_argn("dadawifi_slow", &slow, sizeof(slow))) {
		slow = 0;
	}
	if (slow > 0) {
		ms((uint32_t)slow * times);
	}
}

/* TLMM pin: pull [1:0], function [5:2], drive [8:6], output enable 9; eGPIO pads (bit 11) given to us (bit 12) */
static void
pin(unsigned n, uint32_t config, int level)
{
	vm_offset_t cfg = tlmm + 0x1000UL * n;
	uint32_t old = rd(cfg);

	if (old & (1u << 11)) {
		config |= 1u << 12;
	}
	if (level >= 0) {
		wr(cfg + 4, level ? 2 : 0);
	}
	wr(cfg, config);
	if (level >= 0) {
		wr(cfg + 4, level ? 2 : 0);
	}
}

static unsigned
pin_state(unsigned n)
{
	return (rd(tlmm + 0x1000UL * n) & 0x3fff) << 4 | (rd(tlmm + 0x1000UL * n + 4) & 3);
}

static uint32_t
branches_off(void)
{
	uint32_t off = 0;

	for (unsigned i = 0; i < sizeof(branches) / sizeof(branches[0]); i++) {
		if (rd(gcc + branches[i].halt) & (1u << 31)) {
			off |= 1u << i;
		}
	}
	return off;
}

static void
look(const char *when)
{
	uint32_t off = branches_off();
	char line[200];
	int at = 0;

	for (unsigned i = 0; i < sizeof(branches) / sizeof(branches[0]); i++) {
		if (off & (1u << i)) {
			size_t rem = sizeof(line) - (size_t)at;
			if (rem > 1) {
				int w = snprintf(line + at, rem, " %s", branches[i].name);
				if (w > 0) {
					at += (size_t)w < rem ? w : (int)(rem - 1);
				}
			}
		}
	}
	line[at] = 0;
	say("%s: GDSCs %#x / %#x, votes %#x %#x, collapse %#x; clocks off:%s; pins WLAN_EN %#x SW_CTRL %#x PERST %#x CLKREQ %#x "
	    "WAKE %#x (config << 4 | io)\n", when, rd(gcc + GCC_PCIE0_GDSC), rd(gcc + GCC_PCIE0_PHY_GDSC), rd(gcc + GCC_VOTE8),
	    rd(gcc + GCC_VOTE0), rd(gcc + GCC_COLLAPSE), at ? line : " none", pin_state(PIN_WLAN_EN), pin_state(PIN_SW_CTRL),
	    pin_state(PIN_PERST), pin_state(PIN_CLKREQ), pin_state(PIN_WAKE));
}

static bool
wait_clear(vm_offset_t reg, uint32_t mask, unsigned tries)
{
	for (unsigned i = 0; i < tries; i++) {
		if (!(rd(reg) & mask)) {
			return true;
		}
		us(100);
	}
	return !(rd(reg) & mask);
}

static void
pulse(uint32_t bcr)
{
	wr(gcc + bcr, rd(gcc + bcr) | 1);
	us(1000);
	wr(gcc + bcr, rd(gcc + bcr) & ~1u);
	us(1000);
}

/*
 * The PMICs through the SPMI arbiter (version 7, as the button driver reads it; writes through the "chnls" channels,
 * Linux's spmi-pmic-arb.c, UniXNU's BootResetCore.h): a peripheral's channel (APID) by its PPID, a register read or
 * written.
 */
#define SPMI_CORE               0x0c400000UL
#define SPMI_CNFG               0x0c42d000UL
#define SPMI_OBS                0x0c440000UL
#define SPMI_CHNLS              0x0c500000UL
static vm_offset_t spmi_core, spmi_cnfg, spmi_obs, spmi_chnls;
static uint32_t spmi_apids;

static int
spmi_apid(uint32_t ppid)
{
	int found = -1;

	if (spmi_core == 0) {
		spmi_core = ml_io_map(SPMI_CORE, 0x3000);
		spmi_cnfg = ml_io_map(SPMI_CNFG, 0x4000);
		spmi_apids = rd(spmi_core + 4) & 0x7ff;
		if (spmi_apids == 0 || spmi_apids > 1024) {
			return -1;
		}
		spmi_obs = ml_io_map(SPMI_OBS, 0x8000);
		spmi_chnls = ml_io_map(SPMI_CHNLS, 0x1000UL * spmi_apids);
	}
	for (uint32_t i = 0; i < spmi_apids; i++) {
		uint32_t map = rd(spmi_core + 0x2000 + 4 * i);

		if (map != 0 && ((map >> 8) & 0xfff) == ppid && (found < 0 || (rd(spmi_cnfg + 4 * i) & 7) == 0)) {
			found = (int)i;
		}
	}
	return found;
}

static int
spmi_wait(vm_offset_t ch)
{
	for (unsigned n = 0; n < 100000; n++) {
		uint32_t st = rd(ch + 8);

		if (st & 1) {
			return (st & 0xe) ? (int)(st & 0xe) : 0;
		}
	}
	return 1;
}

static int
spmi_read8(int apid, uint8_t reg, uint8_t *value)
{
	vm_offset_t ch = spmi_obs + 0x20UL * (uint32_t)apid;
	int rc;

	wr(ch, 1u << 27 | (uint32_t)reg << 4);
	if ((rc = spmi_wait(ch)) == 0) {
		*value = (uint8_t)rd(ch + 0x18);
	}
	return rc;
}

static int
spmi_write8(int apid, uint8_t reg, uint8_t value)
{
	vm_offset_t ch = spmi_chnls + 0x1000UL * (uint32_t)apid;

	wr(ch + 0x10, value);
	wr(ch, (uint32_t)reg << 4);
	return spmi_wait(ch);
}

/* A PMIC GPIO's registers: type/subtype, mode, power source, pull, source select, enable */
static void
pmic_gpio_look(const char *what, int apid)
{
	static const uint8_t regs[] = { 0x04, 0x05, 0x40, 0x41, 0x42, 0x44, 0x46, 0x08 };
	char line[120];
	int at = 0;

	for (unsigned i = 0; i < sizeof(regs); i++) {
		uint8_t v = 0xee;
		size_t rem = sizeof(line) - (size_t)at;

		(void)spmi_read8(apid, regs[i], &v);
		if (rem > 1) {
			int w = snprintf(line + at, rem, " %02x=%02x", regs[i], v);
			if (w > 0) {
				at += (size_t)w < rem ? w : (int)(rem - 1);
			}
		}
	}
	line[at] = 0;
	say("%s (APID %d, owner %u):%s\n", what, apid, rd(spmi_cnfg + 4 * (uint32_t)apid) & 7, line);
}

/*
 * The chip's 32 kHz sleep clock: PMK8550 (SID 0) GPIO3 in function 1 (the device tree's alt_sleep_clk_default:
 * output, no pull, power source 0), set as Linux's pinctrl driver sets it.
 */
static void
sleep_clock(void)
{
	int apid = spmi_apid(0x0ba), rc;

	if (apid < 0) {
		say("no SPMI channel for PMK8550 GPIO3\n");
		return;
	}
	if (hakios_dada_wifi_verbose() != 0) {
		pmic_gpio_look("the sleep clock's pin before", apid);
	}
	rc = spmi_write8(apid, 0x42, 5);
	rc = rc ?: spmi_write8(apid, 0x41, 0);
	rc = rc ?: spmi_write8(apid, 0x44, 2);
	rc = rc ?: spmi_write8(apid, 0x40, 1);
	rc = rc ?: spmi_write8(apid, 0x46, 0x80);
	if (rc != 0) {
		say("the sleep clock's pin set up: %d\n", rc);
	} else {
		say_v("the sleep clock's pin set up: %d\n", rc);
	}
	if (hakios_dada_wifi_verbose() != 0) {
		pmic_gpio_look("the sleep clock's pin after", apid);
	}
}

extern const char *hakios_soc_device(void);

static bool
is_nx789j_board(void)
{
	const char *dev = hakios_soc_device();

	return dev != NULL && strcmp(dev, "nx789j") == 0;
}

/* ---- Pure v58-w6 NX789J Wi-Fi cmdline-diet default helpers (host-testable, FP_ARITH=0) -------- */
static inline uint32_t
dada_wifi_nx_default_u32(bool nx789j, uint32_t nx_val, uint32_t other_val)
{
	return nx789j ? nx_val : other_val;
}

static inline uint64_t
dada_wifi_nx_default_u64(bool nx789j, uint64_t nx_val, uint64_t other_val)
{
	return nx789j ? nx_val : other_val;
}

/*
 * Canonical NX789J WCN7860 defaults promoted from boot-args (v58 Wave 6 cmdline diet, -255 B).
 * Every parameter remains 100% overridable via explicit PE_parse_boot_argn("dadawifi_*", ...),
 * including setting "=0" to disable. Non-NX789J boards retain their original defaults verbatim.
 */
#define NX789J_WIFI_DEF_ANTSHARE        1u
#define NX789J_WIFI_DEF_SMPS_AUTO       1u
#define NX789J_WIFI_DEF_COEXIDLE        1u
#define NX789J_WIFI_DEF_GEN             2u
#define NX789J_WIFI_DEF_LTR             1u
#define NX789J_WIFI_DEF_MRRS            2u
#define NX789J_WIFI_DEF_NONSS           1u
#define NX789J_WIFI_DEF_SAR             28u
#define NX789J_WIFI_DEF_VDEV_AC         1u
#define NX789J_WIFI_DEF_NMMODEM         1u
#define NX789J_WIFI_DEF_CREDITS         1u
#define NX789J_WIFI_DEF_VCMODE          5u
#define NX789J_WIFI_DEF_FEATURES        0x50ULL
#define NX789J_WIFI_DEF_NOCBC           1u
/* ---- End pure v58-w6 NX789J Wi-Fi cmdline-diet default helpers ------------------------------- */

static void
rails(void)
{
	/*
	 * the cnss node's supplies (vdd-wlan-io, -io12, -aon, -dig, -rfa1, -rfa2, -ant-share).
	 * On NX789J (or dadawifi_pdc >= 3), vote nominal active voltages strictly inside NX789J DT [min, max]
	 * (smpd4=920, smpf5=920, smpg3=1900, smpi7=1328) instead of bare DT minimums (876/876/1860/1312) and never
	 * droop below DT min when SW_CTRL asserts at VDEV_CREATE.
	 */
	static const struct {
		const char *name;
		uint32_t mv, nom, mode, top;    /* nom: healthy active nominal (dadawifi_pdc >= 3); top: DT max */
	} r[] = {
		{ "ldof3", 1800, 1800, 7, 1800 }, { "ldof2", 1200, 1200, 7, 1200 },
		{ "smpd4", 876, 960, 0, 1036 },   { "smpf5", 876, 920, 0, 1000 },
		{ "smpg3", 1860, 1900, 0, 2000 }, { "smpi7", 1312, 1328, 0, 1340 },
		{ "ldok6", 1800, 1800, 7, 1860 },
	};
	uint32_t top = 0, more = 0, pdc_mode = 0;
	uint32_t antshare = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_ANTSHARE, 0u);

	(void)PE_parse_boot_argn("dadawifi_railtop", &top, sizeof(top));
	(void)PE_parse_boot_argn("dadawifi_rails", &more, sizeof(more));
	(void)PE_parse_boot_argn("dadawifi_pdc", &pdc_mode, sizeof(pdc_mode));
	/*
	 * dadawifi_antshare=1: vdd-wlan-ant-share (LDO K6, 1.8 V, HPM) alone, without the SMPS' PWM mode that came with it in
	 * dadawifi_rails=1. cnss2 turns it on with the chip (DT vdd-wlan-ant-share-supply; the BT node's bt-ant-ldo is the
	 * same LDO): the shared antenna's switch/front end.
	 */
	(void)PE_parse_boot_argn("dadawifi_antshare", &antshare, sizeof(antshare));
	uint32_t voted_ok = 0u, voted_total = 0u;
	bool hpm_any = false;
	for (unsigned i = 0; i < sizeof(r) / sizeof(r[0]); i++) {
		/* On NX789J, force all 4 WCN7860 SMPS rails (smpd4/smpf5/smpg3/smpi7, including 1.9V PA & 1.3V RF)
		 * to HPM (mode 7) so sustained 5 GHz 80 MHz VHT large-frame bursts cannot droop any RF/PA rail. */
		uint32_t smps_auto = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_SMPS_AUTO, 0u);
		(void)PE_parse_boot_argn("dadawifi_smps_auto", &smps_auto, sizeof(smps_auto));
		bool force_hpm = (more || is_nx789j_board()) && !smps_auto;
		uint32_t mode = r[i].mode != 0 || !force_hpm ? r[i].mode : 7;
		uint32_t mv = top ? r[i].top : ((pdc_mode >= 3 || is_nx789j_board()) ? r[i].nom : r[i].mv);

		if (strcmp(r[i].name, "ldok6") == 0 && !more && !antshare) {
			continue;
		}
		if (force_hpm) {
			hpm_any = true;
		}
		voted_total++;
		if (strcmp(r[i].name, "ldok6") == 0) {
			say_v("rails: the antenna share LDO K6 on (%s)\n", antshare ? "dadawifi_antshare" : "dadawifi_rails");
		}
		if (!hakios_rpmh_regulator(r[i].name, mv, true, mode)) {
			say("rails: %s not voted\n", r[i].name);
		} else {
			voted_ok++;
			say_v("rails: %s voted %u mV (mode %u)\n", r[i].name, mv, mode);
		}
	}
	say("rails: %u/%u voted (hpm=%u antshare=%u)\n", voted_ok, voted_total, hpm_any ? 1u : 0u, antshare ? 1u : 0u);
	/*
	 * AOP's WLAN PDC (cnss_aop_pdc_reconfig; DT qcom,pdc_init_table + qcom,vreg_pdc_map).
	 * Note: dadawifi_pdc=2 sent Xiaomi 15's fused OL CPR values (s5f upval: 814 < dwnval: 876, s4d upval: 822 < 876 DT min),
	 * causing a -62 mV / -54 mV brownout step on NX789J the instant VDEV_CREATE asserted SW_CTRL (gpio18).
	 * dadawifi_pdc=3 keeps every rail strictly inside NX789J DT [min, max] with upval >= dwnval >= DT_min.
	 */
	{
		static const char *const pdc[] = {
			"{class: wlan_pdc, ss: rf, res: s5f.m, enable: 1}", "{class: wlan_pdc, ss: rf, res: s5f.v, enable: 1}",
			"{class: wlan_pdc, ss: rf, res: s5f.v, upval: 876}", "{class: wlan_pdc, ss: rf, res: s5f.v, dwnval: 876}",
		};
		static const char *const pdc3[] = {
			"{class: wlan_pdc, ss: rf, res: s5f.m, enable: 1}",
			"{class: wlan_pdc, ss: rf, res: s5f.v, enable: 1}",
			"{class: wlan_pdc, ss: rf, res: s5f.v, dwnval: 880}",
			"{class: wlan_pdc, ss: rf, res: s5f.v, upval: 920}",
			"{class: wlan_pdc, ss: bb, res: s4d.v, enable: 1}",
			"{class: wlan_pdc, ss: bb, res: s4d.v, dwnval: 880}",
			"{class: wlan_pdc, ss: bb, res: s4d.v, upval: 920}",
			"{class: wlan_pdc, ss: rf, res: s7i.v, enable: 1}",
			"{class: wlan_pdc, ss: rf, res: s7i.v, dwnval: 1312}",
			"{class: wlan_pdc, ss: rf, res: s7i.v, upval: 1328}",
			"{class: wlan_pdc, ss: rf, res: s3g.v, enable: 1}",
			"{class: wlan_pdc, ss: rf, res: s3g.v, dwnval: 1860}",
			"{class: wlan_pdc, ss: rf, res: s3g.v, upval: 1900}",
		};
		static bool sent;
		uint32_t want = 0, swctrl = 0;

		(void)PE_parse_boot_argn("dadawifi_pdc", &want, sizeof(want));
		(void)PE_parse_boot_argn("dadawifi_swctrl", &swctrl, sizeof(swctrl));
		if (want == 0 && swctrl != 0) {
			want = 1;
		}
		if (want >= 3 && !sent) {
			for (unsigned i = 0; i < sizeof(pdc3) / sizeof(pdc3[0]); i++) {
				say("WLAN PDC (nx789j safe): %s: %s\n", pdc3[i], hakios_aop_send(pdc3[i]) ? "taken" : "NOT TAKEN");
			}
		} else {
			for (unsigned i = 0; want && !sent && i < sizeof(pdc) / sizeof(pdc[0]); i++) {
				say("WLAN PDC: %s: %s\n", pdc[i], hakios_aop_send(pdc[i]) ? "taken" : "NOT TAKEN");
			}
			if (want == 2 && !sent) {
				static const char *const up[] = {
					"{class: wlan_pdc, ss: rf, res: s5f.v, upval: 814}", "{class: wlan_pdc, ss: bb, res: s4d.v, upval: 822}",
					"{class: wlan_pdc, ss: rf, res: s7i.v, upval: 1314}", "{class: wlan_pdc, ss: rf, res: s3g.v, upval: 1866}",
				};

				for (unsigned i = 0; i < sizeof(up) / sizeof(up[0]); i++) {
					say("WLAN PDC: %s: %s\n", up[i], hakios_aop_send(up[i]) ? "taken" : "NOT TAKEN");
				}
			}
		}
		sent = true;
	}
	/* the chip's crystal clock: RPMh's RF_CLK1 (clk-rpmh "clka1", what the BT node names bt_rf_clk1); and the
	 * link's own reference, ln_bb_clk (clka3), in case */
	(void)hakios_rpmh_regulator("clka1", 0, true, 0);
	(void)hakios_rpmh_regulator("clka3", 0, true, 0);
}

/*
 * The chip's two power-request lines, as cnss2 leaves them: SW_CTRL (gpio18) on its function wcn_sw_ctrl and WL_CX
 * (gpio19) on wcn_sw (DT pinctrl "sw_ctrl" / "sw_ctrl_wl_cx"; pinctrl-sm8750.c function 1 of each), and both given to
 * the PDC (DT mpm_wake_set_gpios = 18 19: TLMM's wakeup enable, intr cfg bit 7 where bit 6 says the pin has a PDC
 * line, pins 110 and 79). Through them the chip asks AOP's WLAN PDC (above) for its radio's supplies when the radio
 * starts. Our boots left both plain GPIO inputs (SW_CTRL 0x11 in every run, passing or not), so the request went
 * nowhere -- and the firmware dies, at random, at exactly its first radio work. Boot-arg dadawifi_swctrl=1.
 */
/*
 * The WLAN-LTE coex UARTs (WCI-2): gpio148/149 coex_uart1 rx/tx, gpio150/151 coex_uart2 rx/tx (pinctrl-sm8750.c). The modem
 * owns them on Android and never runs here, so the SoC's TX pad sits as a pulled-down input: the chip's coex receiver sees a
 * line held low -- a UART break, forever. Boot-arg dadawifi_coexidle=1: both TX pads driven high (the line's idle level), the
 * RX pads pulled up, before WLAN_EN.
 */
static void
coex_idle(void)
{
	uint32_t on = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_COEXIDLE, 0u);

	(void)PE_parse_boot_argn("dadawifi_coexidle", &on, sizeof(on));
	if (on == 0) {
		return;
	}
	pin(149, 1u << 9, 1);
	pin(151, 1u << 9, 1);
	pin(148, 3u, -1);
	pin(150, 3u, -1);
	say_v("coex UARTs idle: tx gpio149/151 high, rx gpio148/150 pulled up\n");
}

static void
sw_ctrl(void)
{
	static const unsigned pins[] = { PIN_SW_CTRL, PIN_WL_CX };
	uint32_t want = 0;

	(void)PE_parse_boot_argn("dadawifi_swctrl", &want, sizeof(want));
	if (!want) {
		return;
	}
	for (unsigned i = 0; i < sizeof(pins) / sizeof(pins[0]); i++) {
		vm_offset_t cfg = tlmm + 0x1000UL * pins[i];
		uint32_t intr;

		pin(pins[i], (rd(cfg) & ~(0xfu << 2 | 1u << 9 | 1u << 12)) | 1u << 2, -1);   /* pull kept, input, function 1 */
		intr = rd(cfg + 8);
		if (intr & (1u << 6)) {
			wr(cfg + 8, intr | 1u << 7);
		}
		say("gpio%u: config %#x, intr cfg %#x (was %#x)%s\n", pins[i], rd(cfg), rd(cfg + 8), intr,
		    intr & (1u << 6) ? "" : ": no PDC line");
	}
}

static vm_offset_t ep_dbi, ep_conf, ep_mhi; /* root port DBI, endpoint config space and BAR0 (its MHI registers), once up */
static uint64_t ep_bar_pa, ep_bar_size;
static uint16_t ep_msi_cap;
static volatile uint32_t wifi_link_ready;

/* ---- Pure Wave-8 cold-boot fast poll, link delays & stage-log filter (host-testable, FP_ARITH=0) */
#define WIFI_COLDBOOT_MPSS_POLL_MS       50u    /* 50 ms poll on hakios_mpss_state (was 200 ms -> -75..150 ms avg) */
#define WIFI_COLDBOOT_NX_WLAN_LO_MS      80u    /* 1.6x upstream cnss2/pwrseq-qcom-wcn 50 ms reset low pulse */
#define WIFI_COLDBOOT_NX_WLAN_HI_MS      80u    /* 1.6x upstream cnss2/pwrseq-qcom-wcn 50 ms post-high settle */
#define WIFI_COLDBOOT_NX_PERST_POST_MS   25u    /* +80 ms WLAN_EN high + ~20 ms PHY init => T_PVPERL >= 125 ms > 100 ms spec */
#define WIFI_COLDBOOT_LEGACY_WLAN_LO_MS  150u
#define WIFI_COLDBOOT_LEGACY_WLAN_HI_MS  100u
#define WIFI_COLDBOOT_LEGACY_PERST_MS    100u
#define WIFI_COLDBOOT_FAST_POLL_US       500u   /* 4x faster QMI/BDF/HTC/WMI/41-ch-scan turnaround during stage < 6 */

static inline void
wifi_coldboot_link_delays_ms(bool is_nx789j, uint32_t *wlan_lo_ms, uint32_t *wlan_hi_ms, uint32_t *perst_ms)
{
	if (wlan_lo_ms != NULL) {
		*wlan_lo_ms = is_nx789j ? WIFI_COLDBOOT_NX_WLAN_LO_MS : WIFI_COLDBOOT_LEGACY_WLAN_LO_MS;
	}
	if (wlan_hi_ms != NULL) {
		*wlan_hi_ms = is_nx789j ? WIFI_COLDBOOT_NX_WLAN_HI_MS : WIFI_COLDBOOT_LEGACY_WLAN_HI_MS;
	}
	if (perst_ms != NULL) {
		*perst_ms = is_nx789j ? WIFI_COLDBOOT_NX_PERST_POST_MS : WIFI_COLDBOOT_LEGACY_PERST_MS;
	}
}

static inline uint32_t
wifi_wave8_coldboot_cap_us(uint32_t sleep_us, uint32_t leeway_us, bool poll_custom,
    uint32_t stage, bool dark, uint32_t *leeway_out, bool *capped_out)
{
	uint32_t out_us = sleep_us;
	uint32_t out_lw = leeway_us;
	bool capped = false;

	if (!poll_custom && !dark && stage < 6u && out_us > WIFI_COLDBOOT_FAST_POLL_US) {
		out_us = WIFI_COLDBOOT_FAST_POLL_US;
		out_lw = 0u;
		capped = true;
	}
	if (leeway_out != NULL) {
		*leeway_out = out_lw;
	}
	if (capped_out != NULL) {
		*capped_out = capped;
	}
	return out_us;
}

static inline bool
wifi_should_log_stage(uint32_t stage, uint32_t stage_was, uint32_t scans, uint32_t scans_was,
    int last_err, int err_was, uint32_t quiet, uint32_t log_iv, bool verbose)
{
	if (last_err != 0 || last_err != err_was) {
		return true;    /* Always log any error state or transition */
	}
	if (log_iv != 0u && (quiet % log_iv) == (log_iv - 1u)) {
		return true;    /* Periodic steady-state heartbeat preserved */
	}
	if (verbose) {
		return stage != stage_was || scans != scans_was;
	}
	return stage != stage_was && (stage == 6u || stage >= 8u);
}
/* ---- End pure Wave-8 cold-boot fast poll, link delays & stage-log filter ----------------------- */

static void
link_up(void)
{
	static vm_offset_t cached_clkref, cached_parf, cached_dbi, cached_phy, cached_atu, cached_conf, cached_mhi;
	static uint64_t cached_mhi_pa;
	vm_offset_t parf, phy, dbi, atu, conf, clkref;
	uint32_t off, d0 = 0, d1 = 0;
	unsigned t;

	__atomic_store_n(&wifi_link_ready, 0u, __ATOMIC_RELEASE);

	rails();
	sleep_clock();
	/*
	 * Not asked unless for trying (boot-args): the SoC's CX and MX at a level (dadawifi_cx=256: what msm_pcie asks
	 * for Gen3, DT qcom,bw-scale) and the root port PHY's supplies L1F 0.88 V / L3G 1.2 V in HPM (dadawifi_phyvreg=1,
	 * as Linux's sm8750-mtp.dts). Our vote replaces whatever the boot loader's was on the same RPMh client, and may
	 * be the lower one: with these the firmware died at its first radio work in runs where it had scanned before
	 * (wifi30, wifi31, 28 October).
	 */
	{
		uint32_t level = 0, phyvreg = 0;

		(void)PE_parse_boot_argn("dadawifi_cx", &level, sizeof(level));
		(void)PE_parse_boot_argn("dadawifi_phyvreg", &phyvreg, sizeof(phyvreg));
		if (level != 0) {
			say("CX at %u: %s, MX at %u: %s\n", level, hakios_rpmh_level("cx.lvl", level) ? "voted" : "NOT VOTED",
			    level, hakios_rpmh_level("mx.lvl", level) ? "voted" : "NOT VOTED");
		}
		if (phyvreg != 0) {
			say("PHY supplies: L1F %s, L3G %s\n", hakios_rpmh_regulator("ldof1", 880, true, 7) ? "voted" : "NOT VOTED",
			    hakios_rpmh_regulator("ldog3", 1200, true, 7) ? "voted" : "NOT VOTED");
		}
	}
	/*
	 * The chip's path to memory (Linux interconnect/qcom/sm8750.c): xm_pcie3 -> qns_pcie_mem_noc (BCM SN4) -> gem_noc's
	 * qnm_pcie (SH1, on/off) -> qns_llcc (SH0) -> DDR (MC0, ACV on/off). Android votes it all the time (the PCIe root
	 * port's icc_path, cnss's pcie_to_memnoc and memnoc_to_ddr); here only MC0 and SH0 had a vote (dadaddr, the CPU
	 * driver), so SN4, SH1 and ACV were whatever someone else left: what the firmware pages in from host memory and
	 * the receive buffers it fills cross a link that may be at its floor or off. On by default; boot-arg
	 * dadawifi_icc=0 leaves them alone, dadawifi_icc=N is SN4's vote (AB = IB = N in the BCM's units; 0x1000 as
	 * dadaddr's). Encoding as Linux BCM_TCS_CMD: commit 30, valid 29, AB [27:14], IB [13:0]; an on/off BCM gets its
	 * enable mask (bit 0) in both.
	 */
	{
		extern bool hakios_rpmh_write(const char *name, uint32_t value);
		uint32_t icc = 0x1000, bw, on = 1u << 30 | 1u << 29 | 1u << 14 | 1u;

		(void)PE_parse_boot_argn("dadawifi_icc", &icc, sizeof(icc));
		if (icc != 0) {
			bw = 1u << 30 | 1u << 29 | (icc & 0x3fff) << 14 | (icc & 0x3fff);
			bool sn4_ok = hakios_rpmh_write("SN4", bw);
			bool sh1_ok = hakios_rpmh_write("SH1", on);
			bool acv_ok = hakios_rpmh_write("ACV", on);
			bool sh0_ok = hakios_rpmh_write("SH0", bw);
			bool mc0_ok = hakios_rpmh_write("MC0", bw);
			if (!sn4_ok || !sh1_ok || !acv_ok || !sh0_ok || !mc0_ok) {
				say("the chip's path to memory: SN4 %s (%#x), SH1 %s, ACV %s, SH0 %s, MC0 %s\n",
				    sn4_ok ? "voted" : "NOT VOTED", bw, sh1_ok ? "on" : "NOT ON",
				    acv_ok ? "on" : "NOT ON", sh0_ok ? "voted" : "NOT VOTED",
				    mc0_ok ? "voted" : "NOT VOTED");
			} else {
				say_v("the chip's path to memory: SN4 voted (%#x), SH1 on, ACV on, SH0 voted, MC0 voted\n", bw);
			}
		}
	}
	ms(5);
	uint32_t wlan_lo_ms = 150u, wlan_hi_ms = 100u, perst_post_ms = 100u;
	wifi_coldboot_link_delays_ms(is_nx789j_board(), &wlan_lo_ms, &wlan_hi_ms, &perst_post_ms);
	/* PERST# held low, CLKREQ# to its function, the chip restarted: WLAN_EN low, then high (cnss: 50 ms and more) */
	pin(PIN_PERST, 1u | 1u << 9, 0);
	pin(PIN_CLKREQ, 3u | 1u << 2, -1);
	coex_idle();
	sw_ctrl();
	pin(PIN_WLAN_EN, 1u | 7u << 6 | 1u << 9, 0);
	ms(wlan_lo_ms);
	pin(PIN_WLAN_EN, 1u | 7u << 6 | 1u << 9, 1);
	ms(wlan_hi_ms);
	if (hakios_dada_wifi_verbose() != 0) {
		look("WLAN_EN up");
	}

	/* the two power domains (votable: a set collapse bit keeps them down) */
	wr(gcc + GCC_COLLAPSE, rd(gcc + GCC_COLLAPSE) & ~(1u << 0 | 1u << 2));
	for (t = 0; t < 100 && (!(rd(gcc + GCC_PCIE0_GDSC) & (1u << 31)) || !(rd(gcc + GCC_PCIE0_PHY_GDSC) & (1u << 31))); t++) {
		us(10);
	}
	if (!(rd(gcc + GCC_PCIE0_GDSC) & (1u << 31)) || !(rd(gcc + GCC_PCIE0_PHY_GDSC) & (1u << 31))) {
		look("the power domains did not come on");
		return;
	}
	/* sources: aux 19.2 MHz TCXO, rchng 100 MHz (GPLL0 even / 3); the pipe mux on TCXO until the PHY runs; then the votes */
	wr(gcc + GCC_AUX_RCG + 4, 0);
	wr(gcc + GCC_AUX_RCG, rd(gcc + GCC_AUX_RCG) | 1);
	wr(gcc + GCC_RCHNG_RCG + 4, 6u << 8 | 5u);
	wr(gcc + GCC_RCHNG_RCG, rd(gcc + GCC_RCHNG_RCG) | 1);
	(void)wait_clear(gcc + GCC_AUX_RCG, 1, 100);
	(void)wait_clear(gcc + GCC_RCHNG_RCG, 1, 100);
	wr(gcc + GCC_PIPE_MUX, (rd(gcc + GCC_PIPE_MUX) & ~3u) | 2);
	wr(gcc + GCC_VOTE8, rd(gcc + GCC_VOTE8) | VOTE8_BITS);
	wr(gcc + GCC_VOTE0, rd(gcc + GCC_VOTE0) | VOTE0_BITS);
	/*
	 * boot-arg dadawifi_noclkgate=1: the chip's way into memory kept clocked -- the hardware clock gating (bit 1 of the
	 * branch register) of aggre_noc_pcie_axi (0x10068, Linux's "noc_aggr") and qmip_pcie_ahb (0x6b018) off. With it on,
	 * both read "off" in every run (look()); the firmware pages its code from host memory through that NOC, and dies at
	 * random at its first radio work (30 October)
	 */
	{
		uint32_t noclkgate = 0;

		(void)PE_parse_boot_argn("dadawifi_noclkgate", &noclkgate, sizeof(noclkgate));
		if (noclkgate) {
			wr(gcc + 0x10068, rd(gcc + 0x10068) & ~2u);
			wr(gcc + 0x6b018, rd(gcc + 0x6b018) & ~2u);
			us(50);
			say("clock gating of aggre_noc_pcie_axi / qmip_pcie_ahb off: %#x %#x\n", rd(gcc + 0x10068), rd(gcc + 0x6b018));
		}
	}
	if (cached_clkref == 0) {
		cached_clkref = ml_io_map(TCSR_CLKREF_PHYS, 0x1000);
	}
	clkref = cached_clkref;
	if (clkref == 0) {
		return;
	}
	wr(clkref + 8, rd(clkref + 8) | 1);
	us(200);
	say_v("the PCIe 0 reference clock's switch (TCSR): %#x\n", rd(clkref + 8));
	off = branches_off();
	if ((off & NEEDED) != 0 || hakios_dada_wifi_verbose() != 0) {
		look("clocks voted");
	}
	if (off & NEEDED) {
		return;         /* the controller's registers would stall the bus */
	}
	pulse(GCC_PCIE0_BCR);
	pulse(GCC_PCIE0_PHY_BCR);

	if (cached_parf == 0) {
		cached_parf = ml_io_map(PARF_PHYS, 0x3000);
	}
	if (cached_dbi == 0) {
		cached_dbi = ml_io_map(DBI_PHYS, 0x1000);
	}
	parf = cached_parf;
	dbi = cached_dbi;
	if (parf == 0 || dbi == 0) {
		return;
	}
	wr(parf + PARF_DEVICE_TYPE, 4);                         /* root port */
	wr(parf + PARF_PHY_CTRL, rd(parf + PARF_PHY_CTRL) & ~1u);
	wr(parf + PARF_DBI_BASE, (uint32_t)DBI_PHYS);
	wr(parf + PARF_DBI_BASE + 4, 0);
	wr(parf + PARF_ATU_BASE, (uint32_t)ATU_PHYS);
	wr(parf + PARF_ATU_BASE + 4, 0);
	wr(parf + PARF_SLV_SPACE, 0);
	wr(parf + PARF_SLV_SPACE + 4, 0x80000000u);
	wr(parf + PARF_SYS_CTRL, rd(parf + PARF_SYS_CTRL) & ~(1u << 29));
	wr(parf + PARF_MHI_CLOCK_RESET, rd(parf + PARF_MHI_CLOCK_RESET) | 1u << 4);
	wr(parf + PARF_PM_CTRL, rd(parf + PARF_PM_CTRL) & ~(1u << 5));
	wr(parf + PARF_AXI_HALT, rd(parf + PARF_AXI_HALT) | 1u << 31);

	/* the PHY: its table (power-down control first, start last), the pipe clock from it, ready when PHYSTATUS drops */
	if (cached_phy == 0) {
		cached_phy = ml_io_map(PHY_PHYS, 0x2000);
	}
	phy = cached_phy;
	if (phy == 0) {
		return;
	}
	{
		bool nx = is_nx789j_board();

		for (unsigned i = 0; i < sizeof(phy_sequence) / sizeof(phy_sequence[0]); i++) {
			uint32_t reg_off = phy_sequence[i][0], val = phy_sequence[i][1];

			if (reg_off == 0x400 || reg_off == 0x444) {
				continue;       /* reset and start: after the pipe mux */
			}
			/* nx789j-stock.dts pcie@1c00000 qcom,phy-sequence: 0x1380/0x1394/0x1b80/0x1b94 = 0x9c, and no 0x8f8 */
			if (nx) {
				if (reg_off == 0x8f8) {
					continue;
				}
				if (reg_off == 0x1380 || reg_off == 0x1394 || reg_off == 0x1b80 || reg_off == 0x1b94) {
					val = 0x9c;
				}
			}
			wr(phy + reg_off, val);
			if (phy_sequence[i][2]) {
				us(phy_sequence[i][2]);
			}
		}
	}
	wr(gcc + GCC_PIPE_MUX, rd(gcc + GCC_PIPE_MUX) & ~3u);
	wr(phy + 0x400, 0);
	wr(phy + 0x444, 3);
	us(1000);
	t = wait_clear(phy + PHY_STATUS, PHY_STATUS_BIT, 200);
	if (!t) {
		say("the PHY IS NOT READY: status %#x, pipe clock %s\n", rd(phy + PHY_STATUS),
		    (rd(gcc + 0x6b054) & (1u << 31)) ? "off" : "running");
		return;
	}
	say_v("the PHY is ready: status %#x, pipe clock %s\n", rd(phy + PHY_STATUS),
	    (rd(gcc + 0x6b054) & (1u << 31)) ? "off" : "running");
	say_v("the root port: %#x\n", rd(dbi));
	wr(dbi + DBI_BUS_NUMBERS, 0x00010100);
	wr(dbi + DBI_COMMAND, rd(dbi + DBI_COMMAND) | 6);
	/*
	 * The link's top speed, boot-arg dadawifi_gen=N (default: as the hardware offers, Gen3). Whenever the chip's
	 * firmware died, the link had lost a lane (x2 -> x1) -- at Gen2 too (run drv9, 28 October), so the speed is not
	 * what does it; the knob stays for trying.
	 */
	{
		uint32_t gen = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_GEN, 0u);

		(void)PE_parse_boot_argn("dadawifi_gen", &gen, sizeof(gen));
		if (gen >= 1 && gen <= 3) {
			wr(dbi + DBI_MISC_CONTROL_1, rd(dbi + DBI_MISC_CONTROL_1) | 1);
			wr(dbi + DBI_LINK_CAP, (rd(dbi + DBI_LINK_CAP) & ~0xfu) | gen);
			wr(dbi + DBI_LINK_CONTROL2, (rd(dbi + DBI_LINK_CONTROL2) & ~0xfu) | gen);
			wr(dbi + DBI_MISC_CONTROL_1, rd(dbi + DBI_MISC_CONTROL_1) & ~1u);
		}
		say_v("the link's top speed: %u (0: the hardware's; link capabilities %#x, control 2 %#x)\n", gen, rd(dbi + DBI_LINK_CAP),
		    rd(dbi + DBI_LINK_CONTROL2));
	}

	/* PERST# low hold (cumulative T_PVPERL >= 125 ms > 100 ms PCIe 5.0 spec on NX789J), then high; the LTSSM */
	ms(perst_post_ms);
	pin(PIN_PERST, 1u | 1u << 9, 1);
	us(1000);
	wr(parf + PARF_LTSSM, rd(parf + PARF_LTSSM) | 1u << 8);
	for (t = 0; t < 1000; t++) {
		d0 = rd(dbi + DBI_PORT_DEBUG0);
		d1 = rd(dbi + DBI_PORT_DEBUG1);
		if ((d1 & (1u << 4)) && (d0 & 0x3f) == 0x11) {
			break;
		}
		ms(1);
	}
	say("the link %s after %u ms: LTSSM %#x, debug1 %#x, link control/status %#x\n", t < 1000 ? "IS UP" : "did not come up", t,
	    d0 & 0x3f, d1, rd(dbi + DBI_LINK_CONTROL));
	if (t >= 1000) {
		return;
	}
	/*
	 * The endpoint's stream ID, as Linux's pcie-qcom sets it (qcom_pcie_config_sid_1_9_0, from the DT's iommu-map
	 * <0x0 smmu 0x1400 1>, <0x100 smmu 0x1401 1>): the BDF-to-SID table on, and bus 1 device 0 (BDF 0x100) at the
	 * slot its CRC-8 (polynomial 7, big-endian BDF) names, 0x15, as BDF << 16 | (SID - 0x1400) << 8. Left in its
	 * default bypass the controller tags the chip's DMA with a stream nobody let through, and the chip's first write
	 * after its boot loader started (its first MSI) took the whole SoC down a second later (runs wifi3..wifi11).
	 */
	say_v("BDF-to-SID: config %#x before\n", rd(parf + 0x2c00));
	for (uint32_t i = 0; i < 256; i++) {
		wr(parf + 0x2000 + 4 * i, 0);
	}
	wr(parf + 0x2c00, rd(parf + 0x2c00) & ~1u);
	wr(parf + 0x2000 + 4 * 0x15, 0x100u << 16 | 1u << 8);
	say_v("BDF-to-SID: config %#x, slot 0x15 %#x\n", rd(parf + 0x2c00), rd(parf + 0x2000 + 4 * 0x15));
	/* iATU region 0 (unrolled at the ATU base): the config window to type 0 accesses of bus 1 */
	if (cached_atu == 0) {
		cached_atu = ml_io_map(ATU_PHYS, 0x1000);
	}
	if (cached_conf == 0) {
		cached_conf = ml_io_map(CONF_PHYS, 0x1000);
	}
	atu = cached_atu;
	conf = cached_conf;
	if (atu == 0 || conf == 0) {
		return;
	}
	wr(atu + 0x08, (uint32_t)CONF_PHYS);
	wr(atu + 0x0c, 0);
	wr(atu + 0x10, (uint32_t)(CONF_PHYS + 0xfffff));
	wr(atu + 0x20, 0);
	wr(atu + 0x14, 1u << 24);
	wr(atu + 0x18, 0);
	wr(atu + 0x00, 0x4);
	wr(atu + 0x04, 1u << 31);
	us(100);
	say("the endpoint: ID %#x, class %#x, BAR0 %#x\n", rd(conf), rd(conf + 8), rd(conf + 0x10));
	if ((rd(conf) & 0xffff) != 0x17cb) {
		return;
	}
	/*
	 * LTR and L1 substates as Android has them while its Wi-Fi works (config space read from /sys/bus/pci, 30 Oct): both
	 * ends with LTR enabled (device control 2 bit 10), L1SS control 1 with the LTR L1.2 threshold 0x40df.... (scale 2,
	 * value 0xdf) -- the firmware checks it ("Invalid LTR threshold programmed by PCIe RC - PANIC"); ours were left zero.
	 * Boot-arg dadawifi_ltr=1: LTR and the threshold; =2: also ASPM L0s/L1 and the four L1SS enables, as Android's
	 * (endpoint link control 0x43, L1SS control 1 0x40df000f; root port 0x4b / 0x40df460f).
	 */
	{
		uint32_t ltr = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_LTR, 0u);
		uint32_t th = is_nx789j_board() ? 0x40960000u : 0x40df0000u;    /* nx789j-stock.dts: scale=2, value=0x96 */

		(void)PE_parse_boot_argn("dadawifi_ltr", &ltr, sizeof(ltr));
		if (ltr != 0) {
			wr(dbi + 0x98, rd(dbi + 0x98) | 1u << 10);                       /* root port: LTR */
			wr(conf + 0x98, rd(conf + 0x98) | 1u << 10);                     /* endpoint: LTR */
			wr(dbi + 0x184, (rd(dbi + 0x184) & 0x0000fff0u) | th | (ltr >= 2 ? 0xfu : 0));
			wr(conf + 0x204, (rd(conf + 0x204) & 0x0000fff0u) | th | (ltr >= 2 ? 0xfu : 0));
			if (ltr >= 2) {
				wr(dbi + DBI_LINK_CONTROL, rd(dbi + DBI_LINK_CONTROL) | 3u);
				wr(conf + 0x80, rd(conf + 0x80) | 3u);
			}
			say_v("LTR/L1SS as Android (dadawifi_ltr=%u, th=%#x): root port devctl2 %#x l1ss %#x lnkctl %#x; endpoint devctl2 %#x "
			    "l1ss %#x lnkctl %#x\n", ltr, th, rd(dbi + 0x98), rd(dbi + 0x184), rd(dbi + DBI_LINK_CONTROL), rd(conf + 0x98),
			    rd(conf + 0x204), rd(conf + 0x80));
		}
	}
	/*
	 * BAR0 (64-bit memory): sized, placed in the controller's memory window (the device tree's ranges: 0x40300000,
	 * 61 MB) on its own alignment; the root port forwards that range; iATU region 1 passes it through as memory;
	 * the endpoint's memory decoding and bus mastering on. Then what the chip's MHI says of itself.
	 */
	{
		uint64_t mask, size, bar;
		vm_offset_t mhi;
		uint32_t bhi;

		wr(conf + 0x10, 0xffffffffu);
		wr(conf + 0x14, 0xffffffffu);
		mask = (uint64_t)rd(conf + 0x14) << 32 | (rd(conf + 0x10) & ~0xfu);
		size = ~mask + 1;
		bar = (0x40300000ull + size - 1) & ~(size - 1);
		say_v("BAR0 wants %#llx bytes: at %#llx\n", size, bar);
		if (size == 0 || size > 0x2000000 || bar + size > 0x40300000ull + 0x3d00000ull) {
			say("BAR0 invalid size %#llx at %#llx\n", size, bar);
			return;
		}
		wr(conf + 0x10, (uint32_t)bar | 4);
		wr(conf + 0x14, (uint32_t)(bar >> 32));
		wr(dbi + 0x20, (uint32_t)((bar >> 16) & 0xfff0) | (uint32_t)((bar + size - 1) & 0xfff00000u));
		wr(atu + 0x200 + 0x08, (uint32_t)bar);
		wr(atu + 0x200 + 0x0c, 0);
		wr(atu + 0x200 + 0x10, (uint32_t)(bar + size - 1));
		wr(atu + 0x200 + 0x20, 0);
		wr(atu + 0x200 + 0x14, (uint32_t)bar);
		wr(atu + 0x200 + 0x18, 0);
		wr(atu + 0x200 + 0x00, 0);
		wr(atu + 0x200 + 0x04, 1u << 31);
		us(100);
		wr(conf + 0x04, rd(conf + 0x04) | 6);
		us(100);
		if (cached_mhi == 0 || cached_mhi_pa != bar) {
			cached_mhi = ml_io_map(bar, size > 0x100000 ? 0x100000 : size);
			cached_mhi_pa = bar;
		}
		mhi = cached_mhi;
		if (mhi == 0) {
			return;
		}
		ep_dbi = dbi;
		ep_conf = conf;
		ep_mhi = mhi;
		ep_bar_pa = bar;
		ep_bar_size = size > 0x100000 ? 0x100000 : size;
		__atomic_store_n(&wifi_link_ready, 1u, __ATOMIC_RELEASE);
		bhi = rd(mhi + 0x28);
		say_v("MHI: REGLEN %#x, version %#x, config %#x, BHI at %#x, BHIe at %#x, control %#x, status %#x\n", rd(mhi + 0),
		    rd(mhi + 8), rd(mhi + 0x10), bhi, rd(mhi + 0x2c), rd(mhi + 0x38), rd(mhi + 0x48));
		if (bhi != 0 && bhi < 0x100000 - 0x40) {
			say_v("BHI: version %#x / %#x, execution environment %u, status %#x, error %#x\n", rd(mhi + bhi), rd(mhi + bhi + 4),
			    rd(mhi + bhi + 0x28), rd(mhi + bhi + 0x2c), rd(mhi + bhi + 0x30));
		}
	}
}

/* ---- dadawifi=3: the firmware ---------------------------------------------------------------------------------- */

/* the apps SMMU: the endpoint's stream (DT pcie0 iommu-map: bus 1 = 0x1401) to the last context bank, untranslating,
 * which is where the sound's streams go too (hakios_dada_audio.c smmu_bypass: the hypervisor lets nobody translate) */
#define APPS_SMMU_PHYS          0x15000000UL
#define WIFI_STREAM             0x1401u

static bool
smmu_pass(uint16_t stream)
{
	static vm_offset_t cached_smmu = 0;
	vm_offset_t smmu;
	uint32_t idr0, idr1, count, banks, pages, bank, slot = ~0u, cb;
	bool ok = false;

	lck_mtx_lock(&redwood_smmu_lock);
	if (cached_smmu == 0) {
		cached_smmu = ml_io_map(APPS_SMMU_PHYS, 0x100000);
	}
	smmu = cached_smmu;
	if (smmu == 0) {
		goto out_unlock;
	}
	idr0 = rd(smmu + 0x20);
	idr1 = rd(smmu + 0x24);
	count = MIN(idr0 & 0xff, 128u);
	banks = idr1 & 0xff;
	pages = 1u << (((idr1 >> 28) & 7) + 1);
	bank = banks - 1;
	if ((idr1 >> 31) || banks < 2 || pages > 128) {
		goto out_unlock;
	}
	cb = (pages + bank) * 0x1000;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t smr = rd(smmu + 0x800 + 4 * i), mask = (smr >> 16) & 0x7fff;

		if (!(smr & (1u << 31))) {
			if (slot == ~0u) {
				slot = i;
			}
			continue;
		}
		if (((smr ^ stream) & 0x7fff & ~mask) == 0) {
			uint32_t s2cr = rd(smmu + 0xc00 + 4 * i);
			say_v("fw: stream %#x is matched already (%u: %#x -> %#x)\n", stream, i, smr, s2cr);
			ok = ((s2cr >> 16) & 3) == 1 ||
			     ((s2cr & 0xff) == bank && !(rd(smmu + cb) & 1));
			goto out_unlock;
		}
	}
	if (slot == ~0u || (rd(smmu + cb) & 1)) {
		goto out_unlock;
	}
	if (rd(smmu + 0x1000 + 4 * bank) != 0x10000 || rd(smmu + 0x1800 + 4 * bank) != 1) {
		wr(smmu + cb, 0);
		wr(smmu + 0x1800 + 4 * bank, 1);
		wr(smmu + 0x1000 + 4 * bank, 0x10000);
	}
	wr(smmu + 0xc00 + 4 * slot, bank);
	wr(smmu + 0x800 + 4 * slot, (1u << 31) | stream);
	say_v("fw: stream %#x passes through: match %u, bank %u\n", stream, slot, bank);
	ok = (rd(smmu + 0x800 + 4 * slot) == ((1u << 31) | stream));

out_unlock:
	lck_mtx_unlock(&redwood_smmu_lock);
	return ok;
}

extern const uint8_t *redwood_image_file(const char *dir, const char *name, uint64_t *size, int *disk_out);

/* a file of /redwood/fw (build.sh copies ../fw-wifi-dada there), read whole, into memory the caller frees */
static uint8_t *
fw_file(const char *name, uint32_t *size)
{
	char path[96];
	vfs_context_t context = vfs_context_kernel();
	vnode_t vnode = NULLVP;
	struct vnode_attr attributes;
	uint8_t *data;
	int left = 0, error;
	const uint8_t *in_image;
	uint64_t image_size = 0;

	/* First from the small image as it lies in memory (redwood_image.c), as the GPU's and the audio DSP's firmware
	 * is: no root and no path needed. Through the file system, a boot without iOS answered ENOENT for every file of
	 * /redwood/fw that init itself could list (runs wifi5/wifi6, 28 October). */
	in_image = redwood_image_file("fw", name, &image_size, NULL);
	if (in_image != NULL && image_size != 0 && image_size <= (32u << 20)) {
		data = kalloc_data((vm_size_t)image_size, Z_WAITOK);
		if (data != NULL) {
			memcpy(data, in_image, (size_t)image_size);
			*size = (uint32_t)image_size;
			return data;
		}
	}

	snprintf(path, sizeof(path), "/redwood/fw/%s", name);
	if (rootvnode == NULLVP || (error = vnode_lookup(path, 0, &vnode, context)) != 0) {
		int first = error;

		snprintf(path, sizeof(path), "/fw/%s", name);
		if (rootvnode == NULLVP || (error = vnode_lookup(path, 0, &vnode, context)) != 0) {
			say("fw: %s: lookup %d, under /fw %d (root %s)\n", name, first, error, rootvnode ? "set" : "NONE");
			return NULL;
		}
	}
	VATTR_INIT(&attributes);
	VATTR_WANTED(&attributes, va_data_size);
	if ((error = vnode_getattr(vnode, &attributes, context)) != 0 || attributes.va_data_size == 0 ||
	    attributes.va_data_size > (32u << 20)) {
		say("fw: %s: getattr %d, size %llu\n", path, error, (unsigned long long)attributes.va_data_size);
		vnode_put(vnode);
		return NULL;
	}
	data = kalloc_data(attributes.va_data_size, Z_WAITOK);
	if (data == NULL) {
		say("fw: %s: no memory for %llu bytes\n", path, (unsigned long long)attributes.va_data_size);
	} else {
		/* in pieces of 1 MB: one read of a whole 7 MB amss20.bin came back short, and a short read used to look
		 * exactly like a missing file */
		for (uint64_t at = 0; at < attributes.va_data_size;) {
			uint64_t piece = MIN(attributes.va_data_size - at, 1u << 20);

			left = 0;
			error = vn_rdwr(UIO_READ, vnode, (caddr_t)data + at, (int)piece, (off_t)at, UIO_SYSSPACE, 0,
			    vfs_context_ucred(context), &left, vfs_context_proc(context));
			if (error != 0 || (uint64_t)left >= piece) {
				say("fw: %s: read at %llu: error %d, %d of %llu left\n", path, (unsigned long long)at, error, left,
				    (unsigned long long)piece);
				kfree_data(data, attributes.va_data_size);
				data = NULL;
				break;
			}
			at += piece - (uint64_t)left;
		}
	}
	vnode_put(vnode);
	*size = (uint32_t)attributes.va_data_size;
	return data;
}

/* DMA memory: the loader's below 4 GB, from 4 MB on, write-combined (nothing of it in a cache); aligned to its own
 * size rounded up to a power of two, as the boot loader wants its image and the firmware its regions (UniXNU arenaAlloc) */
static struct {
	vm_offset_t va;
	uint64_t pa, size, used;
} dma;

static void *
dma_alloc(uint64_t bytes, uint64_t *pa)
{
	uint64_t align = 64, at;

	bytes = (bytes + 4095) & ~4095ull;
	if (bytes >= 4096) {
		align = 4096;
		while (align < bytes) {
			align <<= 1;
		}
	}
	at = ((dma.pa + dma.used + align - 1) & ~(align - 1)) - dma.pa;
	if (at + bytes > dma.size) {
		return NULL;
	}
	dma.used = at + bytes;
	*pa = dma.pa + at;
	bzero((void *)(dma.va + at), (size_t)bytes);
	return (void *)(dma.va + at);
}

/* chip registers above 0x80000 through the window at BAR + 0x310c (ath12k_pci_select_window; UniXNU chipRead) */
static uint32_t window = 0xffffffffu;

static uint32_t
chip_rd(uint32_t off)
{
	if (off < 0x80000) {
		return rd(ep_mhi + off);
	}
	if (((off >> 19) & 0x3f) != window) {
		window = (off >> 19) & 0x3f;
		wr(ep_mhi + 0x310c, 0x40000000u | window);
		(void)rd(ep_mhi + 0x310c);
	}
	return rd(ep_mhi + 0x80000 + (off & 0x7ffff));
}

static void
chip_wr(uint32_t off, uint32_t value)
{
	if (off < 0x80000) {
		wr(ep_mhi + off, value);
		return;
	}
	if (((off >> 19) & 0x3f) != window) {
		window = (off >> 19) & 0x3f;
		wr(ep_mhi + 0x310c, 0x40000000u | window);
		(void)rd(ep_mhi + 0x310c);
	}
	wr(ep_mhi + 0x80000 + (off & 0x7ffff), value);
}

/* ath12k_pci_power_up's register work (UniXNU chipPowerUp): LTSSM, hot reset, interrupts left over, BHIe doorbells cleared, the
 * warm boot marker cleared, the SoC's global reset pulsed, MHI reset */
static void
chip_power_up(void)
{
	uint32_t v = chip_rd(0x1e081b0);

	window = 0xffffffffu;
	for (unsigned i = 0; v != 0x111 && i < 5; i++) {
		if (v == 0xffffffffu) {
			ms(5);
		}
		chip_wr(0x1e081b0, 0x111);
		v = chip_rd(0x1e081b0);
	}
	chip_wr(0x1e40304, chip_rd(0x1e40304) | 0x10);
	ms(5);
	chip_wr(0x1e08228, 0xffffffffu);
	chip_wr(0x1f8031c, chip_rd(0x1f8031c) & ~4u);
	chip_wr(0x360, 0);
	chip_wr(0x368, 0);
	chip_wr(0x394, 0);
	chip_wr(0x39c, 0);
	say("fw: chip: LTSSM %#x, Q6 cookie %#x, warm entry %#x\n", v, chip_rd(0x1f80500), chip_rd(0x1f80504));
	ms(10);
	chip_wr(0x1f80504, 0);
	ms(10);
	(void)chip_rd(0x1f8060c);
	v = chip_rd(0x3008);
	chip_wr(0x3008, v | 1);
	(void)chip_rd(0x3008);
	ms(10);
	chip_wr(0x3008, v & ~1u);
	(void)chip_rd(0x3008);
	ms(10);
	wr(ep_mhi + 0x310c, 0x40000000u | (window == 0xffffffffu ? 0 : window));
	(void)rd(ep_mhi + 0x310c);
	say("fw: chip: global reset pulsed (%#x); MHI status %#x\n", v, rd(ep_mhi + 0x48));
	wr(ep_mhi + 0x38, 2);                           /* MHI reset: clears a SYSERR the global reset leaves */
	ms(10);
	say("fw: chip: after the MHI reset: status %#x, execution environment %u\n", rd(ep_mhi + 0x48),
	    rd(ep_mhi + rd(ep_mhi + 0x28) + 0x28));
}

/* no ASPM while it loads; MSI on, its writes landing in SINK (UniXNU endpointLinkSetup) */
static void
endpoint_setup(uint64_t sink)
{
	uint8_t cap = (uint8_t)(rd(ep_conf + 0x34) & 0xff);

	for (unsigned guard = 0; cap >= 0x40 && guard < 48; guard++) {
		uint32_t w = rd(ep_conf + cap);
		uint8_t id = (uint8_t)w, next = (uint8_t)(w >> 8);

		if (id == 0x10) {
			wr(ep_conf + cap + 0x10, rd(ep_conf + cap + 0x10) & ~3u);
		} else if (id == 0x05) {
			bool is64 = (w >> 16) & 0x80;

			wr(ep_conf + cap + 4, (uint32_t)sink);
			if (is64) {
				wr(ep_conf + cap + 8, (uint32_t)(sink >> 32));
				wr(ep_conf + cap + 0xc, 0);
			} else {
				wr(ep_conf + cap + 8, 0);
			}
			wr(ep_conf + cap, (w & 0xffff) | ((((w >> 16) & ~0x70u) | 0x20u | 1u) << 16));
		}
		cap = next;
	}
}

/* the device's context arrays (mhi_init_dev_ctxt; UniXNU programContexts): 128 channels off, two event rings, the command
 * ring, and the registers that point at them */
#define CTX                     44u
#define CHANNELS                128u
#define EVENT_RINGS             2u
#define ELEMENT                 16u
static uint8_t *ctx_va, *ev_va[EVENT_RINGS];

static void
contexts(uint64_t pa)
{
	static const uint32_t ev_len[EVENT_RINGS] = { 32 * ELEMENT, 256 * ELEMENT };
	uint32_t ev_off = CHANNELS * CTX, cmd_off = ev_off + EVENT_RINGS * CTX, cur = (cmd_off + CTX + 4095) & ~4095u;
	uint64_t ev_base[EVENT_RINGS], cmd_base, v64;
	uint32_t erdb, v32;

#define W32(at, v) do { v32 = (v); memcpy(ctx_va + (at), &v32, 4); } while (0)
#define W64(at, v) do { v64 = (v); memcpy(ctx_va + (at), &v64, 8); } while (0)
	for (uint32_t i = 0; i < EVENT_RINGS; i++) {
		uint32_t at = ev_off + i * CTX;

		ev_base[i] = pa + cur;
		ev_va[i] = ctx_va + cur;
		W32(at, i == 0 ? 0 : 1u << 16);
		W32(at + 4, 1);
		W32(at + 8, i + 1);
		W64(at + 12, ev_base[i]);
		W64(at + 20, ev_len[i]);
		W64(at + 28, ev_base[i]);
		W64(at + 36, ev_base[i] + ev_len[i] - ELEMENT);
		cur += ev_len[i];
	}
	cmd_base = pa + cur;
	W64(cmd_off + 12, cmd_base);
	W64(cmd_off + 20, 8 * ELEMENT);
	W64(cmd_off + 28, cmd_base);
	W64(cmd_off + 36, cmd_base);
#undef W32
#undef W64
	__builtin_arm_dsb(0xf);
	wr(ep_mhi + 0x58, (uint32_t)pa);
	wr(ep_mhi + 0x5c, (uint32_t)(pa >> 32));
	wr(ep_mhi + 0x60, (uint32_t)(pa + ev_off));
	wr(ep_mhi + 0x64, (uint32_t)((pa + ev_off) >> 32));
	wr(ep_mhi + 0x68, (uint32_t)(pa + cmd_off));
	wr(ep_mhi + 0x6c, (uint32_t)((pa + cmd_off) >> 32));
	wr(ep_mhi + 0x80, 0);
	wr(ep_mhi + 0x84, 0);
	wr(ep_mhi + 0x88, 0xffffffffu);
	wr(ep_mhi + 0x8c, 0);
	wr(ep_mhi + 0x98, 0);
	wr(ep_mhi + 0x9c, 0);
	wr(ep_mhi + 0xa0, 0xffffffffu);
	wr(ep_mhi + 0xa4, 0);
	wr(ep_mhi + 0x10, (rd(ep_mhi + 0x10) & ~0xffff0000u) | EVENT_RINGS << 16);
	erdb = rd(ep_mhi + 0x20);
	for (uint32_t i = 0; erdb + 8 * EVENT_RINGS <= ep_bar_size && i < EVENT_RINGS; i++) {
		wr(ep_mhi + erdb + 8 * i, (uint32_t)(ev_base[i] + ev_len[i] - ELEMENT));
		wr(ep_mhi + erdb + 8 * i + 4, (uint32_t)((ev_base[i] + ev_len[i] - ELEMENT) >> 32));
	}
}

/* the host's half of the event rings: what the device posted is taken, the ring given back (UniXNU eventAck) */
static unsigned
events_ack(void)
{
	static uint64_t acked[EVENT_RINGS];
	uint32_t erdb = rd(ep_mhi + 0x20);
	unsigned moved = 0;

	for (unsigned r = 0; r < EVENT_RINGS; r++) {
		uint8_t *c = ctx_va + CHANNELS * CTX + r * CTX;
		uint64_t base, len, rp, wp;

		memcpy(&base, c + 12, 8);
		memcpy(&len, c + 20, 8);
		memcpy(&rp, c + 28, 8);
		if (rp == acked[r] || rp < base || rp >= base + len) {
			continue;
		}
		acked[r] = rp;
		wp = rp == base ? base + len - ELEMENT : rp - ELEMENT;
		memcpy(c + 36, &wp, 8);
		__builtin_arm_dsb(0xf);
		wr(ep_mhi + erdb + 8 * r, (uint32_t)wp);
		wr(ep_mhi + erdb + 8 * r + 4, (uint32_t)(wp >> 32));
		moved++;
	}
	return moved;
}

static uint32_t
mhi_read(void *c __unused, uint32_t reg)
{
	return rd(ep_mhi + reg);
}

static void
mhi_write(void *c __unused, uint32_t reg, uint32_t value)
{
	wr(ep_mhi + reg, value);
}

#define SEGMENT                 (512u << 10)
#define SBL_BYTES               (512u << 10)
#define MAX_SEGMENTS            32u

static void
firmware(void)
{
	static const char *const phases[] = { "idle", "resetting", "loading the boot loader", "waiting for READY",
		                              "contexts", "waiting for the boot loader", "loading the image",
		                              "waiting for mission mode", "done", "failed" };
	uint64_t low = 0, mb = 0, seg_pa[MAX_SEGMENTS], table_pa, ctx_pa, sink_pa;
	uint8_t *image, *seg[MAX_SEGMENTS];
	uint32_t size = 0, segments, entries, which = 1, phase, last, since = 0, acks = 0;
	MhiBhieEntry *table;
	MhiBoot boot;
	MhiIo io = { mhi_read, mhi_write, NULL, 0 };

	if (ep_mhi == 0 || ep_conf == 0) {
		return;
	}
	if (!PE_parse_boot_argn("lowdma", &low, sizeof(low)) || !PE_parse_boot_argn("lowdma_mb", &mb, sizeof(mb)) || mb < 16 ||
	    low == 0 || low + (mb << 20) > 0x100000000ULL) {
		say("fw: no 32 MB below 4 GB from the loader (lowdma=, lowdma_mb=): a loader from before 27 October\n");
		return;
	}
	dma.pa = low + (4u << 20);
	dma.size = (mb - 4) << 20;
	dma.va = ml_io_map_wcomb((vm_offset_t)dma.pa, (vm_size_t)dma.size);
	if (dma.va == 0) {
		return;
	}
	(void)PE_parse_boot_argn("dadawifi_fw", &which, sizeof(which));
	image = fw_file(which == 2 ? "amss20.bin" : "amss.bin", &size);
	if (image == NULL) {
		say("fw: no /redwood/fw/%s\n", which == 2 ? "amss20.bin" : "amss.bin");
		return;
	}
	segments = (size + SEGMENT - 1) / SEGMENT;
	if (segments > MAX_SEGMENTS) {
		kfree_data(image, size);
		return;
	}
	for (uint32_t i = 0; i < segments; i++) {
		seg[i] = dma_alloc(SEGMENT, &seg_pa[i]);
		if (seg[i] == NULL) {
			say("fw: no DMA memory for segment %u\n", i);
			kfree_data(image, size);
			return;
		}
		memcpy(seg[i], image + i * SEGMENT, MIN(SEGMENT, size - i * SEGMENT));
	}
	kfree_data(image, size);
	table = dma_alloc(4096, &table_pa);
	ctx_va = dma_alloc(32 << 10, &ctx_pa);
	if (table == NULL || ctx_va == NULL || dma_alloc(4096, &sink_pa) == NULL) {
		return;
	}
	entries = mhi_bhie_table(table, 4096 / sizeof(MhiBhieEntry), seg_pa, size, SEGMENT);
	__builtin_arm_dsb(0xf);
	say("fw: %s, %u bytes in %u segments at %#llx..; table %#llx, contexts %#llx\n", which == 2 ? "amss20.bin" : "amss.bin",
	    size, segments, seg_pa[0], table_pa, ctx_pa);
	if (!smmu_pass(WIFI_STREAM)) {
		say("fw: the endpoint's SMMU stream could not be passed through\n");
		return;
	}
	chip_power_up();
	endpoint_setup(sink_pa);
	if (mhi_boot_open(&boot, &io) != 0) {
		say("fw: MHI registers out of shape (BHI %#x, BHIe %#x)\n", rd(ep_mhi + 0x28), rd(ep_mhi + 0x2c));
		return;
	}
	contexts(ctx_pa);
	phase = mhi_boot_begin(&boot, 0, seg_pa[0], MIN(SBL_BYTES, size), table_pa, entries * (uint32_t)sizeof(MhiBhieEntry),
	    0x5eed);
	say("fw: the boot loader asked for (execution environment %u, state %u): %s\n", boot.ee, boot.state, phases[phase]);
	last = phase;
	for (unsigned i = 0; i < 8000 && phase != MhiDone && phase != MhiFailed; i++) {
		if (phase == MhiNeedContexts) {
			contexts(ctx_pa);       /* (the boot loader clears the MHI registers when it starts: they go in again) */
			phase = mhi_boot_contexts_done(&boot);
		} else {
			phase = mhi_boot_step(&boot);
		}
		if (phase != MhiNeedContexts && phase != MhiDone && phase != MhiFailed) {
			acks += events_ack();
		}
		if (phase != last) {
			say("fw: %s (execution environment %u, state %u, status %#x)\n", phases[phase], boot.ee, boot.state,
			    boot.last_status);
			last = phase;
			since = 0;
		} else if (++since > 4000) {
			phase = mhi_boot_timeout(&boot);
		}
		ms(5);
	}
	say("fw: the end: %s (error %u in %s; execution environment %u, state %u, BHI status %#x error %#x; %u event rings given "
	    "back)\n", phases[MIN(phase, 9u)], boot.error, phases[MIN(boot.failed_phase, 9u)], mhi_boot_ee(&boot),
	    mhi_boot_state(&boot), rd(ep_mhi + boot.bhi + 0x2c), rd(ep_mhi + boot.bhi + 0x30), acks);
}

/*
 * Bluetooth (boot-arg dadabt=1): the same chip's BT part speaks HCI over a 4-wire UART, QUP wrapper 2's SE6
 * ("qupv3_se14_4uart" at 0x898000; Android's /dev/ttyHS0): gpio24 CTS, gpio25 RFR, gpio26 TX, gpio27 RX in
 * function 1. Step 1: the wrapper's clocks on, the SE's protocol firmware and interfaces looked at; BT_EN
 * (PM8550VE, SID 5, GPIO3) up.
 */
#define QUP2_SE6_PHYS           0x00898000UL
#define GCC_QUP_VOTE            0x52010         /* wrap2: core 0, s_ahb 1, m_ahb 2, core_2x 3, s6 10 */
#define GCC_QUP2_S6_RCG         0x1e77c

static void
bt_probe(void)
{
	vm_offset_t se;
	int apid;

	wr(gcc + GCC_QUP_VOTE, rd(gcc + GCC_QUP_VOTE) | 1u << 0 | 1u << 1 | 1u << 2 | 1u << 3 | 1u << 10);
	us(100);
	say("bt: QUP wrapper 2 clocks: core %s, s_ahb %s, m_ahb %s, s6 %s; s6 source CFG %#x\n",
	    (rd(gcc + 0x232a0) & (1u << 31)) ? "off" : "on", (rd(gcc + 0x2329c) & (1u << 31)) ? "off" : "on",
	    (rd(gcc + 0x23298) & (1u << 31)) ? "off" : "on", (rd(gcc + 0x1e76c) & (1u << 31)) ? "off" : "on",
	    rd(gcc + GCC_QUP2_S6_RCG + 4));
	if (rd(gcc + 0x2329c) & (1u << 31)) {
		return;
	}
	se = ml_io_map(QUP2_SE6_PHYS, 0x4000);
	say("bt: SE14: firmware %#x / %#x (protocol %u), interfaces disabled %#x, status %#x, HW params %#x %#x, "
	    "DMA %#x, output control %#x, clock config %#x\n", rd(se + 0x68), rd(se + 0x6c), (rd(se + 0x68) >> 8) & 0xff,
	    rd(se + 0x64), rd(se + 0x40), rd(se + 0xe24), rd(se + 0xe28), rd(se + 0xc04), rd(se + 0x24), rd(se + 0x48));
	apid = spmi_apid(0x58a);
	if (apid >= 0) {
		int rc;

		pmic_gpio_look("bt: BT_EN before", apid);
		rc = spmi_write8(apid, 0x40, 1);                /* digital output */
		rc = rc ?: spmi_write8(apid, 0x44, 0x80);       /* source: constant, inverted = high */
		rc = rc ?: spmi_write8(apid, 0x46, 0x80);
		say("bt: BT_EN up: %d\n", rc);
		pmic_gpio_look("bt: BT_EN after", apid);
	} else {
		say("bt: no SPMI channel for PM8550VE GPIO3\n");
	}
}

/*
 * Bluetooth, step 2 (boot-arg dadabt=2): the UART itself and the chip's first answers. The serial engine runs the UART
 * protocol already (its firmware: protocol 2); its clock is moved to 7.3728 MHz (GCC's table for wrap2_s6: GPLL0's even
 * output, 300 MHz, through M/N = 384/15625), which divides to 115200 baud exactly; the engine is set up the way Linux's
 * qcom_geni_serial does (packing, FIFO mode, 8N1, hardware flow control, the divider); then an HCI Reset and Qualcomm's
 * version request, and whatever comes back said byte by byte.
 */
#define SE_GENI_FORCE_DEFAULT   0x20
#define SE_GENI_OUTPUT_CTRL     0x24
#define SE_GENI_CGC_CTRL        0x28
#define SE_GENI_M_CLK_CFG       0x48
#define SE_GENI_S_CLK_CFG       0x4c
#define SE_GENI_CLK_SEL         0x7c
#define SE_GENI_BYTE_GRAN       0x254
#define SE_GENI_DMA_MODE        0x258
#define SE_GENI_TX_PACK0        0x260
#define SE_GENI_TX_PACK1        0x264
#define SE_GENI_RX_PACK0        0x284
#define SE_GENI_RX_PACK1        0x288
#define SE_UART_LOOPBACK        0x22c
#define SE_UART_TX_TRANS_CFG    0x25c
#define SE_UART_TX_WORD_LEN     0x268
#define SE_UART_TX_STOP_BITS    0x26c
#define SE_UART_TX_TRANS_LEN    0x270
#define SE_UART_RX_TRANS_CFG    0x280
#define SE_UART_RX_WORD_LEN     0x28c
#define SE_UART_RX_STALE        0x294
#define SE_UART_TX_PARITY       0x2a4
#define SE_UART_RX_PARITY       0x2a8
#define SE_GENI_M_CMD0          0x600
#define SE_GENI_M_IRQ_STATUS    0x610
#define SE_GENI_M_IRQ_CLEAR     0x618
#define SE_GENI_S_CMD0          0x630
#define SE_GENI_S_IRQ_STATUS    0x640
#define SE_GENI_S_IRQ_CLEAR     0x648
#define SE_GENI_TX_FIFO         0x700
#define SE_GENI_RX_FIFO         0x780
#define SE_GENI_RX_FIFO_STATUS  0x804
#define SE_GENI_RX_WATERMARK    0x810
#define SE_GENI_RX_RFR_WM       0x814
#define SE_GSI_EVENT_EN         0xe18
#define SE_IRQ_EN               0xe1c
#define SE_DMA_GENERAL_CFG      0xe30

static vm_offset_t bt_se;

/* wrap2_s6's clock source at 7.3728 MHz (clk-rcg2.c __clk_rcg2_configure_mnd, F(7372800, GPLL0_OUT_EVEN, 1, 384, 15625)) */
static bool
bt_clock(void)
{
	vm_offset_t r = gcc + GCC_QUP2_S6_RCG;
	uint32_t m = 384, n = 15625, d = n, mask = 0xffff;

	wr(r + 8, m & mask);
	wr(r + 0xc, ~(n - m) & mask);
	d = d < m ? m : d > 2 * (n - m) ? 2 * (n - m) : d;
	wr(r + 0x10, ~d & mask);
	wr(r + 4, (rd(r + 4) & (1u << 20)) | 1u | 6u << 8 | 2u << 12);
	wr(r, rd(r) | 1);
	for (int i = 0; i < 1000 && (rd(r) & 1); i++) {
		us(1);
	}
	say("bt: s6 clock source: CFG %#x M %#x N %#x D %#x (update %s)\n", rd(r + 4), rd(r + 8), rd(r + 0xc), rd(r + 0x10),
	    (rd(r) & 1) ? "pending" : "taken");
	return !(rd(r) & 1);
}

/* geni_se_config_packing(8 bits, 4 a word, LSB first): FIFO bytes as they come */
static void
bt_packing(void)
{
	uint32_t cfg[4];

	for (unsigned i = 0; i < 4; i++) {
		cfg[i] = (8 * i) << 5 | 7u << 1;
	}
	cfg[3] |= 1;
	wr(bt_se + SE_GENI_TX_PACK0, cfg[0] | cfg[1] << 10);
	wr(bt_se + SE_GENI_TX_PACK1, cfg[2] | cfg[3] << 10);
	wr(bt_se + SE_GENI_RX_PACK0, cfg[0] | cfg[1] << 10);
	wr(bt_se + SE_GENI_RX_PACK1, cfg[2] | cfg[3] << 10);
	wr(bt_se + SE_GENI_BYTE_GRAN, 0);
}

static void
bt_uart(uint32_t divider)
{
	/* geni_se_init: interrupts cleared, clock gating and IO defaults, FIFO (not DMA) mode, watermarks */
	wr(bt_se + SE_GSI_EVENT_EN, 0);
	wr(bt_se + SE_GENI_M_IRQ_CLEAR, 0xffffffffu);
	wr(bt_se + SE_GENI_S_IRQ_CLEAR, 0xffffffffu);
	wr(bt_se + SE_GENI_CGC_CTRL, rd(bt_se + SE_GENI_CGC_CTRL) | 0x7f);
	wr(bt_se + SE_DMA_GENERAL_CFG, rd(bt_se + SE_DMA_GENERAL_CFG) | 0xf);
	wr(bt_se + SE_GENI_OUTPUT_CTRL, 0x7f);
	wr(bt_se + SE_GENI_FORCE_DEFAULT, 1);
	wr(bt_se + SE_IRQ_EN, rd(bt_se + SE_IRQ_EN) | 0xf);
	wr(bt_se + SE_GENI_DMA_MODE, rd(bt_se + SE_GENI_DMA_MODE) & ~1u);
	bt_packing();
	wr(bt_se + SE_GENI_RX_WATERMARK, 2);
	wr(bt_se + SE_GENI_RX_RFR_WM, 16 - 2);
	/* set_termios: 8N1, the chip's CTS honoured (flow control), a stale count, the clock divider */
	wr(bt_se + SE_UART_LOOPBACK, 0);
	wr(bt_se + SE_UART_TX_TRANS_CFG, 0);
	wr(bt_se + SE_UART_TX_PARITY, 0);
	wr(bt_se + SE_UART_RX_TRANS_CFG, 0);
	wr(bt_se + SE_UART_RX_PARITY, 0);
	wr(bt_se + SE_UART_TX_WORD_LEN, 8);
	wr(bt_se + SE_UART_RX_WORD_LEN, 8);
	wr(bt_se + SE_UART_TX_STOP_BITS, 0);
	wr(bt_se + SE_UART_RX_STALE, 10 * 16);
	wr(bt_se + SE_GENI_CLK_SEL, 0);
	wr(bt_se + SE_GENI_M_CLK_CFG, divider << 4 | 1);
	wr(bt_se + SE_GENI_S_CLK_CFG, divider << 4 | 1);
	/* the receiver, for good (UART_START_READ) */
	wr(bt_se + SE_GENI_S_CMD0, 1u << 27);
}

/* the chip's bytes, kept between reads: an event may come in pieces, or several in one read */
static uint8_t bt_rx[2048];
static uint32_t bt_rx_len, bt_rx_lost;

/* whatever the RX FIFO holds, into bt_rx; how many bytes came */
static uint32_t
bt_pull(void)
{
	uint32_t st = rd(bt_se + SE_GENI_RX_FIFO_STATUS), words = st & 0x1ffffff, got = 0;

	for (uint32_t i = 0; i < words; i++) {
		uint32_t w = rd(bt_se + SE_GENI_RX_FIFO), bytes = 4;

		if (i + 1 == words && (st & (1u << 31))) {
			bytes = (st >> 28) & 7;
			bytes = bytes ? bytes : 4;
		}
		for (uint32_t k = 0; k < bytes; k++) {
			if (bt_rx_len < sizeof(bt_rx)) {
				bt_rx[bt_rx_len++] = (uint8_t)(w >> (8 * k));
			} else {
				bt_rx_lost++;
			}
			got++;
		}
	}
	if (rd(bt_se + SE_GENI_S_IRQ_STATUS) & 1) {     /* the read command ended (stale): again */
		wr(bt_se + SE_GENI_S_IRQ_CLEAR, 0xffffffffu);
		wr(bt_se + SE_GENI_S_CMD0, 1u << 27);
	}
	return got;
}

static bool
bt_send(const uint8_t *p, uint32_t n)
{
	uint32_t depth = (rd(bt_se + 0xe24) >> 16) & 0x3f;

	depth = depth ? depth : 16;
	wr(bt_se + SE_GENI_M_IRQ_CLEAR, 0xffffffffu);
	wr(bt_se + SE_UART_TX_TRANS_LEN, n);
	wr(bt_se + SE_GENI_M_CMD0, 1u << 27);
	for (uint32_t i = 0; i < n; i += 4) {
		uint32_t w = 0;

		/* room in the FIFO (the chip's CTS may hold it); meanwhile what the chip says is kept */
		for (int t = 0; (rd(bt_se + 0x800) & 0x0fffffffu) + 1 >= depth; t++) {
			if (t > 20000) {
				say("bt: TX FIFO stuck at %u words (CTS?)\n", rd(bt_se + 0x800) & 0x0fffffffu);
				return false;
			}
			(void)bt_pull();
			us(50);
		}
		for (uint32_t k = 0; k < 4 && i + k < n; k++) {
			w |= (uint32_t)p[i + k] << (8 * k);
		}
		wr(bt_se + SE_GENI_TX_FIFO, w);
	}
	for (int t = 0; t < 2000; t++) {
		if (rd(bt_se + SE_GENI_M_IRQ_STATUS) & 1) {
			wr(bt_se + SE_GENI_M_IRQ_CLEAR, 1);
			return true;
		}
		(void)bt_pull();
		us(50);
	}
	return false;
}

static void
bt_say(const char *what, const uint8_t *p, uint32_t n)
{
	char line[200];
	int at = 0;

	for (uint32_t i = 0; i < n && at < (int)sizeof(line) - 4; i++) {
		size_t rem = sizeof(line) - (size_t)at;
		int w = snprintf(line + at, rem, " %02x", p[i]);
		if (w > 0) {
			at += (size_t)w < rem ? w : (int)(rem - 1);
		}
	}
	line[at] = 0;
	say("bt: %s: %u bytes:%s\n", what, n, line);
}

/* the next HCI event (H4: 04, code, length, parameters) into ev: its whole length, 0 when none came in wait_ms. Bytes
 * that are no event (the chip's in-band sleep bytes FC/FD/FE, noise) are dropped and said. */
static uint32_t
bt_event(uint8_t *ev, uint32_t max, uint32_t wait_ms)
{
	uint64_t end = mach_absolute_time(), now;
	uint32_t dropped = 0;

	nanoseconds_to_absolutetime((uint64_t)wait_ms * NSEC_PER_MSEC, &now);
	end += now;
	for (;;) {
		uint32_t skip = 0;

		while (skip < bt_rx_len && bt_rx[skip] != 0x04) {
			skip++;
		}
		if (skip) {
			if (dropped < 8) {
				bt_say("not an event, dropped", bt_rx, skip < 16 ? skip : 16);
			}
			dropped++;
			memmove(bt_rx, bt_rx + skip, bt_rx_len - skip);
			bt_rx_len -= skip;
		}
		if (bt_rx_len >= 3 && bt_rx_len >= 3u + bt_rx[2]) {
			uint32_t n = 3u + bt_rx[2];

			memcpy(ev, bt_rx, n < max ? n : max);
			memmove(bt_rx, bt_rx + n, bt_rx_len - n);
			bt_rx_len -= n;
			return n < max ? n : max;
		}
		if (mach_absolute_time() > end) {
			return 0;
		}
		if (bt_pull() == 0) {
			us(100);
		}
	}
}

/*
 * An HCI command (H4 01, opcode, length, parameters). With an answer wanted: the events until its Command Complete
 * (or Command Status) come, others said; the complete event in ev, its length (0: none in time). Qualcomm's chips
 * (WCN3991 on) answer their vendor commands (0xfc00) with Command Complete: ev[6] on are its return parameters.
 */
static uint32_t
bt_cmd(uint16_t op, const uint8_t *param, uint32_t n, uint8_t *ev, uint32_t max, uint32_t wait_ms)
{
	uint8_t packet[4 + 255];
	uint32_t got;

	packet[0] = 0x01;
	packet[1] = (uint8_t)op;
	packet[2] = (uint8_t)(op >> 8);
	packet[3] = (uint8_t)n;
	memcpy(packet + 4, param, n);
	if (!bt_send(packet, 4 + n)) {
		say("bt: command %#x not taken by the UART\n", op);
		return 0;
	}
	if (wait_ms == 0) {
		return 0;
	}
	for (int others = 0; others < 16; others++) {
		got = bt_event(ev, max, wait_ms);
		if (got == 0) {
			say("bt: command %#x: no answer in %u ms\n", op, wait_ms);
			return 0;
		}
		if ((ev[1] == 0x0e && got >= 6 && (ev[4] | ev[5] << 8) == op) ||
		    (ev[1] == 0x0f && got >= 7 && (ev[5] | ev[6] << 8) == op)) {
			return got;
		}
		bt_say("an event on the way", ev, got < 24 ? got : 24);
	}
	return 0;
}

static struct {
	uint32_t product, soc;
	uint16_t patch, rom;
	uint8_t rom_ver;
	uint16_t board;
} bt_chip;

/* Qualcomm's version request (EDL_PATCH_VER_REQ_CMD): product, patch, ROM and SoC versions; the file names come from
 * the ROM version (btqca.c qca_uart_setup: ((soc_ver & 0xf00) >> 4) | (soc_ver & 0xf)) */
static bool
bt_version(void)
{
	uint8_t cmd = 0x19, ev[64];
	uint32_t n = bt_cmd(0xfc00, &cmd, 1, ev, sizeof(ev), 500), soc_ver;
	const uint8_t *v = ev + 9;

	if (n < 9 + 12 || ev[6] != 0x00 || ev[7] != 0x19) {
		if (n) {
			bt_say("an unexpected version answer", ev, n);
		}
		return false;
	}
	bt_chip.product = v[0] | v[1] << 8 | v[2] << 16 | (uint32_t)v[3] << 24;
	bt_chip.patch = (uint16_t)(v[4] | v[5] << 8);
	bt_chip.rom = (uint16_t)(v[6] | v[7] << 8);
	bt_chip.soc = v[8] | v[9] << 8 | v[10] << 16 | (uint32_t)v[11] << 24;
	soc_ver = bt_chip.soc << 16 | bt_chip.rom;
	bt_chip.rom_ver = (uint8_t)(((soc_ver & 0xf00) >> 4) | (soc_ver & 0xf));
	say("bt: the chip: product %#x, SoC %#x, ROM %#x, patch %#x: version %#x, files of ROM %02x\n", bt_chip.product,
	    bt_chip.soc, bt_chip.rom, bt_chip.patch, soc_ver, bt_chip.rom_ver);
	return bt_chip.soc != 0 && bt_chip.rom != 0;
}

/* the board ID (EDL_GET_BID_REQ_CMD), which names the NVM file */
static void
bt_board(void)
{
	uint8_t cmd = 0x23, ev[64];
	uint32_t n = bt_cmd(0xfc00, &cmd, 1, ev, sizeof(ev), 500);

	if (n >= 6 + 5 && ev[6] == 0 && ev[7] == 0x23) {
		bt_chip.board = (uint16_t)(ev[9] << 8 | ev[10]);
		say("bt: board ID %#x\n", bt_chip.board);
	} else if (n) {
		bt_say("an unexpected board ID answer", ev, n);
	}
}

/*
 * One firmware file to the chip in 243-byte pieces (EDL_PATCH_TLV_REQ_CMD), as btqca.c's qca_download_firmware: the
 * patch says itself whether the chip answers each piece (download mode 0) or only the last (3: no vendor event, no
 * command complete); an ELF patch (.mbn) is always mode 3; the NVM answers every piece. In the NVM's tags: the HCI
 * transport's (17) baud rate stays 115200 and its in-band sleep off, the deep sleep (27) off, as we do no sleep
 * protocol (IBS) on the UART.
 */
static bool
bt_download(const char *name, int type)
{
	uint32_t size, mode = 0, sent = 0, pieces = 0, next = 25;
	uint8_t *data = fw_file(name, &size), cmd[2 + 243], ev[64];
	bool ok = true;

	if (data == NULL) {
		say("bt: no %s\n", name);
		return false;
	}
	if (type == 1 && size > 14) {
		mode = data[14];
	} else if (type == 3) {
		mode = 3;
	} else if (type == 2 && size > 8) {
		uint32_t at = 0, tl = data[0] | data[1] << 8 | data[2] << 16 | (uint32_t)data[3] << 24;

		if ((tl & 0xff) == 4 && size > 8) {
			at = 4;
			tl = data[4] | data[5] << 8 | data[6] << 16 | (uint32_t)data[7] << 24;
		}
		if ((tl & 0xff) == 2) {
			uint32_t length = tl >> 8, i = 0;
			uint8_t *tags = data + at + 4;

			while (i + 12 <= length && at + 4 + length <= size) {
				uint16_t id = (uint16_t)(tags[i] | tags[i + 1] << 8), len = (uint16_t)(tags[i + 2] | tags[i + 3] << 8);
				uint8_t *d = tags + i + 12;

				if (i + 12 + len > length) {
					break;
				}
				if (id == 17 && len >= 3) {
					say("bt: NVM HCI tag: %02x %02x %02x -> in-band sleep off, 115200\n", d[0], d[1], d[2]);
					d[0] &= (uint8_t)~0x80;
					d[1] = 0;
				} else if (id == 27 && len >= 1) {
					say("bt: NVM deep sleep tag: %02x -> off\n", d[0]);
					d[0] &= (uint8_t)~0x01;
				} else if (id == 2 && len == 6) {
					say("bt: NVM address: %02x:%02x:%02x:%02x:%02x:%02x\n", d[5], d[4], d[3], d[2], d[1], d[0]);
				}
				i += 12u + len;
			}
		}
	}
	say("bt: sending %s: %u bytes, download mode %u\n", name, size, mode);
	cmd[0] = 0x1e;
	while (sent < size) {
		uint32_t piece = size - sent < 243 ? size - sent : 243;
		bool last = sent + piece == size || piece < 243, answer = mode == 0 || last;
		uint32_t n;

		cmd[1] = (uint8_t)piece;
		memcpy(cmd + 2, data + sent, piece);
		n = bt_cmd(0xfc00, cmd, 2 + piece, ev, sizeof(ev), answer ? 2000 : 0);
		if (answer && (n < 8 || ev[6] != 0x00 || ev[7] != 0x1e)) {
			say("bt: piece %u (at %u) of %s: %s\n", pieces, sent, name, n ? "refused" : "no answer");
			if (n) {
				bt_say("its answer", ev, n);
			}
			ok = false;
			break;
		}
		sent += piece;
		pieces++;
		if (sent * 100 / size >= next) {
			say("bt: %s: %u%%\n", name, sent * 100 / size);
			next += 25;
		}
	}
	kfree_data(data, size);
	if (ok) {
		say("bt: %s taken (%u pieces)\n", name, pieces);
	}
	return ok;
}

/* the rampatch and the NVM of the chip's ROM version: ganges ("gng", Android's persist.vendor.qcom.bluetooth.soc on
 * dada) unless dadabt_fw=1 picks the brahma ("brh") files; TLV first, then the ELF (.mbn) */
static bool
bt_firmware(void)
{
	const char *stem = "gng";
	uint32_t which = 0;
	char name[48];

	if (PE_parse_boot_argn("dadabt_fw", &which, sizeof(which)) && which == 1) {
		stem = "brh";
	}
	snprintf(name, sizeof(name), "%sbtfw%02x.tlv", stem, bt_chip.rom_ver);
	if (!bt_download(name, 1)) {
		snprintf(name, sizeof(name), "%sbtfw%02x.mbn", stem, bt_chip.rom_ver);
		if (!bt_download(name, 3)) {
			return false;
		}
	}
	ms(10);
	bt_board();
	if (bt_chip.board != 0 && bt_chip.board != 0xffff) {
		snprintf(name, sizeof(name), "%sbtnv%02x.b%02x", stem, bt_chip.rom_ver, bt_chip.board);
		if (bt_download(name, 2)) {
			return true;
		}
	}
	snprintf(name, sizeof(name), "%sbtnv%02x.bin", stem, bt_chip.rom_ver);
	return bt_download(name, 2);
}

/* LE scanning for a few seconds: who advertises around, by address, signal and name */
static void
bt_scan(uint32_t seconds)
{
	static const uint8_t mask[8] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f };     /* LE meta events too */
	static const uint8_t params[7] = { 0x01, 0x30, 0x00, 0x30, 0x00, 0x00, 0x00 };   /* active, 30 ms of 30 ms */
	uint8_t on[2] = { 1, 0 }, ev[260], seen[24][6];
	uint32_t n, unique = 0, reports = 0;
	uint64_t end, span;

	(void)bt_cmd(0x0c01, mask, sizeof(mask), ev, sizeof(ev), 500);
	n = bt_cmd(0x200b, params, sizeof(params), ev, sizeof(ev), 500);
	if (n < 7 || ev[6] != 0) {
		say("bt: LE scan parameters refused (%u bytes, status %#x)\n", n, n >= 7 ? ev[6] : 0xff);
	}
	n = bt_cmd(0x200c, on, sizeof(on), ev, sizeof(ev), 500);
	if (n < 7 || ev[6] != 0) {
		say("bt: LE scan refused (%u bytes, status %#x)\n", n, n >= 7 ? ev[6] : 0xff);
		return;
	}
	say("bt: LE scan on for %u s\n", seconds);
	nanoseconds_to_absolutetime((uint64_t)seconds * NSEC_PER_SEC, &span);
	end = mach_absolute_time() + span;
	while (mach_absolute_time() < end) {
		uint32_t got = bt_event(ev, sizeof(ev), 200), at, count;

		if (got < 5 || ev[1] != 0x3e || ev[3] != 0x02) {
			continue;
		}
		count = ev[4];
		at = 5;
		for (uint32_t r = 0; r < count && at + 9 <= got; r++) {
			const uint8_t *a = ev + at + 2;
			uint32_t len = ev[at + 8], known = 0;
			int8_t rssi = at + 9 + len < got ? (int8_t)ev[at + 9 + len] : 0;
			char nm[32] = "";

			reports++;
			for (uint32_t i = 0; i + 1 < len;) {    /* the advertised name, if any (AD types 8, 9) */
				uint32_t l = ev[at + 9 + i], t = ev[at + 10 + i];

				if (l == 0 || i + 1 + l > len) {
					break;
				}
				if ((t == 8 || t == 9) && l > 1) {
					uint32_t k = l - 1 < sizeof(nm) - 1 ? l - 1 : sizeof(nm) - 1;

					memcpy(nm, ev + at + 11 + i, k);
					nm[k] = 0;
				}
				i += 1 + l;
			}
			for (uint32_t i = 0; i < unique; i++) {
				known |= memcmp(seen[i], a, 6) == 0;
			}
			if (!known && unique < 24) {
				memcpy(seen[unique++], a, 6);
				say("bt: seen %02x:%02x:%02x:%02x:%02x:%02x %d dBm %s\n", a[5], a[4], a[3], a[2], a[1], a[0], rssi, nm);
			}
			at += 10 + len;
		}
	}
	on[0] = 0;
	(void)bt_cmd(0x200c, on, sizeof(on), ev, sizeof(ev), 500);
	say("bt: LE scan done: %u reports, %u devices%s\n", reports, unique, unique ? " -- Bluetooth works" : "");
}

/*
 * Bluetooth for iOS (dadabt=4): /dev/uart.bluetooth, the serial port iOS's bluetoothd looks for (it opens
 * /dev/cu.bluetooth or /dev/uart.bluetooth, else it exits at once: ios26pro bluetoothd FindLocalMacAddress). The chip
 * is already up (its firmware downloaded, HCI reset done, bt_hci step 3); from here the host does nothing of its own
 * on the UART. bluetoothd drives it: the H4 bytes it writes (01 command, 02 ACL) go straight to the chip, and what the
 * chip sends back (04 events, 02 ACL) is read back. A pump thread moves the chip's bytes into a ring the device reads
 * from (the GENI UART has no interrupt here; it is polled, as everywhere in this file). termios and modem-control
 * ioctls answer success and do nothing: the baud is already the chip's, flow control is the wires'.
 */
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/uio.h>
#include <sys/select.h>
#include <miscfs/devfs/devfs.h>
#include <sys/ttycom.h>
#include <sys/kern_control.h>
#include <sys/kpi_mbuf.h>

#define BT_RING                 (16u << 10)
static uint8_t *bt_ring;
static uint32_t bt_ring_in, bt_ring_out;
static lck_mtx_t *bt_ring_lock;
static struct selinfo bt_sel;
static bool bt_serving;
static uint32_t bt_writes;
static uint32_t bt_ioctls;

static uint32_t
bt_ring_used(void)
{
	return bt_ring_in - bt_ring_out;
}

/* the chip's bytes, raw, into the ring (called by the pump thread, under the lock) */
static void
bt_ring_fill(void)
{
	uint32_t st = rd(bt_se + SE_GENI_RX_FIFO_STATUS), words = st & 0x1ffffff;

	for (uint32_t i = 0; i < words; i++) {
		uint32_t w = rd(bt_se + SE_GENI_RX_FIFO), bytes = 4;

		if (i + 1 == words && (st & (1u << 31))) {
			bytes = (st >> 28) & 7;
			bytes = bytes ? bytes : 4;
		}
		for (uint32_t k = 0; k < bytes; k++) {
			if (bt_ring_used() < BT_RING) {
				bt_ring[bt_ring_in++ % BT_RING] = (uint8_t)(w >> (8 * k));
			} else {
				bt_rx_lost++;
			}
		}
	}
	if (rd(bt_se + SE_GENI_S_IRQ_STATUS) & 1) {
		wr(bt_se + SE_GENI_S_IRQ_CLEAR, 0xffffffffu);
		wr(bt_se + SE_GENI_S_CMD0, 1u << 27);
	}
}

/*
 * iOS 26's bluetoothd does not open /dev/uart.bluetooth: its serial driver ("POSIX", transport H4) connects a kernel
 * control socket named com.apple.uart.sk.bluetooth (bluetoothd 0x100192fd0: socket(PF_SYSTEM, SOCK_STREAM,
 * SYSPROTO_CONTROL), CTLIOCGINFO, connect), takes the line's termios through socket options (get 0x7413 / 0x5412,
 * set 0x5414 ...) and then sends and receives the H4 stream on it. That control, here: what bluetoothd sends goes to the
 * chip (its Broadcom vendor commands answered on the way, bt_answer_vendor), what the chip says goes to it (the pump).
 */
static kern_ctl_ref bt_kctl;
static uint32_t bt_kctl_unit;
static volatile int bt_kctl_up;
static bool bt_answer_vendor(const uint8_t *packet, uint32_t n);

static errno_t
bt_kctl_connect(kern_ctl_ref ref __unused, struct sockaddr_ctl *sac, void **unitinfo)
{
	bt_kctl_unit = sac->sc_unit;
	*unitinfo = NULL;
	bt_kctl_up = 1;
	say("bt: iOS's bluetoothd connected to com.apple.uart.sk.bluetooth (unit %u)\n", sac->sc_unit);
	return 0;
}

static errno_t
bt_kctl_disconnect(kern_ctl_ref ref __unused, u_int32_t unit __unused, void *unitinfo __unused)
{
	bt_kctl_up = 0;
	say("bt: bluetoothd let go of com.apple.uart.sk.bluetooth\n");
	return 0;
}

static errno_t
bt_kctl_send(kern_ctl_ref ref __unused, u_int32_t unit __unused, void *unitinfo __unused, mbuf_t m, int flags __unused)
{
	static uint32_t said;
	uint8_t buf[1100];
	size_t n = mbuf_pkthdr_len(m);

	if (n > sizeof(buf)) {
		n = sizeof(buf);
	}
	if (mbuf_copydata(m, 0, n, buf) == 0 && n != 0) {
		if (said++ < 24) {
			bt_say("iOS sends (socket)", buf, (uint32_t)(n < 16 ? n : 16));
		}
		if (!bt_answer_vendor(buf, (uint32_t)n)) {
			(void)bt_send(buf, (uint32_t)n);
		}
	}
	mbuf_freem(m);
	return 0;
}

static errno_t
bt_kctl_setopt(kern_ctl_ref ref __unused, u_int32_t unit __unused, void *unitinfo __unused, int opt, void *data __unused,
    size_t len)
{
	static uint32_t said;

	if (said++ < 16) {
		say("bt: bluetoothd sets socket option %#x (%zu bytes): taken\n", opt, len);
	}
	return 0;
}

static errno_t
bt_kctl_getopt(kern_ctl_ref ref __unused, u_int32_t unit __unused, void *unitinfo __unused, int opt, void *data,
    size_t *len)
{
	static uint32_t said;

	extern bool hakios_btsk_uuid(uint8_t uuid[16]);

	if (data != NULL && len != NULL) {
		bzero(data, *len);
		/* the Skywalk nexus the H4 stream goes through (hakios_dada_btsk.c): bluetoothd opens a channel on it */
		if ((opt & 0xffff) == 0x5412 && *len >= 16) {
			(void)hakios_btsk_uuid(data);
		}
	}
	if (said++ < 16) {
		say("bt: bluetoothd asks socket option %#x (%zu bytes)%s\n", opt, len ? *len : 0,
		    (opt & 0xffff) == 0x5412 ? ": the nexus UUID" : ": zeros");
	}
	return 0;
}

static void
bt_kctl_register(void)
{
	struct kern_ctl_reg reg;
	errno_t error;

	bzero(&reg, sizeof(reg));
	strlcpy(reg.ctl_name, "com.apple.uart.sk.bluetooth", sizeof(reg.ctl_name));
	reg.ctl_flags = CTL_FLAG_REG_SOCK_STREAM;
	reg.ctl_sendsize = 64 * 1024;
	reg.ctl_recvsize = 64 * 1024;
	reg.ctl_connect = bt_kctl_connect;
	reg.ctl_disconnect = bt_kctl_disconnect;
	reg.ctl_send = bt_kctl_send;
	reg.ctl_setopt = bt_kctl_setopt;
	reg.ctl_getopt = bt_kctl_getopt;
	error = ctl_register(&reg, &bt_kctl);
	say("bt: kernel control com.apple.uart.sk.bluetooth: %s (%d)\n", error == 0 ? "registered" : "NOT registered", error);
}

/* the chip's bytes waiting in the ring, to bluetoothd's socket (with the ring lock held) */
static void __unused
bt_kctl_feed(void)
{
	uint8_t chunk[512];

	while (bt_kctl_up && bt_ring_used() != 0) {
		uint32_t n = 0;

		while (n < sizeof(chunk) && bt_ring_used() != 0) {
			chunk[n++] = bt_ring[bt_ring_out++ % BT_RING];
		}
		if (ctl_enqueuedata(bt_kctl, bt_kctl_unit, chunk, n, 0) != 0) {
			bt_ring_out -= n;       /* (its buffer is full: again next time) */
			break;
		}
	}
}

/* for the Skywalk channel (hakios_dada_btsk.c): bluetoothd's bytes to the chip, the chip's bytes waiting for it */
void hakios_bt_put(const uint8_t *p, uint32_t n);
uint32_t hakios_bt_take(uint8_t *p, uint32_t most);

void
hakios_bt_put(const uint8_t *p, uint32_t n)
{
	static uint32_t said;

	if (said++ < 120) {
		bt_say("iOS sends (channel)", p, n < 16 ? n : 16);
	}
	if (!bt_answer_vendor(p, n)) {
		(void)bt_send(p, n);
	}
}

uint32_t
hakios_bt_take(uint8_t *p, uint32_t most)
{
	uint32_t n = 0;

	if (bt_ring_lock == NULL) {
		return 0;
	}
	lck_mtx_lock(bt_ring_lock);
	while (n < most && bt_ring_used() != 0) {
		p[n++] = bt_ring[bt_ring_out++ % BT_RING];
	}
	lck_mtx_unlock(bt_ring_lock);
	/* the chip's refusals, said: Command Complete (04 0e len n op op status) / Command Status (04 0f 04 status n op op) */
	{
		static uint32_t said_refused;

		for (uint32_t i = 0; i + 7 <= n; i++) {
			if (p[i] == 0x04 && p[i + 1] == 0x0e && p[i + 6] != 0 && said_refused < 40) {
				said_refused++;
				say("bt: the chip refuses command %#06x: status %#x\n", p[i + 4] | p[i + 5] << 8, p[i + 6]);
			} else if (p[i] == 0x04 && p[i + 1] == 0x0f && p[i + 3] != 0 && said_refused < 40) {
				said_refused++;
				say("bt: the chip refuses command %#06x (status event): %#x\n", p[i + 5] | p[i + 6] << 8, p[i + 3]);
			}
		}
	}
	/*
	 * the chip's Read Local Supported Commands answer (Command Complete 04 0e 44 01 02 10 00, then 64 octets): octet 18
	 * bits 2 and 3, Read/Write Default Erroneous Data Reporting, set -- bluetoothd will not start without them ("status
	 * 628", run w88t1) and bt_answer_vendor answers them itself. Matched on the stream: an answer comes in pieces.
	 */
	{
		static const uint8_t head[7] = { 0x04, 0x0e, 0x44, 0x01, 0x02, 0x10, 0x00 };
		static uint32_t matched, after;         /* bytes of head matched; octets of the mask passed (0: none yet) */

		for (uint32_t i = 0; i < n; i++) {
			if (after != 0) {
				if (after == 19) {
					p[i] |= 0x0c;
					say("bt: the chip's supported commands: octet 18 now %#x (erroneous data reporting answered here)\n", p[i]);
					after = 0;
				} else {
					after++;
				}
				continue;
			}
			matched = p[i] == head[matched] ? matched + 1 : (p[i] == head[0] ? 1 : 0);
			if (matched == sizeof(head)) {
				matched = 0;
				after = 1;              /* the next byte is octet 0 */
			}
		}
	}
	return n;
}

static void
bt_pump_thread(void *arg __unused, wait_result_t w __unused)
{
	for (;;) {
		bool woke = false;

		lck_mtx_lock(bt_ring_lock);
		bt_ring_fill();
		if (bt_ring_used() != 0 && bt_kctl_up) {
			extern void hakios_btsk_kick(void);

			lck_mtx_unlock(bt_ring_lock);
			hakios_btsk_kick();    /* (bluetoothd reads through the Skywalk channel, which takes from the ring) */
			lck_mtx_lock(bt_ring_lock);
		}
		if (bt_ring_used() != 0) {
			woke = true;
			wakeup(&bt_ring_in);
		}
		lck_mtx_unlock(bt_ring_lock);
		if (woke) {
			selwakeup(&bt_sel);
		}
		ms(2);
	}
}

static uint32_t bt_opens;

static int
bt_dev_open(dev_t dev __unused, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	int waited;

	if (bt_opens < 8) {
		bt_opens++;
		say("bt: /dev/uart.bluetooth opened (flags %#x; chip %s)\n", flags, bt_serving ? "up" : "not up yet");
	}
	/* the node exists before the chip is up: let the opener wait here rather than fail (bluetoothd gives up on a
	 * failed open), up to ~40 s for the firmware download to finish */
	for (waited = 0; !bt_serving && waited < 40000; waited += 50) {
		ms(50);
	}
	return bt_serving ? 0 : ENXIO;
}

static int
bt_dev_close(dev_t dev __unused, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	return 0;
}

static int
bt_dev_read(dev_t dev __unused, struct uio *uio, int ioflag)
{
	int error = 0;

	lck_mtx_lock(bt_ring_lock);
	while (bt_ring_used() == 0) {
		if (ioflag & IO_NDELAY) {
			lck_mtx_unlock(bt_ring_lock);
			return EWOULDBLOCK;
		}
		error = msleep(&bt_ring_in, bt_ring_lock, PCATCH, "btread", NULL);
		if (error != 0) {
			lck_mtx_unlock(bt_ring_lock);
			return error == ERESTART ? 0 : error;
		}
	}
	while (bt_ring_used() != 0 && uio_resid(uio) > 0 && error == 0) {
		uint32_t at = bt_ring_out % BT_RING, run = BT_RING - at, have = bt_ring_used();
		uint32_t n = have < run ? have : run;

		if ((user_ssize_t)n > uio_resid(uio)) {
			n = (uint32_t)uio_resid(uio);
		}
		error = uiomove((caddr_t)(bt_ring + at), (int)n, uio);
		if (error == 0) {
			bt_ring_out += n;
		}
	}
	lck_mtx_unlock(bt_ring_lock);
	return error;
}

/*
 * bluetoothd speaks Broadcom: Apple's chips descend from Broadcom's, and it sends their vendor commands (OGF 0x3f,
 * opcodes 0xfcxx: sleep mode, BD_ADDR, verbose config...) which the Qualcomm chip does not know -- or, worse, takes as
 * its own (Qualcomm's vendor commands share the range). Each is answered here, never sent: a Command Complete with
 * status 0 and no return parameters, put in the stream to bluetoothd as the chip's. Boot-arg dadabt_vsc=0 sends them.
 */
static uint32_t bt_vsc_answered;

static bool
bt_answer_vendor(const uint8_t *packet, uint32_t n)
{
	static uint32_t pass = 0xffffffffu;
	const uint8_t event[7] = { 0x04, 0x0e, 0x04, 0x01, packet[1], packet[2], 0x00 };

	if (pass == 0xffffffffu) {
		uint32_t answer = 1;

		(void)PE_parse_boot_argn("dadabt_vsc", &answer, sizeof(answer));
		pass = answer == 0;
	}
	if (pass || n < 4 || packet[0] != 0x01) {
		return false;
	}
	if ((packet[2] & 0xfc) != 0xfc) {
		/*
		 * standard commands the Qualcomm chip refuses and bluetoothd will not start without, answered here too:
		 * Write Default Erroneous Data Reporting (0x0c5b: "HCI initialization failed", run w87s1), and the ones the
		 * boot-arg dadabt_fake=0xOPCODE[,0xOPCODE...] names (up to 8)
		 */
		static uint32_t fake[9] = { 0x0c5b, 0x0c5a };
		static int fake_read;
		uint32_t op = packet[1] | (uint32_t)packet[2] << 8;
		bool hit = false;

		if (!fake_read) {
			char list[96] = { 0 };
			const char *q = list;
			unsigned k = 1;

			fake_read = 1;
			if (PE_parse_boot_arg_str("dadabt_fake", list, sizeof(list))) {
				while (*q != 0 && k < 9) {
					fake[k++] = (uint32_t)strtoul(q, (char **)&q, 0);
					while (*q == ',') {
						q++;
					}
				}
			}
		}
		for (unsigned k = 0; k < 9; k++) {
			hit |= fake[k] != 0 && fake[k] == op;
		}
		if (!hit) {
			return false;
		}
	}
	lck_mtx_lock(bt_ring_lock);
	/*
	 * the answer's return parameters: status 0, and for a vendor command the first parameter byte echoed (often its
	 * sub-opcode) and 8 zero bytes -- bluetoothd's ACI code asserts on an answer with nothing after the status
	 * (aci_vsc.c:135 "ByteStream_NumReadBytesAvail(*pBs) >= 1", BD_VSC_LE_META_ENA_FEATURES, run w90v1);
	 * Read Default Erroneous Data Reporting gets its one setting byte (0 = off)
	 */
	{
		bool vendor = (packet[2] & 0xfc) == 0xfc;
		bool one_more = packet[1] == 0x5a && packet[2] == 0x0c;
		uint8_t ev[16];
		unsigned len;

		/* boot-arg dadabt_short=0xOPCODE[,...]: those answered with the status alone (up to 8) */
		static uint32_t shorts[8];
		static int shorts_read;
		uint32_t op = packet[1] | (uint32_t)packet[2] << 8;

		if (!shorts_read) {
			char list[96] = { 0 };
			const char *q = list;
			unsigned k = 0;

			shorts_read = 1;
			if (PE_parse_boot_arg_str("dadabt_short", list, sizeof(list))) {
				while (*q != 0 && k < 8) {
					shorts[k++] = (uint32_t)strtoul(q, (char **)&q, 0);
					while (*q == ',') {
						q++;
					}
				}
			}
		}
		for (unsigned k = 0; k < 8; k++) {
			if (shorts[k] != 0 && shorts[k] == op) {
				vendor = false;
			}
		}
		bzero(ev, sizeof(ev));
		memcpy(ev, event, sizeof(event));
		if (vendor) {
			ev[7] = n > 4 ? packet[4] : 0;
			len = 7 + 1 + 8;
		} else {
			len = 7 + (one_more ? 1 : 0);
		}
		ev[2] = (uint8_t)(len - 3);
		for (unsigned i = 0; i < len && bt_ring_used() < BT_RING; i++) {
			bt_ring[bt_ring_in++ % BT_RING] = ev[i];
		}
	}
	wakeup(&bt_ring_in);
	lck_mtx_unlock(bt_ring_lock);
	selwakeup(&bt_sel);
	if (bt_vsc_answered++ < 120) {
		say("bt: iOS's command %#06x (%u bytes of parameters) answered here, not sent\n",
		    packet[1] | packet[2] << 8, packet[3]);
	}
	return true;
}

static int
bt_dev_write(dev_t dev __unused, struct uio *uio, int ioflag __unused)
{
	uint8_t buf[512];
	int error = 0;

	while (uio_resid(uio) > 0 && error == 0) {
		user_ssize_t want = uio_resid(uio);
		uint32_t n = want > (user_ssize_t)sizeof(buf) ? (uint32_t)sizeof(buf) : (uint32_t)want;

		error = uiomove((caddr_t)buf, (int)n, uio);
		if (error != 0) {
			break;
		}
		/* the first writes said: which HCI packets bluetoothd sends first tells whether it takes the chip as it is
		 * (01 03 0c: HCI Reset, then Read Local Version) or runs an Apple chip-boot our Qualcomm chip would refuse */
		if (bt_writes < 12) {
			bt_writes++;
			bt_say(buf[0] == 1 ? "iOS writes a command" : buf[0] == 2 ? "iOS writes ACL" : "iOS writes", buf,
			    n < 16 ? n : 16);
		}
		if (bt_answer_vendor(buf, n)) {
			continue;
		}
		if (!bt_send(buf, n)) {         /* raw to the chip: bluetoothd already put the H4 type byte first */
			error = EIO;
		}
	}
	return error;
}

static int
bt_dev_select(dev_t dev __unused, int which, void *wql, struct proc *p)
{
	int ready = 0;

	if (which == FREAD) {
		lck_mtx_lock(bt_ring_lock);
		if (bt_ring_used() != 0) {
			ready = 1;
		} else {
			selrecord(p, &bt_sel, wql);
		}
		lck_mtx_unlock(bt_ring_lock);
	} else if (which == FWRITE) {
		ready = 1;
	}
	return ready;
}

static int
bt_dev_ioctl(dev_t dev __unused, u_long command, caddr_t data __unused, int flags __unused, struct proc *p __unused)
{
	/* termios and modem lines: whatever bluetoothd sets, say yes and do nothing (the baud is the chip's already) */
	if (bt_ioctls < 16) {
		bt_ioctls++;
		say("bt: ioctl %#lx\n", command);
	}
	switch (command) {
	case TIOCGETA:
	case TIOCSETA:
	case TIOCSETAW:
	case TIOCSETAF:
	case TIOCMGET:
	case TIOCMSET:
	case TIOCMBIS:
	case TIOCMBIC:
	case TIOCFLUSH:
	case TIOCEXCL:
	case TIOCNXCL:
		return 0;
	default:
		return 0;               /* unknown ioctls succeed too: bluetoothd must not take one as a reason to give up */
	}
}

static const struct cdevsw bt_cdevsw = {
	.d_open = bt_dev_open, .d_close = bt_dev_close, .d_read = bt_dev_read, .d_write = bt_dev_write,
	.d_ioctl = bt_dev_ioctl, .d_stop = eno_stop, .d_reset = eno_reset, .d_select = bt_dev_select,
	.d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

/*
 * /dev/uart.bluetooth is made EARLY, at kernel start (bt_make_node, before the chip is up), because iOS's bluetoothd
 * looks for the serial port as soon as it runs and gives up ("No bluetooth on this device", errx) if it is not there;
 * a node that turns up 25 s later is one it has already failed to find. The chip is not ready yet, so bt_dev_open
 * waits for it (bt_serving), and the pump starts when bt_serve() is called at the end of the chip's bring-up.
 */
void hakios_dada_bt_make_node(void);

void
hakios_dada_bt_make_node(void)
{
	static lck_grp_t *grp;
	int major;

	if (bt_ring != NULL) {
		return;
	}
	bt_ring = kalloc_data(BT_RING, Z_WAITOK | Z_ZERO);
	if (bt_ring == NULL) {
		return;
	}
	grp = lck_grp_alloc_init("bt-uart", LCK_GRP_ATTR_NULL);
	bt_ring_lock = lck_mtx_alloc_init(grp, LCK_ATTR_NULL);
	major = cdevsw_add(-1, &bt_cdevsw);
	if (major < 0) {
		say("bt: cannot register the bluetooth cdev\n");
		return;
	}
	/* both names bluetoothd looks for, same device: it tries /dev/cu.bluetooth first, then /dev/uart.bluetooth */
	(void)devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "cu.bluetooth");
	(void)devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "uart.bluetooth");
	say("bt: /dev/cu.bluetooth and /dev/uart.bluetooth made (chip not up yet; opens wait)\n");
	/* ... and the IOKit service bluetoothd actually finds the port through (iokit/Kernel/RedwoodBT.cpp): a bare
	 * /dev node is invisible to its IOServiceNameMatching("bluetooth") lookup */
	{
		extern void RedwoodBTStart(const char *bsdname, const uint8_t *address);

		RedwoodBTStart("uart.bluetooth", NULL);
	}
}

/* the chip is up: start the pump and let opens through */
static void
bt_serve(void)
{
	thread_t thread;

	hakios_dada_bt_make_node();
	if (bt_ring == NULL) {
		return;
	}
	bt_serving = true;
	{
		extern void hakios_btsk_start(void);

		hakios_btsk_start();
	}
	bt_kctl_register();
	if (kernel_thread_start(bt_pump_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_set_thread_name(thread, "bt-uart-pump");
		thread_deallocate(thread);
	}
	say("bt: /dev/uart.bluetooth serving; iOS's bluetoothd drives the chip now\n");
}

/*
 * Bluetooth, steps 2 and 3. dadabt=2: the UART and the chip's ROM answering (HCI Reset, Qualcomm's version request);
 * if nothing sensible comes back, the other oversampling (32 / 16) is tried. dadabt=3 (on top): btqca.c's
 * qca_uart_setup for WCN7850-like chips: the rampatch and the NVM by ROM version and board ID, SoC logging off, HCI
 * Reset, the firmware's build string and the device address, and an LE scan to show the radio hears the world.
 * dadabt=4 (on top): instead of our scan, /dev/uart.bluetooth for iOS's bluetoothd (bt_serve).
 */
static void
bt_hci(uint32_t step)
{
	uint32_t sampling = 16, n;
	uint8_t answer[260];
	bool alive = false;

	(void)PE_parse_boot_argn("dadabt_os", &sampling, sizeof(sampling));
	if (!bt_clock()) {
		return;
	}
	pin(24, 1u << 2, -1);                   /* CTS */
	pin(25, 1u << 2, -1);                   /* RFR */
	pin(26, 1u << 2 | 3u, -1);              /* TX, pulled up */
	pin(27, 1u << 2 | 3u, -1);              /* RX, pulled up */
	bt_se = ml_io_map(QUP2_SE6_PHYS, 0x4000);
	for (int attempt = 0; attempt < 2 && !alive; attempt++) {
		if (attempt) {
			sampling = sampling == 16 ? 32 : 16;
			say("bt: again with oversampling %u\n", sampling);
		}
		bt_uart(7372800 / (115200 * sampling));
		ms(200);                        /* (the chip's ROM, after BT_EN, before it listens) */
		bt_rx_len = 0;
		(void)bt_pull();
		if (bt_rx_len) {
			bt_say("before anything was sent", bt_rx, bt_rx_len < 32 ? bt_rx_len : 32);
			bt_rx_len = 0;
		}
		n = bt_cmd(0x0c03, NULL, 0, answer, sizeof(answer), 500);
		if (n) {
			bt_say("HCI Reset's answer", answer, n);
		} else if (bt_rx_len) {
			bt_say("bytes, not an event", bt_rx, bt_rx_len < 32 ? bt_rx_len : 32);
		}
		alive = bt_version();
	}
	say("bt: UART status %#x, RX FIFO %#x, M IRQ %#x, S IRQ %#x\n", rd(bt_se + 0x40), rd(bt_se + SE_GENI_RX_FIFO_STATUS),
	    rd(bt_se + SE_GENI_M_IRQ_STATUS), rd(bt_se + SE_GENI_S_IRQ_STATUS));
	if (!alive || step < 3) {
		return;
	}
	if (!bt_firmware()) {
		say("bt: the firmware was not taken: the ROM's own code only\n");
	} else {
		static const uint8_t logging[2] = { 0x14, 0x00 };

		ms(10);
		(void)bt_cmd(0xfc17, logging, sizeof(logging), answer, sizeof(answer), 500);
	}
	n = bt_cmd(0x0c03, NULL, 0, answer, sizeof(answer), 2000);
	say("bt: HCI Reset after the firmware: %s\n", n >= 7 && answer[6] == 0 ? "done" : "FAILED");
	{
		uint8_t info = 0x20;

		n = bt_cmd(0xfc00, &info, 1, answer, sizeof(answer), 500);
		if (n > 9 && answer[7] == 0x20) {
			uint32_t len = answer[8] < n - 9 ? answer[8] : n - 9;
			char build[200];

			memcpy(build, answer + 9, len < sizeof(build) - 1 ? len : sizeof(build) - 1);
			build[len < sizeof(build) - 1 ? len : sizeof(build) - 1] = 0;
			say("bt: firmware build: %s\n", build);
		}
	}
	n = bt_cmd(0x1009, NULL, 0, answer, sizeof(answer), 500);
	if (n >= 13 && answer[6] == 0) {
		extern void RedwoodBTSetAddress(const uint8_t *address);
		const uint8_t shown[6] = { answer[12], answer[11], answer[10], answer[9], answer[8], answer[7] };

		say("bt: device address %02x:%02x:%02x:%02x:%02x:%02x\n", shown[0], shown[1], shown[2], shown[3], shown[4],
		    shown[5]);
		RedwoodBTSetAddress(shown);     /* bluetoothd quits on an all-00s address before it opens the port */
	}
	n = bt_cmd(0x1001, NULL, 0, answer, sizeof(answer), 500);
	if (n >= 15 && answer[6] == 0) {
		say("bt: HCI version %u rev %#x, LMP version %u, manufacturer %#x\n", answer[7], answer[8] | answer[9] << 8,
		    answer[10], answer[11] | answer[12] << 8);
	}
	if (step >= 4) {
		bt_serve();     /* hand the chip to iOS's bluetoothd over /dev/uart.bluetooth, not our own scan */
		return;
	}
	bt_scan(10);
	if (bt_rx_lost) {
		say("bt: %u bytes lost (bt_rx full)\n", bt_rx_lost);
	}
}

/*
 * ---- dadawifi=4: the driver -----------------------------------------------------------------------------------
 *
 * Instead of our own small MHI boot (dadawifi=3), the chip is handed to Linux's ath12k (tools/mk-ath12k.sh links its
 * object into the kernel: it shows nw_wifi_start/step/stop and asks only for C library names). The driver does the
 * chip's own power-up, the MHI boot, QMI, the data path and a WPA2 station itself, over two things this side gives it:
 * a platform (memory, time, DMA, firmware files) and a board (the endpoint's registers, its configuration space, where
 * its interrupts would land). It takes 32-bit addresses only, so all of its DMA memory is the loader's below 4 GB
 * (lowdma=), and its interrupts are not delivered: the driver's runtime offers every handler a look about once a
 * millisecond and each reads its own registers (nw_pci.c, lx_rt.c). link_up() has run (stage >= 2): the PCIe link is
 * up, the endpoint's configuration space is at ep_conf and its BAR0 (MHI registers, and the chip-register window at
 * +0x80000) at ep_mhi.
 */

/* the plain-C boundary to the driver's object (its include/nw_abi.h; kept in step by hand, not a shared header) */
struct lx_platform {
	uint64_t (*now_ms)(void);
	void (*sleep_ms)(unsigned int ms);
	void (*poll)(void);
	void (*log)(int level, const char *line);
	void (*halt)(void);
	void *(*alloc)(size_t n);
	void (*free)(void *p);
	void *(*dma_alloc)(size_t n, uint64_t *bus);
	void (*dma_free)(size_t n, void *p, uint64_t bus);
	uint64_t (*dma_map)(void *p, size_t n, int dir);
	void (*dma_sync)(uint64_t bus, size_t n, int dir);
	int (*fw_get)(const char *name, const uint8_t **data, size_t *size);
};
struct nw_board {
	void *bar;
	size_t bar_len;
	uint16_t device_id, msi_cap;
	int irq_base;
	int (*cfg_read)(int off, int size, uint32_t *v);
	int (*cfg_write)(int off, int size, uint32_t v);
	int (*msi_target)(uint32_t *lo, uint32_t *hi, uint32_t *data);
	void *(*map_phys)(uint64_t pa, size_t n);
};
struct nw_wifi_stats { uint32_t stage, scans, frames, beacons, bss_seen; int last_err; };
/* weak: a kernel built without the driver's object (tools/mk-ath12k.sh; e.g. a redwood build) still links, and
 * driver() finds nw_wifi_start NULL and says so */
extern struct nw_wifi_stats nw_wifi_stats __attribute__((weak));
extern volatile uint64_t nw_wifi_where[4] __attribute__((weak));
extern int nw_wifi_start(const struct lx_platform *p, const struct nw_board *b) __attribute__((weak));
extern int nw_wifi_step(void) __attribute__((weak));
extern void nw_wifi_stop(void) __attribute__((weak));
extern int nw_wifi_scan(const uint8_t *ssid, size_t len) __attribute__((weak));

/*
 * The DMA heap: the driver asks for memory many times over and gives it back (the receive buffers above all), so the
 * bump allocator above (dadawifi=3, which never frees) will not do. This is the loader's memory below 4 GB from 4 MB
 * on:
 *   - <= 2 KiB: power-of-two slabs (64 B aligned, 8 B length header before block) with per-class freelist.
 *   - 4..64 KiB: power-of-two slabs naturally aligned to their own size (satisfying MHI ring/context & SKB alignment).
 *   - > 64 KiB (Wave-4): 64 KiB-aligned, 64 KiB-granular extents with sorted coalescing freelist, tail-trim, alignment
 *     gap donation, and lazy 4 KiB tail-carving for SKBs (reclaiming freed MHI BHIe boot segments & eliminating
 *     multi-MiB power-of-two over-alignment gaps on QMI/HAL-SRNG allocations).
 */
static struct {
	vm_offset_t base_va;
	uint64_t base_pa, size, used, peak;
	uint32_t free_off[32];          /* per size class (6..16): offset of first free block + 1 (0 = none) */
	uint32_t live, fails, bad_frees;
	uint8_t *big;                   /* per 4 KB page: 12..16 = pow2 class, 0x7f = freed extent, 0x80+slot = live extent */
	struct {
		uint32_t off;
		uint32_t bytes;
		uint8_t in_use;
	} ext[127];
	struct {
		uint32_t off;
		uint32_t bytes;
	} free_ext[64];
	uint32_t n_free_ext;
	uint64_t free_ext_bytes;
	uint64_t reclaimed_bytes;
} hp;

#define HP_LARGE_THRESH   65536ULL
#define HP_LARGE_ALIGN    65536ULL
#define HP_MAX_EXTENTS    127u
#define HP_MAX_FREE_EXT   64u
#define HP_TAG_FREED_EXT  0x7fu
/* Wave-8 compact 2.5 KiB SKB DMA slab (2496 B usable + 64 B header/align = 2560 B exact stride;
 * 8 x 2560 B = 20 KiB = 5 x 4 KiB pages with 0 B waste; cuts 3550 RX SKBs by 5.2 MiB vs 4 KiB slabs!). */
#define HP_CLASS_SKB2K5   17u
#define HP_SKB2K5_BLOCK   2496ULL
#define HP_SKB2K5_STRIDE  2560ULL
#define HP_SKB2K5_CHUNK   20480ULL
/* Wave-10 compact 2 KiB SKB DMA slab (1984 B usable + 64 B header/align = 2048 B exact half-page stride;
 * 2 x 2048 B = 4096 B = 1 x 4 KiB page with 0 B waste for 1500 B MTU TX & 1776 B mon-status SKBs!). */
#define HP_CLASS_SKB2K    18u
#define HP_SKB2K_BLOCK    1984ULL
#define HP_SKB2K_STRIDE   2048ULL

static inline bool
hp_is_skb2k_bytes(uint64_t n)
{
	return n > 1024ULL && n <= HP_SKB2K_BLOCK;
}

static inline bool
hp_is_skb2k5_bytes(uint64_t n)
{
	return n > 2048ULL && n <= HP_SKB2K5_BLOCK;
}

static unsigned
hp_class(uint64_t n)
{
	unsigned c = 6;
	uint64_t s = 64;

	while (s < n && c < 31) {
		s <<= 1;
		c++;
	}
	return c;
}

static void
hp_free_ext_insert(uint32_t off, uint32_t bytes)
{
	uint32_t pos = 0u;

	if (bytes == 0u || (off & 0xfffu) != 0u || (bytes & 0xfffu) != 0u ||
	    (uint64_t)off > hp.size || (uint64_t)bytes > hp.size - (uint64_t)off) {
		return;
	}
	if (hp.big != NULL) {
		hp.big[off >> 12] = HP_TAG_FREED_EXT;
	}
	while (pos < hp.n_free_ext && hp.free_ext[pos].off < off) {
		pos++;
	}
	bool merge_prev = (pos > 0u &&
	    (uint64_t)hp.free_ext[pos - 1u].off + (uint64_t)hp.free_ext[pos - 1u].bytes == (uint64_t)off);
	bool merge_next = (pos < hp.n_free_ext &&
	    (uint64_t)off + (uint64_t)bytes == (uint64_t)hp.free_ext[pos].off);

	if (merge_prev && merge_next) {
		hp.free_ext[pos - 1u].bytes += bytes + hp.free_ext[pos].bytes;
		hp.free_ext_bytes += (uint64_t)bytes;
		for (uint32_t k = pos; k + 1u < hp.n_free_ext; k++) {
			hp.free_ext[k] = hp.free_ext[k + 1u];
		}
		hp.n_free_ext--;
	} else if (merge_prev) {
		hp.free_ext[pos - 1u].bytes += bytes;
		hp.free_ext_bytes += (uint64_t)bytes;
	} else if (merge_next) {
		hp.free_ext[pos].off = off;
		hp.free_ext[pos].bytes += bytes;
		hp.free_ext_bytes += (uint64_t)bytes;
	} else if (hp.n_free_ext < HP_MAX_FREE_EXT) {
		for (uint32_t k = hp.n_free_ext; k > pos; k--) {
			hp.free_ext[k] = hp.free_ext[k - 1u];
		}
		hp.free_ext[pos].off = off;
		hp.free_ext[pos].bytes = bytes;
		hp.n_free_ext++;
		hp.free_ext_bytes += (uint64_t)bytes;
	}
	/* Tail-trim contiguous free extents right at the top of hp.used. */
	while (hp.n_free_ext > 0u) {
		uint32_t last = hp.n_free_ext - 1u;
		if ((uint64_t)hp.free_ext[last].off + (uint64_t)hp.free_ext[last].bytes != hp.used) {
			break;
		}
		hp.used = (uint64_t)hp.free_ext[last].off;
		hp.free_ext_bytes -= (uint64_t)hp.free_ext[last].bytes;
		hp.n_free_ext--;
	}
}

static void *
hp_alloc_large(uint64_t bytes, uint64_t *pa, uint64_t *block_out)
{
	uint64_t need, off = 0;
	uint32_t slot = HP_MAX_EXTENTS;
	bool from_free = false;

	if (hp.big == NULL || hp.size > 0xffffffffULL || bytes > (1ULL << 31) - HP_LARGE_ALIGN) {
		__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
		return NULL;
	}
	/* Align start PA to 64 KiB (HP_LARGE_ALIGN) while rounding extent size to 4 KiB pages so
	 * trailing 4..60 KiB alignment gaps (e.g. +7 B SRNGs, 180 KiB amss20 tail) are donated to
	 * hp.free_ext and reclaimed by compact 2.5 KiB SKBs / 4 KiB rings instead of pinned dead. */
	need = (bytes + 4095ULL) & ~4095ULL;
	if (need == 0ULL || need > hp.size) {
		__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
		return NULL;
	}
	for (uint32_t i = 0u; i < HP_MAX_EXTENTS; i++) {
		if (hp.ext[i].in_use == 0u) {
			slot = i;
			break;
		}
	}
	if (slot >= HP_MAX_EXTENTS) {
		__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
		return NULL;
	}

	/* Best-fit search over coalesced freed large extents (reuses MHI BHIe boot segments!). */
	int best = -1;
	uint32_t best_bytes = 0xffffffffu;
	uint64_t best_al_off = 0ULL;
	for (uint32_t i = 0u; i < hp.n_free_ext; i++) {
		uint64_t e_off = (uint64_t)hp.free_ext[i].off;
		uint64_t e_len = (uint64_t)hp.free_ext[i].bytes;
		uint64_t raw_pa = hp.base_pa + e_off;
		uint64_t pa_al, al_off, pad;

		if (raw_pa < hp.base_pa || raw_pa + (HP_LARGE_ALIGN - 1ULL) < raw_pa) {
			continue;
		}
		pa_al = (raw_pa + (HP_LARGE_ALIGN - 1ULL)) & ~(HP_LARGE_ALIGN - 1ULL);
		al_off = pa_al - hp.base_pa;
		if (al_off < e_off) {
			continue;
		}
		pad = al_off - e_off;
		if (pad <= e_len && need <= e_len - pad && hp.free_ext[i].bytes < best_bytes) {
			best = (int)i;
			best_bytes = hp.free_ext[i].bytes;
			best_al_off = al_off;
		}
	}

	if (best >= 0) {
		uint32_t bi = (uint32_t)best;
		uint32_t orig_off = hp.free_ext[bi].off;
		uint32_t orig_len = hp.free_ext[bi].bytes;
		uint32_t pre_len = (uint32_t)(best_al_off - (uint64_t)orig_off);
		uint32_t post_off = (uint32_t)(best_al_off + need);
		uint32_t post_len = orig_len - pre_len - (uint32_t)need;

		hp.free_ext_bytes -= (uint64_t)orig_len;
		for (uint32_t k = bi; k + 1u < hp.n_free_ext; k++) {
			hp.free_ext[k] = hp.free_ext[k + 1u];
		}
		hp.n_free_ext--;
		if (pre_len != 0u) {
			hp_free_ext_insert(orig_off, pre_len);
		}
		if (post_len != 0u) {
			hp_free_ext_insert(post_off, post_len);
		}
		off = best_al_off;
		from_free = true;
		__atomic_fetch_add(&hp.reclaimed_bytes, need, __ATOMIC_RELAXED);
	}

	if (!from_free) {
		uint64_t prev_used = hp.used;
		uint64_t raw_pa, pa_off, gap_start;

		if (hp.used > hp.size || hp.base_pa + hp.used < hp.base_pa) {
			__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
			return NULL;
		}
		raw_pa = hp.base_pa + hp.used;
		if (raw_pa + (HP_LARGE_ALIGN - 1ULL) < raw_pa) {
			__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
			return NULL;
		}
		pa_off = (raw_pa + (HP_LARGE_ALIGN - 1ULL)) & ~(HP_LARGE_ALIGN - 1ULL);
		off = pa_off - hp.base_pa;
		if (off > hp.size || need > hp.size - off) {
			__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
			return NULL;
		}
		hp.used = off + need;
		if (hp.used > __atomic_load_n(&hp.peak, __ATOMIC_RELAXED)) {
			__atomic_store_n(&hp.peak, hp.used, __ATOMIC_RELAXED);
		}
		/* Donate any >=4 KiB page-aligned alignment gap to free_ext so 4 KiB SKBs reclaim it! */
		gap_start = (prev_used + 4095ULL) & ~4095ULL;
		if (gap_start < off && off - gap_start >= 4096ULL) {
			hp_free_ext_insert((uint32_t)gap_start, (uint32_t)(off - gap_start));
		}
	}

	hp.ext[slot].off = (uint32_t)off;
	hp.ext[slot].bytes = (uint32_t)need;
	hp.ext[slot].in_use = 1u;
	hp.big[off >> 12] = (uint8_t)(0x80u + slot);
	__atomic_fetch_add(&hp.live, 1u, __ATOMIC_RELAXED);
	if (pa != NULL) {
		*pa = hp.base_pa + off;
	}
	if (block_out != NULL) {
		*block_out = need;
	}
	return (void *)(hp.base_va + off);
}

static bool
hp_carve_from_free_ext_bounded(unsigned c, uint64_t block, uint32_t max_ext_bytes, uint64_t *off_out)
{
	int best = -1;
	uint32_t best_len = 0xffffffffu;
	uint64_t best_al_off = 0ULL;

	if (hp.n_free_ext == 0u || hp.big == NULL || block < 4096ULL || block > 65536ULL) {
		return false;
	}
	for (uint32_t i = 0u; i < hp.n_free_ext; i++) {
		uint64_t e_off = (uint64_t)hp.free_ext[i].off;
		uint64_t e_len = (uint64_t)hp.free_ext[i].bytes;
		uint64_t start_pa, end_pa, al_pa;

		if (e_len < block || (max_ext_bytes != 0u && hp.free_ext[i].bytes >= max_ext_bytes)) {
			continue;
		}
		start_pa = hp.base_pa + e_off;
		end_pa = start_pa + e_len;
		if (end_pa < start_pa || end_pa < block) {
			continue;
		}
		/* Tail-align inside the smallest fitting extent so 64 KiB head alignment stays intact. */
		al_pa = (end_pa - block) & ~(block - 1ULL);
		if (al_pa >= start_pa && hp.free_ext[i].bytes < best_len) {
			best = (int)i;
			best_len = hp.free_ext[i].bytes;
			best_al_off = al_pa - hp.base_pa;
		}
	}
	if (best < 0) {
		return false;
	}
	uint32_t bi = (uint32_t)best;
	uint32_t orig_off = hp.free_ext[bi].off;
	uint32_t orig_len = hp.free_ext[bi].bytes;
	uint32_t pre_len = (uint32_t)(best_al_off - (uint64_t)orig_off);
	uint32_t post_off = (uint32_t)(best_al_off + block);
	uint32_t post_len = orig_len - pre_len - (uint32_t)block;

	hp.free_ext_bytes -= (uint64_t)orig_len;
	for (uint32_t k = bi; k + 1u < hp.n_free_ext; k++) {
		hp.free_ext[k] = hp.free_ext[k + 1u];
	}
	hp.n_free_ext--;
	if (pre_len != 0u) {
		hp_free_ext_insert(orig_off, pre_len);
	}
	if (post_len != 0u) {
		hp_free_ext_insert(post_off, post_len);
	}
	hp.big[best_al_off >> 12] = (uint8_t)c;
	__atomic_fetch_add(&hp.reclaimed_bytes, block, __ATOMIC_RELAXED);
	*off_out = best_al_off;
	return true;
}

static bool
hp_carve_from_free_ext(unsigned c, uint64_t block, uint64_t *off_out)
{
	return hp_carve_from_free_ext_bounded(c, block, 0u, off_out);
}

static bool
hp_reclaim_small_from_free_ext(unsigned c, uint64_t block, bool gaps_only, uint64_t *off_out)
{
	uint64_t pg_off = 0ULL;
	uint64_t stride, cur;
	bool first = true;
	uint32_t cap = gaps_only ? (uint32_t)HP_LARGE_THRESH : 0u;

	if (c >= 12u || block < 64ULL || block > 2048ULL ||
	    !hp_carve_from_free_ext_bounded(12u, 4096ULL, cap, &pg_off)) {
		return false;
	}
	/* Convert carved 4 KiB page to small-slab storage: clear big[] tag and slice 64 B-aligned blocks with 8 B hdrs. */
	hp.big[pg_off >> 12] = 0u;
	stride = block + 64ULL;
	for (cur = pg_off + 64ULL; cur + block <= pg_off + 4096ULL; cur += stride) {
		memcpy((void *)(hp.base_va + cur - 8ULL), &block, 8);
		if (first) {
			*off_out = cur;
			first = false;
		} else {
			memcpy((void *)(hp.base_va + cur), &hp.free_off[c], 4);
			hp.free_off[c] = (uint32_t)cur + 1u;
		}
	}
	return !first;
}

static bool
hp_reclaim_skb2k_from_free_ext(uint64_t *off_out)
{
	uint64_t pg_off = 0ULL;
	uint64_t blk = HP_SKB2K_BLOCK;

	/* Exact 4 KiB page -> 2 x 2048 B slots (100% packing efficiency, 0 B waste). */
	if (!hp_carve_from_free_ext(12u, 4096ULL, &pg_off)) {
		return false;
	}
	hp.big[pg_off >> 12] = 0u;
	for (uint32_t k = 0u; k < 2u; k++) {
		uint64_t cur = pg_off + 64ULL + (uint64_t)k * HP_SKB2K_STRIDE;
		memcpy((void *)(hp.base_va + cur - 8ULL), &blk, 8);
		if (k == 0u) {
			*off_out = cur;
		} else {
			memcpy((void *)(hp.base_va + cur), &hp.free_off[HP_CLASS_SKB2K], 4);
			hp.free_off[HP_CLASS_SKB2K] = (uint32_t)cur + 1u;
		}
	}
	return true;
}

static bool
hp_reclaim_skb2k5_from_free_ext(uint64_t *off_out)
{
	int best = -1;
	uint32_t best_len = 0xffffffffu;

	if (hp.n_free_ext == 0u || hp.big == NULL) {
		return false;
	}
	/* Prefer an exact 20 KiB (5-page -> 8 x 2560 B, 100% packing efficiency) tail slice. */
	for (uint32_t i = 0u; i < hp.n_free_ext; i++) {
		if ((uint64_t)hp.free_ext[i].bytes >= HP_SKB2K5_CHUNK && hp.free_ext[i].bytes < best_len) {
			best = (int)i;
			best_len = hp.free_ext[i].bytes;
		}
	}
	if (best >= 0) {
		uint32_t bi = (uint32_t)best;
		uint32_t orig_off = hp.free_ext[bi].off;
		uint32_t orig_len = hp.free_ext[bi].bytes;
		uint32_t chunk_off = orig_off + orig_len - (uint32_t)HP_SKB2K5_CHUNK;
		uint32_t pre_len = orig_len - (uint32_t)HP_SKB2K5_CHUNK;
		uint64_t blk = HP_SKB2K5_BLOCK;

		hp.free_ext_bytes -= (uint64_t)orig_len;
		for (uint32_t k = bi; k + 1u < hp.n_free_ext; k++) {
			hp.free_ext[k] = hp.free_ext[k + 1u];
		}
		hp.n_free_ext--;
		if (pre_len != 0u) {
			hp_free_ext_insert(orig_off, pre_len);
		}
		for (uint32_t p = 0u; p < 5u; p++) {
			hp.big[(chunk_off >> 12) + p] = 0u;
		}
		for (uint32_t k = 0u; k < 8u; k++) {
			uint64_t cur = (uint64_t)chunk_off + 64ULL + (uint64_t)k * HP_SKB2K5_STRIDE;
			memcpy((void *)(hp.base_va + cur - 8ULL), &blk, 8);
			if (k == 0u) {
				*off_out = cur;
			} else {
				memcpy((void *)(hp.base_va + cur), &hp.free_off[HP_CLASS_SKB2K5], 4);
				hp.free_off[HP_CLASS_SKB2K5] = (uint32_t)cur + 1u;
			}
		}
		__atomic_fetch_add(&hp.reclaimed_bytes, HP_SKB2K5_CHUNK, __ATOMIC_RELAXED);
		return true;
	}
	/* Fallback: carve a single 4 KiB page for 1 x 2560 B slot from smaller alignment gaps. */
	uint64_t pg_off = 0ULL;
	if (hp_carve_from_free_ext(12u, 4096ULL, &pg_off)) {
		uint64_t blk = HP_SKB2K5_BLOCK;
		uint64_t cur = pg_off + 64ULL;
		hp.big[pg_off >> 12] = 0u;
		memcpy((void *)(hp.base_va + cur - 8ULL), &blk, 8);
		*off_out = cur;
		return true;
	}
	return false;
}

static void *
hp_alloc_raw(uint64_t bytes, uint64_t *pa, uint64_t *block_out, bool allow_skb2k5)
{
	unsigned c;
	uint64_t block, off = 0ULL;
	bool is_skb2k5, is_skb2k, is_compact_skb;

	if (hp.base_va == 0 || hp.size == 0 || bytes > (1ull << 31) || bytes > hp.size) {
		__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
		return NULL;
	}
	if (bytes > HP_LARGE_THRESH) {
		return hp_alloc_large(bytes, pa, block_out);
	}
	is_skb2k5 = allow_skb2k5 && hp_is_skb2k5_bytes(bytes);
	is_skb2k = allow_skb2k5 && !is_skb2k5 && hp_is_skb2k_bytes(bytes);
	is_compact_skb = is_skb2k5 || is_skb2k;
	if (is_skb2k5) {
		c = HP_CLASS_SKB2K5;
		block = HP_SKB2K5_BLOCK;
	} else if (is_skb2k) {
		c = HP_CLASS_SKB2K;
		block = HP_SKB2K_BLOCK;
	} else {
		c = hp_class(bytes);
		block = 1ull << c;
	}
	if (block > hp.size) {
		__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
		return NULL;
	}

	bool from_free = false;

	if (hp.free_off[c] != 0) {
		off = (uint64_t)(hp.free_off[c] - 1u);
		if (off >= hp.size || (off & 63ull) != 0 || block > hp.size - off) {
			hp.free_off[c] = 0;
			__atomic_fetch_add(&hp.bad_frees, 1u, __ATOMIC_RELAXED);
		} else {
			memcpy(&hp.free_off[c], (void *)(hp.base_va + off), 4);  /* next free, +1, kept in the block */
			from_free = true;
		}
	}
	/* Wave-4/5/8/10: lazily carve compact 2/2.5 KiB SKBs, 4..64 KiB slabs, or <=2 KiB sub-64K gaps before growing hp.used. */
	if (!from_free && is_skb2k5 && hp_reclaim_skb2k5_from_free_ext(&off)) {
		from_free = true;
	} else if (!from_free && is_skb2k && hp_reclaim_skb2k_from_free_ext(&off)) {
		from_free = true;
	} else if (!from_free && !is_compact_skb && c >= 12u && c <= 16u && hp_carve_from_free_ext(c, block, &off)) {
		from_free = true;
	} else if (!from_free && !is_compact_skb && c < 12u && hp_reclaim_small_from_free_ext(c, block, true, &off)) {
		from_free = true;
	}
	if (!from_free) {
		/* aligned as Linux's dma_alloc_coherent is (pages of the block's own order): a block of 4..64 KB to its
		 * own size, a smaller one (incl. 2/2.5 KiB SKB slabs) to 64 bytes. MHI hands the chip these addresses as
		 * they are -- the firmware's segments, the BHIe vector table, the rings -- and with 8-byte alignment
		 * (the length used to sit right before a 64-byte boundary) the chip's first DMA after BHI took the whole
		 * phone down (runs wifi7..9). */
		bool is_page_pow2 = !is_compact_skb && block >= 4096ULL;
		uint64_t align = is_page_pow2 ? block : 64ULL;
		uint64_t head = is_page_pow2 ? 0ULL : 8ULL;
		uint64_t prev_used = hp.used;
		uint64_t raw_pa, pa_off;

		if (hp.used > hp.size || hp.base_pa + hp.used < hp.base_pa) {
			__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
			return NULL;
		}
		raw_pa = hp.base_pa + hp.used + head;
		if (raw_pa < hp.base_pa || raw_pa + (align - 1) < raw_pa) {
			__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
			return NULL;
		}
		pa_off = (raw_pa + align - 1) & ~(align - 1);   /* aligned in BUS addresses */
		off = pa_off - hp.base_pa;
		if (off > hp.size || block > hp.size - off || (is_page_pow2 && hp.big == NULL)) {
			/* Wave-5 OOM-avoidance fallback: slice any freed extent page for <=2 KiB TX/RX burst slabs. */
			if (!is_compact_skb && c < 12u && hp_reclaim_small_from_free_ext(c, block, false, &off)) {
				from_free = true;
			} else {
				__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
				return NULL;
			}
		}
		if (!from_free) {
			if (is_page_pow2) {
				hp.big[off >> 12] = (uint8_t)c;
			} else {
				if (hp.big != NULL) {
					uint64_t p0 = off >> 12;
					uint64_t p1 = (off + block - 1ULL) >> 12;
					hp.big[p0] = 0u;
					if (p1 != p0) {
						hp.big[p1] = 0u;
					}
				}
				memcpy((void *)(hp.base_va + off - 8), &block, 8); /* the eight bytes before hold the length */
			}
			hp.used = off + block;
			if (hp.used > __atomic_load_n(&hp.peak, __ATOMIC_RELAXED)) {
				__atomic_store_n(&hp.peak, hp.used, __ATOMIC_RELAXED);
			}
			if (is_page_pow2) {
				uint64_t gap_start = (prev_used + 4095ULL) & ~4095ULL;
				if (gap_start < off && off - gap_start >= 4096ULL) {
					hp_free_ext_insert((uint32_t)gap_start, (uint32_t)(off - gap_start));
				}
			}
		}
	}
	__atomic_fetch_add(&hp.live, 1u, __ATOMIC_RELAXED);
	if (pa != NULL) {
		*pa = hp.base_pa + off;
	}
	if (block_out != NULL) {
		*block_out = block;
	}
	return (void *)(hp.base_va + off);
}

static void *
hp_alloc(uint64_t bytes, uint64_t *pa)
{
	uint64_t block = 0;
	void *p = hp_alloc_raw(bytes, pa, &block, false);

	if (p != NULL) {
		bzero(p, (size_t)block);        /* full zero for all DMA rings, REO queues, and descriptors */
#if defined(__aarch64__)
		__builtin_arm_dsb(0xf);
#endif
	}
	return p;
}

/*
 * Dedicated SKB packet-buffer allocator called ONLY from nw_net.c:alloc_skb().
 * Avoids zeroing the full 4 KiB Normal-NC block per packet while strictly zeroing:
 *   1) the leading 512 B (32 B headroom + 400 B QCC2072/WCN7860 hal_rx_desc + alignment, eliminating stale msdu_done=1);
 *   2) the trailing skb_shared_info region [payload_sz .. payload_sz + shared_info_sz + 64).
 */
void *hakios_dada_wifi_skb_dma_alloc(size_t payload_sz, size_t shared_info_sz, uint64_t *bus);

void *
hakios_dada_wifi_skb_dma_alloc(size_t payload_sz, size_t shared_info_sz, uint64_t *bus)
{
	uint64_t total, block = 0;
	uint8_t *p;

	if (payload_sz > (16u << 20) || shared_info_sz > (1u << 20)) {
		__atomic_fetch_add(&hp.fails, 1u, __ATOMIC_RELAXED);
		return NULL;
	}
	total = (uint64_t)payload_sz + (uint64_t)shared_info_sz + 64ULL;
	p = (uint8_t *)hp_alloc_raw(total, bus, &block, true);

	if (p == NULL) {
		return NULL;
	}
	if (block <= 512ULL) {
		bzero(p, (size_t)block);
		return p;
	}
	/* Leading hal_rx_desc + headroom guard (512 B strictly covers 32-64 B headroom + 400 B hal_rx_desc). */
	bzero(p, 512u);
	/* Trailing skb_shared_info region. */
	if ((uint64_t)payload_sz < block) {
		uint64_t tail_off = (uint64_t)payload_sz;
		uint64_t tail_end = total < block ? total : block;
		if (tail_off < 512u) {
			tail_off = 512u;
		}
		if (tail_end > tail_off) {
			bzero(p + tail_off, (size_t)(tail_end - tail_off));
		}
	}
	/* Wave-60: omit redundant dsb sy here; plat_dma_map() issues dsb oshst before handing SKB to WCN7860. */
	return p;
}

static void
hp_free(void *p)
{
	uint64_t off, block;
	unsigned c;

	if (p == NULL || hp.base_va == 0 || hp.size == 0 ||
	    (vm_offset_t)p < hp.base_va || (vm_offset_t)p >= hp.base_va + hp.size) {
		return;
	}
	off = (uint64_t)((vm_offset_t)p - hp.base_va);
	if (off >= hp.used || (off & 63ull) != 0) {
		__atomic_fetch_add(&hp.bad_frees, 1u, __ATOMIC_RELAXED);
		return;
	}
	if ((off & 0xfff) == 0 && hp.big != NULL && hp.big[off >> 12] != 0) {
		uint8_t tag = hp.big[off >> 12];

		if (tag >= 0x80u) {
			uint32_t slot = (uint32_t)(tag - 0x80u);

			if (slot >= HP_MAX_EXTENTS || hp.ext[slot].in_use == 0u ||
			    hp.ext[slot].off != (uint32_t)off || hp.ext[slot].bytes == 0u ||
			    (uint64_t)hp.ext[slot].bytes > hp.size - off ||
			    ((hp.base_pa + off) & (HP_LARGE_ALIGN - 1ULL)) != 0ULL) {
				__atomic_fetch_add(&hp.bad_frees, 1u, __ATOMIC_RELAXED);
				return;
			}
			uint32_t sz = hp.ext[slot].bytes;
			hp.ext[slot].in_use = 0u;
			hp.ext[slot].off = 0u;
			hp.ext[slot].bytes = 0u;
			hp.big[off >> 12] = HP_TAG_FREED_EXT;
			hp_free_ext_insert((uint32_t)off, sz);
			if (__atomic_load_n(&hp.live, __ATOMIC_RELAXED) > 0u) {
				__atomic_fetch_sub(&hp.live, 1u, __ATOMIC_RELAXED);
			}
			return;
		}
		c = tag;                                                /* a pow2 block of 4..64 KB (hp_alloc) */
		if (c < 12u || c > 16u) {
			__atomic_fetch_add(&hp.bad_frees, 1u, __ATOMIC_RELAXED);
			return;
		}
		block = 1ull << c;
		if (block > hp.size - off || ((hp.base_pa + off) & (block - 1u)) != 0) {
			__atomic_fetch_add(&hp.bad_frees, 1u, __ATOMIC_RELAXED);
			return;
		}
	} else {
		if (off < 8u) {
			__atomic_fetch_add(&hp.bad_frees, 1u, __ATOMIC_RELAXED);
			return;
		}
		memcpy(&block, (void *)(hp.base_va + off - 8), 8);
		bool valid_small = (block >= 64u && block <= 2048u && (block & (block - 1u)) == 0) ||
		    block == HP_SKB2K_BLOCK || block == HP_SKB2K5_BLOCK;
		if (!valid_small || block > hp.size - off) {
			__atomic_fetch_add(&hp.bad_frees, 1u, __ATOMIC_RELAXED);
			return;
		}
		if (block == HP_SKB2K5_BLOCK) {
			c = HP_CLASS_SKB2K5;
		} else if (block == HP_SKB2K_BLOCK) {
			c = HP_CLASS_SKB2K;
		} else {
			c = hp_class(block);
		}
	}
	if (hp.free_off[c] == (uint32_t)off + 1u) {
		__atomic_fetch_add(&hp.bad_frees, 1u, __ATOMIC_RELAXED);
		return;
	}
	memcpy((void *)(hp.base_va + off), &hp.free_off[c], 4);
	hp.free_off[c] = (uint32_t)off + 1u;
	if (__atomic_load_n(&hp.live, __ATOMIC_RELAXED) > 0u) {
		__atomic_fetch_sub(&hp.live, 1u, __ATOMIC_RELAXED);
	}
}

static uint64_t
now_ms(void)
{
	uint64_t ns;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000000ull;
}

static void plat_sleep(unsigned int n) { if (n) ms(n); else us(200); }
static void plat_poll(void) { }
/* the link as the root port sees it, from its own registers only (DBI and PARF answer whatever the link does; the
 * endpoint's BAR does not) */
static void
link_state(const char *after)
{
	static vm_offset_t dbi_va, parf_va;

	if (dbi_va == 0) {
		dbi_va = ml_io_map(DBI_PHYS, 0x1000);
		parf_va = ml_io_map(PARF_PHYS, 0x3000);
	}
	if (dbi_va == 0 || parf_va == 0) {
		return;
	}
	say("link: LTSSM %#x debug1 %#x link control/status %#x parf ltssm %#x pm %#x (after: %.40s)\n",
	    rd(dbi_va + DBI_PORT_DEBUG0) & 0x3f, rd(dbi_va + DBI_PORT_DEBUG1), rd(dbi_va + DBI_LINK_CONTROL),
	    rd(parf_va + PARF_LTSSM), rd(parf_va + PARF_PM_CTRL), after);
}

/* The firmware's own account of a crash. MHI programs the RDDM vector table at power-up ("BHIe programming for
 * RDDM"), so a chip that goes to RDDM writes its memory into those segments of the DMA heap by itself; the reason
 * is a string in it ("... .c:LINE ... assert"). Printed a few seconds after the RDDM event, from the driver's loop. */
static uint64_t rddm_at;
static bool rddm_scanned;
static const uint8_t *rddm_seg0_va;
static uint64_t rddm_seg0_pa;

/* Wave-53 persistent RDDM / FW-fault telemetry & instant 5G failover state (zero-PII). */
LCK_GRP_DECLARE(wifi_rddm_lck_grp, "dwifi_rddm");
LCK_MTX_DECLARE(wifi_rddm_lock, &wifi_rddm_lck_grp);
static volatile uint32_t wifi_fw_fault_count;
static volatile uint32_t wifi_fw_fault_notified;
static volatile uint32_t wifi_fw_fault_pending;
static volatile uint32_t wifi_fw_recovery_count;
static volatile uint64_t wifi_rddm_last_at_ms;
static volatile uint32_t wifi_fault_hot_resets;
static volatile uint32_t wifi_fault_scans;
static volatile uint32_t wifi_hot_resets;
static volatile uint32_t wifi_rddm_ee;
static volatile uint32_t wifi_rddm_mhist;
static volatile uint32_t wifi_rddm_bhist;
static volatile uint32_t wifi_rddm_err;
static volatile uint32_t wifi_rddm_dbg0;
static volatile uint32_t wifi_rddm_dbg1;
static volatile uint32_t wifi_rddm_dbg2;
static volatile uint32_t wifi_rddm_sfr_valid;
static char wifi_rddm_sfr[128];
static char wifi_rddm_hint[160];

struct hakios_dada_wifi_rddm_snap {
	uint32_t rddm_seen;
	uint32_t fault_count;
	uint64_t rddm_at_ms;
	uint32_t last_ee;
	uint32_t last_mhist;
	uint32_t last_bhist;
	uint32_t last_err;
	uint32_t last_dbg0;
	uint32_t last_dbg1;
	uint32_t last_dbg2;
	uint32_t sfr_valid;
	char sfr[128];
	char hint[160];
};

/* whether `needle` is in `hay` (the kernel has no strstr) */
static bool
has(const char *hay, const char *needle)
{
	size_t n = strlen(needle);

	for (; *hay; hay++) {
		if (strncmp(hay, needle, n) == 0) {
			return true;
		}
	}
	return false;
}

/* ---- Pure Wave-53 WCN7860 L1.1-safe ASPM, deferred dark-wake probe & RDDM telemetry (host-testable, FP_ARITH=0) */
#define WIFI_W53_WAKE_PROBE_DELAY_MS    60u
#define WIFI_W53_MHI_EE_RDDM            0x6u
#define WIFI_W53_EE_POLL_INTERVAL_MS    5000u

static inline bool
wifi_w53_allow_l12(bool is_nx789j, uint32_t aspm_arg, bool ltr_valid)
{
	/*
	 * Polled ath12k has no Linux mhi_device_get_sync() around MMIO accesses; upstream Linux
	 * ath12k warns L1.2 REFCLK/PHY power-down triggers MHI M2 bus hangs & MHI_CB_EE_RDDM.
	 * On NX789J, dadawifi_aspm=2 arms L1 + L1.1 (en=0xa, aspm_armed=1, l1ss=1, <10 us exit);
	 * dadawifi_aspm>=3 remains explicit opt-in for L1.2.
	 */
	return ltr_valid && (!is_nx789j || aspm_arg >= 3u);
}

static inline bool
wifi_w53_wake_probe_ready(bool pending, bool dark, bool faulted, uint64_t now_ms_val, uint64_t wake_at_ms)
{
	if (!pending || dark || faulted || wake_at_ms == 0ULL || now_ms_val < wake_at_ms) {
		return false;
	}
	return (now_ms_val - wake_at_ms) >= (uint64_t)WIFI_W53_WAKE_PROBE_DELAY_MS;
}

static inline bool
wifi_w53_is_mhi_ee_rddm(uint32_t ee)
{
	return ee == WIFI_W53_MHI_EE_RDDM;
}

static inline bool
wifi_w53_is_fw_fault_log(const char *line)
{
	if (line == NULL) {
		return false;
	}
	return has(line, "MHI_CB_EE_RDDM") || has(line, "MHI_CB_FATAL_ERROR") || has(line, "MHI_CB_SYS_ERROR");
}

static inline void
wifi_w53_sanitize_ascii(char *dst, size_t dst_sz, const char *src, size_t max_len)
{
	size_t out = 0u;

	if (dst == NULL || dst_sz == 0u) {
		return;
	}
	if (src == NULL || max_len == 0u) {
		dst[0] = '\0';
		return;
	}
	for (size_t i = 0u; i < max_len && src[i] != '\0' && out + 1u < dst_sz; i++) {
		unsigned char ch = (unsigned char)src[i];
		if (ch >= 0x20u && ch < 0x7fu && ch != '"' && ch != '\'' && ch != '`' && ch != '\\') {
			dst[out++] = (char)ch;
		} else if (ch == '\t' || ch == '\n' || ch == '\r') {
			if (out > 0u && dst[out - 1u] != ' ') {
				dst[out++] = ' ';
			}
		} else {
			dst[out++] = '.';
		}
	}
	while (out > 0u && dst[out - 1u] == ' ') {
		out--;
	}
	dst[out] = '\0';
}
/* ---- End pure Wave-53 WCN7860 L1.1-safe ASPM, deferred dark-wake probe & RDDM telemetry ---------- */

/* ---- Pure Wave-82 WCN7860 RDDM hot-reset auto-recovery helpers (host-testable, FP_ARITH=0) ------ */
#define WIFI_W82_MHI_EE_AMSS            0x2u
#define WIFI_W82_MHIST_READY_BIT        0x1u
#define WIFI_W82_MHIST_SYSERR_BIT       0x4u

static inline bool
wifi_w82_fw_restart_healthy(bool link_ready, bool link_up, uint32_t ee, uint32_t mhist)
{
	if (!link_ready || !link_up) {
		return false;
	}
	if (ee != WIFI_W82_MHI_EE_AMSS) {
		return false;
	}
	if (mhist == 0xffffffffu || (mhist & WIFI_W82_MHIST_READY_BIT) == 0u ||
	    (mhist & WIFI_W82_MHIST_SYSERR_BIT) != 0u) {
		return false;
	}
	return true;
}

static inline bool
wifi_w82_fallback_recovery_ready(bool faulted, uint32_t hot_resets_now, uint32_t fault_hot_resets,
    uint32_t scans_now, uint32_t fault_scans, uint32_t raw_stage,
    bool link_ready, bool link_up, uint32_t ee, uint32_t mhist)
{
	uint32_t hr_delta, sc_delta;

	if (!faulted || raw_stage < 6u) {
		return false;
	}
	hr_delta = hot_resets_now - fault_hot_resets;
	sc_delta = scans_now - fault_scans;
	if (hr_delta == 0u || hr_delta >= 0x80000000u || sc_delta == 0u || sc_delta >= 0x80000000u) {
		return false;
	}
	return wifi_w82_fw_restart_healthy(link_ready, link_up, ee, mhist);
}
/* ---- End pure Wave-82 WCN7860 RDDM hot-reset auto-recovery helpers ------------------------------ */

static inline bool wifi_pcie_link_up_for_cfg(uint32_t dbg1);

static void
wifi_record_mhi_regs(uint32_t ee, uint32_t mhist, uint32_t bhist, uint32_t err,
    uint32_t dbg0, uint32_t dbg1, uint32_t dbg2)
{
	__atomic_store_n(&wifi_rddm_ee, ee, __ATOMIC_RELAXED);
	__atomic_store_n(&wifi_rddm_mhist, mhist, __ATOMIC_RELAXED);
	__atomic_store_n(&wifi_rddm_bhist, bhist, __ATOMIC_RELAXED);
	__atomic_store_n(&wifi_rddm_err, err, __ATOMIC_RELAXED);
	__atomic_store_n(&wifi_rddm_dbg0, dbg0, __ATOMIC_RELAXED);
	__atomic_store_n(&wifi_rddm_dbg1, dbg1, __ATOMIC_RELAXED);
	__atomic_store_n(&wifi_rddm_dbg2, dbg2, __ATOMIC_RELAXED);
}

static bool
wifi_read_mhi_regs_live(uint32_t *ee_out, uint32_t *mhist_out, uint32_t *bhist_out,
    uint32_t *err_out, uint32_t *dbg0_out, uint32_t *dbg1_out, uint32_t *dbg2_out)
{
	uint32_t bhi, ee, mhist, bhist, err, dbg0, dbg1, dbg2;

	if (ep_mhi == 0 || ep_dbi == 0 || !wifi_pcie_link_up_for_cfg(rd(ep_dbi + DBI_PORT_DEBUG1))) {
		return false;
	}
	mhist = rd(ep_mhi + 0x48);
	bhi = rd(ep_mhi + 0x28);
	if (bhi >= ep_bar_size || bhi == 0xffffffffu) {
		bhi = 0x100;
	}
	ee = rd(ep_mhi + bhi + 0x28);
	bhist = rd(ep_mhi + bhi + 0x2c);
	err = rd(ep_mhi + bhi + 0x30);
	dbg0 = rd(ep_mhi + bhi + 0x34);
	dbg1 = rd(ep_mhi + bhi + 0x38);
	dbg2 = rd(ep_mhi + bhi + 0x3c);
	if (ee_out != NULL) {
		*ee_out = ee;
	}
	if (mhist_out != NULL) {
		*mhist_out = mhist;
	}
	if (bhist_out != NULL) {
		*bhist_out = bhist;
	}
	if (err_out != NULL) {
		*err_out = err;
	}
	if (dbg0_out != NULL) {
		*dbg0_out = dbg0;
	}
	if (dbg1_out != NULL) {
		*dbg1_out = dbg1;
	}
	if (dbg2_out != NULL) {
		*dbg2_out = dbg2;
	}
	return true;
}

static void
wifi_save_rddm_hint(const char *src, bool overwrite)
{
	if (src == NULL || src[0] == '\0') {
		return;
	}
	lck_mtx_lock(&wifi_rddm_lock);
	if (overwrite || wifi_rddm_hint[0] == '\0') {
		wifi_w53_sanitize_ascii(wifi_rddm_hint, sizeof(wifi_rddm_hint), src, strlen(src));
	}
	lck_mtx_unlock(&wifi_rddm_lock);
}

static void
wifi_latch_fw_fault_state(uint64_t ts)
{
	uint64_t expected = 0ULL;

	if (ts == 0ULL) {
		ts = 1ULL;
	}
	if (__atomic_compare_exchange_n(&rddm_at, &expected, ts, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
		uint32_t ee = 0u, mhist = 0u, bhist = 0u, err = 0u, dbg0 = 0u, dbg1 = 0u, dbg2 = 0u;

		__atomic_store_n(&wifi_rddm_last_at_ms, ts, __ATOMIC_RELEASE);
		__atomic_store_n(&wifi_fault_hot_resets, __atomic_load_n(&wifi_hot_resets, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
		__atomic_store_n(&wifi_fault_scans,
		    (&nw_wifi_stats != NULL) ? __atomic_load_n(&nw_wifi_stats.scans, __ATOMIC_ACQUIRE) : 0u, __ATOMIC_RELEASE);
		if (wifi_read_mhi_regs_live(&ee, &mhist, &bhist, &err, &dbg0, &dbg1, &dbg2)) {
			wifi_record_mhi_regs(ee, mhist, bhist, err, dbg0, dbg1, dbg2);
		}
	}
}

static void
wifi_notify_fw_fault(int reason, const char *src)
{
	extern void hakios_dada_wlan_on_fw_fault(int reason) __attribute__((weak));

	wifi_latch_fw_fault_state(now_ms());
	__atomic_store_n(&wifi_fw_fault_pending, 0u, __ATOMIC_RELEASE);
	if (__atomic_exchange_n(&wifi_fw_fault_notified, 1u, __ATOMIC_ACQ_REL) == 0u) {
		uint32_t cnt = __atomic_add_fetch(&wifi_fw_fault_count, 1u, __ATOMIC_RELAXED);
		say("fw-fault (%s, reason=%d, faults=%u): dropping en0 carrier for immediate 5G failover\n",
		    src != NULL ? src : "rddm", reason, cnt);
		if (hakios_dada_wlan_on_fw_fault != NULL) {
			hakios_dada_wlan_on_fw_fault(reason);
		}
	}
}

static bool
wifi_complete_fw_recovery(const char *src, bool check_hw)
{
	extern void hakios_dada_wlan_on_fw_recovered(void) __attribute__((weak));
	uint32_t ee = 0u, mhist = 0u;
	bool link_ready = (__atomic_load_n(&wifi_link_ready, __ATOMIC_ACQUIRE) != 0u);
	bool link_up = wifi_read_mhi_regs_live(&ee, &mhist, NULL, NULL, NULL, NULL, NULL);

	if (check_hw && !wifi_w82_fw_restart_healthy(link_ready, link_up, ee, mhist)) {
		say("fw-recovery (%s) deferred: chip not in healthy AMSS state (link=%u/%u ee=%#x mhist=%#x)\n",
		    src != NULL ? src : "restart", link_ready ? 1u : 0u, link_up ? 1u : 0u, ee, mhist);
		return false;
	}
	{
		bool was_faulted = (__atomic_load_n(&rddm_at, __ATOMIC_ACQUIRE) != 0ULL) ||
		    (__atomic_load_n(&wifi_fw_fault_notified, __ATOMIC_ACQUIRE) != 0u) ||
		    (__atomic_load_n(&wifi_fw_fault_pending, __ATOMIC_ACQUIRE) != 0u);

		__atomic_store_n(&rddm_at, 0ULL, __ATOMIC_RELEASE);
		rddm_scanned = false;
		__atomic_store_n(&wifi_fw_fault_pending, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&wifi_fw_fault_notified, 0u, __ATOMIC_RELEASE);
		if (was_faulted) {
			uint32_t rec = __atomic_add_fetch(&wifi_fw_recovery_count, 1u, __ATOMIC_RELAXED);
			say("fw-recovered (%s, recoveries=%u, ee=%#x, mhist=%#x): clearing RDDM fault latch\n",
			    src != NULL ? src : "restart", rec, ee, mhist);
		}
		if (hakios_dada_wlan_on_fw_recovered != NULL) {
			hakios_dada_wlan_on_fw_recovered();
		}
	}
	return true;
}

void hakios_dada_wifi_on_fw_restarted(void);

void
hakios_dada_wifi_on_fw_restarted(void)
{
	(void)wifi_complete_fw_recovery("ath12k-restart", true);
}

bool hakios_dada_wifi_is_faulted(void);

bool
hakios_dada_wifi_is_faulted(void)
{
	return __atomic_load_n(&rddm_at, __ATOMIC_ACQUIRE) != 0ULL;
}

void hakios_dada_wifi_get_rddm_info(struct hakios_dada_wifi_rddm_snap *out);

void
hakios_dada_wifi_get_rddm_info(struct hakios_dada_wifi_rddm_snap *out)
{
	uint64_t at;

	if (out == NULL) {
		return;
	}
	bzero(out, sizeof(*out));
	at = __atomic_load_n(&rddm_at, __ATOMIC_ACQUIRE);
	out->rddm_seen = at != 0ULL ? 1u : 0u;
	out->rddm_at_ms = (at != 0ULL) ? at : __atomic_load_n(&wifi_rddm_last_at_ms, __ATOMIC_ACQUIRE);
	out->fault_count = __atomic_load_n(&wifi_fw_fault_count, __ATOMIC_RELAXED);
	out->last_ee = __atomic_load_n(&wifi_rddm_ee, __ATOMIC_RELAXED);
	out->last_mhist = __atomic_load_n(&wifi_rddm_mhist, __ATOMIC_RELAXED);
	out->last_bhist = __atomic_load_n(&wifi_rddm_bhist, __ATOMIC_RELAXED);
	out->last_err = __atomic_load_n(&wifi_rddm_err, __ATOMIC_RELAXED);
	out->last_dbg0 = __atomic_load_n(&wifi_rddm_dbg0, __ATOMIC_RELAXED);
	out->last_dbg1 = __atomic_load_n(&wifi_rddm_dbg1, __ATOMIC_RELAXED);
	out->last_dbg2 = __atomic_load_n(&wifi_rddm_dbg2, __ATOMIC_RELAXED);
	lck_mtx_lock(&wifi_rddm_lock);
	out->sfr_valid = __atomic_load_n(&wifi_rddm_sfr_valid, __ATOMIC_ACQUIRE);
	strlcpy(out->sfr, wifi_rddm_sfr, sizeof(out->sfr));
	strlcpy(out->hint, wifi_rddm_hint, sizeof(out->hint));
	lck_mtx_unlock(&wifi_rddm_lock);
}

static void
rddm_scan(void)
{
	static const char *const keys[] = { "ssert", ".c:", "FATAL", "atal ", "rror", "xception", "PANIC", "panic" };
	const char *mem = (const char *)hp.base_va;
	uint64_t at = 0, start = 0, scan_len = hp.used;
	unsigned shown = 0, run = 0;

	if (rddm_seg0_va != NULL) {
		uint32_t ver = 0, hlen = 0;
		memcpy(&ver, rddm_seg0_va, 4);
		memcpy(&hlen, rddm_seg0_va + 4, 4);
		say("rddm: seg0 pa=%#llx ver=%#x hlen=%#x\n", (unsigned long long)rddm_seg0_pa, ver, hlen);
		if (ver != 1 || hlen < 0x48 || hlen > 0x400) {
			say("rddm: seg0 not populated (no RDDM captured); skipping full DMA heap scan\n");
			return;
		}
		{
			char sfr[128];
			size_t k = 0;
			for (size_t j = 0; j < 0x78 && k + 1 < sizeof(sfr); j++) {
				uint8_t ch = rddm_seg0_va[hlen + j];
				sfr[k++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '.';
			}
			sfr[k] = 0;
			say("rddm: Q6-SFR (+%#x): %s\n", hlen, sfr);
			lck_mtx_lock(&wifi_rddm_lock);
			wifi_w53_sanitize_ascii(wifi_rddm_sfr, sizeof(wifi_rddm_sfr), sfr, k);
			__atomic_store_n(&wifi_rddm_sfr_valid, 1u, __ATOMIC_RELEASE);
			lck_mtx_unlock(&wifi_rddm_lock);
		}
		mem = (const char *)rddm_seg0_va;
		scan_len = 512u << 10;
	} else {
		if (mem == NULL || hp.size == 0 || scan_len == 0) {
			return;
		}
		if (scan_len > hp.size) {
			scan_len = hp.size;
		}
	}
	say("rddm: looking through %llu KiB of DMA memory for the firmware's reason\n", scan_len >> 10);
	for (at = 0; at < scan_len && shown < 40; at++) {
		char c = mem[at];

		if (c >= 0x20 && c < 0x7f) {
			if (run++ == 0) {
				start = at;
			}
			continue;
		}
		if (run >= 12) {
			char line[160];
			size_t n = MIN((size_t)run, sizeof(line) - 1);

			memcpy(line, mem + start, n);
			line[n] = 0;
			for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
				if (has(line, keys[k])) {
					if (shown == 0u) {
						wifi_save_rddm_hint(line, true);
					}
					say("rddm: +%#llx: %s\n", start, line);
					shown++;
					break;
				}
			}
		}
		run = 0;
	}
	say("rddm: %u strings\n", shown);
}

/*
 * The driver's last lines, said again when it is stuck: with iOS up, the loader's 1 MB ring of log turns over within
 * seconds, and the lines before a hang are gone by the time anyone looks (run final2, 28 October).
 */
#define TRAIL_LINES     64
static char trail[TRAIL_LINES][160];
static uint64_t trail_ms[TRAIL_LINES];
static uint32_t trail_next, trail_said;

static void
trail_keep(const char *line)
{
	uint32_t i = trail_next % TRAIL_LINES;

	strlcpy(trail[i], line, sizeof(trail[i]));
	trail_ms[i] = now_ms();
	trail_next++;
	if (!trail_said && has(line, "stuck:")) {
		trail_said = 1;
		for (uint32_t k = trail_next > TRAIL_LINES ? trail_next - TRAIL_LINES : 0; k < trail_next; k++) {
			say("trail %llu ms: %s\n", trail_ms[k % TRAIL_LINES], trail[k % TRAIL_LINES]);
		}
		if (tlmm) {	/* the chip's control pins at the hang: WLAN_EN 16, SW_CTRL 18/19, SOL 202/203 (cfg, in_out) */
			static const uint32_t pins[] = { 16, 18, 19, 202, 203, 148, 149, 150, 151 };	/* + 148..151: the WLAN-LTE coex UART (WCI-2) */

			for (uint32_t i = 0; i < sizeof(pins) / sizeof(pins[0]); i++) {
				say("stuck pins: gpio%u cfg 0x%x in_out 0x%x\n", pins[i], rd(tlmm + 0x1000UL * pins[i]),
				    rd(tlmm + 0x1000UL * pins[i] + 4));
			}
		}
	}
}

/*
 * The firmware's OL CPR table (tools/ath12k-olcpr.py: "ol cpr: PIN wake MV sleep MV"): the voltage each PMU pin wants
 * while the chip is awake. cnss2 hands it to AOP for the rail the DT's qcom,pmu_vreg_map puts the pin on; here our own
 * RPMh vote for that rail is raised to it (never lowered, never past the rail's DT maximum).
 */
static void
ol_cpr(const char *line)
{
	static const struct {
		const char *pin, *rail;
		uint32_t min, nom, max; /* min: bare DT floor; nom: dadawifi_pdc>=3 floor; max: DT maximum */
	} map[] = {
		{ "VDDD_AON_0P9", "smpf5", 876, 920, 1000 }, { "VDDA_RFA_1P9", "smpg3", 1860, 1900, 2000 },
		{ "VDDA_RFA_1P3", "smpi7", 1312, 1328, 1340 }, { "VDDA_RFA_0P9", "smpf5", 876, 920, 1000 },
		{ "VDDD_WLMX_0P9", "smpd4", 876, 920, 1036 }, { "VDDD_WLCX_0P9", "smpf5", 876, 920, 1000 },
		{ "VDDD_BTCX_0P9", "smpf5", 876, 920, 1000 }, { "VDDD_BTCMX_0P9", "smpf5", 876, 920, 1000 },
		{ "VDDA_PCIE_1P2", "smpi7", 1312, 1328, 1340 }, { "VDDA_PCIE_0P9", "smpi7", 1312, 1328, 1340 },
	};
	static uint32_t voted[sizeof(map) / sizeof(map[0])];
	uint32_t pdc_mode = 0;
	const char *at = line, *w;
	char pin[32];
	uint32_t mv = 0, n = 0;

	(void)PE_parse_boot_argn("dadawifi_pdc", &pdc_mode, sizeof(pdc_mode));
	for (; *at != 0 && strncmp(at, "ol cpr: ", 8) != 0; at++) {
	}
	if (*at == 0) {
		return;
	}
	at += 8;
	while (at[n] != 0 && at[n] != ' ' && n < sizeof(pin) - 1) {
		pin[n] = at[n];
		n++;
	}
	pin[n] = 0;
	for (w = at; *w != 0 && strncmp(w, " wake ", 6) != 0; w++) {
	}
	if (*w == 0) {
		return;
	}
	for (w += 6; *w >= '0' && *w <= '9'; w++) {
		mv = mv * 10 + (uint32_t)(*w - '0');
	}
	if (mv > 5000) {
		mv /= 1000;             /* (in microvolts) */
	}
	for (unsigned i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
		uint32_t floor = (pdc_mode >= 3 || is_nx789j_board()) ? map[i].nom : map[i].min;
		uint32_t want = mv > map[i].max ? map[i].max : mv;
		bool raise = want > floor;

		if (strcmp(pin, map[i].pin) != 0 || mv == 0) {
			continue;
		}
		/* the highest any pin on the same rail asked for so far */
		for (unsigned k = 0; k < sizeof(map) / sizeof(map[0]); k++) {
			if (strcmp(map[k].rail, map[i].rail) == 0 && voted[k] >= want) {
				raise = false;
			}
		}
		voted[i] = want;
		if (raise) {
			say("ol cpr: %s on %s wants %u mV: %s\n", pin, map[i].rail, want,
			    hakios_rpmh_regulator(map[i].rail, want, true, 7) ? "voted" : "NOT VOTED");
		}
	}
}

/* ---- Pure Wi-Fi log noise filter (host-testable) ---- */
static inline bool
wifi_log_is_chatter(const char *line, bool verbose)
{
	/* the lines that come by the dozen and say nothing a run needs: past ~1.4 MB the loader's live log no longer
	 * comes back at all (runs wifi15, wifi18: only the loader's own 32 KB) */
	static const char *const always_chatter[] = {
		"target_reg ", "bdf download req fixed addr", "bdf download request remaining",
		"qrtr: data from", "ext irq:", "rx ce pipe ", "WMI chan scan list chan[", "mac channel [",
		"event mgmt rx", "mgmt rx event status"
	};
	/* High-frequency scan/WMI/ring chatter (~8,000+ lines in v14 daily touch); re-enable with dadawifi_verbose=1. */
	static const char *const quiet_chatter[] = {
		"scan event foreign channel", "chan info vdev_id", "WMI set sta ps",
		"WMI vdev id", "Assign MSI to user:", "dp_htt tcl bank_id",
		"mac init link arvif", "mac link ID", "mac vdev create", "WMI vdev create",
		"WMI vdev set psmode", "mac scan started", "mac start 11d scan",
		"send 11d scan start", "mac scan completed",
		"wifi: rx rings refill free ", "wifi: tx src ",
		"wifi: rings exc 0 rel 0 st 0 dmaerr 0/", "wifi: rings free mon ",
		"scan event started ", "scan event completed ",
		"chan info report completed", "mac clean scan vdev", "mac remove link interface",
		"mac stop 11d for vdev", "send 11d scan stop", "WMI vdev delete id",
		"vdev delete resp for vdev", " deleted, vdev_id ", " created, vdev_id ",
		"txpower to set in hw ", "wmi rx reorder queue setup", "wmi wmm set ac ",
		/* Wave-3: suppress cold-boot SRNG/regulatory/beacon/tx_big UART chatter (~180+ lines / ~1.3 s at 115200 bps). */
		"tx_big #", "ath12k_dp_tx_htt_srng_setup", "ring_id:",
		"ring not part of an ext_group", "hal reg_base ",
		"wifi: frame ", "wifi: beacon ",
		"processing regulatory ext", "processed regulatory ext",
		"num_2g_reg_rules", "num_6g_reg_rules",
		"6g Regular client:", "6g Subordinate client:", "6g client_type:",
		"ath12k_pull_reg_chan_list_ext_update_ev:", "wmi_ext2_service bitmap",
		"frequency range: ", "hw_mode_cfg ", "hw_idx ",
		"mac pdev 0 freq limit updated", "dp_htt rx msg type",
		"WMI pdev set param", "mgmt tx compl ev",
		/* Wave-4: suppress remaining regulatory table, IRQ group, devmem, FILS & QMI req chatter under !verbose. */
		") (FLAGS ", "Unknown eventid:", "devmem [",
		"set FILS discovery interval", "qmi req mem_seg[",
		/* Wave-8: suppress WMI TLV hex dumps & routine cold-boot HTC/BDF/MLO/peer echo under !verbose. */
		"boot htc service", "boot using board name", "boot firmware request",
		"qmi mem seg ", "qmi bdf_type ", "qmi BDF download",
		"mlo hw_link_id", "WMI no.of chan =", "WMI vdev 0 peer ",
		"mac handle link ", "mac ht peer ", "mac vht peer ", "mac peer ",
		"vdev install key ev ",
		/* Wave-9: suppress routine PCIe/MHI/QMI/WMI/reg/assoc cold-boot echoes (~105 lines) under !verbose. */
		"cookie:0x", "WLAON_WARM_SW_ENTRY", "soc reset cause:",
		"pci link_ctl ", "MHISTATUS ", "pci: device control ",
		"boot pci_mem ", "pci probe ", "PCI device family id:",
		"MSI vectors:", "msi base data ", "failed to load firmware-2.bin",
		"using fw api ", "Number of assigned MSI", "pci after request_irq",
		"unable to get wsi info", "wsi group-id ", "num devices ",
		"qrtr: node ", "pci ltssm ", "pci pcie_hot_rst ",
		"setting mhi state:", "Address: 0x", "Requested to power ON",
		"Attempting power on with EE:", "Power on setup success",
		"Initializing MHI registers", "mhi: boot ",
		"Starting image download via BHI", "Device in READY State",
		"Wait for device to enter", "State change event to state:",
		"Received EE event:", "Processing Mission Mode",
		"mhi notify status reason MHI_CB_IDLE",
		"qmi wifi fw qmi service", "qmi firmware memory ready",
		"phy capability resp", "trigger host cap", "mlo capability advertisement",
		"mlo device id ", "qmi firmware request memory",
		"chip_id ", "SMBIOS bdf variant", "fetched regdb", "using board api ",
		"qmi qdss:", "board data: board id", "WMI pdev set mac config",
		"wmi_ext_service_bitmap", "num hw modes ", "sbs_lower_band_end_freq",
		"updated HW mode list:", "CC: ", "WMI dfs phy err",
		"interface added to change reg", "group 255 started",
		"WMI lro cfg cmd", "dp_htt event ", "core attached to group",
		"wifi: address from", "wifi: hardware registered",
		"wmi 11d new cc", "update 11d new cc", "set current country",
		"Failed to set the requested Country",
		"mac vdev ", "vdev start ", "vdev setup timeout", "mac chanctx ",
		"WMI peer create", "htt peer map", "Added peer:", "vdev 0x",
		"mac vdev_id ", "Beacon interval:", "Set slottime:",
		"ath12k_peer_assoc_h_crypto:", "peer assoc conf ev",
		"WMI mgmt vdev up", "WMI vdev install key", "wmi peer assoc ",
		"vdev 0 pairwise key done", "mac stop soc 11d scan",
		"wifi: associated, waiting", "wifi: handshake message ",
		"connection done, update reg", "wifi: STA power save enabled",
		/* Wave-10: suppress leading-newline multi-line regulatory header echoes ("\nCountry US, CFG Regdomain ..."). */
		", CFG Regdomain "
	};

	if (!verbose) {
		const char *p = line;
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
			p++;
		}
		if (*p == '\0' || (strncmp(line, "irq:", 4) == 0 && has(line, " group:"))) {
			return true;
		}
		/* Suppress WMI/HTC hex-dump lines ("0000: ...", "0010: ...", etc.) under !verbose. */
		if (line[0] == '0' && line[1] == '0' && line[4] == ':' && line[5] == ' ') {
			return true;
		}
	}
	for (size_t k = 0; k < sizeof(always_chatter) / sizeof(always_chatter[0]); k++) {
		if (has(line, always_chatter[k])) {
			return true;
		}
	}
	if (!verbose) {
		for (size_t k = 0; k < sizeof(quiet_chatter) / sizeof(quiet_chatter[0]); k++) {
			if (has(line, quiet_chatter[k])) {
				return true;
			}
		}
	}
	return false;
}
/* ---- End Wi-Fi log noise filter ---- */

int hakios_dada_wifi_verbose(void);

int
hakios_dada_wifi_verbose(void)
{
	static int32_t verbose = -1;

	if (verbose < 0) {
		uint32_t v = 0;

		(void)PE_parse_boot_argn("dadawifi_verbose", &v, sizeof(v));
		verbose = v != 0 ? 1 : 0;
	}
	return (int)verbose;
}

static void
plat_log(int level __unused, const char *line)
{
	static int32_t trace = -1;
	bool verbose;

	if (line == NULL) {
		return;
	}
	verbose = hakios_dada_wifi_verbose() != 0;

	if (trace < 0 && !PE_parse_boot_argn("dadawifi_link", &trace, sizeof(trace))) {
		trace = 0;
	}
	if (wifi_log_is_chatter(line, verbose)) {
		if (trace > 0) {
			link_state(line);
		}
		return;
	}
	/* Run OL CPR voltage-vote parsing unconditionally; suppress raw 10-line echo under !verbose (raises still log via say()). */
	ol_cpr(line);
	if (verbose || !has(line, "ol cpr: ")) {
		redwood_tl("dwifi/ath12k: %s\n", line);
	}
	trail_keep(line);
	if (wifi_w53_is_fw_fault_log(line)) {
		wifi_latch_fw_fault_state(now_ms());
		__atomic_store_n(&wifi_fw_fault_pending, 1u, __ATOMIC_RELEASE);
		wifi_save_rddm_hint(line, false);
	}
	if (trace > 0) {
		link_state(line);
	}
	wifi_slow(1);
}
static void plat_halt(void) { say("the driver halted\n"); }

/* ---- Pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers (host-testable, FP_ARITH=0) ----------- */
#define WIFI_BURST_YIELD_STEPS      64u
#define WIFI_BURST_YIELD_BRIGHT_US  50u
#define WIFI_BURST_YIELD_DARK_US    100u

static inline bool
wifi_dma_range_valid(uint64_t base_va, uint64_t heap_size, uint64_t ptr_va, uint64_t len, uint64_t *off_out)
{
	uint64_t off;

	if (base_va == 0u || heap_size == 0u || ptr_va < base_va) {
		return false;
	}
	off = ptr_va - base_va;
	if (off >= heap_size || len > heap_size - off) {
		return false;
	}
	if (off_out != NULL) {
		*off_out = off;
	}
	return true;
}

static inline bool
wifi_cfg_offset_valid(uint32_t raw_off, int size, uint16_t pcie_cap, uint32_t *real_out)
{
	uint32_t real;

	if (size != 1 && size != 2 && size != 4) {
		return false;
	}
	if ((raw_off & 0x80000000u) != 0u) {
		if (pcie_cap < 0x40u) {
			return false;
		}
		real = (uint32_t)pcie_cap + (raw_off & 0xffffu);
	} else {
		real = raw_off;
	}
	if (real >= 0x1000u || (uint32_t)size > 0x1000u - real) {
		return false;
	}
	if (((real & 3u) + (uint32_t)size) > 4u) {
		return false;
	}
	if (real_out != NULL) {
		*real_out = real;
	}
	return true;
}

static inline bool
wifi_pcie_aspm_link_ready(uint32_t ep_id, uint32_t dbg1, uint32_t rp_lnkcap, uint32_t ep_lnkcap)
{
	if ((ep_id & 0xffffu) != 0x17cbu || ep_id == 0xffffffffu) {
		return false;
	}
	if ((dbg1 & (1u << 4)) == 0u) {
		return false;
	}
	/* PCIe Link Capabilities [11:10]: bit 11 = ASPM L1 supported on both RP and EP */
	if ((rp_lnkcap & (1u << 11)) == 0u || (ep_lnkcap & (1u << 11)) == 0u) {
		return false;
	}
	return true;
}

static inline bool
wifi_l1ss_ltr_valid(uint32_t ltr_thresh)
{
	uint32_t scale = (ltr_thresh >> 29) & 7u;
	uint32_t val = (ltr_thresh >> 16) & 0x3ffu;

	return scale <= 5u && val != 0u;
}

static inline uint32_t
wifi_burst_yield_us(uint32_t burst_steps, bool dark)
{
	if (burst_steps < WIFI_BURST_YIELD_STEPS) {
		return 0u;
	}
	return dark ? WIFI_BURST_YIELD_DARK_US : WIFI_BURST_YIELD_BRIGHT_US;
}

static inline uint32_t
wifi_status_log_interval(uint32_t stage, int last_err)
{
	if (stage >= 8u && last_err == 0) {
		return 7500u;
	}
	return 1500u;
}
/* ---- End pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers ----------------------------------- */

/* ---- Pure Wave-7 PCIe hot-reset/suspend guard & effective-stage normalizer (host-testable, FP_ARITH=0) */
static inline bool
wifi_pcie_link_up_for_cfg(uint32_t dbg1)
{
	/* DBI_PORT_DEBUG1 bit 4 = XMLH_LINK_UP; prevents Synopsys DWC SError on type-0 cfg/BAR0 reads when link is down. */
	return (dbg1 & (1u << 4)) != 0u;
}

static inline bool
wifi_pcie_hot_rst_ready(uint32_t dbg0, uint32_t dbg1, uint32_t ep_id)
{
	return (dbg1 & (1u << 4)) != 0u && (dbg0 & 0x3fu) == 0x11u &&
	    (ep_id & 0xffffu) == 0x17cbu && ep_id != 0xffffffffu;
}

static inline uint32_t
wifi_effective_stage(uint32_t raw_stage, uint32_t sta_state)
{
	/*
	 * Reconcile nw_wifi_stats.stage against live NW_STA_* state:
	 *   - nw_sta.c teardown() leaves raw_stage==8 while IDLE -> drop back to 6 so unjoined dark (400 ms) / bright (40 ms)
	 *     power-saving cadence activates immediately after disconnect or link loss.
	 *   - nw_sta_scan_done() overwrites raw_stage=6 during assoc_scan=1 while still UP -> hold 8 so associated traffic
	 *     keeps burst cadence & DTIM-safe 80 ms dark polling.
	 */
	if (raw_stage < 5u || sta_state == 0u) {
		return raw_stage;
	}
	if (sta_state == 6u) {
		return 8u;      /* NW_STA_UP */
	}
	if (sta_state >= 3u && sta_state <= 5u) {
		return 7u;      /* NW_STA_AUTH / ASSOC / KEYS */
	}
	if (sta_state == 2u) {
		return 5u;      /* NW_STA_SCANNING */
	}
	if (sta_state == 1u && raw_stage >= 7u) {
		return 6u;      /* NW_STA_IDLE post-teardown */
	}
	return raw_stage;
}

static inline uint64_t
wifi_stage8_hold_start_ms(uint64_t prev_stage8_ms, uint32_t eff_stage, uint32_t prev_eff_stage,
    uint32_t assoc_epoch, uint32_t prev_assoc_epoch, uint64_t now_ms)
{
	if (eff_stage < 8u) {
		return 0ULL;
	}
	if (prev_eff_stage < 8u || prev_stage8_ms == 0ULL ||
	    (assoc_epoch != 0u && assoc_epoch != prev_assoc_epoch)) {
		return now_ms;
	}
	return prev_stage8_ms;
}
/* ---- End pure Wave-7 PCIe hot-reset/suspend guard & effective-stage normalizer ------------------ */

/* kernel memory the driver frees without saying how much: the size goes in the eight bytes before what is returned */
static void *
plat_alloc(size_t n)
{
	uint64_t total;
	uint8_t *p;

	if (n > (64u << 20)) {
		return NULL;
	}
	total = (uint64_t)n + 16ULL;
	p = kalloc_data((vm_size_t)total, Z_WAITOK | Z_ZERO);

	if (p == NULL) {
		return NULL;
	}
	memcpy(p, &total, 8);
	return p + 16;
}

static void
plat_free(void *p)
{
	uint64_t total = 0;
	uint8_t *base;

	if (p == NULL) {
		return;
	}
	base = (uint8_t *)p - 16;
	memcpy(&total, base, 8);
	if (total < 16ULL || total > (64ULL << 20) + 16ULL) {
		return;
	}
	kfree_data(base, (vm_size_t)total);
}

static void *
plat_dma_alloc(size_t n, uint64_t *bus)
{
	void *p = hp_alloc(n, bus);

	if (n >= (256u << 10)) {
		if (rddm_seg0_va == NULL && n == (512u << 10) && p != NULL) {
			rddm_seg0_va = (const uint8_t *)p;
			rddm_seg0_pa = bus ? *bus : 0ULL;
		}
		/* Wave-4: log only >=2 MiB allocations by default (cuts 38 -> 4 COM6 lines); dadawifi_verbose=1 logs all. */
		if (n >= (2u << 20) || hakios_dada_wifi_verbose() != 0) {
			say("dma: %zu bytes at %#llx (%p)\n", n, bus ? *bus : 0ULL, p);
		}
		wifi_slow(1);
	}
	return p;
}
static void
plat_dma_free(size_t n __unused, void *p, uint64_t bus __unused)
{
	if (p != NULL && (const uint8_t *)p == rddm_seg0_va) {
		rddm_seg0_va = NULL;
		rddm_seg0_pa = 0;
	}
	hp_free(p);
}

static uint64_t
plat_dma_map(void *p, size_t n, int dir __unused)
{
	uint64_t off = 0;

	if (p == NULL || !wifi_dma_range_valid((uint64_t)hp.base_va, hp.size, (uint64_t)(vm_offset_t)p, (uint64_t)n, &off)) {
		return 0;               /* only memory already in the window is reachable; nothing is bounced */
	}
	/* Wave-60: Outer-Shareable store barrier orders Normal-NC CPU stores before WCN7860 DMA / PCIe doorbell MMIO
	 * without stalling unrelated cacheable loads (replaces heavier full-system dsb sy per packet). */
#if defined(__aarch64__)
	__asm__ volatile("dsb oshst" ::: "memory");
#else
	__builtin_arm_dsb(0xf);
#endif
	return hp.base_pa + off;
}

static void plat_dma_sync(uint64_t bus __unused, size_t n __unused, int dir __unused) { __builtin_arm_dsb(0xf); }

/* the chip's firmware revision: 2 takes the ..20 files. driver() reads it from the chip (as cnss does, from the SoC
 * hardware version at BAR + 0x224); boot-arg dadawifi_fw overrides it */
static uint32_t fw_rev = 1;
extern const char *hakios_soc_device(void);

/* a firmware file by the name Linux has for it, mapped to what dada's / nx789j's vendor image calls it */
static int
plat_fw_get(const char *name, const uint8_t **data, size_t *size)
{
	uint32_t which = fw_rev;
	const char *base = name, *p, *file = NULL;
	const char *dev = hakios_soc_device();
	bool is_nx789j = dev != NULL && strcmp(dev, "nx789j") == 0;
	uint32_t n = 0;
	uint8_t *buf = NULL;

	(void)PE_parse_boot_argn("dadawifi_fw", &which, sizeof(which));
	for (p = name; *p; p++) {
		if (*p == '/') {
			base = p + 1;
		}
	}
	if (strcmp(base, "amss.bin") == 0) {
		file = which == 2 ? "amss20.bin" : "amss.bin";
	} else if (strcmp(base, "m3.bin") == 0) {
		file = which == 2 ? "phy_ucode20.elf" : "phy_ucode.elf";
	} else if (strcmp(base, "aux_ucode.bin") == 0) {
		file = which == 2 ? "aux_ucode20.elf" : "aux_ucode.elf";
	} else if (strcmp(base, "board.bin") == 0 || strcmp(base, "board-2.bin") == 0 ||
	    strcmp(base, "caldata.bin") == 0 || strcmp(base, "firmware-2.bin") == 0) {
		return 2;               /* not on this phone: the driver falls back (API v1 amss.bin / bdwlan.e<id>; no caldata) */
	} else if (strncmp(base, "bdwlan.", 7) == 0) {
		static char other[32];
		char bd_opt[24] = { 0 };

		if (PE_parse_boot_arg_str("dadawifi_bd", bd_opt, sizeof(bd_opt)) && bd_opt[0] != 0) {
			if (strncmp(bd_opt, "bdwlan.", 7) == 0 || strncmp(bd_opt, "bd_", 3) == 0) {
				snprintf(other, sizeof(other), "%s", bd_opt);
			} else {
				snprintf(other, sizeof(other), "bd_%s.elf", bd_opt);
			}
			file = other;
		} else if (is_nx789j) {
			/* Try exact OTP board-id file (bdwlan.eXX) in /image/peach first, else OEM bdwlan.elf */
			buf = fw_file(base, &n);
			file = buf != NULL ? base : "bdwlan.elf";
		} else {
			/* Xiaomi 15 (dada) board data */
			file = "bd_o3.elf";
		}
		say_v("fw: board data %s\n", file);
	} else if (strcmp(base, "qdss_trace_config.cfg") == 0) {
		file = "qdss_trace_config_v2.cfg";      /* cnss2: "peach/qdss_trace_config_v2.cfg" */
	} else if (strcmp(base, "regdb.bin") == 0) {
		file = is_nx789j ? "regdb.bin" : "regdb_xiaomi.bin";
	} else if (strcmp(base, "wlan_mac.bin") == 0) {
		/* the address en0 was made with (hakios_dada_wlan.c): the radio takes the same (mk-ath12k.sh 13) */
		extern bool hakios_dada_wlan_address(uint8_t *address);
		static char text[40];
		uint8_t a[6];

		(void)hakios_dada_wlan_address(a);
		snprintf(text, sizeof(text), "Intf0MacAddress=%02X%02X%02X%02X%02X%02X\n", a[0], a[1], a[2], a[3], a[4], a[5]);
		*data = (const uint8_t *)text;
		*size = strlen(text);
		return 0;
	} else {
		file = base;            /* the rest: as they are */
	}
	if (buf == NULL) {
		buf = fw_file(file, &n);
	}
	if (buf == NULL) {
		say("fw: no /redwood/fw/%s (for %s)\n", file, base);
		return 2;
	}
	say_v("fw: %s (for %s): %u bytes at %p\n", file, base, n, buf);
	if (hakios_dada_wifi_verbose() != 0) {
		link_state("the firmware file");
	}
	wifi_slow(5);
	if (hakios_dada_wifi_verbose() != 0) {
		link_state("a pause after it");
	}
	*data = buf;
	*size = n;
	return 0;
}

/* the endpoint's configuration space, through the iATU window at ep_conf; an offset with bit 31 set is inside the PCI
 * Express capability (nw_board: the MHI host reads the device and link control registers that way) */
static uint16_t cfg_pcie;

static int
cfg_read(int off, int size, uint32_t *v)
{
	uint32_t real = 0, word;

	if (ep_conf == 0 || v == NULL || !wifi_cfg_offset_valid((uint32_t)off, size, cfg_pcie, &real)) {
		return 1;
	}
	if (ep_dbi != 0 && !wifi_pcie_link_up_for_cfg(rd(ep_dbi + DBI_PORT_DEBUG1))) {
		return 1;
	}
	word = rd(ep_conf + (real & ~3u));
	*v = size == 4 ? word : (word >> ((real & 3u) * 8u)) & ((1u << ((uint32_t)size * 8u)) - 1u);
	return 0;
}

static uint32_t
wifi_mrrs_opt(void)
{
	static int32_t cached = -1;

	if (cached < 0) {
		uint32_t m = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_MRRS, 0u);

		(void)PE_parse_boot_argn("dadawifi_mrrs", &m, sizeof(m));
		cached = (int32_t)(m & 7u);
	}
	return (uint32_t)cached;
}

static int
cfg_write(int off, int size, uint32_t v)
{
	uint32_t real = 0;

	if (off == (int)0x80000008u && size == 2) {
		uint32_t m = wifi_mrrs_opt();

		if (m != 0) {
			v = (v & ~0x7000u) | (m << 12) | 0x1fu;
		}
	}

	if (ep_conf == 0 || !wifi_cfg_offset_valid((uint32_t)off, size, cfg_pcie, &real)) {
		return 1;
	}
	if (ep_dbi != 0 && !wifi_pcie_link_up_for_cfg(rd(ep_dbi + DBI_PORT_DEBUG1))) {
		return 1;
	}
	if (size == 4) {
		wr(ep_conf + (real & ~3u), v);
	} else {
		uint32_t shift = (real & 3u) * 8u, mask = ((1u << ((uint32_t)size * 8u)) - 1u) << shift;

		wr(ep_conf + (real & ~3u), (rd(ep_conf + (real & ~3u)) & ~mask) | ((v << shift) & mask));
	}
	return 0;
}

static uint64_t msi_sink_pa;
static int
msi_target(uint32_t *lo, uint32_t *hi, uint32_t *data)
{
	if (msi_sink_pa == 0) {
		return 1;
	}
	*lo = (uint32_t)msi_sink_pa;            /* the chip's interrupt writes land here and are never read: the driver polls */
	*hi = (uint32_t)(msi_sink_pa >> 32);
	*data = 0;
	return 0;
}

static void *map_phys(uint64_t pa, size_t n) { return (void *)ml_io_map((vm_offset_t)pa, (vm_size_t)n); }

/*
 * The chip from cold again, for the driver's recovery (tools/mk-ath12k.sh 12 and 14): a firmware that hung leaves the
 * chip's boot ROM in SYS_ERR, which neither the driver's soft reset nor MHI's reset clears. As Android's cnss recovers
 * it: WLAN_EN down and up and the PCIe link trained again -- link_up(), which does both and puts BAR0 where it was (the
 * driver's mapping of it stays good) -- and what nw_pci.c set at the probe, the device control's read size at its
 * smallest. The chip's interrupts need nothing: they are not delivered here anyway (the driver polls).
 */
/*
 * A settle after the driver creates the scan vdev, before its first WMI set_param (tools/mk-ath12k.sh 15): boot-arg
 * dadawifi_settle=MS, off (0) by default. The firmware stops answering WMI right there in most boots; this is the
 * "it is not done with vdev_create yet" experiment.
 */
/* skip the NSS set_param after vdev create (tools/mk-ath12k.sh 16): boot-arg dadawifi_nonss=1, cld3 does not send it */
int hakios_dada_wifi_skip_nss(void);

int
hakios_dada_wifi_skip_nss(void)
{
	static uint32_t skip = 0xffffffffu;

	if (skip == 0xffffffffu) {
		skip = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_NONSS, 0u);
		(void)PE_parse_boot_argn("dadawifi_nonss", &skip, sizeof(skip));
		say_v("ath12k: the post-create NSS set_param is %s (dadawifi_nonss)\n", skip ? "SKIPPED" : "sent");
	}
	return skip != 0;
}

/* idle power save before the first vdev (tools/mk-ath12k.sh 17): boot-arg dadawifi_noidleps=1 leaves it off */
int hakios_dada_wifi_idle_ps(void);

int
hakios_dada_wifi_idle_ps(void)
{
	uint32_t no = 0;

	(void)PE_parse_boot_argn("dadawifi_noidleps", &no, sizeof(no));
	say_v("ath12k: idle power save is %s (dadawifi_noidleps)\n", no ? "NOT enabled" : "enabled");
	return no == 0;
}

/* 802.11 STA power save (WMI_STA_PS_MODE_ENABLED) after WPA2 authorization:
 * boot-arg dadawifi_staps=MS (default 200 ms inactivity timeout; 0 disables) */
int hakios_dada_wifi_sta_ps(void);

int
hakios_dada_wifi_sta_ps(void)
{
	static uint32_t ms_val = 0xffffffffu;

	if (ms_val == 0xffffffffu) {
		ms_val = 200;
		(void)PE_parse_boot_argn("dadawifi_staps", &ms_val, sizeof(ms_val));
		say_v("ath12k: STA power save timeout %u ms (dadawifi_staps)\n", ms_val);
	}
	return (int)ms_val;
}

/* the hw mode sent at start (tools/mk-ath12k.sh 18): boot-arg dadawifi_hwmode=N, 255 = none (as cld3), default 1 = DBS */
int hakios_dada_wifi_hw_mode(void);

int
hakios_dada_wifi_hw_mode(void)
{
	uint32_t m = 1;

	(void)PE_parse_boot_argn("dadawifi_hwmode", &m, sizeof(m));
	say_v("ath12k: hw mode %u sent (dadawifi_hwmode; 255 = none)\n", m);
	return m == 255 ? -1 : (int)m;
}

/* qcacld's SAR TX power limit at start (tools/mk-ath12k.sh 19): boot-arg dadawifi_sar=N, 0 = not sent */
int hakios_dada_wifi_sar(void);

int
hakios_dada_wifi_sar(void)
{
	static int32_t cached = -1;

	if (cached < 0) {
		const char *dev = hakios_soc_device();
		bool is_nx789j = dev != NULL && strcmp(dev, "nx789j") == 0;
		uint32_t v = dada_wifi_nx_default_u32(is_nx789j, NX789J_WIFI_DEF_SAR, 0u);      /* default 14 dBm (28 half-dBm) on NX789J WCN7860 */

		(void)PE_parse_boot_argn("dadawifi_sar", &v, sizeof(v));
		cached = (int32_t)v;
		say_v("ath12k: SAR TX power limit %u sent (dadawifi_sar; 0 = none)\n", v);
	}
	return (int)cached;
}

/* Maximum negotiated STA channel bandwidth in MHz (boot-arg dadawifi_maxbw=N; default 80 MHz, matching stock Android & piano) */
int hakios_dada_wifi_max_bw(void);

int
hakios_dada_wifi_max_bw(void)
{
	static int32_t cached = -1;

	if (cached < 0) {
		uint32_t bw = 80u;

		(void)PE_parse_boot_argn("dadawifi_maxbw", &bw, sizeof(bw));
		if (bw != 20u && bw != 40u && bw != 80u && bw != 160u) {
			bw = 80u;
		}
		cached = (int32_t)bw;
		say_v("ath12k: max STA channel bandwidth %u MHz (dadawifi_maxbw)\n", bw);
	}
	return (int)cached;
}

/* Maximum negotiated STA spatial streams (boot-arg dadawifi_maxnss=N; default 2, range 1..2) */
int hakios_dada_wifi_max_nss(void);

int
hakios_dada_wifi_max_nss(void)
{
	static int32_t cached = -1;

	if (cached < 0) {
		uint32_t nss = 2u;

		(void)PE_parse_boot_argn("dadawifi_maxnss", &nss, sizeof(nss));
		if (nss < 1u || nss > 2u) {
			nss = 2u;
		}
		cached = (int32_t)nss;
		say_v("ath12k: max STA spatial streams %u (dadawifi_maxnss)\n", nss);
	}
	return (int)cached;
}

/* Enable/disable HT (802.11n) & VHT (802.11ac) negotiation for isolation (dadawifi_ht / dadawifi_vht; default 1) */
int hakios_dada_wifi_ht_en(void);

int
hakios_dada_wifi_ht_en(void)
{
	static int32_t cached = -1;

	if (cached < 0) {
		uint32_t v = 1u;

		(void)PE_parse_boot_argn("dadawifi_ht", &v, sizeof(v));
		cached = v != 0 ? 1 : 0;
		if (!cached) {
			say("ath12k: HT disabled (dadawifi_ht=0)\n");
		}
	}
	return (int)cached;
}

int hakios_dada_wifi_vht_en(void);

int
hakios_dada_wifi_vht_en(void)
{
	static int32_t cached = -1;

	if (cached < 0) {
		uint32_t v = 1u;

		(void)PE_parse_boot_argn("dadawifi_vht", &v, sizeof(v));
		cached = v != 0 ? 1 : 0;
		if (!cached) {
			say("ath12k: VHT disabled (dadawifi_vht=0)\n");
		}
	}
	return (int)cached;
}

/* Optional: downgrade 5 GHz vdev_start phymode from 11be-eht* to 11ac-vht* (dadawifi_vdev_ac=1; default 0) */
int hakios_dada_wifi_vdev_ac(void);

int
hakios_dada_wifi_vdev_ac(void)
{
	static int32_t cached = -1;

	if (cached < 0) {
		uint32_t v = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_VDEV_AC, 0u);

		(void)PE_parse_boot_argn("dadawifi_vdev_ac", &v, sizeof(v));
		cached = v != 0 ? 1 : 0;
		if (cached) {
			say_v("ath12k: 5 GHz vdev_start downgraded to 11ac-vht (dadawifi_vdev_ac=1)\n");
		}
	}
	return (int)cached;
}

/* Runtime-switchable 802.11ax HE mode: 0=safe VHT80 default, 1=HE80, 2=HE160 (dadawifi_he=N or sysctl hw.nx789j_wifi_he) */
static volatile int32_t wifi_he_mode_val = -1;

int hakios_dada_wifi_he_mode(void);
void hakios_dada_wifi_set_he_mode(uint32_t mode);

int
hakios_dada_wifi_he_mode(void)
{
	int32_t v = __atomic_load_n(&wifi_he_mode_val, __ATOMIC_ACQUIRE);

	if (v < 0) {
		uint32_t boot_v = 0u;
		int32_t expected = -1;

		(void)PE_parse_boot_argn("dadawifi_he", &boot_v, sizeof(boot_v));
		if (boot_v > 2u) {
			boot_v = 2u;
		}
		(void)__atomic_compare_exchange_n(&wifi_he_mode_val, &expected, (int32_t)boot_v, false,
		    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
		v = __atomic_load_n(&wifi_he_mode_val, __ATOMIC_ACQUIRE);
	}
	return (int)v;
}

void
hakios_dada_wifi_set_he_mode(uint32_t mode)
{
	if (mode > 2u) {
		mode = 2u;
	}
	__atomic_store_n(&wifi_he_mode_val, (int32_t)mode, __ATOMIC_RELEASE);
}

/* Optional: ring-pumped settle in ms after each large (>=400 B) TX frame (dadawifi_tx_pace=MS; default 0) */
uint32_t hakios_dada_wifi_tx_pace_ms(void);

uint32_t
hakios_dada_wifi_tx_pace_ms(void)
{
	static uint32_t cached = 0xffffffffu;

	if (cached == 0xffffffffu) {
		cached = 0u;
		(void)PE_parse_boot_argn("dadawifi_tx_pace", &cached, sizeof(cached));
		if (cached != 0u) {
			say("ath12k: large TX frame pacing %u ms (dadawifi_tx_pace)\n", cached);
		}
	}
	return cached;
}

/* passive scans only (tools/mk-ath12k.sh 20): boot-arg dadawifi_passive=1 */
int hakios_dada_wifi_passive(void);

int
hakios_dada_wifi_passive(void)
{
	static uint32_t v = 0xffffffffu;

	if (v == 0xffffffffu) {
		v = 0;
		(void)PE_parse_boot_argn("dadawifi_passive", &v, sizeof(v));
		say_v("ath12k: scans are %s (dadawifi_passive)\n", v ? "PASSIVE only" : "active when asked");
	}
	return v != 0;
}

/* the nm_modem host capability (tools/mk-ath12k.sh 21): boot-arg dadawifi_nmmodem=1, "not a Qualcomm platform" + internal sleep clock */
int hakios_dada_wifi_nm_modem(void);

int
hakios_dada_wifi_nm_modem(void)
{
	uint32_t v = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_NMMODEM, 0u);

	(void)PE_parse_boot_argn("dadawifi_nmmodem", &v, sizeof(v));
	say_v("ath12k: host capability nm_modem (HOST_CSTATE + internal sleep clock) %s (dadawifi_nmmodem)\n", v ? "SENT" : "not sent");
	return v != 0;
}

/* the host capability's feature list (tools/mk-ath12k.sh 23): boot-arg dadawifi_features=MASK, else the driver's own */
/* HTC's transmit credits as the firmware offers them, or at most dadawifi_credits=N (Android: gWmiCreditCount=1) */
uint32_t hakios_dada_wifi_credits(uint32_t offered);

uint32_t
hakios_dada_wifi_credits(uint32_t offered)
{
	uint32_t most = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_CREDITS, 0u);

	(void)PE_parse_boot_argn("dadawifi_credits", &most, sizeof(most));
	if (most != 0 && most < offered) {
		say_v("HTC credits: the firmware offers %u, %u taken (one WMI command at a time, as Android)\n", offered, most);
		return most;
	}
	say_v("HTC credits: the firmware offers %u\n", offered);
	return offered;
}

/* the firmware's voltage-corner mode (pdev param 0x9a), boot-arg dadawifi_vcmode=N; 0: none sent */
uint32_t hakios_dada_wifi_vcmode(void);

uint32_t
hakios_dada_wifi_vcmode(void)
{
	uint32_t vc = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_VCMODE, 0u);

	(void)PE_parse_boot_argn("dadawifi_vcmode", &vc, sizeof(vc));
	if (vc != 0) {
		say_v("voltage-corner mode %#x sent (pdev param 0x9a, as cld3's gConfigVCmode)\n", vc);
	}
	return vc;
}

/* cld3's coex configuration right after a vdev is created (tools/mk-ath12k.sh 28), boot-arg dadawifi_coex=1 */
int hakios_dada_wifi_coex(void);

int
hakios_dada_wifi_coex(void)
{
	uint32_t on = 0;

	(void)PE_parse_boot_argn("dadawifi_coex", &on, sizeof(on));
	if (on) {
		say("coex configuration sent after the vdev's creation (as cld3's ini defaults)\n");
	}
	return on != 0;
}

/*
 * HTT extended firmware statistics (nw_wifi_htt_stats: 37/8/5/45/15), boot-arg dadawifi_httstats=1 (default 0).
 * On NX789J's peach (WLAN.GNG.1.0-03392.3), HTT_EXT_STATS 37 (RING_IF_INFO) sent by heartbeat() 10 s after
 * association triggers a deterministic firmware fatal error -> MHI_CB_EE_RDDM. Keep disabled by default.
 */
int hakios_dada_wifi_htt_stats(void);

int
hakios_dada_wifi_htt_stats(void)
{
	static int32_t on = -1;

	if (on < 0) {
		uint32_t v = 0;

		(void)PE_parse_boot_argn("dadawifi_httstats", &v, sizeof(v));
		on = v != 0 ? 1 : 0;
	}
	return on;
}

/*
 * Disable asynchronous SBS when ath12k operates peach (QCC2072/WCN7860) in single_pdev_only
 * hw_mode 1 (DBS) (yzddmr6/linux-sm8750-piano 658c139dd9). Leaving ASYNC_SBS (BIT(26)) set in
 * DBS single-pdev mode deadlocks WMI_VDEV_SET_PARAM_CMDID during scan vdev creation (proven in trial-66).
 * Default: 1 (disable async SBS); boot-arg dadawifi_sbs=1 keeps firmware default.
 */
int hakios_dada_wifi_no_async_sbs(void);

int
hakios_dada_wifi_no_async_sbs(void)
{
	static int32_t no_sbs = -1;

	if (no_sbs < 0) {
		uint32_t sbs = 0;

		(void)PE_parse_boot_argn("dadawifi_sbs", &sbs, sizeof(sbs));
		no_sbs = sbs == 0 ? 1 : 0;
		say_v("ath12k: async SBS is %s (dadawifi_sbs)\n",
		    no_sbs ? "DISABLED (single_pdev DBS mode)" : "left enabled");
	}
	return no_sbs;
}

/* Wave-2/3 lock-free telemetry counters consumed by hakios_dada_wifi_get_diag() / hw.nx789j_wifi_stats. */
static volatile uint32_t wifi_aspm_armed;
static volatile uint32_t wifi_aspm_l1ss_ok;
static volatile uint32_t wifi_power_cycles;
static volatile uint32_t wifi_burst_yields;
static volatile uint32_t wifi_dark_wakes;
static volatile uint32_t wifi_hs_poll_caps;
static volatile uint32_t wifi_wake_hold_caps;
static volatile uint64_t wifi_boot_start_ms;
static volatile uint32_t wifi_boot_ready_ms;

/*
 * Verify and restore endpoint PCIe config registers (BAR0, Command, 128B MaxReadReq, LTR/L1SS, MSI) right after
 * ath12k_pci_sw_reset() pulses GCC_GCC_PCIE_HOT_RST (both before CBC boot 1 and before Mission Mode boot 2).
 */
static bool wifi_calc_l1ss_regs_avail_helper(uint32_t rp_hdr, uint32_t rp_cap, uint32_t rp_ctl1_cur,
    uint32_t rp_ctl2_cur, uint32_t ep_hdr, uint32_t ep_cap, uint32_t ep_ctl1_cur, uint32_t ep_ctl2_cur,
    uint32_t ltr_thresh, bool allow_l12, uint32_t *rp_c1, uint32_t *rp_c2, uint32_t *ep_c1, uint32_t *ep_c2);

void hakios_dada_wifi_post_hot_rst(void);

void
hakios_dada_wifi_post_hot_rst(void)
{
	uint32_t d0 = 0, d1 = 0, ep_id = 0xffffffffu, cmd_before, bar0_before, devctl = 0, devctl2_before, l1ss_before;
	uint32_t ltr = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_LTR, 0u);
	unsigned waited;

	if (ep_dbi == 0 || ep_conf == 0 || ep_bar_pa == 0) {
		return;
	}
	__atomic_fetch_add(&wifi_hot_resets, 1u, __ATOMIC_RELAXED);
	/* Reset ASPM/L1SS telemetry & force clean post-boot re-arm once Mission Mode reaches stage>=6. */
	__atomic_store_n(&wifi_aspm_armed, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&wifi_aspm_l1ss_ok, 0u, __ATOMIC_RELEASE);
	for (waited = 0; waited < 200; waited++) {
		d0 = rd(ep_dbi + DBI_PORT_DEBUG0);
		d1 = rd(ep_dbi + DBI_PORT_DEBUG1);
		ep_id = wifi_pcie_link_up_for_cfg(d1) ? rd(ep_conf) : 0xffffffffu;
		if (wifi_pcie_hot_rst_ready(d0, d1, ep_id)) {
			break;
		}
		ms(1);
	}
	if (!wifi_pcie_hot_rst_ready(d0, d1, ep_id)) {
		say("post-hot-rst: endpoint ID %#x not ready after %ums (LTSSM %#x debug1 %#x)\n",
		    ep_id, waited, d0 & 0x3f, d1);
		return;
	}
	cmd_before = rd(ep_conf + 0x04);
	bar0_before = rd(ep_conf + 0x10);
	devctl2_before = rd(ep_conf + 0x98);
	l1ss_before = rd(ep_conf + 0x204);
	if ((bar0_before & ~0xfu) != (uint32_t)ep_bar_pa) {
		wr(ep_conf + 0x10, (uint32_t)ep_bar_pa | 4u);
		wr(ep_conf + 0x14, (uint32_t)(ep_bar_pa >> 32));
		us(50);
	}
	if ((cmd_before & 6u) != 6u) {
		wr(ep_conf + 0x04, cmd_before | 6u);
		us(50);
	}
	/* Clear stale W1C PCIe Device Status error bits latched during the hot reset. */
	(void)cfg_write(0x8000000a, 2, 0x000fu);
	if (cfg_read(0x80000008, 2, &devctl) == 0) {
		uint32_t m = wifi_mrrs_opt();

		if (m != 0) {
			(void)cfg_write(0x80000008, 2, (devctl & ~0x7000u) | (m << 12) | 0x1fu);
			/* Match Android msm_pcie_config_controller RC DevCtl (MRRS=4096B + RO/NoSnoop/ErrRpt: 0x581f) */
			if (ep_dbi != 0) {
				uint32_t rc = rd(ep_dbi + 0x78);

				wr(ep_dbi + 0x78, (rc & ~0x7000u) | (5u << 12) | 0x81fu);
			}
		} else if ((devctl & 0x7000u) != 0) {
			(void)cfg_write(0x80000008, 2, devctl & ~0x7000u);
		}
		(void)cfg_read(0x80000008, 2, &devctl);
	}
	(void)PE_parse_boot_argn("dadawifi_ltr", &ltr, sizeof(ltr));
	if (ltr != 0) {
		uint32_t th = is_nx789j_board() ? 0x40960000u : 0x40df0000u;
		uint32_t rp_hdr = rd(ep_dbi + 0x17c), ep_hdr = rd(ep_conf + 0x1fc);
		bool rp_l1ss = (rp_hdr & 0xffffu) == 0x001eu;
		bool ep_l1ss = (ep_hdr & 0xffffu) == 0x001eu;

		/* PCIe 5.0 sec. 5.5.4: ALWAYS disable ASPM (EP then RP) before updating L1SS registers. */
		wr(ep_conf + 0x80, rd(ep_conf + 0x80) & ~3u);
		wr(ep_dbi + DBI_LINK_CONTROL, rd(ep_dbi + DBI_LINK_CONTROL) & ~3u);
		wr(ep_dbi + 0x98, rd(ep_dbi + 0x98) | 1u << 10);
		wr(ep_conf + 0x98, rd(ep_conf + 0x98) | 1u << 10);
		if (rp_l1ss && ep_l1ss && wifi_l1ss_ltr_valid(th)) {
			uint32_t rp_c1 = 0u, rp_c2 = 0u, ep_c1 = 0u, ep_c2 = 0u;
			uint32_t aspm_cfg = 0u;
			(void)PE_parse_boot_argn("dadawifi_aspm", &aspm_cfg, sizeof(aspm_cfg));
			bool allow_l12 = wifi_w53_allow_l12(is_nx789j_board(), aspm_cfg, true);
			if (wifi_calc_l1ss_regs_avail_helper(rp_hdr, rd(ep_dbi + 0x180), rd(ep_dbi + 0x184), rd(ep_dbi + 0x188),
			    ep_hdr, rd(ep_conf + 0x200), rd(ep_conf + 0x204), rd(ep_conf + 0x208),
			    th, allow_l12, &rp_c1, &rp_c2, &ep_c1, &ep_c2)) {
				/* Keep L1SS enables off during SBL/AMSS boot when ltr==1; driver() re-arms at stage>=6. */
				if (ltr < 2u) {
					rp_c1 &= ~0x0fu;
					ep_c1 &= ~0x0fu;
				}
				wr(ep_dbi + 0x188, rp_c2);
				wr(ep_conf + 0x208, ep_c2);
				wr(ep_dbi + 0x184, rp_c1);
				wr(ep_conf + 0x204, ep_c1);
			}
		} else {
			if (rp_l1ss) {
				wr(ep_dbi + 0x184, (rd(ep_dbi + 0x184) & 0x1c00fff0u) | th | (ltr >= 2 ? 0xfu : 0u));
			}
			if (ep_l1ss) {
				wr(ep_conf + 0x204, (rd(ep_conf + 0x204) & 0x1c00fff0u) | th | (ltr >= 2 ? 0xfu : 0u));
			}
		}
	}
	if (ep_msi_cap != 0 && msi_sink_pa != 0 && rd(ep_conf + ep_msi_cap + 4) == 0) {
		uint32_t mctl = rd(ep_conf + ep_msi_cap);
		int is64 = (mctl >> 23) & 1;

		wr(ep_conf + ep_msi_cap + 4, (uint32_t)msi_sink_pa);
		if (is64) {
			wr(ep_conf + ep_msi_cap + 8, (uint32_t)(msi_sink_pa >> 32));
			wr(ep_conf + ep_msi_cap + 12, 0);
		} else {
			wr(ep_conf + ep_msi_cap + 8, 0);
		}
		mctl = (mctl & 0xff8fffffu) | (4u << 20);
		wr(ep_conf + ep_msi_cap, mctl);
	}
	say("post-hot-rst (%ums): lnk %#x; ep cmd %#x->%#x bar0 %#x devctl %#x devctl2 %#x->%#x l1ss %#x->%#x\n",
	    waited, rd(ep_dbi + DBI_LINK_CONTROL), cmd_before & 0xffff, rd(ep_conf + 0x04) & 0xffff, bar0_before,
	    devctl, devctl2_before, rd(ep_conf + 0x98), l1ss_before, rd(ep_conf + 0x204));
}

/*
 * At the hang (tools/mk-ath12k.sh 29), boot-arg dadawifi_solrddm=1: host SOL (gpio202, the cnss node's wlan-host-sol-gpio)
 * driven high, which makes the firmware crash and dump (cnss_pci_assert_host_sol); dev SOL (gpio203) watched for its answer.
 * The dump is read by rddm_scan() once MHI says RDDM. True: done (no restart).
 */
/* Non-destructive read-only hardware state snapshot called once when connected RX/TX goes quiet. */
void hakios_dada_wifi_quiet_diag(void);

void
hakios_dada_wifi_quiet_diag(void)
{
	uint32_t dev_sol = tlmm != 0 ? (rd(tlmm + 0x1000UL * 203 + 4) & 1u) : 0xffu;

	link_state("quiet-diag");
	if (ep_mhi != 0 && (ep_dbi == 0 || wifi_pcie_link_up_for_cfg(rd(ep_dbi + DBI_PORT_DEBUG1)))) {
		uint32_t mhist = rd(ep_mhi + 0x48), mhictrl = rd(ep_mhi + 0x38);
		uint32_t bhi = rd(ep_mhi + 0x28);
		uint32_t ee;

		if (bhi >= ep_bar_size || bhi == 0xffffffffu) {
			bhi = 0x100;
		}
		uint32_t bhist = rd(ep_mhi + bhi + 0x2c), err = rd(ep_mhi + bhi + 0x30);
		uint32_t dbg0 = rd(ep_mhi + bhi + 0x34), dbg1 = rd(ep_mhi + bhi + 0x38), dbg2 = rd(ep_mhi + bhi + 0x3c);
		ee = rd(ep_mhi + bhi + 0x28);
		if (wifi_w53_is_mhi_ee_rddm(ee) || __atomic_load_n(&wifi_rddm_ee, __ATOMIC_ACQUIRE) == 0u) {
			wifi_record_mhi_regs(ee, mhist, bhist, err, dbg0, dbg1, dbg2);
		}
		say("quiet-diag: dev_sol=%u rddm_at=%llu mhist=%#x mhictrl=%#x bhi=%#x ee=%#x bhist=%#x err=%#x dbg=%#x %#x %#x\n",
		    dev_sol, (unsigned long long)rddm_at, mhist, mhictrl, bhi,
		    ee, bhist, err, dbg0, dbg1, dbg2);
		/* Only scan RDDM memory when MHI actually entered RDDM (ee==0x6) or rddm_at was seen;
		 * NX789J gpio203 (dev_sol) reads 1 even in healthy Mission Mode (ee==0x2). */
		if (rddm_at != 0 || wifi_w53_is_mhi_ee_rddm(ee)) {
			wifi_notify_fw_fault(-EIO, "quiet-diag");
			if (!rddm_scanned) {
				rddm_scanned = true;
				rddm_scan();
			}
		}
	} else {
		say("quiet-diag: dev_sol=%u rddm_at=%llu (no ep_mhi)\n",
		    dev_sol, (unsigned long long)rddm_at);
	}
}

int hakios_dada_wifi_sol_crash(void);

int
hakios_dada_wifi_sol_crash(void)
{
	uint32_t on = 0, norestart = 1, dev_sol = 0;

	(void)PE_parse_boot_argn("dadawifi_norestart", &norestart, sizeof(norestart));
	(void)PE_parse_boot_argn("dadawifi_solrddm", &on, sizeof(on));
	if (tlmm != 0) {
		dev_sol = rd(tlmm + 0x1000UL * 203 + 4) & 1;
	}
	if (ep_mhi != 0 && ep_dbi != 0 && wifi_pcie_link_up_for_cfg(rd(ep_dbi + DBI_PORT_DEBUG1))) {
		uint32_t lnk = rd(ep_dbi + DBI_LINK_CONTROL);
		uint32_t mhist = rd(ep_mhi + 0x48), mhictrl = rd(ep_mhi + 0x38);
		uint32_t bhi = rd(ep_mhi + 0x28);
		uint32_t ee, bhist, err, dbg0, dbg1, dbg2;
		if (bhi >= ep_bar_size || bhi == 0xffffffffu) {
			bhi = 0x100;
		}
		ee = rd(ep_mhi + bhi + 0x28);
		bhist = rd(ep_mhi + bhi + 0x2c);
		err = rd(ep_mhi + bhi + 0x30);
		dbg0 = rd(ep_mhi + bhi + 0x34);
		dbg1 = rd(ep_mhi + bhi + 0x38);
		dbg2 = rd(ep_mhi + bhi + 0x3c);
		wifi_record_mhi_regs(ee, mhist, bhist, err, dbg0, dbg1, dbg2);
		say("stuck: diag lnk=%#x mhist=%#x mhictrl=%#x bhi=%#x ee=%#x bhist=%#x err=%#x dbg=%#x %#x %#x\n",
		    lnk, mhist, mhictrl, bhi, ee, bhist, err, dbg0, dbg1, dbg2);
	}
	/* Never assert gpio202 (HOST_SOL) unless dadawifi_solrddm=1 is explicitly set:
	 * asserting HOST_SOL drops PCIe0 link and wedges SM8750 USB DWC3 on NX789J.
	 * Return 2 under dadawifi_norestart=1 so nw_wifi.c skips destructive PCIe/WLAN_EN reset
	 * and instead safely asks MHI for RDDM via MMIO SYS_ERR (capturing Q6-SFR if FW responds). */
	if (on == 0 || tlmm == 0) {
		if (norestart != 0) {
			bool had_rddm = (__atomic_load_n(&rddm_at, __ATOMIC_ACQUIRE) != 0ULL);
			say("stuck: skipping destructive live PCIe/MHI reset cycle; requesting safe MMIO RDDM capture (dadawifi_norestart=1, dev_sol=%u, rddm_at=%llu)\n",
			    dev_sol, (unsigned long long)rddm_at);
			wifi_notify_fw_fault(-EIO, had_rddm ? "wmi-stuck-rddm" : "wmi-stuck-force-rddm");
			if (had_rddm) {
				if (!rddm_scanned && now_ms() - rddm_at > 3000 && hp.base_va != 0 && hp.used != 0) {
					rddm_scanned = true;
					rddm_scan();
				}
				return 1;
			}
			return 2;
		}
		return 0;
	}
	say("stuck: host SOL (gpio202) high to make the firmware dump (dev_sol=%u, rddm_at=%llu)\n", dev_sol,
	    (unsigned long long)rddm_at);
	pin(202, 1u | 1u << 6 | 1u << 9, 1);
	for (unsigned i = 0; i < 30 && !(rd(tlmm + 0x1000UL * 203 + 4) & 1); i++) {
		ms(100);
		if (rd(tlmm + 0x1000UL * 203 + 4) & 1) {
			say("stuck: dev SOL went high after %u ms: the firmware answers\n", (i + 1) * 100);
			break;
		}
	}
	say("stuck: host SOL cfg %#x io %#x; dev SOL %u\n", rd(tlmm + 0x1000UL * 202), rd(tlmm + 0x1000UL * 202 + 4),
	    rd(tlmm + 0x1000UL * 203 + 4) & 1);
	ms(3500);
	say("stuck: 3.5 s after host SOL: reading the dump from our memory\n");
	rddm_scanned = true;
	rddm_scan();
	for (;;) {
		ms(60000);
	}
	return 1;
}

/* the calibration's power cycle cold, as Android's (WLAN_EN down, the link trained again): boot-arg dadawifi_cbccold=1 */
int hakios_dada_wifi_cbc_cold(void);

int
hakios_dada_wifi_cbc_cold(void)
{
	uint32_t on = 0;

	(void)PE_parse_boot_argn("dadawifi_cbccold", &on, sizeof(on));
	if (on) {
		say("cbc: the chip power-cycled cold between calibration and mission mode, as Android (%s the power-down)\n",
		    on == 2 ? "after" : on == 3 ? "3 s after OFF, before" : "before");
	}
	return (int)on;
}

/* whether MHI has said RDDM since `since' (ms, now_ms()): the calibration firmware's own dump begun (dadawifi_cbccold=4) */
int hakios_dada_wifi_rddm_seen(uint64_t since);

int
hakios_dada_wifi_rddm_seen(uint64_t since)
{
	return rddm_at != 0 && rddm_at >= since;
}

uint64_t hakios_dada_wifi_features(uint64_t own);

uint64_t
hakios_dada_wifi_features(uint64_t own)
{
	uint64_t want = dada_wifi_nx_default_u64(is_nx789j_board(), NX789J_WIFI_DEF_FEATURES, own);

	(void)PE_parse_boot_argn("dadawifi_features", &want, sizeof(want));
	say_v("ath12k: host capability features %#llx (dadawifi_features; the driver's %#llx)\n", want, own);
	return want;
}

/* no cold-boot calibration (tools/mk-ath12k.sh 24): boot-arg dadawifi_nocbc=1 */
int hakios_dada_wifi_no_cbc(void);

int
hakios_dada_wifi_no_cbc(void)
{
	uint32_t no = dada_wifi_nx_default_u32(is_nx789j_board(), NX789J_WIFI_DEF_NOCBC, 0u);

	(void)PE_parse_boot_argn("dadawifi_nocbc", &no, sizeof(no));
	if (no) {
		say_v("ath12k: no cold-boot calibration (dadawifi_nocbc)\n");
	}
	return no != 0;
}

uint32_t hakios_dada_wifi_settle_ms(void);

uint32_t
hakios_dada_wifi_settle_ms(void)
{
	static uint32_t settle = 0xffffffffu;

	if (settle == 0xffffffffu) {
		settle = is_nx789j_board() ? 150u : 0u;
		(void)PE_parse_boot_argn("dadawifi_settle", &settle, sizeof(settle));
		if (settle != 0) {
			say_v("ath12k: a %u ms ring-pumped settle after each vdev create (dadawifi_settle)\n", settle);
		}
	}
	return settle;
}

void hakios_dada_wifi_settle(void);

void
hakios_dada_wifi_settle(void)
{
	uint32_t settle = hakios_dada_wifi_settle_ms();

	if (settle != 0) {
		ms(settle);
	}
}

/* a cold power cycle just happened: the driver's next MHI reset of the chip is skipped (tools/mk-ath12k.sh 22) */
static volatile int wifi_just_cycled;

/* Read-only non-PII diagnostic snapshot consumed by sysctl hw.nx789j_wifi_stats (hakios_dada_wlan.c). */
struct hakios_dada_wifi_diag {
	uint32_t aspm_armed;
	uint32_t aspm_l1ss_ok;
	uint32_t hp_live;
	uint32_t hp_peak_kib;
	uint32_t hp_fails;
	uint32_t hp_bad_frees;
	uint32_t hot_resets;
	uint32_t power_cycles;
	uint32_t burst_yields;
	uint32_t dark_wakes;
	uint32_t hs_poll_caps;
	uint32_t rddm_seen;
	uint32_t boot_ms;
	uint32_t wake_hold_caps;
};

void hakios_dada_wifi_get_diag(struct hakios_dada_wifi_diag *out);

void
hakios_dada_wifi_get_diag(struct hakios_dada_wifi_diag *out)
{
	if (out == NULL) {
		return;
	}
	out->aspm_armed = __atomic_load_n(&wifi_aspm_armed, __ATOMIC_ACQUIRE);
	out->aspm_l1ss_ok = __atomic_load_n(&wifi_aspm_l1ss_ok, __ATOMIC_ACQUIRE);
	out->hp_live = __atomic_load_n(&hp.live, __ATOMIC_RELAXED);
	out->hp_peak_kib = (uint32_t)(__atomic_load_n(&hp.peak, __ATOMIC_RELAXED) >> 10);
	out->hp_fails = __atomic_load_n(&hp.fails, __ATOMIC_RELAXED);
	out->hp_bad_frees = __atomic_load_n(&hp.bad_frees, __ATOMIC_RELAXED);
	out->hot_resets = __atomic_load_n(&wifi_hot_resets, __ATOMIC_RELAXED);
	out->power_cycles = __atomic_load_n(&wifi_power_cycles, __ATOMIC_RELAXED);
	out->burst_yields = __atomic_load_n(&wifi_burst_yields, __ATOMIC_RELAXED);
	out->dark_wakes = __atomic_load_n(&wifi_dark_wakes, __ATOMIC_RELAXED);
	out->hs_poll_caps = __atomic_load_n(&wifi_hs_poll_caps, __ATOMIC_RELAXED);
	out->rddm_seen = __atomic_load_n(&rddm_at, __ATOMIC_ACQUIRE) != 0ULL ? 1u : 0u;
	out->boot_ms = __atomic_load_n(&wifi_boot_ready_ms, __ATOMIC_ACQUIRE);
	out->wake_hold_caps = __atomic_load_n(&wifi_wake_hold_caps, __ATOMIC_RELAXED);
}

int hakios_dada_wifi_just_cycled(void);

int
hakios_dada_wifi_just_cycled(void)
{
	int was = wifi_just_cycled;
	uint32_t want = 0;

	/* opt-in (boot-arg dadawifi_skipreset=1): with it, run w95a1 stalled the whole phone right after the hang */
	(void)PE_parse_boot_argn("dadawifi_skipreset", &want, sizeof(want));
	if (!want) {
		was = 0;
	}
	wifi_just_cycled = 0;
	if (was) {
		say("ath12k: MHI reset skipped: the chip was just power-cycled\n");
	}
	return was;
}

void hakios_dada_wifi_cycle(void);

void
hakios_dada_wifi_cycle(void)
{
	uint32_t ctl = 0;

	wifi_just_cycled = 1;
	__atomic_store_n(&wifi_aspm_armed, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&wifi_aspm_l1ss_ok, 0u, __ATOMIC_RELEASE);
	__atomic_fetch_add(&wifi_power_cycles, 1u, __ATOMIC_RELAXED);

	/*
	 * A live chip (the calibration firmware just told OFF) may still have its own transactions under way -- MSI writes, DMA:
	 * cut by WLAN_EN they killed the whole SoC about half the time (w163a, w168a, w170a, w173a), where a hung chip's never
	 * did. Quiesce ASPM/L1SS (so REFCLK is active and the link exits L1.2 cleanly) and turn bus mastering off first.
	 */
	{
		uint32_t command = 0;
		bool cfg_ok = ep_conf != 0 && ep_dbi != 0 &&
		    wifi_pcie_link_up_for_cfg(rd(ep_dbi + DBI_PORT_DEBUG1));

		if (cfg_ok && (rd(ep_conf) & 0xffffu) == 0x17cbu) {
			wr(ep_conf + 0x80, rd(ep_conf + 0x80) & ~3u);
			wr(ep_dbi + DBI_LINK_CONTROL, rd(ep_dbi + DBI_LINK_CONTROL) & ~3u);
			if ((rd(ep_conf + 0x1fc) & 0xffffu) == 0x001eu) {
				wr(ep_conf + 0x204, rd(ep_conf + 0x204) & ~0xfu);
			}
			if ((rd(ep_dbi + 0x17c) & 0xffffu) == 0x001eu) {
				wr(ep_dbi + 0x184, rd(ep_dbi + 0x184) & ~0xfu);
			}
			us(200);
		}
		if (cfg_ok && cfg_read(0x04, 2, &command) == 0) {
			(void)cfg_write(0x04, 2, command & ~4u);
			ms(10);
			say("ath12k: the chip's bus mastering off before the cut (command %#x -> %#x)\n", command, command & ~4u);
		}
	}
	say("ath12k: the chip is power-cycled (WLAN_EN) and its link trained again\n");
	link_up();
	if (__atomic_load_n(&wifi_link_ready, __ATOMIC_ACQUIRE) == 0u || ep_mhi == 0 || ep_conf == 0) {
		say("ath12k: the link did not come back after the power cycle\n");
		return;
	}
	if (cfg_read(0x80000008, 2, &ctl) == 0) {
		(void)cfg_write(0x80000008, 2, ctl & ~0x7000u);
	}
	say("ath12k: the chip is back: MHI status %#x, device control %#x\n", rd(ep_mhi + 0x48), ctl & ~0x7000u);
	(void)wifi_complete_fw_recovery("power-cycle", false);
	say("ath12k: the cycle returns\n");
}

/* a mark from the driver's own code (tools/ath12k-cbc.py), said through this file's log rather than the shim's */
void hakios_dada_wifi_note(const char *what);

void
hakios_dada_wifi_note(const char *what)
{
	say("note: %s\n", what);
}

/* ---- Pure Wi-Fi PCIe L1SS capability & timing calculator (host-testable, FP_ARITH=0) ----------- */
struct wifi_l1ss_plan {
	uint32_t rp_ctl1;
	uint32_t rp_ctl2;
	uint32_t ep_ctl1;
	uint32_t ep_ctl2;
	uint32_t en_mask;
	uint32_t cm_restore_us;
	uint32_t t_power_on_us;
};

static inline uint32_t
wifi_l1ss_decode_tpo_us(uint32_t cap_reg)
{
	uint32_t scale = (cap_reg >> 16) & 3u;
	uint32_t val = (cap_reg >> 19) & 0x1fu;
	uint32_t unit = (scale == 0u) ? 2u : (scale == 1u) ? 10u : (scale == 2u) ? 100u : 0u;

	return val * unit;
}

static inline uint32_t
wifi_l1ss_encode_ctl2(uint32_t cur_ctl2, uint32_t tpo_us)
{
	uint32_t scale, val;

	if (tpo_us <= 62u) {
		scale = 0u;
		val = (tpo_us + 1u) / 2u;
	} else if (tpo_us <= 310u) {
		scale = 1u;
		val = (tpo_us + 9u) / 10u;
	} else {
		scale = 2u;
		val = (tpo_us + 99u) / 100u;
		if (val > 31u) {
			val = 31u;
		}
	}
	return (cur_ctl2 & ~0xfbu) | ((val & 0x1fu) << 3) | (scale & 3u);
}

/*
 * PCIe 5.0 sec. 5.5.4 / 7.8.3 compliant L1.1/L1.2 register computation:
 *   - Verifies both RP and EP expose L1 PM Substates extended cap (ID 0x001E) with L1_PM_SS=1.
 *   - Intersects supported substates (bits 3:0); optionally masks out L1.2 (bits 0,2) if !allow_l12.
 *   - Computes RP Common_Mode_Restore_Time = max(rp_cm, ep_cm) with 70 us (0x46) conservative floor.
 *   - Computes T_POWER_ON = max(rp_tpo, ep_tpo) with 100 us conservative floor for L1SS_CTL2.
 */
static inline bool
wifi_calc_l1ss_regs(uint32_t rp_hdr, uint32_t rp_cap, uint32_t rp_ctl1_cur, uint32_t rp_ctl2_cur,
    uint32_t ep_hdr, uint32_t ep_cap, uint32_t ep_ctl1_cur, uint32_t ep_ctl2_cur,
    uint32_t ltr_thresh, bool allow_l12, struct wifi_l1ss_plan *out)
{
	uint32_t en, rp_cm, ep_cm, cm, rp_tpo, ep_tpo, tpo;

	if (out == NULL) {
		return false;
	}
	if ((rp_hdr & 0xffffu) != 0x001eu || (ep_hdr & 0xffffu) != 0x001eu) {
		return false;
	}
	if ((rp_cap & 0x10u) == 0u || (ep_cap & 0x10u) == 0u) {
		return false;
	}
	en = (rp_cap & ep_cap) & 0x0fu;
	if (!allow_l12) {
		en &= ~0x05u;   /* keep L1.1 only (bits 1,3) */
	}
	if (en == 0u) {
		return false;
	}
	rp_cm = (rp_cap >> 8) & 0xffu;
	ep_cm = (ep_cap >> 8) & 0xffu;
	cm = rp_cm > ep_cm ? rp_cm : ep_cm;
	if (cm == 0u) {
		cm = 0x46u;     /* Android SM8750 RP 70 us fallback */
	}
	rp_tpo = wifi_l1ss_decode_tpo_us(rp_cap);
	ep_tpo = wifi_l1ss_decode_tpo_us(ep_cap);
	tpo = rp_tpo > ep_tpo ? rp_tpo : ep_tpo;
	if (tpo < 100u) {
		tpo = 100u;     /* conservative 100 us T_POWER_ON floor */
	}
	ltr_thresh &= 0xe3ff0000u;
	out->rp_ctl1 = (rp_ctl1_cur & 0x1c0000f0u) | ltr_thresh | (cm << 8) | en;
	out->ep_ctl1 = (ep_ctl1_cur & 0x1c00fff0u) | ltr_thresh | en;
	out->rp_ctl2 = wifi_l1ss_encode_ctl2(rp_ctl2_cur, tpo);
	out->ep_ctl2 = wifi_l1ss_encode_ctl2(ep_ctl2_cur, tpo);
	out->en_mask = en;
	out->cm_restore_us = cm;
	out->t_power_on_us = tpo;
	return true;
}
/* ---- End pure Wi-Fi PCIe L1SS capability & timing calculator ----------------------------------- */

static bool
wifi_calc_l1ss_regs_avail_helper(uint32_t rp_hdr, uint32_t rp_cap, uint32_t rp_ctl1_cur,
    uint32_t rp_ctl2_cur, uint32_t ep_hdr, uint32_t ep_cap, uint32_t ep_ctl1_cur, uint32_t ep_ctl2_cur,
    uint32_t ltr_thresh, bool allow_l12, uint32_t *rp_c1, uint32_t *rp_c2, uint32_t *ep_c1, uint32_t *ep_c2)
{
	struct wifi_l1ss_plan plan;

	if (!wifi_calc_l1ss_regs(rp_hdr, rp_cap, rp_ctl1_cur, rp_ctl2_cur, ep_hdr, ep_cap,
	    ep_ctl1_cur, ep_ctl2_cur, ltr_thresh, allow_l12, &plan)) {
		return false;
	}
	*rp_c1 = plan.rp_ctl1;
	*rp_c2 = plan.rp_ctl2;
	*ep_c1 = plan.ep_ctl1;
	*ep_c2 = plan.ep_ctl2;
	return true;
}

/* ---- Pure Wi-Fi driver idle poll cadence (host-testable, FP_ARITH=0) ---------------------------- */
static inline uint32_t
wifi_idle_sleep_us(bool poll_custom, uint32_t poll_us, uint32_t stage, bool dark, uint32_t quiet)
{
	if (poll_custom || stage < 6u) {
		return poll_us;
	}
	/*
	 * Active-burst holdover (associated & bright): right after traffic moves, keep sub-ms polling
	 * (150 us x4 -> 500 us x4 -> 1000 us x4 -> 2000 us x8 = ~22.6 ms) so back-to-back TCP/A-MPDU
	 * bursts never hit a 2 ms sleep cliff.
	 */
	if (stage >= 8u && !dark) {
		if (quiet < 4u) {
			return 150u;
		}
		if (quiet < 8u) {
			return 500u;
		}
		if (quiet < 12u) {
			return 1000u;
		}
		if (quiet < 20u) {
			return poll_us;
		}
		return 8000u;
	}
	/*
	 * v23 P0-B dark-screen fast re-entry backoff:
	 *   - Unjoined dark standby (stage 6..7, NOT active scan stage 5): 4 ticks grace -> 160 ms (6.25 Hz).
	 *   - Associated dark standby (stage >= 8): compress 120-step (2.66 s) ramp to 8 steps (72 ms):
	 *     4x poll_us (8 ms burst drain) -> 4x 16 ms (64 ms tail) -> 80 ms (12.5 Hz, <100 ms DTIM);
	 *     TX and screen-on still wake immediately via wifi_poll_event.
	 */
	if (dark) {
		if (stage < 8u) {
			return (quiet < 4u) ? poll_us : 160000u;
		}
		if (quiet < 4u) {
			return poll_us;
		}
		if (quiet < 8u) {
			return 16000u;
		}
		return 80000u;
	}
	if (quiet < 12u) {
		return poll_us;
	}
	return 8000u;
}
/* ---- End Wi-Fi driver idle poll cadence --------------------------------------------------------- */

/* ---- Pure v26 Wi-Fi dark unjoined cadence & coalescing leeway (host-testable, FP_ARITH=0) ------- */
#define WIFI_DARK_UNJOINED_DEFAULT_MS 400u
#define WIFI_DARK_UNJOINED_MIN_MS     160u
#define WIFI_DARK_UNJOINED_MAX_MS     1000u

static inline uint32_t
wifi_idle_sleep_us_v26(uint32_t base_us, bool poll_custom, uint32_t stage, bool dark,
    uint32_t quiet, uint32_t unjoined_dark_ms)
{
	if (poll_custom || !dark || stage < 6u || stage >= 8u || quiet < 8u || base_us != 160000u) {
		return base_us;
	}
	uint32_t ms = unjoined_dark_ms;
	if (ms < WIFI_DARK_UNJOINED_MIN_MS) {
		ms = WIFI_DARK_UNJOINED_MIN_MS;
	} else if (ms > WIFI_DARK_UNJOINED_MAX_MS) {
		ms = WIFI_DARK_UNJOINED_MAX_MS;
	}
	return ms * 1000u;
}

static inline uint32_t
wifi_dark_leeway_us(uint32_t sleep_us, uint32_t stage, bool dark, bool coalesce)
{
	if (!dark || !coalesce || sleep_us < 80000u) {
		return 0u;
	}
	if (stage >= 8u) {
		/* Keep associated dark wakeups <= 100 ms (1 DTIM beacon interval). */
		return 20000u;
	}
	uint32_t lw = sleep_us / 4u;
	return (lw > 100000u) ? 100000u : lw;
}
/* ---- End pure v26 Wi-Fi dark unjoined cadence & coalescing leeway ------------------------------- */

/* ---- Pure v58-w12 Wi-Fi bright deep-idle cadence & coalescing leeway (host-testable, FP_ARITH=0) */
/*
 * Bright-screen sustained-silence wakeup convergence (0 new boot-args, 0 active-traffic penalty):
 *   - Active bursts & warm tail (associated quiet < 250, ~0..1.9 s since last packet) stay 100%
 *     untouched: 150 us -> 500 us -> 1 ms -> 2 ms -> 8 ms (0 leeway).
 *   - Any TX immediately wakes wifi_poll_event (<0.1 ms) and resets quiet = 0 -> 150 us burst;
 *     any RX sets moved != 0 and resets quiet = 0 -> 150 us burst.
 *   - Associated bright deep-idle (stage >= 8, !dark, !poll_custom, quiet >= 250, ~1.9 s silence):
 *     relax 8 ms (125 Hz uncoalesced) -> 16 ms (62.5 Hz, -50% wakeups) + 4 ms coalescing leeway
 *     (worst-case first unsolicited RX after >=1.9 s silence = 20 ms vs 100 ms DTIM beacon).
 *   - Unjoined bright standby (stage 6..7, NOT active scan stage 5, !dark, !poll_custom, quiet >= 60):
 *     relax 8 ms (125 Hz) -> 40 ms (25 Hz, -80% wakeups) + 8 ms coalescing leeway.
 *   - Dark screen and custom dadawifi_pollus=N remain 100% delegated verbatim to v26.
 */
#define WIFI_BRIGHT_ASSOC_DEEP_QUIET    250u
#define WIFI_BRIGHT_ASSOC_DEEP_US       16000u
#define WIFI_BRIGHT_ASSOC_LEEWAY_US     4000u
#define WIFI_BRIGHT_UNJOINED_QUIET      60u
#define WIFI_BRIGHT_UNJOINED_US         40000u
#define WIFI_BRIGHT_UNJOINED_LEEWAY_US  8000u

static inline uint32_t __attribute__((unused))
wifi_idle_sleep_us_w12(uint32_t v26_us, bool poll_custom, uint32_t stage, bool dark, uint32_t quiet)
{
	if (poll_custom || dark || stage < 6u) {
		return v26_us;
	}
	if (stage >= 8u) {
		if (quiet >= WIFI_BRIGHT_ASSOC_DEEP_QUIET && v26_us == 8000u) {
			return WIFI_BRIGHT_ASSOC_DEEP_US;
		}
		return v26_us;
	}
	if (quiet >= WIFI_BRIGHT_UNJOINED_QUIET && v26_us == 8000u) {
		return WIFI_BRIGHT_UNJOINED_US;
	}
	return v26_us;
}

static inline uint32_t __attribute__((unused))
wifi_leeway_us_w12(uint32_t sleep_us, uint32_t dark_leeway_us, bool poll_custom,
    uint32_t stage, bool dark, bool coalesce, uint32_t quiet)
{
	if (dark) {
		return dark_leeway_us;
	}
	if (poll_custom || !coalesce || stage < 6u) {
		return 0u;
	}
	if (stage >= 8u) {
		if (quiet >= WIFI_BRIGHT_ASSOC_DEEP_QUIET && sleep_us >= WIFI_BRIGHT_ASSOC_DEEP_US) {
			return WIFI_BRIGHT_ASSOC_LEEWAY_US;
		}
		return 0u;
	}
	if (quiet >= WIFI_BRIGHT_UNJOINED_QUIET && sleep_us >= WIFI_BRIGHT_UNJOINED_US) {
		return WIFI_BRIGHT_UNJOINED_LEEWAY_US;
	}
	return 0u;
}
/* ---- End pure v58-w12 Wi-Fi bright deep-idle cadence & coalescing leeway ----------------------- */

/* ---- Pure Wave-2 handshake & dark-wake recovery cadence cap (host-testable, FP_ARITH=0) --------- */
static inline uint32_t
wifi_wave2_sleep_cap_us(uint32_t sleep_us, uint32_t leeway_us, bool poll_custom,
    uint32_t stage, bool dark_just_woke, uint32_t *leeway_out, bool *capped_out)
{
	uint32_t out_us = sleep_us;
	uint32_t out_lw = leeway_us;
	bool capped = false;

	if (!poll_custom) {
		if (dark_just_woke && out_us > 500u) {
			/* Screen just transitioned dark -> bright: clear stale idle backoff for instant first-packet recovery */
			out_us = 500u;
			out_lw = 0u;
			capped = true;
		} else if (stage == 7u && out_us > 2000u) {
			/* Active AUTH / ASSOC / 4-way EAPOL handshake or roam: never sleep 8..400 ms mid-handshake */
			out_us = 2000u;
			out_lw = 0u;
			capped = true;
		}
	}
	if (leeway_out != NULL) {
		*leeway_out = out_lw;
	}
	if (capped_out != NULL) {
		*capped_out = capped;
	}
	return out_us;
}
/* ---- End pure Wave-2 handshake & dark-wake recovery cadence cap --------------------------------- */

/* ---- Pure Wave-3 cold-boot readiness wait & post-join RA holdover (host-testable, FP_ARITH=0) --- */
#define WIFI_COLDBOOT_NX_MPSS_FLOOR_MS   6000u  /* ADSP up in ~5.2s on NX789J; poll MPSS immediately after */
#define WIFI_COLDBOOT_NX_NOMPSS_FLOOR_MS 12000u /* NX789J without MPSS boot-arg: clears ADSP + early launchd */
#define WIFI_COLDBOOT_LEGACY_FLOOR_MS    20000u /* Non-NX789J (dada) preserves exact legacy 20 s delay */
#define WIFI_COLDBOOT_MPSS_SETTLE_MS     700u   /* Wave-9: >2x past MPSS RPMh (+2ms) & TFTP RFFE/IPA DATA_READY (+330ms); -800ms cold boot */
#define WIFI_POSTJOIN_HOLD_MS            5000u  /* Bright-only 5 s DHCPv4 + IPv6 RS/RA/DAD settlement window */
#define WIFI_POSTJOIN_CAP_US             2000u

static inline uint32_t
wifi_coldboot_floor_ms(bool is_nx789j, bool wait_mpss)
{
	if (!is_nx789j) {
		return WIFI_COLDBOOT_LEGACY_FLOOR_MS;
	}
	return wait_mpss ? WIFI_COLDBOOT_NX_MPSS_FLOOR_MS : WIFI_COLDBOOT_NX_NOMPSS_FLOOR_MS;
}

static inline uint32_t
wifi_coldboot_mpss_settle_ms(bool is_nx789j, int mpss_state)
{
	if (is_nx789j && mpss_state > 0) {
		return WIFI_COLDBOOT_MPSS_SETTLE_MS;
	}
	return 0u;
}

static inline uint32_t
wifi_wave3_postjoin_cap_us(uint32_t sleep_us, uint32_t leeway_us, bool poll_custom,
    uint32_t stage, bool dark, uint64_t now_ms, uint64_t stage8_ms,
    uint32_t *leeway_out, bool *capped_out)
{
	uint32_t out_us = sleep_us;
	uint32_t out_lw = leeway_us;
	bool capped = false;

	if (!poll_custom && !dark && stage >= 8u && stage8_ms != 0ULL &&
	    now_ms >= stage8_ms && (now_ms - stage8_ms) < (uint64_t)WIFI_POSTJOIN_HOLD_MS &&
	    out_us > WIFI_POSTJOIN_CAP_US) {
		out_us = WIFI_POSTJOIN_CAP_US;
		out_lw = 0u;
		capped = true;
	}
	if (leeway_out != NULL) {
		*leeway_out = out_lw;
	}
	if (capped_out != NULL) {
		*capped_out = capped;
	}
	return out_us;
}
/* ---- End pure Wave-3 cold-boot readiness wait & post-join RA holdover --------------------------- */

/* ---- Pure Wave-5 dark multicast noise quiet-preservation helper (host-testable, FP_ARITH=0) ----- */
static inline uint32_t
wifi_wave5_next_quiet_on_moved(uint32_t cur_quiet, bool dark, uint32_t stage,
    uint64_t prev_delivered, uint64_t cur_delivered,
    uint64_t prev_dark_drop, uint64_t cur_dark_drop, bool *suppressed_out)
{
	/*
	 * During associated dark standby, if nw_wifi_step() reported moved!=0 solely because
	 * non-essential LAN multicast/broadcast chatter (mDNS/SSDP/NetBIOS/LLMNR) was dropped
	 * in ev_rx() with zero delivered unicast/control RX or TX, preserve the steady dark
	 * quiet count so the next empty poll returns straight to 80 ms + 20 ms leeway & PCIe L1.2
	 * instead of burning 8 ramp-down wakeups (2ms*4 + 16ms*4).
	 */
	bool only_dark_drop = dark && stage >= 8u &&
	    cur_dark_drop > prev_dark_drop && cur_delivered == prev_delivered;

	if (suppressed_out != NULL) {
		*suppressed_out = only_dark_drop;
	}
	return only_dark_drop ? cur_quiet : 0u;
}
/* ---- End pure Wave-5 dark multicast noise quiet-preservation helper ----------------------------- */

/* ---- Pure Wave-6 dark-wake first-pkt, ARP/NDP & weak-signal anti-jitter cap (host-testable, FP_ARITH=0) */
#define WIFI_DARK_WAKE_HOLD_MS          1500u   /* Bright-only 1.5 s SLPOUT first-packet RX holdover */
#define WIFI_WEAK_SIG_ACTIVE_QUIET_MAX  120u    /* Only cap weak-signal micro-gaps (~0..220 ms); idle stays untouched */
#define WIFI_WAKE_WEAK_CAP_US           2000u

static inline uint32_t
wifi_wave6_wake_and_weak_cap_us(uint32_t sleep_us, uint32_t leeway_us, bool poll_custom,
    uint32_t stage, bool dark, uint32_t quiet, uint64_t now_ms, uint64_t dark_wake_ms,
    bool ctrl_tx_recent, bool weak_sig, uint32_t *leeway_out, bool *capped_out)
{
	uint32_t out_us = sleep_us;
	uint32_t out_lw = leeway_us;
	bool capped = false;

	/* Strictly bright-only associated holdovers: 0 dark standby regression, 0 PCIe L1SS regression. */
	if (!poll_custom && !dark && stage >= 8u && out_us > WIFI_WAKE_WEAK_CAP_US) {
		bool in_dark_wake = (dark_wake_ms != 0ULL && now_ms >= dark_wake_ms &&
		    (now_ms - dark_wake_ms) < (uint64_t)WIFI_DARK_WAKE_HOLD_MS);
		bool in_weak_burst = (weak_sig && quiet < WIFI_WEAK_SIG_ACTIVE_QUIET_MAX);

		if (in_dark_wake || ctrl_tx_recent || in_weak_burst) {
			out_us = WIFI_WAKE_WEAK_CAP_US;
			out_lw = 0u;
			capped = true;
		}
	}
	if (leeway_out != NULL) {
		*leeway_out = out_lw;
	}
	if (capped_out != NULL) {
		*capped_out = capped;
	}
	return out_us;
}
/* ---- End pure Wave-6 dark-wake first-pkt, ARP/NDP & weak-signal anti-jitter cap ----------------- */

/* ---- Pure Wave-9 weak-hold rising-edge counter & dark-wake release helper (host-testable, FP_ARITH=0) */
static inline bool
wifi_wave9_should_count_weak_hold(bool w6_capped, bool weak_sig, bool prev_active, bool *next_active_out)
{
	bool active = w6_capped && weak_sig;
	bool count = active && !prev_active;

	if (next_active_out != NULL) {
		*next_active_out = active;
	}
	return count;
}

static inline uint64_t
wifi_wave9_dark_wake_after_moved(uint64_t dark_wake_at_ms, bool dark, int moved)
{
	if (dark || moved != 0) {
		return 0ULL;
	}
	return dark_wake_at_ms;
}
/* ---- End pure Wave-9 weak-hold rising-edge counter & dark-wake release helper ------------------- */

/* ---- Pure Wave-17 dark-wake pre-warm probe & beacon-safe SLPOUT holdover (host-testable, FP_ARITH=0) */
#define WIFI_DARK_WAKE_PROBE_MIN_MS     15000u  /* Only send on-channel wake probe after >=15 s dark standby */

static inline bool
wifi_wave17_should_wake_probe(bool dark_just_woke, uint32_t eff_stage, uint64_t dark_dur_ms)
{
	return dark_just_woke && eff_stage >= 8u && dark_dur_ms >= (uint64_t)WIFI_DARK_WAKE_PROBE_MIN_MS;
}

static inline uint64_t
wifi_wave17_dark_wake_after_step(uint64_t dark_wake_at_ms, bool dark, int moved,
    uint64_t prev_deliv, uint64_t cur_deliv)
{
	/*
	 * Preserve the 1.5 s SLPOUT 2 ms wake holdover across beacon-only moved!=0 ticks
	 * (where nw_wifi_stats.frames bumped from a background beacon with cur_deliv == prev_deliv);
	 * release immediately when returning dark or once real data/control RX/TX is delivered.
	 */
	if (dark) {
		return 0ULL;
	}
	if (moved != 0 && cur_deliv > prev_deliv) {
		return 0ULL;
	}
	return dark_wake_at_ms;
}
/* ---- End pure Wave-17 dark-wake pre-warm probe & beacon-safe SLPOUT holdover -------------------- */

/* ---- Pure Wave-60 dark-screen active download micro-gap cap (host-testable, FP_ARITH=0) --------- */
static inline uint32_t
wifi_wave60_dark_burst_cap_us(uint32_t sleep_us, uint32_t leeway_us, bool poll_custom,
    uint32_t stage, bool dark, uint32_t quiet, uint32_t *leeway_out)
{
	uint32_t out_us = sleep_us;
	uint32_t out_lw = leeway_us;

	/*
	 * During active screen-off downloads (associated dark traffic that JUST moved, quiet < 2),
	 * hold 150 us for 2 ticks (300 us total) instead of dropping straight to 2000 us on air gaps.
	 * Idle dark standby (quiet >= 2) and multicast-filtered ticks (quiet preserved >= 8) stay 100% untouched.
	 */
	if (!poll_custom && dark && stage >= 8u && quiet < 2u && out_us > 150u) {
		out_us = 150u;
		out_lw = 0u;
	}
	if (leeway_out != NULL) {
		*leeway_out = out_lw;
	}
	return out_us;
}
/* ---- End pure Wave-60 dark-screen active download micro-gap cap --------------------------------- */

static int wifi_poll_event;
static volatile uint32_t wifi_tx_wake_pending;

void hakios_dada_wifi_wake_tx(void);

void
hakios_dada_wifi_wake_tx(void)
{
	if (__atomic_exchange_n(&wifi_tx_wake_pending, 1u, __ATOMIC_SEQ_CST) == 0u) {
		thread_wakeup((event_t)&wifi_poll_event);
	}
}

static bool
wifi_poll_wait_us(uint32_t sleep_us, uint32_t leeway_us)
{
	uint64_t deadline = 0;

	if (__atomic_exchange_n(&wifi_tx_wake_pending, 0u, __ATOMIC_SEQ_CST) != 0u) {
		return true;
	}
	clock_interval_to_deadline(sleep_us, NSEC_PER_USEC, &deadline);
	if (leeway_us != 0u) {
		uint64_t leeway_abs = 0;
		nanoseconds_to_absolutetime((uint64_t)leeway_us * NSEC_PER_USEC, &leeway_abs);
		assert_wait_deadline_with_leeway((event_t)&wifi_poll_event, THREAD_UNINT,
		    TIMEOUT_URGENCY_SYS_BACKGROUND | TIMEOUT_URGENCY_LEEWAY, deadline, leeway_abs);
	} else {
		assert_wait_deadline((event_t)&wifi_poll_event, THREAD_UNINT, deadline);
	}
	if (__atomic_exchange_n(&wifi_tx_wake_pending, 0u, __ATOMIC_SEQ_CST) != 0u) {
		clear_wait(current_thread(), THREAD_AWAKENED);
		return true;
	}
	wait_result_t wr = thread_block(THREAD_CONTINUE_NULL);
	bool woke = (__atomic_exchange_n(&wifi_tx_wake_pending, 0u, __ATOMIC_SEQ_CST) != 0u) || (wr == THREAD_AWAKENED);
	return woke;
}
static void
driver(void)
{
	static const struct lx_platform plat = {
		now_ms, plat_sleep, plat_poll, plat_log, plat_halt, plat_alloc, plat_free,
		plat_dma_alloc, plat_dma_free, plat_dma_map, plat_dma_sync, plat_fw_get,
	};
	static struct nw_board board;           /* the driver keeps a pointer to it: it outlives this call */
	uint64_t low = 0, mb = 0, sink;
	uint32_t cap, guard, stage_was = 0, scans_was = 0;
	int r;

	if (nw_wifi_start == NULL) {
		say("ath12k: the driver's object is not in this kernel (tools/mk-ath12k.sh)\n");
		return;
	}
	if (ep_mhi == 0 || ep_conf == 0) {
		say("ath12k: the link is not up\n");
		return;
	}
	if (!PE_parse_boot_argn("lowdma", &low, sizeof(low)) || !PE_parse_boot_argn("lowdma_mb", &mb, sizeof(mb)) || mb < 48 ||
	    low == 0 || low + (mb << 20) > 0x100000000ULL) {
		say("ath12k: no 48 MB below 4 GB from the loader (lowdma=, lowdma_mb=): a loader from before 28 October\n");
		return;
	}
	/* from 4 MB on, rounded up to the kernel's 16 KB page: lowdma= is only 4 KB aligned (0x...c3000), and io_map
	 * maps whole pages, so an unaligned start would share its first page with the sound's memory below and take
	 * that page outside the Normal non-cacheable range set below */
	bzero(&hp, sizeof(hp));
	hp.base_pa = (low + (4u << 20) + 0x3fffULL) & ~0x3fffULL;
	hp.size = ((low + (mb << 20)) - hp.base_pa) & ~0x3fffULL;
	/* Normal non-cacheable, not Device: the driver bzero()s and memcpy()s this memory, and the loader's
	 * lowdma= is outside the kernel's RAM window, where VM_WIMG_WCOMB would otherwise be Device-GRE
	 * (osfmk/arm/pmap/pmap.c wimg_to_pte): bzero's DC ZVA there was "Unaligned kernel data abort" */
	hakios_normal_nc_lo = hp.base_pa;
	hakios_normal_nc_hi = hp.base_pa + hp.size;
	hp.base_va = ml_io_map_wcomb((vm_offset_t)hp.base_pa, (vm_size_t)hp.size);
	if (hp.base_va == 0) {
		return;
	}
	hp.big = kalloc_data((vm_size_t)(hp.size >> 12), Z_WAITOK | Z_ZERO);
	if (hp.big == NULL) {
		say("ath12k: no memory for DMA page table (%llu entries)\n", (unsigned long long)(hp.size >> 12));
		return;
	}
	/* the root port's own stream as well (iommu-map's first entry): what the controller tags DMA with when its
	 * BDF-to-SID table is bypassed, so a missed mapping is a stream passed through and not a fault */
	if (!smmu_pass(0x1400)) {
		say("ath12k: stream 0x1400 could not be passed through\n");
	}
	if (!smmu_pass(WIFI_STREAM)) {
		say("ath12k: the endpoint's SMMU stream could not be passed through\n");
		return;
	}
	/* the configuration-space capability list: the MSI capability (0x05) and the PCI Express capability (0x10) */
	cap = rd(ep_conf + 0x34) & 0xff;
	for (guard = 0; cap >= 0x40 && cap + 4 <= 0x1000 && guard < 48; guard++) {
		uint32_t w = rd(ep_conf + cap);

		if ((w & 0xff) == 0x05) {
			board.msi_cap = (uint16_t)cap;
			ep_msi_cap = (uint16_t)cap;
		} else if ((w & 0xff) == 0x10) {
			cfg_pcie = (uint16_t)cap;
		}
		cap = (w >> 8) & 0xff;
	}
	sink = 0;
	if (hp_alloc(4096, &sink) == NULL) {
		return;
	}
	msi_sink_pa = sink;
	/* the chip's revision from its SoC hardware version (cnss cnss_get_soc_info_pre_mhi: BAR + 0x224, major in bits
	 * 8..11), so the ..20 firmware is taken for a revision-2 chip without being told which (dadawifi_fw overrides) */
	{
		uint32_t soc = rd(ep_mhi + 0x224), major = (soc >> 8) & 0xf;

		fw_rev = major >= 2 ? 2 : 1;
		say("ath12k: SoC hardware version %#x: revision %u, firmware %s\n", soc, major, fw_rev == 2 ? "..20" : "default");
	}
	board.bar = (void *)ep_mhi;
	board.bar_len = (size_t)ep_bar_size;
	board.device_id = 0x110e;
	board.irq_base = 1;
	board.cfg_read = cfg_read;
	board.cfg_write = cfg_write;
	board.msi_target = msi_target;
	board.map_phys = map_phys;
	say("ath12k: starting the driver: BAR %u KiB, MSI capability %#x, PCIe capability %#x, DMA %llu MB at %#llx, sink %#llx\n",
	    (uint32_t)(ep_bar_size >> 10), board.msi_cap, cfg_pcie, hp.size >> 20, hp.base_pa, sink);
	{
		extern void hakios_dada_wlan_events(void);

		hakios_dada_wlan_events();     /* scan, join, link and frames to en0 and iOS (hakios_dada_wlan.c) */
	}
	r = nw_wifi_start(&plat, &board);
	say("ath12k: the driver's start returns %d (stage %u, last error %d)\n", r, nw_wifi_stats.stage, nw_wifi_stats.last_err);
	if (r != 0) {
		return;
	}
	/* the driver runs on this thread: it is pumped, and where it stands is said as it moves and every few seconds */
	int err_was = 0;
	bool was_dark = false;
	uint64_t stage8_at_ms = 0ULL;
	uint64_t dark_entered_at_ms = 0ULL;
	uint64_t dark_wake_at_ms = 0ULL;
	uint32_t eff_stage_was = 0u;
	uint32_t last_assoc_epoch = 0u;
	bool weak_hold_active = false;
	bool wake_probe_pending = false;
	uint64_t last_ee_poll_ms = 0ULL;
	for (uint32_t i = 0, quiet = 0, burst = 0; ; i++) {
		struct hakios_dada_wlan_link_hint {
			uint64_t delivered;
			uint64_t dark_drop;
			uint32_t weak_sig;
			uint32_t ctrl_tx_recent;
			uint32_t assoc_epoch;
			uint32_t sta_state;
		};
		extern void hakios_dada_wlan_poll(void);
		extern void hakios_dada_wlan_get_activity(uint64_t *delivered_out, uint64_t *dark_drop_out) __attribute__((weak));
		extern void hakios_dada_wlan_get_link_hint(struct hakios_dada_wlan_link_hint *out) __attribute__((weak));
		extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
		extern void hakios_dada_cpu_panel_wake(void) __attribute__((weak));
		extern void nw_wifi_wake_probe(void) __attribute__((weak));
		uint64_t prev_deliv = 0ULL, prev_drop = 0ULL, cur_deliv = 0ULL, cur_drop = 0ULL;
		struct hakios_dada_wlan_link_hint hint;

		bzero(&hint, sizeof(hint));
		/* Wave-5 Dekker SEQ_CST clear BEFORE observing panel state & draining TX queue: eliminates stale post-burst false wakeups with zero lost wakes. */
		__atomic_store_n(&wifi_tx_wake_pending, 0u, __ATOMIC_SEQ_CST);
		bool dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
		bool dark_just_woke = was_dark && !dark;
		bool dark_just_entered = !was_dark && dark;
		was_dark = dark;
		if (dark) {
			if (dark_just_entered) {
				dark_entered_at_ms = now_ms();
			}
			dark_wake_at_ms = 0ULL;
			wake_probe_pending = false;
		} else if (dark_just_woke) {
			uint64_t wake_now = now_ms();
			uint64_t dark_dur = (dark_entered_at_ms != 0ULL && wake_now >= dark_entered_at_ms) ?
			    (wake_now - dark_entered_at_ms) : 0ULL;

			dark_entered_at_ms = 0ULL;
			quiet = 0;
			dark_wake_at_ms = wake_now;
			__atomic_fetch_add(&wifi_dark_wakes, 1u, __ATOMIC_RELAXED);
			/* Wave-53: wake CPU governor first so ACV=1 & SN4/MC0/SH0 restore before firing WMI wake probe (60 ms settle). */
			if (hakios_dada_cpu_panel_wake != NULL) {
				hakios_dada_cpu_panel_wake();
			}
			wake_probe_pending = wifi_wave17_should_wake_probe(true, eff_stage_was, dark_dur);
		}
		if (wake_probe_pending) {
			bool fw_faulted = (__atomic_load_n(&rddm_at, __ATOMIC_ACQUIRE) != 0ULL);
			if (dark || fw_faulted || dark_wake_at_ms == 0ULL) {
				wake_probe_pending = false;
			} else if (wifi_w53_wake_probe_ready(wake_probe_pending, dark, fw_faulted, now_ms(), dark_wake_at_ms)) {
				wake_probe_pending = false;
				if (nw_wifi_wake_probe != NULL) {
					nw_wifi_wake_probe();
				}
			}
		}
		if ((dark || dark_wake_at_ms != 0ULL) && hakios_dada_wlan_get_activity != NULL) {
			hakios_dada_wlan_get_activity(&prev_deliv, &prev_drop);
		}
		int moved = nw_wifi_step();

		/* Wave-53: immediate non-reentrant 5G failover as soon as plat_log() latches MHI RDDM/FATAL/SYS_ERR. */
		if (__atomic_load_n(&wifi_fw_fault_pending, __ATOMIC_ACQUIRE) != 0u) {
			wifi_notify_fw_fault(-EIO, "mhi-cb");
		}
		hakios_dada_wlan_poll();       /* the station attached once the driver's interface is up */
		if ((dark || dark_wake_at_ms != 0ULL) && moved && hakios_dada_wlan_get_activity != NULL) {
			hakios_dada_wlan_get_activity(&cur_deliv, &cur_drop);
		}
		if (hakios_dada_wlan_get_link_hint != NULL) {
			hakios_dada_wlan_get_link_hint(&hint);
		}
		uint32_t eff_stage = wifi_effective_stage(nw_wifi_stats.stage, hint.sta_state);

		if ((eff_stage != eff_stage_was && (eff_stage == 7u || eff_stage == 8u)) ||
		    (hint.assoc_epoch != 0u && hint.assoc_epoch != last_assoc_epoch)) {
			/* Entering AUTH/ASSOC/KEYS or reaching UP (including hotspot switch/reconnect): reset quiet for sub-ms response */
			quiet = 0;
		}
		stage8_at_ms = wifi_stage8_hold_start_ms(stage8_at_ms, eff_stage, eff_stage_was,
		    hint.assoc_epoch, last_assoc_epoch, now_ms());
		eff_stage_was = eff_stage;
		last_assoc_epoch = hint.assoc_epoch;

		{
			uint64_t cur_ms = now_ms();
			uint64_t rddm_ts = __atomic_load_n(&rddm_at, __ATOMIC_ACQUIRE);

			if (rddm_ts != 0ULL) {
				uint32_t hr_now = __atomic_load_n(&wifi_hot_resets, __ATOMIC_ACQUIRE);
				uint32_t hr_flt = __atomic_load_n(&wifi_fault_hot_resets, __ATOMIC_ACQUIRE);
				uint32_t sc_now = __atomic_load_n(&nw_wifi_stats.scans, __ATOMIC_ACQUIRE);
				uint32_t sc_flt = __atomic_load_n(&wifi_fault_scans, __ATOMIC_ACQUIRE);
				uint32_t hr_delta = hr_now - hr_flt;
				uint32_t sc_delta = sc_now - sc_flt;

				if (nw_wifi_stats.stage >= 6u && hr_delta != 0u && hr_delta < 0x80000000u &&
				    sc_delta != 0u && sc_delta < 0x80000000u) {
					uint32_t ee = 0u, mhist = 0u;
					bool link_ready = (__atomic_load_n(&wifi_link_ready, __ATOMIC_ACQUIRE) != 0u);
					bool link_up = wifi_read_mhi_regs_live(&ee, &mhist, NULL, NULL, NULL, NULL, NULL);

					if (wifi_w82_fallback_recovery_ready(true, hr_now, hr_flt, sc_now, sc_flt,
					    nw_wifi_stats.stage, link_ready, link_up, ee, mhist)) {
						(void)wifi_complete_fw_recovery("hot-rst-scan", true);
						rddm_ts = 0ULL;
					}
				}
			}
			if (rddm_ts != 0ULL) {
				if (__atomic_load_n(&wifi_fw_fault_notified, __ATOMIC_ACQUIRE) == 0u) {
					wifi_notify_fw_fault(-EIO, "rddm-latch");
				}
				if (!rddm_scanned && cur_ms >= rddm_ts && (cur_ms - rddm_ts) > 3000ULL) {
					rddm_scanned = true;
					rddm_scan();
				}
			} else if (!dark && eff_stage >= 6u && ep_mhi != 0 && ep_dbi != 0 &&
			    (last_ee_poll_ms == 0ULL || (cur_ms >= last_ee_poll_ms &&
			     (cur_ms - last_ee_poll_ms) >= (uint64_t)WIFI_W53_EE_POLL_INTERVAL_MS))) {
				/* Wave-53 passive 5 s bright-only MHI EE check (0 extra wakeups): catches silent RDDM even without MHI callback log. */
				last_ee_poll_ms = cur_ms;
				if (wifi_pcie_link_up_for_cfg(rd(ep_dbi + DBI_PORT_DEBUG1))) {
					uint32_t bhi = rd(ep_mhi + 0x28);
					if (bhi >= ep_bar_size || bhi == 0xffffffffu) {
						bhi = 0x100;
					}
					uint32_t ee = rd(ep_mhi + bhi + 0x28);
					if (wifi_w53_is_mhi_ee_rddm(ee)) {
						wifi_record_mhi_regs(ee, rd(ep_mhi + 0x48), rd(ep_mhi + bhi + 0x2c),
						    rd(ep_mhi + bhi + 0x30), rd(ep_mhi + bhi + 0x34),
						    rd(ep_mhi + bhi + 0x38), rd(ep_mhi + bhi + 0x3c));
						wifi_notify_fw_fault(-EIO, "mhi-ee-poll");
					}
				}
			}
		}

		if (!moved) {
			/* boot-arg dadawifi_pollus=N: the idle pause in microseconds (default 2 ms while active/scanning,
			 * relaxing to 6 ms once quiet >= 100 so idle Wi-Fi wakes the CPU 3x less often) */
			static uint32_t poll_us = 0xffffffffu;
			static bool poll_custom;
			uint32_t sleep_us_now;

			static uint32_t unjoined_dark_ms = WIFI_DARK_UNJOINED_DEFAULT_MS;
			static uint32_t v26_coal = 1u;
			burst = 0;
			if (poll_us == 0xffffffffu) {
				poll_us = 2000;
				poll_custom = PE_parse_boot_argn("dadawifi_pollus", &poll_us, sizeof(poll_us));
				(void)PE_parse_boot_argn("wifi_dark_unjoined_ms", &unjoined_dark_ms, sizeof(unjoined_dark_ms));
				(void)PE_parse_boot_argn("v26_dark_coalesce", &v26_coal, sizeof(v26_coal));
				say_v("ath12k: the driver's idle pause: %u us (dadawifi_pollus%s, dark_unjoined=%ums)\n", poll_us,
				    poll_custom ? "" : ", adaptive 150us burst -> 8/16/32/80ms idle + TX-wake",
				    unjoined_dark_ms);
			}
			bool coalesce = (v26_coal != 0u);
			uint32_t base_us = wifi_idle_sleep_us(poll_custom, poll_us, nw_wifi_stats.stage, dark, quiet);
			if (eff_stage != nw_wifi_stats.stage) {
				base_us = wifi_idle_sleep_us(poll_custom, poll_us, eff_stage, dark, quiet);
			}
			uint32_t v26_us = wifi_idle_sleep_us_v26(base_us, poll_custom, eff_stage, dark, quiet, unjoined_dark_ms);
			sleep_us_now = wifi_idle_sleep_us_w12(v26_us, poll_custom, eff_stage, dark, quiet);
			uint32_t dark_lw = wifi_dark_leeway_us(sleep_us_now, eff_stage, dark, coalesce);
			uint32_t lw_us = wifi_leeway_us_w12(sleep_us_now, dark_lw, poll_custom, eff_stage, dark, coalesce, quiet);
			bool hs_capped = false;
			sleep_us_now = wifi_wave2_sleep_cap_us(sleep_us_now, lw_us, poll_custom,
			    eff_stage, dark_just_woke, &lw_us, &hs_capped);
			if (hs_capped && eff_stage == 7u) {
				__atomic_fetch_add(&wifi_hs_poll_caps, 1u, __ATOMIC_RELAXED);
			}
			uint64_t now_snap = now_ms();
			sleep_us_now = wifi_wave3_postjoin_cap_us(sleep_us_now, lw_us, poll_custom,
			    eff_stage, dark, now_snap, stage8_at_ms, &lw_us, NULL);
			bool w6_capped = false;
			sleep_us_now = wifi_wave6_wake_and_weak_cap_us(sleep_us_now, lw_us, poll_custom,
			    eff_stage, dark, quiet, now_snap, dark_wake_at_ms,
			    hint.ctrl_tx_recent != 0u, hint.weak_sig != 0u, &lw_us, &w6_capped);
			if (wifi_wave9_should_count_weak_hold(w6_capped, hint.weak_sig != 0u,
			    weak_hold_active, &weak_hold_active)) {
				__atomic_fetch_add(&wifi_wake_hold_caps, 1u, __ATOMIC_RELAXED);
			}
			sleep_us_now = wifi_wave8_coldboot_cap_us(sleep_us_now, lw_us, poll_custom,
			    eff_stage, dark, &lw_us, NULL);
			sleep_us_now = wifi_wave60_dark_burst_cap_us(sleep_us_now, lw_us, poll_custom,
			    eff_stage, dark, quiet, &lw_us);
			if (wifi_poll_wait_us(sleep_us_now, lw_us)) {
				quiet = 0;
			} else if (quiet < 0xfffffff0u) {
				quiet++;
			}
		} else {
			weak_hold_active = false;
			dark_wake_at_ms = wifi_wave17_dark_wake_after_step(dark_wake_at_ms, dark, moved,
			    prev_deliv, cur_deliv);
			quiet = wifi_wave5_next_quiet_on_moved(quiet, dark, eff_stage,
			    prev_deliv, cur_deliv, prev_drop, cur_drop, NULL);
			burst++;
			uint32_t yield_us = wifi_burst_yield_us(burst, dark);
			if (yield_us != 0u) {
				burst = 0;
				__atomic_fetch_add(&wifi_burst_yields, 1u, __ATOMIC_RELAXED);
				us(yield_us);
			}
		}
		if (nw_wifi_stats.stage >= 6) {
			if (__atomic_load_n(&wifi_boot_ready_ms, __ATOMIC_ACQUIRE) == 0u) {
				uint64_t t0 = __atomic_load_n(&wifi_boot_start_ms, __ATOMIC_ACQUIRE);
				uint64_t t1 = now_ms();
				uint64_t dt = (t0 != 0ULL && t1 >= t0) ? (t1 - t0) : 1ULL;
				uint32_t clamped = (dt == 0ULL) ? 1u : (dt > 0xffffffffULL ? 0xffffffffu : (uint32_t)dt);

				__atomic_store_n(&wifi_boot_ready_ms, clamped, __ATOMIC_RELEASE);
			}
			if (__atomic_load_n(&wifi_aspm_armed, __ATOMIC_ACQUIRE) == 0u) {
				uint32_t aspm = 0;
				(void)PE_parse_boot_argn("dadawifi_aspm", &aspm, sizeof(aspm));
				if (aspm == 0) {
					__atomic_store_n(&wifi_aspm_armed, 1u, __ATOMIC_RELEASE);
				} else if (ep_dbi != 0 && ep_conf != 0) {
					uint32_t ep_id = rd(ep_conf);
					uint32_t dbg1 = rd(ep_dbi + DBI_PORT_DEBUG1);
					uint32_t rp_lnkcap = rd(ep_dbi + DBI_LINK_CAP);
					uint32_t ep_lnkcap = rd(ep_conf + 0x7c);

					__atomic_store_n(&wifi_aspm_armed, 1u, __ATOMIC_RELEASE);
					if (!wifi_pcie_aspm_link_ready(ep_id, dbg1, rp_lnkcap, ep_lnkcap)) {
						say("ath12k: skipping PCIe ASPM (link/cap not ready: ep=%#x dbg1=%#x rp_cap=%#x ep_cap=%#x)\n",
						    ep_id, dbg1, rp_lnkcap, ep_lnkcap);
					} else {
						bool l1ss_ok = false;
						uint32_t rp_hdr = rd(ep_dbi + 0x17c), rp_cap = rd(ep_dbi + 0x180);
						uint32_t ep_hdr = rd(ep_conf + 0x1fc), ep_cap = rd(ep_conf + 0x200);
						if (aspm >= 2) {
							struct wifi_l1ss_plan plan;
							uint32_t th = is_nx789j_board() ? 0x40960000u : 0x40df0000u;
							bool allow_l12 = wifi_w53_allow_l12(is_nx789j_board(), aspm, wifi_l1ss_ltr_valid(th));
							/* PCIe 5.0 sec. 5.5.4: disable ASPM before programming L1SS_CTL2/CTL1. */
							wr(ep_conf + 0x80, rd(ep_conf + 0x80) & ~3u);
							wr(ep_dbi + DBI_LINK_CONTROL, rd(ep_dbi + DBI_LINK_CONTROL) & ~3u);
							/* Ensure LTR Mechanism Enable (DevCtl2 bit 10) is set on both ends for L1.2. */
							wr(ep_dbi + 0x98, rd(ep_dbi + 0x98) | (1u << 10));
							wr(ep_conf + 0x98, rd(ep_conf + 0x98) | (1u << 10));
							if (wifi_calc_l1ss_regs(rp_hdr, rp_cap, rd(ep_dbi + 0x184), rd(ep_dbi + 0x188),
							    ep_hdr, ep_cap, rd(ep_conf + 0x204), rd(ep_conf + 0x208), th, allow_l12, &plan)) {
								wr(ep_dbi + 0x188, plan.rp_ctl2);
								wr(ep_conf + 0x208, plan.ep_ctl2);
								wr(ep_dbi + 0x184, plan.rp_ctl1);
								wr(ep_conf + 0x204, plan.ep_ctl1);
								l1ss_ok = true;
								__atomic_store_n(&wifi_aspm_l1ss_ok, 1u, __ATOMIC_RELEASE);
								say("ath12k: PCIe L1SS armed (en=%#x cm=%uus tpo=%uus): rp cap %#x ctl2 %#x; ep cap %#x ctl2 %#x\n",
								    plan.en_mask, plan.cm_restore_us, plan.t_power_on_us,
								    rp_cap, rd(ep_dbi + 0x188), ep_cap, rd(ep_conf + 0x208));
							} else {
								say("ath12k: PCIe L1SS unsupported (rp hdr=%#x cap=%#x; ep hdr=%#x cap=%#x), falling back to L1\n",
								    rp_hdr, rp_cap, ep_hdr, ep_cap);
							}
						}
						/* ASPM L1 only (bit 1 = 2u, clear L0s bit 0 per QCOM SM8750 Linux; RP first then EP) */
						wr(ep_dbi + DBI_LINK_CONTROL, (rd(ep_dbi + DBI_LINK_CONTROL) & ~3u) | 2u);
						wr(ep_conf + 0x80, (rd(ep_conf + 0x80) & ~3u) | 2u);
						say("ath12k: post-boot PCIe ASPM (dadawifi_aspm=%u l1ss=%u): rp lnkctl %#x l1ss %#x; ep lnkctl %#x l1ss %#x\n",
						    aspm, l1ss_ok ? 1u : 0u, rd(ep_dbi + DBI_LINK_CONTROL), rd(ep_dbi + 0x184),
						    rd(ep_conf + 0x80), rd(ep_conf + 0x204));
					}
				}
			}
		}
		{
			uint32_t log_iv = wifi_status_log_interval(nw_wifi_stats.stage, nw_wifi_stats.last_err);
			bool verbose = hakios_dada_wifi_verbose() != 0;
			if (wifi_should_log_stage(nw_wifi_stats.stage, stage_was, nw_wifi_stats.scans, scans_was,
			    nw_wifi_stats.last_err, err_was, quiet, log_iv, verbose)) {
				say("ath12k: stage %u, scans %u, networks seen %u, error %d; where %llu/%#llx depth %llu\n",
				    nw_wifi_stats.stage, nw_wifi_stats.scans, nw_wifi_stats.bss_seen, nw_wifi_stats.last_err,
				    nw_wifi_where[0], nw_wifi_where[1], nw_wifi_where[2]);
			}
			stage_was = nw_wifi_stats.stage;
			scans_was = nw_wifi_stats.scans;
			err_was = nw_wifi_stats.last_err;
		}
		if (nw_wifi_stats.scans > 0 && (i % 20000) == 19999) {
			say("ath12k: still up (DMA %u KiB peak / %u KiB reclaimed of %llu MB, %u live, %u oom, %u bad_free)\n",
			    (uint32_t)(__atomic_load_n(&hp.peak, __ATOMIC_RELAXED) >> 10),
			    (uint32_t)(__atomic_load_n(&hp.reclaimed_bytes, __ATOMIC_RELAXED) >> 10),
			    hp.size >> 20, __atomic_load_n(&hp.live, __ATOMIC_RELAXED),
			    __atomic_load_n(&hp.fails, __ATOMIC_RELAXED),
			    __atomic_load_n(&hp.bad_frees, __ATOMIC_RELAXED));
		}
	}
}

void hakios_dada_wifi_init(void);

static void
wifi_thread(void *arg, wait_result_t w __unused)
{
	uint32_t stage = (uint32_t)(uintptr_t)arg;

	__atomic_store_n(&wifi_boot_start_ms, now_ms(), __ATOMIC_RELEASE);
	{
		extern volatile int hakios_mpss_state;
		uint32_t mpss = 0, mpss_probe = 0;
		bool nx = is_nx789j_board();
		bool wait_mpss = (PE_parse_boot_argn("dadampss", &mpss, sizeof(mpss)) && mpss != 0) ||
		    (PE_parse_boot_argn("mpss_probe", &mpss_probe, sizeof(mpss_probe)) && mpss_probe >= 5);
		uint32_t floor_ms = wifi_coldboot_floor_ms(nx, wait_mpss);

		/* (after the audio DSP: RPMh's command database and sequencer are set up by then) */
		ms(floor_ms);
		if (wait_mpss) {
			/* the modem first, when it is brought up (dadampss=1 or mpss_probe>=5): with the Wi-Fi's start beside it, it never came up (w131, w133a) */
			uint32_t waited_ms = 0u;
			while (__atomic_load_n(&hakios_mpss_state, __ATOMIC_ACQUIRE) == 0 && waited_ms < 150000u) {
				ms(WIFI_COLDBOOT_MPSS_POLL_MS);
				waited_ms += WIFI_COLDBOOT_MPSS_POLL_MS;
			}
			int st = __atomic_load_n(&hakios_mpss_state, __ATOMIC_ACQUIRE);
			uint32_t settle_ms = wifi_coldboot_mpss_settle_ms(nx, st);
			if (settle_ms != 0u) {
				ms(settle_ms);
			}
			say("the modem is %s: the Wi-Fi goes on (floor=%ums waited=%ums settle=%ums)\n",
			    st > 0 ? "up" : "NOT up", floor_ms, waited_ms, settle_ms);
		}
	}
	if (hakios_dada_wifi_verbose() != 0) {
		look("as the boot left it");
	}
	/*
	 * The chip from cold (boot-arg dadawifi_coldms=MS; default 0: not): Android reboots into the loader with Wi-Fi and
	 * Bluetooth up, and a warm reset leaves the TLMM and PMIC pins as they were. (2 s of both enables low did not
	 * change the firmware's death at its first radio work: run wifi40, 28 October.)
	 */
	{
		uint32_t cold = 0, bten = 0;
		int apid = spmi_apid(0x58a);

		if (apid >= 0 && hakios_dada_wifi_verbose() != 0) {
			pmic_gpio_look("BT_EN before", apid);
		}
		(void)PE_parse_boot_argn("dadawifi_coldms", &cold, sizeof(cold));
		(void)PE_parse_boot_argn("dadawifi_bten", &bten, sizeof(bten));
		if (cold != 0 && stage >= 2) {
			pin(PIN_WLAN_EN, 1u | 7u << 6 | 1u << 9, 0);
			if (apid >= 0) {
				(void)spmi_write8(apid, 0x40, 1);               /* BT_EN: digital output */
				(void)spmi_write8(apid, 0x44, 0x00);            /* source: constant low */
				(void)spmi_write8(apid, 0x46, 0x80);
			}
			say("the chip held off (WLAN_EN and BT_EN low) for %u ms\n", cold);
			ms(cold);
		}
		if (bten != 0 && apid >= 0 && stage >= 2) {
			(void)spmi_write8(apid, 0x40, 1);                       /* BT_EN: digital output */
			(void)spmi_write8(apid, 0x41, 0);                       /* power source 0 */
			(void)spmi_write8(apid, 0x42, 5);                       /* no pull */
			(void)spmi_write8(apid, 0x44, 0x80);                    /* output high */
			(void)spmi_write8(apid, 0x46, 0x80);                    /* enable */
			ms(20);
			pmic_gpio_look("BT_EN after (dadawifi_bten)", apid);
		}
	}
	{
		uint32_t bt = 0;

		if (PE_parse_boot_argn("dadabt", &bt, sizeof(bt)) && bt != 0) {
			rails();
			sleep_clock();
			bt_probe();
			if (bt >= 2) {
				bt_hci(bt);
			}
		}
	}
	if (stage >= 2) {
		link_up();
	}
	if (stage == 3) {
		firmware();
	} else if (stage >= 4) {
		driver();
	}
}

void
hakios_dada_wifi_init(void)
{
	uint32_t stage = 0;
	thread_t thread;

	if (!PE_parse_boot_argn("dadawifi", &stage, sizeof(stage)) || stage == 0) {
		return;
	}
	gcc = ml_io_map(GCC_PHYS, GCC_SIZE);
	tlmm = ml_io_map(TLMM_PHYS, 0x200000);
	{
		uint32_t bt = 0;

		/* /dev/uart.bluetooth exists from the start, before the chip is up: iOS's bluetoothd looks for it at once
		 * and gives up for the boot if it is not there yet (opens wait for the chip) */
		if (PE_parse_boot_argn("dadabt", &bt, sizeof(bt)) && bt >= 4) {
			hakios_dada_bt_make_node();
		}
	}
	if (stage >= 4) {
		extern void hakios_dada_wlan_early(void);

		hakios_dada_wlan_early();      /* en0 now: iOS's Wi-Fi side looks for it once, at its start (hakios_dada_wlan.c) */
	}
	if (kernel_thread_start(wifi_thread, (void *)(uintptr_t)stage, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
