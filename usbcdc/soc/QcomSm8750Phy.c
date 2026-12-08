/* SPDX-License-Identifier: MIT */
/* SM8750 (NX789J) USB30/eUSB2/QMP PHY, GCC, TCSR and RPMh VRM wake helper. */
#include "../include/QcomSm8750Phy.h"
#include <stddef.h>

#define DWC3_OFF_GCTL          0xc110u
#define DWC3_OFF_GUCTL1        0xc11cu
#define DWC3_OFF_GUSB2PHYCFG0  0xc200u
#define DWC3_OFF_GUSB3PIPECTL0 0xc2c0u
#define DWC3_OFF_DCTL          0xc704u
#define DWC3_OFF_DSTS          0xc70cu
#define DWC3_OFF_DEV_AUX       0xd010u
#define DWC3_DCTL_RUN_STOP     (1u << 31)
#define DWC3_DSTS_DEVCTRLHLT   (1u << 22)
#define DWC3_GUSB2_SUSPHY      (1u << 6)
#define DWC3_GUSB2_ENBLSLPM    (1u << 8)
#define DWC3_GUSB3_SUSPHY      (1u << 17)

#define GCC_USB30_GDSCR        0x39004u
#define GCC_USB30_CFG_GDSCR    0x39008u
#define GCC_USB3_PHY_GDSCR     0x50018u
#define GCC_USB3_PHY_CFG_GDSCR 0x5001cu
#define GCC_PIPE_CBCR          0x3906cu

#define TCSR_USB3_DP_CLKREF_OFF 0x3000u
#define TCSR_USB2_CLKREF_CMP_OFF 0x6000u
#define TCSR_USB2_CLKREF_OFF    0x6008u
#define TCSR_USB3_CLKREF_CMP_OFF 0x7000u
#define TCSR_USB3_CLKREF_OFF    0x7008u

#define EUD_OFF_USB2_CSR_CTL   0x0018u
#define QSCRATCH_OFF_HS_PHY_CTRL 0x0008u
#define QSCRATCH_OFF_GEN_CFG   0x0028u

#define M31_OFF_UTMI_CTRL5     0x0050u

#define QMP_OFF_COM_SW_RESET   0x0004u
#define QMP_OFF_TYPEC_CTRL     0x0010u
#define QMP_OFF_PCS_SW_RESET   0x1e00u
#define QMP_OFF_PCS_STATUS     0x1e14u
#define QMP_OFF_PCS_START      0x1e44u
#define QMP_PCS_PHYSTATUS      (1u << 6)

struct phy_ctx {
    const QCOM_SM8750_PHY_PLATFORM *p;
    QCOM_SM8750_PHY_DIAG *diag;
};

struct reg_step {
    uint16_t offset;
    uint8_t value;
    uint8_t delay_after_us;
};

struct qmp_pair {
    uint16_t offset;
    uint8_t value;
};

struct vrm_rail {
    const char *name;
    uint32_t mv;
};

static int rd32(struct phy_ctx *c, uint64_t addr, uint32_t *val)
{
    if (!c->p->read32(c->p->cookie, addr, val)) {
        return 0;
    }
    c->diag->last_readback = *val;
    return 1;
}

static int wr32(struct phy_ctx *c, uint64_t addr, uint32_t val)
{
    if (!c->p->write32(c->p->cookie, addr, val)) {
        return 0;
    }
    return 1;
}

static int wr32_checked(struct phy_ctx *c, uint64_t reg, uint32_t value)
{
    uint32_t v = 0;
    if (!wr32(c, reg, value)) {
        return 0;
    }
    for (unsigned i = 0; i < 100u; ++i) {
        if (!rd32(c, reg, &v)) {
            return 0;
        }
        if (v == value) {
            return 1;
        }
        c->p->delay_us(c->p->cookie, 1);
    }
    return 0;
}

static int set_mask32(struct phy_ctx *c, uint64_t addr, uint32_t clear_bits, uint32_t set_bits)
{
    uint32_t val = 0;
    if (!rd32(c, addr, &val)) {
        return 0;
    }
    val = (val & ~clear_bits) | set_bits;
    return wr32(c, addr, val);
}

static int cmd_db_vrm_address(struct phy_ctx *c, const char *name, uint32_t *address)
{
    uint32_t key[2] = {0u, 0u};
    uint32_t magic = 0;
    unsigned len = 0, matches = 0;
    uint32_t found = 0;

    while (len < 8u && name[len]) {
        key[len / 4u] |= (uint32_t)(uint8_t)name[len] << (8u * (len % 4u));
        ++len;
    }
    if (!len || (len == 8u && name[len])) {
        c->diag->suberror = -22;
        return 0;
    }
    if (!rd32(c, QUD_SM8750_CMD_DB_BASE + 4u, &magic)) {
        c->diag->suberror = -5;
        return 0;
    }
    if (magic != 0x0c0330dbu) {
        c->diag->suberror = -19;
        return 0;
    }
    for (unsigned i = 0; i < 8u; ++i) {
        uint32_t a = 0, b = 0;
        unsigned start, count;
        if (!rd32(c, QUD_SM8750_CMD_DB_BASE + 8u + 16u * i, &a) ||
            !rd32(c, QUD_SM8750_CMD_DB_BASE + 12u + 16u * i, &b)) {
            c->diag->suberror = -5;
            return 0;
        }
        if ((a & 0xffffu) != 4u) {
            continue;
        }
        start = 144u + (a >> 16);
        count = b >> 16;
        if ((start & 3u) || start > QUD_SM8750_CMD_DB_BYTES ||
            count > (QUD_SM8750_CMD_DB_BYTES - start) / 24u) {
            c->diag->suberror = -71;
            return 0;
        }
        for (unsigned n = 0; n < count; ++n) {
            uint32_t k0 = 0, k1 = 0, v = 0;
            uint64_t at = QUD_SM8750_CMD_DB_BASE + start + 24u * n;
            if (!rd32(c, at, &k0) || !rd32(c, at + 4u, &k1)) {
                c->diag->suberror = -5;
                return 0;
            }
            if (k0 != key[0] || k1 != key[1]) {
                continue;
            }
            if (!rd32(c, at + 16u, &v)) {
                c->diag->suberror = -5;
                return 0;
            }
            found = v;
            ++matches;
        }
    }
    if (matches != 1u || (found & 15u) || (found >> 16) != 4u) {
        c->diag->suberror = matches ? -71 : -19;
        return 0;
    }
    *address = found;
    return 1;
}

static int rpmh_vrm_enable(struct phy_ctx *c, uint32_t address, uint32_t mv)
{
    uint32_t hw = 0, cfg = 0, irq = 0, cur = 0;
    unsigned major, ntcs, ncmd, wait, control, status, enable, msg, stride, slot;
    const uint32_t cmds[3][2] = {
        {address, mv},
        {address + 8u, 7u},
        {address + 4u, 1u}
    };

    if ((address & 15u) || (address >> 16) != 4u || !mv || mv > 8191u) {
        c->diag->suberror = -22;
        return 0;
    }
    if (!rd32(c, QUD_SM8750_RSC_DRV2_BASE, &hw) ||
        !rd32(c, QUD_SM8750_RSC_DRV2_BASE + 0x0cu, &cfg)) {
        c->diag->suberror = -5;
        return 0;
    }
    major = (hw >> 16) & 255u;
    ntcs = (cfg >> 12) & 63u;
    ncmd = (cfg >> 27) & 31u;
    if ((major != 2u && major != 3u) || ntcs < 3u || ntcs > 16u || ncmd < 3u || ncmd > 16u) {
        c->diag->suberror = -95;
        return 0;
    }
    wait = major == 2u ? 0x10u : 0x20u;
    control = wait + 4u;
    status = wait + 8u;
    enable = wait + 12u;
    msg = major == 2u ? 0x30u : 0x34u;
    stride = major == 2u ? 20u : 24u;

    for (slot = 0; slot < 3u; ++slot) {
        uint64_t b = QUD_SM8750_RSC_DRV2_BASE + 0xd00u + slot * 0x2a0u;
        uint32_t v0 = 0, v1 = 0, v2 = 0, v3 = 0, st = 0;
        if (!rd32(c, b + control, &v0) || !rd32(c, b + enable, &v1) ||
            !rd32(c, b + wait, &v2) || !rd32(c, QUD_SM8750_RSC_DRV2_BASE + 0xd04u, &v3) ||
            !rd32(c, b + status, &st)) {
            c->diag->suberror = -5;
            return 0;
        }
        if (!v0 && !v1 && !v2 && !(v3 & (1u << slot)) && st == 1u) {
            break;
        }
    }
    if (slot == 3u) {
        c->diag->suberror = -16;
        return 0;
    }

    uint64_t base = QUD_SM8750_RSC_DRV2_BASE + 0xd00u + slot * 0x2a0u;
    uint32_t bit = 1u << slot;
    if (!rd32(c, QUD_SM8750_RSC_DRV2_BASE + 0xd00u, &irq) ||
        !wr32_checked(c, QUD_SM8750_RSC_DRV2_BASE + 0xd00u, irq & ~bit)) {
        c->diag->suberror = -5;
        return 0;
    }
    for (unsigned i = 0; i < 3u; ++i) {
        uint64_t at = base + msg + i * stride;
        if (!wr32_checked(c, at, 0x10108u) ||
            !wr32_checked(c, at + 4u, cmds[i][0]) ||
            !wr32_checked(c, at + 8u, cmds[i][1])) {
            c->diag->suberror = -5;
            return 0;
        }
    }
    if (!wr32_checked(c, base + wait, 7u) ||
        !wr32_checked(c, base + enable, 7u) ||
        !wr32_checked(c, base + control, 1u << 16)) {
        c->diag->suberror = -5;
        return 0;
    }
    if (!wr32(c, base + control, (1u << 16) | (1u << 24))) {
        c->diag->suberror = -5;
        return 0;
    }

    int done = 0;
    for (unsigned n = 0; n < 20000u; ++n) {
        uint32_t st = 0;
        c->p->delay_us(c->p->cookie, 10u);
        if (!rd32(c, base + status, &st)) {
            c->diag->suberror = -5;
            return 0;
        }
        done = (st == 1u);
        for (unsigned i = 0; i < 3u && done; ++i) {
            uint32_t rv = 0;
            if (!rd32(c, base + msg + 12u + i * stride, &rv)) {
                c->diag->suberror = -5;
                return 0;
            }
            if (rv == 0xffffffffu || (rv & 0x10100u) != 0x10100u) {
                done = 0;
            }
        }
        if (done) {
            break;
        }
    }
    if (!done) {
        c->diag->suberror = -110;
        return 0;
    }
    if (!wr32_checked(c, base + control, 1u << 16) ||
        !wr32_checked(c, base + control, 0u) ||
        !wr32_checked(c, base + enable, 0u) ||
        !wr32_checked(c, base + wait, 0u) ||
        !wr32(c, QUD_SM8750_RSC_DRV2_BASE + 0xd08u, bit) ||
        !rd32(c, QUD_SM8750_RSC_DRV2_BASE + 0xd00u, &cur) ||
        !wr32_checked(c, QUD_SM8750_RSC_DRV2_BASE + 0xd00u, (cur & ~bit) | (irq & bit))) {
        c->diag->suberror = -5;
        return 0;
    }
    return 1;
}

static int enable_power_rails(struct phy_ctx *c)
{
    static const struct vrm_rail rails[] = {
        {"ldod2", 880u},
        {"ldog3", 1200u},
        {"ldof1", 880u},
        {"ldob5", 3104u},
        {"ldob15", 1800u}
    };
    uint32_t addrs[sizeof(rails) / sizeof(rails[0])];

    for (unsigned i = 0; i < sizeof(rails) / sizeof(rails[0]); ++i) {
        if (!cmd_db_vrm_address(c, rails[i].name, &addrs[i])) {
            c->diag->stage = QSM8750_PHY_ERR_CMD_DB;
            return 0;
        }
    }
    for (unsigned i = 0; i < sizeof(rails) / sizeof(rails[0]); ++i) {
        if (!rpmh_vrm_enable(c, addrs[i], rails[i].mv)) {
            c->diag->stage = QSM8750_PHY_ERR_RPMH;
            return 0;
        }
    }
    c->p->delay_us(c->p->cookie, 2000u);
    return 1;
}

static int enable_gdsc(struct phy_ctx *c, uint32_t gdscr_off, uint32_t cfg_off)
{
    uint32_t cfg = 0;
    if (!set_mask32(c, QUD_SM8750_GCC_BASE + gdscr_off, 0x3u, 0u)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    for (unsigned i = 0; i < 200u; ++i) {
        if (!rd32(c, QUD_SM8750_GCC_BASE + cfg_off, &cfg)) {
            c->diag->stage = QSM8750_PHY_ERR_IO;
            return 0;
        }
        if (cfg & (1u << 16)) {
            return 1;
        }
        c->p->delay_us(c->p->cookie, 100u);
    }
    c->diag->stage = QSM8750_PHY_ERR_GDSC;
    c->diag->suberror = (int32_t)gdscr_off;
    return 0;
}

static int enable_cbcr(struct phy_ctx *c, uint32_t off, int poll)
{
    uint32_t val = 0;
    if (!set_mask32(c, QUD_SM8750_GCC_BASE + off, 0u, 1u)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    if (!poll) {
        return 1;
    }
    for (unsigned i = 0; i < 200u; ++i) {
        if (!rd32(c, QUD_SM8750_GCC_BASE + off, &val)) {
            c->diag->stage = QSM8750_PHY_ERR_IO;
            return 0;
        }
        if (!(val & (1u << 31)) || (val & 2u)) {
            return 1;
        }
        c->p->delay_us(c->p->cookie, 100u);
    }
    c->diag->stage = QSM8750_PHY_ERR_CLOCK;
    c->diag->suberror = (int32_t)off;
    return 0;
}

static int enable_clocks_and_resets(struct phy_ctx *c)
{
    static const uint32_t poll_clocks[] = {
        0x3908cu, 0x39090u, 0x39018u, 0x39028u, 0x3902cu, 0x39064u, 0x39068u
    };
    static const uint32_t phy_bcrs[] = {
        0x12000u, 0x50008u, 0x50000u, 0x50004u
    };
    uint32_t eud_val = 0;

    if (!enable_gdsc(c, GCC_USB30_GDSCR, GCC_USB30_CFG_GDSCR) ||
        !enable_gdsc(c, GCC_USB3_PHY_GDSCR, GCC_USB3_PHY_CFG_GDSCR)) {
        return 0;
    }
    if (!set_mask32(c, QUD_SM8750_TCSR_CC_BASE + TCSR_USB2_CLKREF_OFF, 0u, 1u) ||
        !set_mask32(c, QUD_SM8750_TCSR_CC_BASE + TCSR_USB3_CLKREF_OFF, 0u, 1u) ||
        !wr32(c, QUD_SM8750_TCSR_CC_BASE + TCSR_USB2_CLKREF_CMP_OFF, 0x307fu) ||
        !wr32(c, QUD_SM8750_TCSR_CC_BASE + TCSR_USB3_CLKREF_CMP_OFF, 0x307fu) ||
        !set_mask32(c, QUD_SM8750_TCSR_CC_BASE + TCSR_USB3_DP_CLKREF_OFF, 0u, 0xcu)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    if (!rd32(c, QUD_SM8750_EUD_BASE + EUD_OFF_USB2_CSR_CTL, &eud_val)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    if (eud_val & 1u) {
        if (!wr32(c, QUD_SM8750_EUD_BASE + EUD_OFF_USB2_CSR_CTL, eud_val & ~1u)) {
            c->diag->stage = QSM8750_PHY_ERR_IO;
            return 0;
        }
        c->p->delay_us(c->p->cookie, 1000u);
    }
    if (!set_mask32(c, QUD_SM8750_EUD_BASE + EUD_OFF_USB2_CSR_CTL, 0u, 1u)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    for (unsigned i = 0; i < sizeof(poll_clocks) / sizeof(poll_clocks[0]); ++i) {
        if (!enable_cbcr(c, poll_clocks[i], 1)) {
            return 0;
        }
    }
    if (!enable_cbcr(c, GCC_PIPE_CBCR, 0)) {
        return 0;
    }

    for (unsigned i = 0; i < sizeof(phy_bcrs) / sizeof(phy_bcrs[0]); ++i) {
        if (!wr32(c, QUD_SM8750_GCC_BASE + phy_bcrs[i], 1u)) {
            c->diag->stage = QSM8750_PHY_ERR_IO;
            return 0;
        }
    }
    c->p->delay_us(c->p->cookie, 20u);
    for (unsigned i = sizeof(phy_bcrs) / sizeof(phy_bcrs[0]); i > 0u; --i) {
        if (!wr32(c, QUD_SM8750_GCC_BASE + phy_bcrs[i - 1u], 0u)) {
            c->diag->stage = QSM8750_PHY_ERR_IO;
            return 0;
        }
    }
    c->p->delay_us(c->p->cookie, 20u);
    return 1;
}

static int init_m31_hs_phy(struct phy_ctx *c)
{
    static const struct reg_step m31_steps[] = {
        {0x0094u, 0x02u, 0u},
        {0x0050u, 0x02u, 100u},
        {0x0154u, 0x01u, 0u},
        {0x00b8u, 0x01u, 0u},
        {0x0054u, 0x69u, 0u},
        {0x016cu, 0x00u, 0u},
        {0x017cu, 0x07u, 0u},
        {0x0168u, 0x00u, 0u},
        {0x015cu, 0x00u, 0u},
        {0x0064u, 0x0fu, 0u},
        {0x0064u, 0x0fu, 0u},
        {0x003cu, 0x01u, 0u},
        {0x0054u, 0x6bu, 0u},
        {0x0054u, 0x6bu, 0u},
        {0x0050u, 0x00u, 0u},
        {0x0064u, 0x07u, 0u},
        {0x0094u, 0x00u, 200u}
    };

    for (unsigned i = 0; i < sizeof(m31_steps) / sizeof(m31_steps[0]); ++i) {
        if (!wr32(c, QUD_SM8750_HS_PHY_BASE + m31_steps[i].offset, m31_steps[i].value)) {
            c->diag->stage = QSM8750_PHY_ERR_IO;
            return 0;
        }
        if (m31_steps[i].delay_after_us) {
            c->p->delay_us(c->p->cookie, m31_steps[i].delay_after_us);
        }
    }
    return 1;
}

static int init_qmp_ss_phy(struct phy_ctx *c)
{
    static const struct qmp_pair qmp_seq[] = {
        {0x0008u, 0x01u}, {0x1e40u, 0x01u},
        {0x1000u, 0xc0u}, {0x1004u, 0x01u}, {0x1010u, 0x02u}, {0x1014u, 0x16u}, {0x1018u, 0x36u}, {0x101cu, 0x04u},
        {0x1020u, 0x16u}, {0x1024u, 0x41u}, {0x1028u, 0x41u}, {0x102cu, 0x00u}, {0x1030u, 0x55u}, {0x1034u, 0x75u},
        {0x1038u, 0x01u}, {0x103cu, 0x01u}, {0x1048u, 0x25u}, {0x104cu, 0x02u}, {0x1050u, 0x5cu}, {0x1054u, 0x0fu},
        {0x1058u, 0x5cu}, {0x105cu, 0x0fu}, {0x1060u, 0xc0u}, {0x1064u, 0x01u}, {0x1070u, 0x02u}, {0x1074u, 0x16u},
        {0x1078u, 0x36u}, {0x1080u, 0x08u}, {0x1084u, 0x1au}, {0x1088u, 0x41u}, {0x108cu, 0x00u}, {0x1090u, 0x55u},
        {0x1094u, 0x75u}, {0x1098u, 0x01u}, {0x10a8u, 0x25u}, {0x10acu, 0x02u}, {0x10bcu, 0x0au}, {0x10c0u, 0x01u},
        {0x10ccu, 0x62u}, {0x10d0u, 0x02u}, {0x10e8u, 0x0cu}, {0x1110u, 0x1au}, {0x1124u, 0x14u}, {0x1140u, 0x04u},
        {0x1170u, 0x20u}, {0x1174u, 0x16u}, {0x11a4u, 0xb6u}, {0x11a8u, 0x4au}, {0x11acu, 0x36u}, {0x11b4u, 0x0cu},
        {0x1434u, 0x00u}, {0x1438u, 0x00u}, {0x143cu, 0x1fu}, {0x1440u, 0x09u}, {0x1484u, 0xf5u}, {0x148cu, 0x11u},
        {0x1490u, 0x31u}, {0x1494u, 0x5fu}, {0x14a4u, 0x12u}, {0x14e4u, 0x21u}, {0x1608u, 0x0au}, {0x1614u, 0x06u},
        {0x1630u, 0x2fu}, {0x1634u, 0x7fu}, {0x163cu, 0xffu}, {0x1640u, 0x0fu}, {0x1644u, 0x99u}, {0x164cu, 0x08u},
        {0x1650u, 0x08u}, {0x1654u, 0x00u}, {0x1658u, 0x0au}, {0x1660u, 0x20u}, {0x16d4u, 0x54u}, {0x16d8u, 0x0fu},
        {0x16dcu, 0x13u}, {0x16ecu, 0x0eu}, {0x16f0u, 0x4au}, {0x16f4u, 0x0au}, {0x16f8u, 0x07u}, {0x16fcu, 0x00u},
        {0x1710u, 0x27u}, {0x1718u, 0x0cu}, {0x171cu, 0x04u}, {0x1724u, 0x0eu}, {0x175cu, 0x3fu}, {0x1760u, 0xbfu},
        {0x1764u, 0xffu}, {0x1768u, 0xdfu}, {0x176cu, 0xedu}, {0x1770u, 0x19u}, {0x1774u, 0x09u}, {0x1778u, 0x91u},
        {0x177cu, 0xb7u}, {0x1780u, 0xaau}, {0x17a0u, 0x04u}, {0x17a4u, 0x38u}, {0x17a8u, 0x0cu}, {0x17b0u, 0x10u},
        {0x17e4u, 0x14u}, {0x17f8u, 0x08u}, {0x1834u, 0x00u}, {0x1838u, 0x00u}, {0x183cu, 0x1fu}, {0x1840u, 0x09u},
        {0x1884u, 0xf5u}, {0x188cu, 0x11u}, {0x1890u, 0x31u}, {0x1894u, 0x5fu}, {0x18a4u, 0x12u}, {0x18e4u, 0x05u},
        {0x1a08u, 0x0au}, {0x1a14u, 0x06u}, {0x1a30u, 0x2fu}, {0x1a34u, 0x7fu}, {0x1a3cu, 0xffu}, {0x1a40u, 0x0fu},
        {0x1a44u, 0x99u}, {0x1a4cu, 0x08u}, {0x1a50u, 0x08u}, {0x1a54u, 0x00u}, {0x1a58u, 0x0au}, {0x1a60u, 0x20u},
        {0x1ad4u, 0x54u}, {0x1ad8u, 0x0fu}, {0x1adcu, 0x13u}, {0x1aecu, 0x0eu}, {0x1af0u, 0x4au}, {0x1af4u, 0x0au},
        {0x1af8u, 0x07u}, {0x1afcu, 0x00u}, {0x1b10u, 0x27u}, {0x1b18u, 0x0cu}, {0x1b1cu, 0x04u}, {0x1b24u, 0x0eu},
        {0x1b5cu, 0x3fu}, {0x1b60u, 0xbfu}, {0x1b64u, 0xffu}, {0x1b68u, 0xdfu}, {0x1b6cu, 0xedu}, {0x1b70u, 0x19u},
        {0x1b74u, 0x09u}, {0x1b78u, 0x91u}, {0x1b7cu, 0xb7u}, {0x1b80u, 0xaau}, {0x1ba0u, 0x04u}, {0x1ba4u, 0x38u},
        {0x1ba8u, 0x0cu}, {0x1bb0u, 0x10u}, {0x1be4u, 0x14u}, {0x1bf8u, 0x08u}, {0x1ec4u, 0xc4u}, {0x1ec8u, 0x89u},
        {0x1eccu, 0x20u}, {0x1ed8u, 0x13u}, {0x1edcu, 0x21u}, {0x1f88u, 0x55u}, {0x1f90u, 0xe7u}, {0x1f94u, 0x03u},
        {0x1fb0u, 0x0au}, {0x1fc0u, 0x88u}, {0x1fc4u, 0x13u}, {0x1fd0u, 0x0cu}, {0x1fdcu, 0x4bu}, {0x1fecu, 0x10u},
        {0x2118u, 0xf8u}, {0x213cu, 0x07u}, {0x2140u, 0x40u}, {0x2144u, 0x00u}
    };
    uint32_t gpio_in = 0, typec = 0, pcs = 0;

    if (!rd32(c, QUD_SM8750_TLMM_GPIO61_BASE + 4u, &gpio_in) ||
        !rd32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_TYPEC_CTRL, &typec)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    c->diag->lane_reverse = gpio_in & 1u;
    if (!wr32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_TYPEC_CTRL,
              (typec & ~1u) | c->diag->lane_reverse) ||
        !rd32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_TYPEC_CTRL, &typec) ||
        !wr32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_TYPEC_CTRL, typec | 2u)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    /* Assert QMP COM + PCS software reset before programming tables (safe on ESD / hot re-init). */
    if (!wr32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_COM_SW_RESET, 1u) ||
        !wr32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_PCS_SW_RESET, 1u)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    c->p->delay_us(c->p->cookie, 10u);
    for (unsigned i = 0; i < sizeof(qmp_seq) / sizeof(qmp_seq[0]); ++i) {
        if (!wr32(c, QUD_SM8750_SS_PHY_BASE + qmp_seq[i].offset, qmp_seq[i].value)) {
            c->diag->stage = QSM8750_PHY_ERR_IO;
            return 0;
        }
    }
    c->p->delay_us(c->p->cookie, 100u);
    if (!wr32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_COM_SW_RESET, 0u) ||
        !wr32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_PCS_SW_RESET, 0u) ||
        !wr32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_PCS_START, 3u)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    c->p->delay_us(c->p->cookie, 100u);

    for (unsigned i = 0; i < 200u; ++i) {
        if (!rd32(c, QUD_SM8750_SS_PHY_BASE + QMP_OFF_PCS_STATUS, &pcs)) {
            c->diag->stage = QSM8750_PHY_ERR_IO;
            return 0;
        }
        c->diag->final_ss_pcs = pcs;
        if (!(pcs & QMP_PCS_PHYSTATUS)) {
            return 1;
        }
        c->p->delay_us(c->p->cookie, 100u);
    }
    c->diag->suberror = -110;
    if (!set_mask32(c, QUD_SM8750_DWC3_BASE + DWC3_OFF_GUSB3PIPECTL0, 0x40000u, 0x08000000u)) {
        c->diag->stage = QSM8750_PHY_ERR_IO;
        return 0;
    }
    return 1;
}

static int configure_qscratch_and_core(struct phy_ctx *c)
{
    if (!set_mask32(c, QUD_SM8750_QSCRATCH_BASE + QSCRATCH_OFF_HS_PHY_CTRL, 0u, 0x100u)) {
        goto io_err;
    }
    c->p->delay_us(c->p->cookie, 100u);
    if (!set_mask32(c, QUD_SM8750_QSCRATCH_BASE + QSCRATCH_OFF_HS_PHY_CTRL, 0u, 0x1u) ||
        !set_mask32(c, QUD_SM8750_QSCRATCH_BASE + QSCRATCH_OFF_HS_PHY_CTRL, 0u, 0x8u) ||
        !set_mask32(c, QUD_SM8750_QSCRATCH_BASE + QSCRATCH_OFF_HS_PHY_CTRL, 0x200u, 0u)) {
        goto io_err;
    }
    c->p->delay_us(c->p->cookie, 100u);
    if (!set_mask32(c, QUD_SM8750_QSCRATCH_BASE + QSCRATCH_OFF_HS_PHY_CTRL, 0x100u, 0u) ||
        !set_mask32(c, QUD_SM8750_QSCRATCH_BASE + QSCRATCH_OFF_GEN_CFG, 0u, 0x2u) ||
        !set_mask32(c, QUD_SM8750_DWC3_BASE + DWC3_OFF_GCTL, 3u << 12, (2u << 12) | 0x1u) ||
        !set_mask32(c, QUD_SM8750_DWC3_BASE + DWC3_OFF_GUSB3PIPECTL0, 0u, 0x08000400u) ||
        !set_mask32(c, QUD_SM8750_DWC3_BASE + DWC3_OFF_DEV_AUX, 0xffu, 0x5u) ||
        !set_mask32(c, QUD_SM8750_DWC3_BASE + DWC3_OFF_DEV_AUX, 0xff0000u, 0x60000u) ||
        !set_mask32(c, QUD_SM8750_DWC3_BASE + DWC3_OFF_GUCTL1, 0xe00000u, 0x81600000u)) {
        goto io_err;
    }
    return 1;
io_err:
    c->diag->stage = QSM8750_PHY_ERR_IO;
    return 0;
}

QCOM_SM8750_PHY_RESULT QcomSm8750UsbPhyWake(const QCOM_SM8750_PHY_PLATFORM *platform,
                                            QCOM_SM8750_PHY_DIAG *diag)
{
    QCOM_SM8750_PHY_DIAG local = {0};
    struct phy_ctx ctx = {platform, diag ? diag : &local};
    uint32_t dctl = 0, dsts = 0;

    *ctx.diag = local;
    if (!platform || !platform->read32 || !platform->write32 || !platform->delay_us) {
        ctx.diag->stage = QSM8750_PHY_ERR_ARG;
        return QSM8750_PHY_ERR_ARG;
    }
    if (!enable_power_rails(&ctx) ||
        !enable_clocks_and_resets(&ctx)) {
        return (QCOM_SM8750_PHY_RESULT)ctx.diag->stage;
    }
    if (!rd32(&ctx, QUD_SM8750_DWC3_BASE + DWC3_OFF_DCTL, &dctl) ||
        !rd32(&ctx, QUD_SM8750_DWC3_BASE + DWC3_OFF_DSTS, &dsts)) {
        ctx.diag->stage = QSM8750_PHY_ERR_IO;
        return QSM8750_PHY_ERR_IO;
    }
    if (dctl & DWC3_DCTL_RUN_STOP) {
        if (!wr32(&ctx, QUD_SM8750_DWC3_BASE + DWC3_OFF_DCTL, dctl & ~DWC3_DCTL_RUN_STOP)) {
            ctx.diag->stage = QSM8750_PHY_ERR_IO;
            return QSM8750_PHY_ERR_IO;
        }
        for (unsigned i = 0; i < 500u; ++i) {
            if (!rd32(&ctx, QUD_SM8750_DWC3_BASE + DWC3_OFF_DSTS, &dsts)) {
                ctx.diag->stage = QSM8750_PHY_ERR_IO;
                return QSM8750_PHY_ERR_IO;
            }
            if (dsts & DWC3_DSTS_DEVCTRLHLT) {
                break;
            }
            platform->delay_us(platform->cookie, 10u);
        }
        (void)rd32(&ctx, QUD_SM8750_DWC3_BASE + DWC3_OFF_DCTL, &dctl);
    }
    if ((dctl & DWC3_DCTL_RUN_STOP) || !(dsts & DWC3_DSTS_DEVCTRLHLT)) {
        ctx.diag->stage = QSM8750_PHY_ERR_NOT_HALTED;
        return QSM8750_PHY_ERR_NOT_HALTED;
    }

    (void)rd32(&ctx, QUD_SM8750_DWC3_BASE + DWC3_OFF_GUSB2PHYCFG0, &ctx.diag->init_gusb2);
    (void)rd32(&ctx, QUD_SM8750_DWC3_BASE + DWC3_OFF_GUSB3PIPECTL0, &ctx.diag->init_pipe);
    (void)rd32(&ctx, QUD_SM8750_HS_PHY_BASE + M31_OFF_UTMI_CTRL5, &ctx.diag->init_hs_por);
    (void)rd32(&ctx, QUD_SM8750_SS_PHY_BASE + QMP_OFF_PCS_STATUS, &ctx.diag->init_ss_pcs);
    (void)rd32(&ctx, QUD_SM8750_GCC_BASE + GCC_PIPE_CBCR, &ctx.diag->init_pipe_cbcr);

    if (!init_m31_hs_phy(&ctx) ||
        !init_qmp_ss_phy(&ctx) ||
        !configure_qscratch_and_core(&ctx)) {
        return (QCOM_SM8750_PHY_RESULT)ctx.diag->stage;
    }

    if (!set_mask32(&ctx, QUD_SM8750_DWC3_BASE + DWC3_OFF_GUSB2PHYCFG0,
                    DWC3_GUSB2_SUSPHY | DWC3_GUSB2_ENBLSLPM, 0u) ||
        !set_mask32(&ctx, QUD_SM8750_DWC3_BASE + DWC3_OFF_GUSB3PIPECTL0,
                    ctx.diag->suberror == 0 ? DWC3_GUSB3_SUSPHY : 0u,
                    ctx.diag->suberror == 0 ? 0u : DWC3_GUSB3_SUSPHY)) {
        ctx.diag->stage = QSM8750_PHY_ERR_IO;
        return QSM8750_PHY_ERR_IO;
    }
    platform->delay_us(platform->cookie, 1000u);

    for (unsigned i = 0; i < 50u; ++i) {
        if (!rd32(&ctx, QUD_SM8750_GCC_BASE + GCC_PIPE_CBCR, &ctx.diag->final_pipe_cbcr)) {
            break;
        }
        if (!(ctx.diag->final_pipe_cbcr & (1u << 31))) {
            break;
        }
        platform->delay_us(platform->cookie, 100u);
    }

    ctx.diag->stage = QSM8750_PHY_OK;
    return QSM8750_PHY_OK;
}

int QcomSm8750UsbSsReady(const QCOM_SM8750_PHY_DIAG *diag)
{
    if (!diag) {
        return 0;
    }
    if (diag->stage != QSM8750_PHY_OK || diag->suberror != 0) {
        return 0;
    }
    if ((diag->final_ss_pcs & QMP_PCS_PHYSTATUS) != 0u) {
        return 0;
    }
    if ((diag->final_pipe_cbcr & (1u << 31)) != 0u) {
        return 0;
    }
    return 1;
}
