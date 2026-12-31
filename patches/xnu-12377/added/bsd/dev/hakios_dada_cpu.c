/*
 * The Xiaomi 15's (dada, SM8750) CPU clocks. The CPUCP firmware sets them; Android asks it over SCMI (Arm's System
 * Control and Management Interface, performance protocol 0x13) on the "cpucp" mailbox: dada's device tree
 * qcom,scmi (mboxes cpucp channel 0 to send), the request area cpu_scp_lpri at 0x17b4e000 (arm,scmi-shmem), the
 * doorbell in cpucp's "tx" registers at 0x17830000 (Linux qcom-cpucp-mbox.c: 0x100 + channel * 8). Nobody asks
 * when this kernel runs, so the cores stay at whatever the boot loader left them at.
 *
 * Done as Data A Live does it for SM8850 (ShueiTsuki/data-a-live wsl/pandora_cpu.c, the same firmware family):
 *   dadacpu=1  a look: the protocol, its domains, their levels and limits, the level now, and each domain's clock
 *              as measured on its first running CPU (a chain of dependent adds)
 *   dadacpu=2  ... and every domain set to its sustained level (the highest that is not a boost level), measured
 *              again: the system's speed until there is a governor
 *   dadacpu=3  ... and the governor (governor_thread below): each domain follows its busiest CPU, the 3D core
 *              follows its own work, and both are held down when the SoC is hot
 *   dadamemlat=1  (with any of these, or alone) CPUCP's own memory governor configured from dada's tree and started
 *              before the governor: DDR, LLCC and DDR's QoS level follow the CPUs (memlat_start below); off by default
 */
#include <kern/clock.h>
#include <kern/processor.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/hakios_rpmh.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

#define say(...) redwood_tl("dcpu: " __VA_ARGS__)
extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern processor_t thread_bind(processor_t processor);
extern processor_t cpu_to_processor(int cpu);
extern unsigned int ml_get_cpu_count(void);
extern wait_result_t thread_block(thread_continue_t continuation);
extern const char *hakios_soc_device(void);

static bool
is_nx789j_board(void)
{
	const char *dev = hakios_soc_device();

	return dev != NULL && strcmp(dev, "nx789j") == 0;
}

/* ---- Pure v58-w6 NX789J DDR cmdline-diet default helper (host-testable, FP_ARITH=0) ---------- */
#define NX789J_DDR_DEF_ACTIVE_IB        0x2000u
#define NX789J_DDR_DEF_IDLE_IB          0x600u
#define NX789J_DDR_DEF_DARK_IB          0x200u

static inline uint32_t
dada_cpu_stage_resolve(bool has_arg, uint32_t arg_stage, bool nx789j)
{
	return has_arg ? arg_stage : (nx789j ? 3u : 0u);
}

static inline uint32_t
dada_cpu_ddr_boot_ib(bool nx789j, bool memlat_on, bool active_explicit, uint32_t active_arg)
{
	if (!active_explicit && memlat_on) {
		return 0u;
	}
	return active_explicit ? active_arg : (nx789j ? NX789J_DDR_DEF_ACTIVE_IB : 0x1000u);
}

static inline void
dada_cpu_ddr_gov_resolve(bool nx789j, bool wifi_on,
    bool active_explicit, uint32_t active_arg,
    bool idle_explicit, uint32_t idle_arg,
    bool dark_explicit, uint32_t dark_arg,
    uint32_t *active_out, uint32_t *idle_out, uint32_t *dark_out, bool *dynamic_out)
{
	uint32_t act = active_explicit ? active_arg : (nx789j ? NX789J_DDR_DEF_ACTIVE_IB : 0x1000u);
	uint32_t idl = idle_explicit ? idle_arg : (nx789j ? NX789J_DDR_DEF_IDLE_IB : 0x200u);
	uint32_t drk = dark_explicit ? dark_arg : (nx789j ? NX789J_DDR_DEF_DARK_IB : 0x400u);
	bool idle_en = idle_explicit || nx789j;

	if (wifi_on && idle_en && idl < 0x600u) {
		idl = 0x600u;           /* keep PCIe/Wi-Fi DMA floor safe */
	}
	*active_out = act;
	*idle_out = idl;
	*dark_out = drk;
	*dynamic_out = (!wifi_on || idle_en) && act != 0u && idl < act;
}
/* ---- End pure v58-w6 NX789J DDR cmdline-diet default helper ---------------------------------- */

#define CPUCP_TX_PHYS           0x17830000UL
#define SCMI_SHMEM_PHYS         0x17b4e000UL
#define SCMI_PERF               0x13u
#define SCMI_QCOM               0x80u           /* Qualcomm's generic vendor protocol: dt qcom,scmi protocol@80 */

static vm_offset_t mbox, shmem;
static uint32_t token;

static inline uint32_t
rd(vm_offset_t a)
{
	return *(volatile uint32_t *)a;
}

static inline void
wr(vm_offset_t a, uint32_t v)
{
	*(volatile uint32_t *)a = v;
}

/*
 * one SCMI command to protocol proto, polled (shared memory: status +4, flags +0x10, length +0x14, header +0x18,
 * payload +0x1c). Every protocol shares the one channel (dt: protocol@80 has no shmem or mboxes of its own), and
 * only cpu_thread -- which becomes the governor -- ever calls this, so commands never overlap.
 */
static int
scmi(uint32_t proto, uint32_t msg, const uint32_t *in, uint32_t nin, uint32_t *out, uint32_t maxout, uint32_t *nout)
{
	uint64_t deadline;
	uint32_t t, len, words;

	*nout = 0;
	clock_interval_to_deadline(30, NSEC_PER_MSEC, &deadline);
	while (!(rd(shmem + 4) & 1)) {
		if (mach_absolute_time() > deadline) {
			return -1;
		}
		__builtin_arm_yield();
	}
	t = (++token) & 0x3ff;
	wr(shmem + 4, 0);
	wr(shmem + 0x10, 0);
	wr(shmem + 0x14, 4 + nin * 4);
	wr(shmem + 0x18, (msg & 0xff) | (proto & 0xff) << 10 | t << 18);
	for (uint32_t i = 0; i < nin; i++) {
		wr(shmem + 0x1c + i * 4, in[i]);
	}
	__builtin_arm_dsb(0xf);
	wr(mbox + 0x100 + 4, t | 1);
	wr(mbox + 0x100, t | 1);
	clock_interval_to_deadline(50, NSEC_PER_MSEC, &deadline);
	for (;;) {
		uint32_t st = rd(shmem + 4);

		if ((st & 3) && ((rd(shmem + 0x18) >> 18) & 0x3ff) == t) {
			if (st & 2) {
				return -3;
			}
			break;
		}
		if (mach_absolute_time() > deadline) {
			return -2;
		}
		__builtin_arm_yield();
	}
	len = rd(shmem + 0x14);
	words = len >= 4 ? (len - 4) / 4 : 0;
	words = MIN(words, (0x200u - 0x1c) / 4);
	for (uint32_t i = 0; i < words && i < maxout; i++) {
		out[i] = rd(shmem + 0x1c + i * 4);
	}
	*nout = MIN(words, maxout);
	return 0;
}

/*
 * MEMLAT (boot-arg dadamemlat=1). Nothing scales the memory while this kernel runs: DDR, the last-level cache (LLCC) and
 * DDR's QoS level stay where the boot left them, or at the one static vote further down (dadaddr). Linux (Sibi Sankar's
 * "QCOM SCMI Generic Vendor Extensions": PATCH V4 for x1e80100, RFC v7 for Glymur/Hamoa, June 2026) hands that job to
 * CPUCP instead: through Qualcomm's generic vendor protocol (0x80) it describes, once, the memory groups, which CPUs each
 * monitor watches and a CPU-clock -> memory-clock table per monitor, then starts the "MEMLAT" algorithm; from then on
 * CPUCP samples the CPUs' counters every few ms and votes DDR / LLCC / DDR_QOS itself. No thread or polling here.
 *
 * Every vendor command is ext_id (0), the algorithm string "MEMLAT" (0x4d454d4c4154: low word, high word), a param_id
 * and that parameter's payload; the answer is an SCMI status (and for GET_PARAM the value after it). The sequence and
 * the payloads are the reference client's (qcom_scmi_memlat_client.c in V4, scmi-qcom-memlat-devfreq.c in v7):
 *   SET_PARAM 18 COMMON_EV_MAP   { 5 events, hw 0xff, instructions, cycles, const cycles, fe stall, be stall }
 *   for each group:
 *     SET_PARAM 16 SET_MEM_GROUP { CPUs 0xff, hw, 0, 0, name[20] all 0 }
 *     SET_PARAM 19 GRP_EV_MAP    { 3 events, hw, miss, writeback, access, 0, 0 }
 *     for each monitor:
 *       SET_PARAM 17 SET_MONITOR { CPUs, hw, type (1: compute), index, name[20] }
 *       SET_PARAM 23 IPM_CEIL    { hw, index, ceiling }
 *       SET_PARAM 32 MON_FREQ_MAP { hw, index, rows, 10 x (u16 CPU MHz | u16 memory MHz or QoS level << 16) }
 *       SET_PARAM 33/34 SET_MIN_FREQ / SET_MAX_FREQ { hw, index, kHz or level }
 *   SET_PARAM 31 SAMPLE_MS { 4 }, SET_PARAM 39 EFFECTIVE_FREQ_METHOD { 1: cycles over the window }
 *   START_ACTIVITY 36 START_TIMER (no payload)
 * (V4 put kHz in the map's u16 memory column, which cannot hold 547000; v7 sends MHz, and its 10-row map: Hamoa's
 * firmware took both V4's 7 rows and v7's 10, so it reads the row count, not the length.)
 *
 * The groups, monitors, CPU lists and tables are dada's own device tree (qcom,memlat: ddr, llcc, ddrqos; the floors and
 * ceilings are the first and last entries of qcom,dcvs's ddr/llcc/ddrqos freq tables). The counter numbers are CPUCP's:
 * dt qcom,pmu qcom,pmu-events-tbl's fourth column -- ARM event 0x08 instructions -> 2, 0x11 cycles -> 0, 0x17 L2 refill
 * -> 4, Qualcomm's 0x1000 -> 8 -- which is Linux's numbering too (EV_CPU_CYCLES 0, EV_INST_RETIRED 2).
 *
 * What dada's tree does NOT give (Android runs memlat on its own CPUs here: every monitor is "qcom,sampling-enabled"),
 * so taken from Linux's x1e80100/Hamoa values: the IPM ceiling, instructions per miss at or under which a CPU counts as
 * waiting on memory -- 20000000, so in practice every CPU counts and the memory follows the CPUs' clocks through the
 * tables (boot-arg dadamlipm=); the sampling period, 4 ms (dadamlms=); DDR_QOS's hw_type, 2 in the protocol's
 * documentation but 3 in dada's qcom,dcvs (dcvs-hw-type: DDR 0, LLCC 1, L3 2, DDRQOS 3) -- 2 first, 3 if 2 is refused.
 */
#define MEMLAT_ALGO             0x4d454d4c4154ull       /* "MEMLAT" */
#define QCOM_SET_PARAM          0x10u
#define QCOM_GET_PARAM          0x11u
#define QCOM_START_ACTIVITY     0x12u
#define ML_SET_MEM_GROUP        16u
#define ML_SET_MONITOR          17u
#define ML_SET_COMMON_EV_MAP    18u
#define ML_SET_GRP_EV_MAP       19u
#define ML_IPM_CEIL             23u
#define ML_SAMPLE_MS            31u
#define ML_MON_FREQ_MAP         32u
#define ML_SET_MIN_FREQ         33u
#define ML_SET_MAX_FREQ         34u
#define ML_GET_CUR_FREQ         35u
#define ML_START_TIMER          36u
#define ML_EFFECTIVE_FREQ       39u
#define ML_MAP_ROWS             10u             /* v7's MAX_MAP_ENTRIES: the map message always carries this many */
#define ML_NONE                 0xffu           /* no counter */
#define ML_GROUPS               3u

static const struct ml_group {
	const char *name;
	uint32_t hw_type, miss_ev, min, max, mons;
	struct ml_mon {
		const char *name;
		uint32_t cpus;          /* bit n: cpu n (qcom,cpulist phandles 0x10..0x17 are cpu@0..7: cluster0 0-5, cluster1 6-7) */
		uint32_t compute;       /* qcom,compute-mon */
		uint32_t rows;
		uint32_t khz[7][2];     /* qcom,cpufreq-memfreq-tbl: CPU kHz, memory kHz (DDR_QOS: level) */
	} mon[4];
} ml_group[ML_GROUPS] = {
	{ "DDR", 0, 8, 547000, 4761000, 4, {
		  { "gold", 0x3f, 0, 6, { { 748800, 547000 }, { 960000, 1353000 }, { 1363200, 1555000 }, { 1785600, 2092000 },
			{ 2572800, 3187000 }, { 3072000, 3686000 } } },
		  { "prime", 0xc0, 0, 7, { { 614400, 547000 }, { 1017600, 1353000 }, { 1689600, 2092000 }, { 2246400, 3187000 },
			{ 2841600, 3686000 }, { 3513600, 4224000 }, { 4185600, 4761000 } } },
		  { "gold-compute", 0xff, 1, 2, { { 2227200, 547000 }, { 4185600, 2092000 } } },
		  { "prime-latfloor", 0xc0, 0, 2, { { 2841600, 547000 }, { 4185600, 4224000 } } } } },
	{ "LLCC", 1, 4, 350000, 1211000, 3, {
		  { "gold", 0x3f, 0, 4, { { 960000, 350000 }, { 1785600, 533000 }, { 2572800, 806000 }, { 3072000, 933000 } } },
		  { "prime", 0xc0, 0, 6, { { 1017600, 350000 }, { 1689600, 533000 }, { 2246400, 806000 }, { 2841600, 933000 },
			{ 3513600, 1066000 }, { 4185600, 1211000 } } },
		  { "gold-compute", 0xff, 1, 2, { { 2227200, 350000 }, { 4185600, 533000 } } } } },
	{ "DDR_QOS", 2, 8, 0, 1, 3, {
		  { "gold", 0xff, 0, 2, { { 2227200, 0 }, { 4185600, 1 } } },
		  { "prime", 0xc0, 0, 2, { { 1689600, 0 }, { 4185600, 1 } } },
		  { "prime-latfloor", 0xc0, 0, 2, { { 2246400, 0 }, { 4185600, 1 } } } } },
};

static uint32_t memlat_on;                      /* boot-arg dadamemlat */
static bool memlat_running, memlat_readback;
static uint32_t ml_hw[ML_GROUPS];               /* the hw_type CPUCP took for each group */
static bool ml_ok[ML_GROUPS];

/* scmi()'s own failures (-1 channel never free, -2 no answer, -3 channel error) and an empty answer, as statuses */
#define ML_NO_ANSWER(r)         (-100 + (r))
#define ML_EMPTY                (-104)

static const char *
scmi_status(int32_t s)
{
	static const char *const names[] = { "SUCCESS", "NOT_SUPPORTED", "INVALID_PARAMETERS", "DENIED", "NOT_FOUND",
		                             "OUT_OF_RANGE", "BUSY", "COMMS_ERROR", "GENERIC_ERROR", "HARDWARE_ERROR", "PROTOCOL_ERROR" };

	if (s <= 0 && s >= -10) {
		return names[-s];
	}
	switch (s) {
	case ML_NO_ANSWER(-1):
		return "no answer (the channel never came free)";
	case ML_NO_ANSWER(-2):
		return "no answer (timed out)";
	case ML_NO_ANSWER(-3):
		return "channel error";
	case ML_EMPTY:
		return "empty answer";
	default:
		return "unknown status";
	}
}

/* one vendor command for "MEMLAT": its status, and the first word after it in *value */
static int32_t
memlat_cmd(uint32_t msg, uint32_t param, const uint32_t *buf, uint32_t n, uint32_t *value)
{
	uint32_t in[4 + 16], out[4], got = 0;
	int r;

	n = MIN(n, 16u);
	in[0] = 0;                                      /* ext_id */
	in[1] = (uint32_t)MEMLAT_ALGO;
	in[2] = (uint32_t)(MEMLAT_ALGO >> 32);
	in[3] = param;
	for (uint32_t i = 0; i < n; i++) {
		in[4 + i] = buf[i];
	}
	r = scmi(SCMI_QCOM, msg, in, 4 + n, out, 4, &got);
	if (r) {
		return ML_NO_ANSWER(r);
	}
	if (got < 1) {
		return ML_EMPTY;
	}
	if (value) {
		*value = got > 1 ? out[1] : 0;
	}
	return (int32_t)out[0];
}

/* SET_PARAM, logged with its payload */
static int32_t
memlat_set(const char *what, uint32_t param, const uint32_t *buf, uint32_t n)
{
	int32_t s = memlat_cmd(QCOM_SET_PARAM, param, buf, n, NULL);
	char words[160];
	int at = 0;

	words[0] = 0;
	for (uint32_t i = 0; i < n && at < (int)sizeof(words) - 12; i++) {
		at += snprintf(words + at, sizeof(words) - (size_t)at, " %x", buf[i]);
	}
	say("memlat: SET_PARAM %u %s {%s }: %s\n", param, what, words, scmi_status(s));
	return s;
}

/* each configured monitor's vote as CPUCP has it now (GET_PARAM 35 GET_CUR_FREQ { hw, index, 0 }), in one line */
static void
memlat_votes(const char *when)
{
	char line[240];
	int at = 0;

	line[0] = 0;
	for (uint32_t g = 0; g < ML_GROUPS; g++) {
		if (!ml_ok[g] || at >= (int)sizeof(line) - 24) {
			continue;
		}
		at += snprintf(line + at, sizeof(line) - (size_t)at, " %s", ml_group[g].name);
		for (uint32_t m = 0; m < ml_group[g].mons && at < (int)sizeof(line) - 16; m++) {
			uint32_t buf[3] = { ml_hw[g], m, 0 }, v = 0;
			int32_t s = memlat_cmd(QCOM_GET_PARAM, ML_GET_CUR_FREQ, buf, 3, &v);

			if (s == 0) {
				at += snprintf(line + at, sizeof(line) - (size_t)at, " %u", ml_group[g].max > 1 ? v / 1000 : v);
			} else {
				at += snprintf(line + at, sizeof(line) - (size_t)at, " (%d)", s);
				if (s <= ML_NO_ANSWER(0)) {
					memlat_readback = false;        /* (a silent channel would hold the governor up 80 ms a call) */
				}
			}
		}
	}
	say("memlat: votes %s, per monitor (MHz; DDR_QOS level):%s\n", when, line);
}

/* configure CPUCP's memlat from dada's tree and start it; once, from cpu_thread, before the governor */
static void
memlat_start(void)
{
	uint32_t out[4], n = 0, in[1], buf[16], ipm = 20000000, sample_ms = 4, groups = 0, version, method = 1;
	const char *msgs[4] = { "?", "?", "?", "?" };
	char what[48];
	int32_t s;
	int r;

	PE_parse_boot_argn("dadamlipm", &ipm, sizeof(ipm));
	PE_parse_boot_argn("dadamlms", &sample_ms, sizeof(sample_ms));

	/* the protocol: there at all, and which of its commands this firmware has */
	r = scmi(SCMI_QCOM, 0, NULL, 0, out, 4, &n);
	if (r || n < 2 || out[0] != 0) {
		say("memlat: vendor protocol 0x80: no version (%d, %u words, status %s); memlat not started\n", r, n,
		    n ? scmi_status((int32_t)out[0]) : "-");
		return;
	}
	version = out[1];
	r = scmi(SCMI_QCOM, 1, NULL, 0, out, 4, &n);
	say("memlat: vendor protocol 0x80 version %#x (Linux knows 0x10000), attributes %#x (%d, status %s: %u algorithm "
	    "strings, %u agents)\n", version, n > 1 ? out[1] : 0, r, n ? scmi_status((int32_t)out[0]) : "-",
	    n > 1 ? out[1] & 0xff : 0, n > 1 ? (out[1] >> 8) & 0xff : 0);
	for (uint32_t m = 0; m < 4; m++) {
		in[0] = QCOM_SET_PARAM + m;
		r = scmi(SCMI_QCOM, 2, in, 1, out, 4, &n);
		msgs[m] = r ? scmi_status(ML_NO_ANSWER(r)) : n ? scmi_status((int32_t)out[0]) : "empty answer";
	}
	say("memlat: PROTOCOL_MESSAGE_ATTRIBUTES: SET_PARAM %s, GET_PARAM %s, START_ACTIVITY %s, STOP_ACTIVITY %s\n",
	    msgs[0], msgs[1], msgs[2], msgs[3]);

	/* the counters every sample reads on every CPU: instructions 2, cycles 0, the rest none (V4's choice) */
	buf[0] = 5;
	buf[1] = ML_NONE;
	buf[2] = 2;
	buf[3] = 0;
	buf[4] = buf[5] = buf[6] = ML_NONE;
	if (memlat_set("COMMON_EV_MAP", ML_SET_COMMON_EV_MAP, buf, 7) != 0) {
		say("memlat: CPUCP took no common events; memlat not started\n");
		return;
	}

	for (uint32_t g = 0; g < ML_GROUPS; g++) {
		const struct ml_group *grp = &ml_group[g];

		ml_hw[g] = grp->hw_type;
		for (;;) {
			memset(buf, 0, sizeof(buf));
			buf[0] = 0xff;                  /* every CPU may feed the group (v7: cpu_possible_mask) */
			buf[1] = ml_hw[g];
			snprintf(what, sizeof(what), "SET_MEM_GROUP %s hw %u", grp->name, ml_hw[g]);
			s = memlat_set(what, ML_SET_MEM_GROUP, buf, 9);
			if (s != 0 && g == 2 && ml_hw[g] == 2) {
				ml_hw[g] = 3;           /* (dada's dcvs-hw-type for DDRQOS) */
				continue;
			}
			break;
		}
		if (s != 0) {
			continue;
		}
		buf[0] = 3;
		buf[1] = ml_hw[g];
		buf[2] = grp->miss_ev;
		buf[3] = buf[4] = ML_NONE;              /* no writeback or access counters */
		buf[5] = buf[6] = 0;
		snprintf(what, sizeof(what), "GRP_EV_MAP %s", grp->name);
		if (memlat_set(what, ML_SET_GRP_EV_MAP, buf, 7) != 0) {
			continue;                       /* (a group without its miss counter cannot vote) */
		}
		ml_ok[g] = true;
		groups++;
		for (uint32_t m = 0; m < grp->mons; m++) {
			const struct ml_mon *mon = &grp->mon[m];
			char name[20] = { 0 };

			buf[0] = mon->cpus;
			buf[1] = ml_hw[g];
			buf[2] = mon->compute;
			buf[3] = m;
			strlcpy(name, mon->name, sizeof(name));
			memcpy(&buf[4], name, sizeof(name));
			snprintf(what, sizeof(what), "SET_MONITOR %s %s", grp->name, mon->name);
			if (memlat_set(what, ML_SET_MONITOR, buf, 9) != 0) {
				continue;
			}
			buf[0] = ml_hw[g];
			buf[1] = m;
			buf[2] = mon->compute ? 0 : ipm;
			snprintf(what, sizeof(what), "IPM_CEIL %s %s", grp->name, mon->name);
			(void)memlat_set(what, ML_IPM_CEIL, buf, 3);
			memset(buf, 0, sizeof(buf));
			buf[0] = ml_hw[g];
			buf[1] = m;
			buf[2] = mon->rows;
			for (uint32_t i = 0; i < mon->rows && i < ML_MAP_ROWS; i++) {
				uint32_t mem = grp->max > 1 ? mon->khz[i][1] / 1000 : mon->khz[i][1];

				buf[3 + i] = (mon->khz[i][0] / 1000) | mem << 16;
			}
			snprintf(what, sizeof(what), "MON_FREQ_MAP %s %s", grp->name, mon->name);
			(void)memlat_set(what, ML_MON_FREQ_MAP, buf, 3 + ML_MAP_ROWS);
			buf[0] = ml_hw[g];
			buf[1] = m;
			buf[2] = grp->min;
			snprintf(what, sizeof(what), "SET_MIN_FREQ %s %s", grp->name, mon->name);
			(void)memlat_set(what, ML_SET_MIN_FREQ, buf, 3);
			buf[2] = grp->max;
			snprintf(what, sizeof(what), "SET_MAX_FREQ %s %s", grp->name, mon->name);
			(void)memlat_set(what, ML_SET_MAX_FREQ, buf, 3);
		}
	}
	if (groups == 0) {
		say("memlat: CPUCP took no memory group; memlat not started\n");
		return;
	}
	(void)memlat_set("SAMPLE_MS", ML_SAMPLE_MS, &sample_ms, 1);
	(void)memlat_set("EFFECTIVE_FREQ_METHOD", ML_EFFECTIVE_FREQ, &method, 1);
	s = memlat_cmd(QCOM_START_ACTIVITY, ML_START_TIMER, NULL, 0, NULL);
	say("memlat: START_ACTIVITY %u START_TIMER: %s; %u of %u groups configured\n", ML_START_TIMER, scmi_status(s),
	    groups, ML_GROUPS);
	memlat_running = s == 0;
	if (memlat_running) {
		memlat_readback = true;
		delay_for_interval(1000, NSEC_PER_MSEC);
		memlat_votes("1 s after the start");
	}
}

static uint32_t
clock_here_mhz(void)
{
	uint64_t span, start, now, x = 1, rounds = 0, ns;

	nanoseconds_to_absolutetime(10 * NSEC_PER_MSEC, &span);
	start = mach_absolute_time();
	do {
		for (int i = 0; i < 1000; i++) {
			__asm__ volatile ("add %0, %0, #1\n add %0, %0, #1\n add %0, %0, #1\n add %0, %0, #1\n"
                                          "add %0, %0, #1\n add %0, %0, #1\n add %0, %0, #1\n add %0, %0, #1\n"
                                          "add %0, %0, #1\n add %0, %0, #1\n add %0, %0, #1\n add %0, %0, #1\n"
                                          "add %0, %0, #1\n add %0, %0, #1\n add %0, %0, #1\n add %0, %0, #1\n" : "+r"(x));
		}
		rounds += 1000;
		now = mach_absolute_time();
	} while (now - start < span);
	absolutetime_to_nanoseconds(now - start, &ns);
	return ns ? (uint32_t)(rounds * 16 * 1000 / ns) : 0;
}

static uint32_t
clock_on(int cpu)
{
	processor_t p = cpu_to_processor(cpu);
	uint32_t mhz;

	if (p == PROCESSOR_NULL) {
		return 0;
	}
	thread_bind(p);
	thread_block(THREAD_CONTINUE_NULL);
	mhz = clock_here_mhz();
	thread_bind(PROCESSOR_NULL);
	thread_block(THREAD_CONTINUE_NULL);
	return mhz;
}

static struct {
	uint32_t levels, sustained_khz, hw_sustained, top_sustained, now;
	uint32_t khz[64];
} dom[4];
static uint32_t domains;

/* Runtime CPU performance profile & telemetry (0 B cmdline growth; default profile 0 = balanced). */
static volatile int      g_cpu_profile;            /* 0=balanced(2.4G), 1=perf(3.07/3.53G), 2=gaming(3.53/4.09G) */
static volatile uint32_t g_cpu_max_khz_override;   /* 0=profile default, else explicit Perf cap in kHz */
static volatile uint32_t g_prime_max_khz_override; /* 0=profile default, else explicit Prime cap in kHz */
static volatile bool     g_prime_bias_explicit;    /* false=auto-couple with profile, true=explicit sysctl */
static volatile uint32_t g_cpu_cfg_gen;
static volatile int32_t  g_soc_temp_dc = -2730;    /* hottest SoC TSENS in deci-C, -2730 until ready */
static volatile int32_t  g_gpu_temp_dc = -2730;
static volatile uint32_t g_stat_perf_khz, g_stat_perf_cap_khz, g_stat_perf_busy;
static volatile uint32_t g_stat_prime_khz, g_stat_prime_cap_khz, g_stat_prime_busy;
static volatile uint32_t g_stat_gpu_mhz, g_stat_gpu_cap_mhz, g_stat_gpu_busy;
static volatile uint32_t g_stat_gpu_avg_busy, g_stat_gpu_ema_busy;
static volatile uint32_t g_stat_perf_ema, g_stat_prime_ema, g_stat_quiet_light;
static volatile uint32_t g_stat_perf_demand_mhz, g_stat_prime_demand_mhz;
static volatile uint32_t g_stat_ddr_ib;
static volatile uint32_t g_stat_gov_sleep_ms = 20u; /* v58-w10: active governor sleep cadence (ms) */
static volatile int      g_gov_eff = 1;            /* 0=v27 legacy, 1=v28/v54 balanced bright eff, 2=eco */
static volatile int      g_gpu_bright_slumber = 2; /* 0=off, 1=idle_bw only, 2=idle_bw+IFPC slumber (v54 default) */
static volatile int      g_batt_therm_en = 1;      /* 0=off, 1=closed-loop battery/chassis thermal guard (v54 default) */
static volatile int32_t  g_batt_temp_dc = -2730;   /* ADSP battmgr raw_batt_deci_c (-2730 until ready) */
static volatile int32_t  g_batt_cap_c = -273;      /* iOS battmgr_tempcap-clamped batt_c (-273 until ready) */
static volatile uint32_t g_batt_therm_lvl;         /* 0=normal, 1=warm(>=41.5C NX789J), 2=hot(>=43.5C), 3=crit(>=45.5C) */
static volatile uint64_t g_stat_gpu_bright_slumbers;
static volatile bool     g_gov_running;
static uint32_t          g_gov_wake_event;
static volatile uint32_t g_gov_touch_pending;
static volatile uint32_t g_gov_panel_wake_pending;
static volatile uint32_t g_gov_gpu_burst_pending;
static volatile uint64_t g_gov_gpu_burst_last_abs;
static volatile uint32_t g_gov_boost_armed;
static volatile uint64_t g_stat_touch_wakes;
static volatile int      g_cl5_backoff_en = 1;     /* 0=v54 legacy, 1=Wave-22 bright CL5 DENIED-storm backoff */
static volatile uint32_t g_stat_cl5_backoff_lvl;   /* active bright CL5 storm backoff tier (0..3) */
static volatile uint64_t g_stat_cl5_backoff_trips; /* total Wave-22 bright CL5 backoff activations */
static volatile uint64_t g_stat_touch_dark_ignored;/* dark-screen stray touch hints dropped before PSCI/idle clobber */
static volatile uint32_t g_stat_cl5_busy_inh;      /* active Wave-24 bright high-concurrency CL5 inhibit */
static volatile uint64_t g_stat_prime_ramp_damps;  /* total Wave-24 non-touch Prime ramp/thermal dampings */
static volatile uint32_t g_stat_dark_cl5_inh;      /* active Wave-25 dark high-concurrency/burst CL5 inhibit */
static volatile uint64_t g_stat_dark_cl5_trips;    /* total Wave-25 dark CL5 inhibit activations */
static volatile uint64_t g_stat_boot_therm_caps;   /* total Wave-25 cold-boot/passive thermal soft-cap hits */
static volatile uint64_t g_stat_ddr_steps;         /* total Wave-26 smooth DDR IB step-down/filter actions */
static volatile int      g_thermal_running;        /* kern.redwood.thermal_running (default 0: zero 1Hz dark wakeup) */
static volatile int      g_thermal_pressure;       /* kern.redwood.thermal_pressure (iOS OSThermalPressureLevel 0..4) */
static volatile uint32_t g_stat_compute_burst;     /* v58-w46: active WALT sustained compute-burst flag */
static volatile uint32_t g_stat_gpu_bridge;        /* v58-w54: sustained Ring-1 GPU compute-bridge active flag */
static volatile int      g_prime_turbo_en = 1;     /* v58-w47: 0=clamp hw_sustained (4.09G), 1=cool 1T 4.32G */
static volatile uint32_t g_ddr_peak_ib = 0x3fffu;  /* v58-w47: peak MC0/SH0 IB under heavy Prime/GPU burst */
static volatile uint32_t g_stat_prime_max_opp_khz; /* v58-w47: highest SCMI OPP kHz reported for domain 1 */
static volatile uint32_t g_stat_prime_turbo_hits;  /* v58-w47: ticks where 1T >hw_sustained OPP succeeded */
static volatile int      g_dark_cap_en = 1;        /* v58-w49: 0=off, 1=dark-standby Oryon sweet-spot cap */
static volatile uint64_t g_stat_dark_caps;         /* v58-w49: dark-standby CPU clock cap clamp hits */
static volatile int      g_gpu_therm_v78 = 1;      /* v78: 0=v68/v70 legacy, 1=SM8750-aligned GPU therm/bridge/DDR/tpress */
static volatile int      g_gpu_feed_floor = 1;     /* v78: 0=w23e legacy, 1=GPU-sustained CPU submission-feed floor */
static volatile int      g_therm_smooth_w66 = 1;   /* w66: 0=w30 3-tier legacy, 1=stock 6-tier smooth + 500ms slew */
static volatile uint32_t g_stat_therm_tier_w66;    /* w66: active smooth chassis thermal tier (0..6) */
static volatile uint32_t g_stat_slew_p0_khz_w66;   /* w66: active slewed Perf battery thermal cap kHz (0=unthrottled) */
static volatile uint32_t g_stat_slew_p1_khz_w66;   /* w66: active slewed Prime battery thermal cap kHz (0=unthrottled) */
static volatile uint32_t g_stat_slew_gpu_mhz_w66;  /* w66: active slewed GPU battery thermal cap MHz (0=unthrottled) */
static volatile uint64_t g_stat_slew_steps_w66;    /* w66: total smooth +/-1 OPP thermal cap glide steps */
static volatile uint64_t g_stat_dark_p2_caps_w66;  /* w66: dark-standby profile=2 efficiency cap hits */
static volatile int      g_game_pace_w73 = 1;      /* w73: 0=v78/w66 legacy, 1=30/60/90/120 FPS paced GPU/DDR/CPU/therm */
static volatile uint32_t g_stat_gp_cap_idx_w73;    /* w73: active frame-paced GPU OPP ceiling index (0=unthrottled) */
static volatile uint32_t g_stat_gp_cap_mhz_w73;    /* w73: active frame-paced GPU OPP ceiling MHz (0=unthrottled) */
static volatile uint32_t g_stat_gp_band_w73;       /* w73: locked FPS band (0/30/60/90/120) */
static volatile uint32_t g_stat_gp_fps10_w73;      /* w73: last measured presented FPS * 10 */
static volatile uint32_t g_stat_gp_wait_us_w73;    /* w73: last measured mean GPU fence wait us/frame */
static volatile uint64_t g_stat_gp_ddr_saved_w73;  /* w73: ticks where peak 0x3fff DDR was relaxed to active_ib */
static volatile uint64_t g_stat_gp_cpu_saved_w73;  /* w73: ticks where CPU GPU-feed floor was scaled to real demand */
static volatile uint64_t g_stat_gp_releases_w73;   /* w73: fast/window upward releases on load or FPS pressure */
static volatile int      g_cpu_full_headroom_w80 = 1; /* w80: 0=legacy static profile=1 cap, 1=generic on-demand full headroom */
static volatile uint64_t g_stat_w80_perf_unlocks;  /* w80: ticks where Perf unlocked 3.07 -> 3.53 GHz on compute_burst */
static volatile uint64_t g_stat_w80_prime_unlocks; /* w80: ticks where Prime unlocked 3.51 -> 4.09/4.20/4.32 GHz */
static volatile uint64_t g_stat_w80_ddr_kept;      /* w80: ticks where pure-CPU compute_burst kept peak 0x3fff DDR */

static inline bool dada_cpu_touch_hint_allowed_w22(bool gov_running, bool panel_dark);
static inline bool dada_gpu_burst_sched_lease_allowed_w32(bool gov_running, bool panel_dark,
    int thermal_pressure, uint32_t batt_therm_lvl);

void hakios_dada_cpu_panel_wake(void);

void
hakios_dada_cpu_panel_wake(void)
{
	if (!__atomic_load_n(&g_gov_running, __ATOMIC_ACQUIRE)) {
		return;
	}
	if (__atomic_exchange_n(&g_gov_panel_wake_pending, 1u, __ATOMIC_ACQ_REL) == 0u) {
		thread_wakeup((event_t)&g_gov_wake_event);
	}
}

void hakios_dada_cpu_touch_hint(void);

void
hakios_dada_cpu_touch_hint(void)
{
	extern void hakios_psci_set_interactive(bool interactive, bool dark) __attribute__((weak));
	extern void hakios_cpu_idle_set_quiet_light(bool quiet_light) __attribute__((weak));
	extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
	bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());

	/* Wave-22: ignore stray dark-screen touch IRQs so panel_dark & 600us C4 floor are never clobbered. */
	if (!dada_cpu_touch_hint_allowed_w22(__atomic_load_n(&g_gov_running, __ATOMIC_ACQUIRE), panel_dark)) {
		if (panel_dark) {
			__atomic_add_fetch(&g_stat_touch_dark_ignored, 1ull, __ATOMIC_RELAXED);
		}
		return;
	}
	/* v56: immediately clear quiet-bright Prime drain before scheduler places touch UI threads. */
	if (hakios_cpu_idle_set_quiet_light != NULL) {
		hakios_cpu_idle_set_quiet_light(false);
	}
	/* Wave-5: keep cores in sub-1us WFI (defer 26k/s EL3 SMC C4) immediately on touch arrival. */
	if (hakios_psci_set_interactive != NULL) {
		hakios_psci_set_interactive(true, false);
	}
	/* Fast 2-instruction check: only wake governor early when clocks/GPU/DDR are below boost floor. */
	if (!__atomic_load_n(&g_gov_boost_armed, __ATOMIC_ACQUIRE)) {
		return;
	}
	if (__atomic_exchange_n(&g_gov_touch_pending, 1u, __ATOMIC_ACQ_REL) == 0u) {
		thread_wakeup((event_t)&g_gov_wake_event);
	}
}

void hakios_dada_cpu_gpu_burst_hint(void);

void
hakios_dada_cpu_gpu_burst_hint(void)
{
	extern void hakios_cpu_idle_set_quiet_light(bool quiet_light) __attribute__((weak));
	extern void hakios_cpu_idle_set_gpu_burst(bool active) __attribute__((weak));
	extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
	bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());

	if (!dada_cpu_touch_hint_allowed_w22(__atomic_load_n(&g_gov_running, __ATOMIC_ACQUIRE), panel_dark)) {
		return;
	}
	__atomic_store_n(&g_gov_gpu_burst_last_abs, mach_absolute_time(), __ATOMIC_RELEASE);
	if (hakios_cpu_idle_set_quiet_light != NULL) {
		hakios_cpu_idle_set_quiet_light(false);
	}
	if (hakios_cpu_idle_set_gpu_burst != NULL) {
		int tpress = __atomic_load_n(&g_thermal_pressure, __ATOMIC_RELAXED);
		uint32_t blvl = (__atomic_load_n(&g_batt_therm_en, __ATOMIC_RELAXED) != 0)
		    ? __atomic_load_n(&g_batt_therm_lvl, __ATOMIC_RELAXED) : 0u;
		if (dada_gpu_burst_sched_lease_allowed_w32(true, panel_dark, tpress, blvl)) {
			hakios_cpu_idle_set_gpu_burst(true);
		}
	}
	if (__atomic_exchange_n(&g_gov_gpu_burst_pending, 1u, __ATOMIC_ACQ_REL) == 0u) {
		thread_wakeup((event_t)&g_gov_wake_event);
	}
}

int hakios_dada_cpu_soc_temp_dc(void);

int
hakios_dada_cpu_soc_temp_dc(void)
{
	return (int)g_soc_temp_dc;
}

int hakios_dada_cpu_gpu_temp_dc(void);

int
hakios_dada_cpu_gpu_temp_dc(void)
{
	return (int)g_gpu_temp_dc;
}

uint32_t hakios_dada_cpu_gpu_busy_pct(void);

uint32_t
hakios_dada_cpu_gpu_busy_pct(void)
{
	return __atomic_load_n(&g_stat_gpu_busy, __ATOMIC_RELAXED);
}

bool hakios_dada_cpu_gpu_therm_v78_enabled(void);

bool
hakios_dada_cpu_gpu_therm_v78_enabled(void)
{
	return __atomic_load_n(&g_gpu_therm_v78, __ATOMIC_ACQUIRE) != 0;
}

bool hakios_dada_cpu_gaming_active(void);

bool
hakios_dada_cpu_gaming_active(void)
{
	extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
	if (!__atomic_load_n(&g_gov_running, __ATOMIC_ACQUIRE)) {
		return false;
	}
	if (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off()) {
		return false;
	}
	return (__atomic_load_n(&g_cpu_profile, __ATOMIC_RELAXED) == 2) ||
	    (__atomic_load_n(&g_stat_gpu_bridge, __ATOMIC_RELAXED) != 0u);
}

/* ---- Pure CPU profile & ceiling calculation (host-testable, FP_ARITH=0) ------------------------- */

/*
 * Wave-7/v20 default interactive boot profile:
 *   - Default profile 1 (Perf 3.07 GHz / Prime 3.53 GHz, 90/83/98 C smooth thermal step-down +
 *     95 C ANY_TOO_HOT backstop) eliminates the 2.40/2.25 GHz ceiling saturation observed in v19-x
 *     while keeping passive (fan-off) thermals safely controlled 30 C below SM8750 DT 120 C.
 *   - Overridable at boot via boot-arg dadacpu_profile=0|1|2 and at runtime via
 *     sysctl hw.nx789j_cpu_profile=0|1|2.
 */
static inline int
dada_cpu_default_boot_profile(bool has_boot_arg, uint32_t boot_arg_val)
{
	if (!has_boot_arg) {
		return 1;
	}
	if (boot_arg_val > 2u) {
		return 2;
	}
	return (int)boot_arg_val;
}

struct dada_cpu_profile_cfg {
	uint32_t perf_max_khz;
	uint32_t prime_max_khz;
	int32_t  cpu_hot_dc;
	int32_t  cpu_cool_dc;
	int32_t  cpu_too_hot_dc;
};

static void
dada_cpu_profile_params(int profile, uint32_t boot_max_khz, uint32_t override_perf_khz,
    uint32_t override_prime_khz, int32_t base_hot_dc, int32_t base_cool_dc,
    int32_t base_too_hot_dc, bool split_therm, struct dada_cpu_profile_cfg *out)
{
	int32_t def_hot = split_therm ? (base_hot_dc + 100) : base_hot_dc;
	int32_t def_cool = split_therm ? (base_cool_dc + 100) : base_cool_dc;
	int32_t def_too = split_therm ? (base_too_hot_dc + 100) : base_too_hot_dc;

	if (profile == 2) {
		/* Gaming / active-cooled sustained ceiling (pairs with RedMagic fan; 18 C under SM8750 DT 120 C) */
		out->perf_max_khz = 3532800u;
		out->prime_max_khz = 4089600u;
		out->cpu_hot_dc = MAX(def_hot, 950);
		out->cpu_cool_dc = MAX(def_cool, 870);
		out->cpu_too_hot_dc = MAX(def_too, 1020);
	} else if (profile == 1) {
		/* Performance ceiling (snappy UI / heavy apps) */
		out->perf_max_khz = 3072000u;
		out->prime_max_khz = 3532800u;
		out->cpu_hot_dc = MAX(def_hot, 900);
		out->cpu_cool_dc = MAX(def_cool, 830);
		out->cpu_too_hot_dc = MAX(def_too, 980);
	} else {
		/* Balanced (default): 100% preserves existing boot_max_khz & thermal envelope */
		out->perf_max_khz = boot_max_khz;
		out->prime_max_khz = boot_max_khz;
		out->cpu_hot_dc = def_hot;
		out->cpu_cool_dc = def_cool;
		out->cpu_too_hot_dc = def_too;
	}
	if (override_perf_khz != 0u) {
		out->perf_max_khz = override_perf_khz;
	}
	if (override_prime_khz != 0u) {
		out->prime_max_khz = override_prime_khz;
	}
}

static uint32_t
dada_cpu_level_for_max_khz(const uint32_t *khz, uint32_t levels, uint32_t hw_sustained, uint32_t max_khz)
{
	uint32_t top;

	if (levels == 0u) {
		return 0u;
	}
	top = hw_sustained < levels ? hw_sustained : (levels - 1u);
	if (max_khz == 0u) {
		return top;
	}
	while (top > 0u && khz[top] > max_khz) {
		top--;
	}
	return top;
}

/*
 * Wave-3 / v23 P0-B adaptive governor sleep cadence:
 *   - Bright or first 10 ticks dark: 20 ms (50 Hz).
 *   - Dark compute/download/benchmark (>=25% CPU or >=10% GPU): snap back to 20 ms.
 *   - Steady deep dark idle (dark_ticks >= 15, <15% CPU, 0% GPU): 500 ms (2 Hz);
 *     screen-on wakes immediately via hakios_dada_cpu_panel_wake().
 *   - Transitional dark idle: 160 ms (6.25 Hz).
 */
static inline uint32_t
dada_gov_sleep_ms(bool dark_sleep, uint32_t dark_ticks, uint32_t max_cpu_busy, uint32_t gpu_busy)
{
	if (!dark_sleep || dark_ticks < 10u) {
		return 20u;
	}
	if (max_cpu_busy >= 250u || gpu_busy >= 100u) {
		return 20u;
	}
	if (dark_ticks >= 15u && max_cpu_busy < 150u && gpu_busy == 0u) {
		return 500u;
	}
	return 160u;
}

/*
 * Wave-3 profile-aware touch/foreground boost floor: profile 0 keeps exact legacy base_boost_khz
 * (2.22 GHz), while Perf (1) and Gaming (2) raise the Prime cluster boost floor so Oryon Prime
 * cores jump into their high-IPC band without thermal-cap violation (caller still clamps to cap[d]).
 */
static inline uint32_t
dada_cpu_effective_boost_khz(int profile, uint32_t base_boost_khz, uint32_t domain)
{
	if (base_boost_khz == 0u) {
		return 0u;
	}
	if (profile == 2) {
		uint32_t target = (domain == 1u) ? 3513600u : 3072000u;
		return MAX(base_boost_khz, target);
	}
	if (profile == 1) {
		uint32_t target = (domain == 1u) ? 2841600u : 2572800u;
		return MAX(base_boost_khz, target);
	}
	return base_boost_khz;
}

/* ---- End pure CPU profile calculation ----------------------------------------------------------- */

/* ---- Pure v26 governor deep dark sleep & coalescing leeway (host-testable, FP_ARITH=0) ---------- */
#define DADA_GOV_V26_DARK_DEFAULT_MS 2000u
#define DADA_GOV_V26_DARK_MIN_MS     500u
#define DADA_GOV_V26_DARK_MAX_MS     4000u

static inline uint32_t
dada_gov_sleep_ms_v26(uint32_t base_ms, bool dark_sleep, uint32_t dark_ticks,
    uint32_t max_cpu_busy, uint32_t gpu_busy, uint32_t deep_ms)
{
	if (dark_sleep && dark_ticks >= 30u && max_cpu_busy < 100u && gpu_busy == 0u && base_ms == 500u) {
		uint32_t ms = deep_ms;
		if (ms < DADA_GOV_V26_DARK_MIN_MS) {
			ms = DADA_GOV_V26_DARK_MIN_MS;
		} else if (ms > DADA_GOV_V26_DARK_MAX_MS) {
			ms = DADA_GOV_V26_DARK_MAX_MS;
		}
		return ms;
	}
	return base_ms;
}

static inline uint32_t
dada_gov_dark_leeway_ms(uint32_t sleep_ms, bool dark_sleep, bool coalesce)
{
	if (!dark_sleep || !coalesce || sleep_ms < 500u) {
		return 0u;
	}
	uint32_t lw = sleep_ms / 4u;
	return (lw > 500u) ? 500u : lw;
}
/* ---- End pure v26 governor deep dark sleep & coalescing leeway ---------------------------------- */

/* ---- Pure v58-w10 bright quiet-idle governor cadence & coalescing (host-testable, FP_ARITH=0) -- */
#define DADA_GOV_W10_BRIGHT_IDLE_MS     100u    /* eff_mode=1: 10 Hz (-80% wakeups vs 50 Hz) */
#define DADA_GOV_W10_BRIGHT_ECO_MS      160u    /* eff_mode=2: 6.25 Hz (-87.5% wakeups vs 50 Hz) */
#define DADA_GOV_W10_BRIGHT_LEEWAY_MAX  25u     /* <= 25 ms coalescing aligns with 30 Hz VSync */

/*
 * Back off the 50 Hz (20 ms) governor timer on a lit screen ONLY when genuinely quiet-idle:
 *   - eff_mode >= 1 (sysctl hw.nx789j_gov_eff=0 immediately restores 20 ms legacy),
 *   - profile != 2 (Gaming stays locked at 20 ms),
 *   - !dark_sleep (dark screen keeps exact v26 500..2000 ms untouched),
 *   - quiet_light && gpu_bright_idle (>= 2 s zero touch/GPU work, IFPC slumber already active),
 *   - max_cpu_busy < 150 (< 15%) && gpu_busy == 0 && !touch_active.
 * Any touch immediately wakes the governor in <0.1 ms via hakios_dada_cpu_touch_hint()
 * (g_gov_boost_armed is guaranteed 1 whenever gpu_bright_idle is true) and snaps back to 20 ms;
 * any non-touch CPU/GPU burst snaps back to 20 ms on the next sample.
 */
static inline uint32_t __attribute__((unused))
dada_gov_bright_sleep_ms_w10(uint32_t cur_sleep_ms, bool dark_sleep, int eff_mode, int profile,
    bool quiet_light, bool gpu_bright_idle, uint32_t max_cpu_busy, uint32_t gpu_busy, bool touch_active)
{
	if (dark_sleep || cur_sleep_ms != 20u || eff_mode <= 0 || profile == 2) {
		return cur_sleep_ms;
	}
	if (!quiet_light || !gpu_bright_idle || touch_active || max_cpu_busy >= 150u || gpu_busy != 0u) {
		return cur_sleep_ms;
	}
	return (eff_mode >= 2) ? DADA_GOV_W10_BRIGHT_ECO_MS : DADA_GOV_W10_BRIGHT_IDLE_MS;
}

static inline uint32_t __attribute__((unused))
dada_gov_bright_leeway_ms_w10(uint32_t sleep_ms, bool dark_sleep, bool coalesce)
{
	if (dark_sleep || !coalesce || sleep_ms < 80u) {
		return 0u;
	}
	uint32_t lw = sleep_ms / 4u;
	return (lw > DADA_GOV_W10_BRIGHT_LEEWAY_MAX) ? DADA_GOV_W10_BRIGHT_LEEWAY_MAX : lw;
}
/* ---- End pure v58-w10 bright quiet-idle governor cadence & coalescing -------------------------- */

/* ---- Pure v58-w16 offline-CPU-safe governor busy sampling helper (host-testable, FP_ARITH=0) -- */
/*
 * Compute per-CPU busy (0..1000) for one governor sample window while safely skipping offline CPUs.
 *   - Offline CPUs (e.g. a secondary core that timed out in PSCI CPU_ON so hw.activecpu < hw.ncpu)
 *     have frozen recount idle counters (idle_now == 0 -> spent == 0), which previously fabricated
 *     100% busy forever and pinned Prime at 3.51 GHz, governor at 50 Hz, qlt=0, and DDR at 0x2000.
 *   - When !online: reset *idle_was = 0 and return 0u so caller skips all domain/max accounting.
 *   - When hot-coming online (!was_online && online): anchor *idle_was = idle_now and return 0u for
 *     the first transition tick (zero spurious 100% spike).
 *   - Overflow-safe for arbitrary uint64_t elapsed; wraps (idle_now < prev) safely return 0u.
 */
static inline uint32_t __attribute__((unused))
dada_cpu_sample_busy_online_w16(bool online, bool was_online, uint64_t elapsed,
    uint64_t idle_now, uint64_t *idle_was)
{
	if (!online) {
		*idle_was = 0ull;
		return 0u;
	}
	uint64_t prev = *idle_was;
	*idle_was = idle_now;
	if (!was_online || elapsed == 0ull || idle_now < prev) {
		return 0u;
	}
	uint64_t spent = idle_now - prev;
	if (spent >= elapsed) {
		return 0u;
	}
	uint64_t active = elapsed - spent;
	if (active <= UINT64_MAX / 1000ull) {
		return (uint32_t)((active * 1000ull) / elapsed);
	}
	uint64_t q = elapsed / 1000ull;
	uint64_t res = (q != 0ull) ? (active / q) : 1000ull;
	return (res > 1000ull) ? 1000u : (uint32_t)res;
}
/* ---- End pure v58-w16 offline-CPU-safe governor busy sampling helper -------------------------- */

/* ---- Pure v58-w17 ambient-light bright-idle governor cadence & coalescing (w18 10Hz micro-GPU, FP_ARITH=0) */
#define DADA_GOV_W17_AMBIENT_IDLE_MS    60u     /* eff_mode=1: 16.7 Hz (-66.7% vs 50 Hz) on 10 Hz Clock Home Screen */
#define DADA_GOV_W17_AMBIENT_ECO_MS     100u    /* eff_mode=2: 10 Hz (-80% vs 50 Hz) */
#define DADA_GOV_W17_AMBIENT_LEEWAY_MAX 15u     /* <= 15 ms coalescing aligns with 10 Hz Clock / 20 ms touch */
#define DADA_GOV_W17_PERF_DEM_MAX_KHZ   400000u /* freq-invariant Perf demand < 400 MHz (e.g. 18% @ 384 MHz = 69 MHz) */
#define DADA_GOV_W17_PRIME_DEM_MAX_KHZ  200000u /* freq-invariant Prime demand < 200 MHz */
#define DADA_GOV_W17_GPU_BUSY_MAX       20u     /* <= 2.0% (<400 us/20ms or <1.2 ms/60ms): tolerates 10 Hz 80..300 us Clock */
#define DADA_GOV_W17_GPU_EMA_MAX        15u     /* <= 1.5% EMA: any real UI/scroll/video/3D exits immediately to 20 ms */

/*
 * Real-silicon v58-wave11/w12/w13 finding: iOS Home Screen's live Clock icon submits 1 tiny (78..300 us)
 * GPU frame every ~98 ms (10 Hz -> gpu_busy=1..15 thousandths, gpu_ema=1..7, displayed as gbusy=0%/gema=0%),
 * resetting bright_gpu_idle_ticks every 5 ticks so gpu_bright_idle stays false and Wave 10's 100/160 ms
 * sleep never engages (gslp=20 ms) even while quiet_light=true, touch=0, Prime=0%, and Perf sits at 384 MHz.
 *
 * When Wave 10 did not already step down (cur_sleep_ms == 20 ms), allow a safe ambient-light
 * cadence (60 ms bal / 100 ms eco) gated on frequency-invariant CPU demand (<400/<200 MHz),
 * quiet_light, micro-GPU ambient floor (gpu_busy <= 2.0% && gpu_ema <= 1.5%), and !touch_active.
 * Any touch wakes the governor in <0.1 ms via hakios_dada_cpu_touch_hint() (g_gov_boost_armed covers
 * sleep_ms > 20 ms), and any real animation/video/game immediately exits back to 20 ms.
 */
static inline uint32_t __attribute__((unused))
dada_gov_bright_sleep_ms_w17(uint32_t cur_sleep_ms, bool dark_sleep, int eff_mode, int profile,
    bool quiet_light, uint32_t perf_demand_khz, uint32_t prime_demand_khz,
    uint32_t gpu_busy, uint32_t gpu_ema, bool touch_active)
{
	if (dark_sleep || cur_sleep_ms != 20u || eff_mode <= 0 || profile == 2 || touch_active) {
		return cur_sleep_ms;
	}
	if (!quiet_light || gpu_busy > DADA_GOV_W17_GPU_BUSY_MAX || gpu_ema > DADA_GOV_W17_GPU_EMA_MAX ||
	    perf_demand_khz >= DADA_GOV_W17_PERF_DEM_MAX_KHZ ||
	    prime_demand_khz >= DADA_GOV_W17_PRIME_DEM_MAX_KHZ) {
		return cur_sleep_ms;
	}
	return (eff_mode >= 2) ? DADA_GOV_W17_AMBIENT_ECO_MS : DADA_GOV_W17_AMBIENT_IDLE_MS;
}

static inline uint32_t __attribute__((unused))
dada_gov_bright_leeway_ms_w17(uint32_t cur_leeway_ms, uint32_t sleep_ms, bool dark_sleep, bool coalesce)
{
	if (cur_leeway_ms != 0u || dark_sleep || !coalesce || sleep_ms < 50u) {
		return cur_leeway_ms;
	}
	uint32_t lw = sleep_ms / 4u;
	return (lw > DADA_GOV_W17_AMBIENT_LEEWAY_MAX) ? DADA_GOV_W17_AMBIENT_LEEWAY_MAX : lw;
}
/* ---- End pure v58-w17 ambient-light bright-idle governor cadence & coalescing ------------------ */

/* ---- Pure Wave-4 anti-hitch DVFS target & hysteresis helpers (host-testable, FP_ARITH=0) -------- */

/*
 * Eliminate the 3-step (60 ms) crawl out of 384 MHz and 2-core Prime DVFS undershoot during scroll:
 *   - While screen is on (!panel_dark):
 *       * Perf (domain 0):
 *           - eff_busy >= 680 (68%+): snap immediately to hispeed 1785.6 MHz.
 *           - eff_busy >= 450 while below 1152 MHz: jump directly to 1152 MHz mid-band.
 *           - busy_sum >= 1200 (multi-core burst): preserve concurrent floor 1363 MHz.
 *       * Prime (domain 1, 2 Oryon Prime cores):
 *           - Active 60/120 Hz scrolling runs backboardd at 36..55% average busy over 20 ms
 *             windows (100% saturated during each ~8 ms encode half-frame), which falls below the
 *             64.5% break-even of 1.55x schedutil and previously trapped Prime at 1017.6 MHz
 *             (level 0/5, 2.2x slower than sustained 2246.4 MHz).
 *           - eff_busy >= 550 or busy_sum >= 950: snap immediately to 2246.4 MHz sustained.
 *           - eff_busy >= 350 or busy_sum >= 650: hold at least 1689.6 MHz (level 3/5).
 *           - True bright idle (<35% single / <65% dual, e.g. reading at 1..15%) still drops to
 *             1017.6 MHz floor.
 *   - While screen is off (panel_dark): preserve exact legacy scaling so standby stays at 384/1017 MHz.
 */
static inline uint64_t
dada_cpu_anti_hitch_target_khz(uint32_t domain, uint32_t cur_khz, uint32_t eff_busy,
    uint32_t busy_sum, bool panel_dark)
{
	uint64_t want_khz = (uint64_t)cur_khz * (uint64_t)eff_busy * 155ull / 100000ull;

	if (eff_busy > 780u) {
		uint64_t doubled = 2ull * (uint64_t)cur_khz;
		if (doubled > want_khz) {
			want_khz = doubled;
		}
	}
	if (!panel_dark) {
		if (domain == 0u) {
			if (eff_busy >= 680u) {
				if (want_khz < 1785600ull) {
					want_khz = 1785600ull;
				}
			} else if (eff_busy >= 450u && cur_khz < 1152000u) {
				if (want_khz < 1152000ull) {
					want_khz = 1152000ull;
				}
			}
			if (busy_sum >= 1200u && want_khz < 1363000ull) {
				want_khz = 1363000ull;
			}
		} else {
			if (eff_busy >= 550u || busy_sum >= 950u) {
				if (want_khz < 2246400ull) {
					want_khz = 2246400ull;
				}
			} else if (eff_busy >= 350u || busy_sum >= 650u) {
				if (want_khz < 1689600ull) {
					want_khz = 1689600ull;
				}
			}
		}
	}
	return want_khz;
}

/* Bright screen holds frequency 6 ticks (120 ms) before stepping down to bridge 120 Hz scroll inertia;
 * dark screen keeps 4 ticks (80 ms) for rapid return to 384/1017 MHz standby floor. */
static inline uint32_t
dada_cpu_down_hyst_ticks(bool panel_dark)
{
	return panel_dark ? 4u : 6u;
}

/* ---- End pure Wave-4 anti-hitch DVFS helpers ---------------------------------------------------- */

static void
clocks(const char *when)
{
	char line[200];
	int at = 0;

	for (unsigned c = 0; c < (unsigned)ml_get_cpu_count() && c < 5; c++) {   /* (the prime cores, 5 and 6, may not be running: a bind to one would wait for ever) */
		at += snprintf(line + at, sizeof(line) - (size_t)at, " cpu%u %u", c, clock_on((int)c));
	}
	line[at] = 0;
	say("%s: MHz (dependent adds, about the clock):%s\n", when, line);
}

extern uint32_t hakios_dada_gpu_speeds(uint32_t *mhz, uint32_t max);
static void governor_thread(void *arg, wait_result_t w);

static inline uint32_t dada_cpu_boot_delay_ms_w29(bool has_arg, uint32_t arg_ms, bool nx789j);
static inline uint32_t dada_cpu_boot_init_max_khz_w29(bool has_arg, uint32_t arg_khz, uint32_t domain, bool nx789j);

static void
cpu_thread(void *arg, wait_result_t w __unused)
{
	uint32_t stage = (uint32_t)(uintptr_t)arg, out[64], n = 0, in[3], version;
	uint32_t boot_delay_arg = 3000u, boot_delay_ms = 3000u, boot_log = 0u;
	bool nx789j = is_nx789j_board();
	int r;

	{
		bool has_delay = PE_parse_boot_argn("dadacpu_delay", &boot_delay_arg, sizeof(boot_delay_arg));
		boot_delay_ms = dada_cpu_boot_delay_ms_w29(has_delay, boot_delay_arg, nx789j);
	}
	(void)PE_parse_boot_argn("dadacpu_log", &boot_log, sizeof(boot_log));
	if (boot_delay_ms > 0u) {
		delay_for_interval(boot_delay_ms, NSEC_PER_MSEC);
	}
	mbox = ml_io_map(CPUCP_TX_PHYS, 0x1000);
	shmem = ml_io_map(SCMI_SHMEM_PHYS, 0x1000);
	if (stage == 0) {
		memlat_start();                                 /* (dadamemlat=1 alone: memlat and nothing else) */
		return;
	}
	if (stage == 1 || boot_log != 0u) {
		clocks("as the boot left them");
	}
	r = scmi(SCMI_PERF, 0, NULL, 0, out, 64, &n);
	if (r || n < 2) {
		say("SCMI performance protocol: no answer (%d, %u words; channel status %#x)\n", r, n, rd(shmem + 4));
		return;
	}
	version = out[1];
	r = scmi(SCMI_PERF, 1, NULL, 0, out, 64, &n);
	domains = (!r && n >= 2) ? MIN(out[1] & 0xffff, 4u) : 0;
	say("SCMI performance protocol %#x: %u domains\n", version, domains);
	for (uint32_t d = 0; d < domains; d++) {
		uint32_t index = 0, entry = (version >> 16) >= 4 ? 5 : 3;
		char name[17] = { 0 };

		in[0] = d;
		r = scmi(SCMI_PERF, 3, in, 1, out, 64, &n);
		if (!r && n >= 9) {
			memcpy(name, &out[5], 16);
		}
		dom[d].sustained_khz = n > 3 ? out[3] : 0;
		for (int guard = 0; guard < 64; guard++) {
			in[0] = d;
			in[1] = index;
			r = scmi(SCMI_PERF, 4, in, 2, out, 64, &n);
			if (r || n < 2 || out[0] != 0) {
				break;
			}
			uint32_t got = out[1] & 0xfff, left = out[1] >> 16;

			for (uint32_t i = 0; i < got && 2 + (i + 1) * entry <= n && index + i < 64; i++) {
				const uint32_t *e = &out[2 + i * entry];

				dom[d].khz[index + i] = entry == 5 ? e[3] : e[0];
			}
			index += got;
			if (!left || !got) {
				break;
			}
		}
		dom[d].levels = MIN(index, 64u);
		dom[d].top_sustained = 0;
		for (uint32_t l = 0; l < dom[d].levels; l++) {
			if (dom[d].khz[l] <= dom[d].sustained_khz || dom[d].sustained_khz == 0) {
				dom[d].top_sustained = l;
			}
		}
		dom[d].hw_sustained = dom[d].top_sustained;
		in[0] = d;
		r = scmi(SCMI_PERF, 8, in, 1, out, 64, &n);
		dom[d].now = (!r && n > 1) ? out[1] : ~0u;
		say("domain %u '%s': %u levels, %u .. %u kHz, sustained %u kHz (level %u), level now %d\n", d, name,
		    dom[d].levels, dom[d].khz[0], dom[d].levels ? dom[d].khz[dom[d].levels - 1] : 0, dom[d].sustained_khz,
		    dom[d].top_sustained, (int)dom[d].now);
	}
	if (memlat_on) {
		memlat_start();
	}
	if (stage < 2) {
		return;
	}
	{
		uint32_t boot_max_khz = 2400000u;
		bool has_khz = PE_parse_boot_argn("dadacpu_khz", &boot_max_khz, sizeof(boot_max_khz));

		for (uint32_t d = 0; d < domains; d++) {
			uint32_t lim = dada_cpu_boot_init_max_khz_w29(has_khz, boot_max_khz, d, nx789j);
			if (lim != 0u) {
				while (dom[d].top_sustained > 0 && dom[d].khz[dom[d].top_sustained] > lim) {
					dom[d].top_sustained--;
				}
			}
		}
	}
	for (uint32_t d = 0; d < domains; d++) {
		in[0] = d;
		in[1] = dom[d].top_sustained;
		r = scmi(SCMI_PERF, 7, in, 2, out, 8, &n);
		in[0] = d;
		if (scmi(SCMI_PERF, 8, in, 1, out + 4, 4, &n) == 0 && n > 1 && out[4] == 0u && out[5] < dom[d].levels) {
			dom[d].now = out[5];
		}
		say("domain %u asked for level %u (%u kHz): %d/%d, level now %d\n", d, dom[d].top_sustained,
		    dom[d].khz[dom[d].top_sustained], r, (int)out[0], (int)out[5]);
	}
	if (stage == 1 || boot_log != 0u) {
		delay_for_interval(50, NSEC_PER_MSEC);
		clocks("at the sustained levels");
	}
	/*
	 * The memory's bandwidth: nobody votes for it while this kernel runs (the GPU's own bus table has a single
	 * "off" level), so DDR stays at its floor and every full-screen pass of the compositor is held up by it --
	 * 2 ms a submission whatever the GPU's clock. A BCM vote (Linux BCM_TCS_CMD: commit, valid, AB in [27:14],
	 * IB in [13:0], in the BCM's own units) for the memory controller (MC0) and the shared hub (SH0); boot-arg
	 * dadaddr=N, IB (default 0x1000; 0: none). With memlat running CPUCP votes the memory itself, so there is no
	 * static vote unless dadaddr= is given (then it is a floor: a BCM takes the highest of its voters). If memlat was
	 * asked for but did not start, the static vote stays, so the memory is never left at its floor.
	 */
	{
		extern bool hakios_rpmh_write(const char *name, uint32_t value);
		uint32_t ib_arg = 0;
		bool ib_explicit = PE_parse_boot_argn("dadaddr", &ib_arg, sizeof(ib_arg));
		uint32_t ib = dada_cpu_ddr_boot_ib(is_nx789j_board(), memlat_running, ib_explicit, ib_arg);

		if (!ib_explicit && memlat_running) {
			say("memory bandwidth: memlat votes it, no static vote (dadaddr= for one)\n");
		}
		if (ib != 0) {
			uint32_t v = 1u << 30 | 1u << 29 | (ib & 0x3fff) << 14 | (ib & 0x3fff);

			say("memory bandwidth: MC0 %s, SH0 %s (vote %#x)\n", hakios_rpmh_write("MC0", v) ? "voted" : "NOT voted",
			    hakios_rpmh_write("SH0", v) ? "voted" : "NOT voted", v);
		}
	}
	if (stage >= 3) {
		/* Ensure GPU speed table is published before entering governor (fast 50 ms poll, same 12 s cap). */
		uint32_t probe_mhz[16];
		for (unsigned wait_i = 0; wait_i < 240u && hakios_dada_gpu_speeds(probe_mhz, 16) == 0u; wait_i++) {
			delay_for_interval(50, NSEC_PER_MSEC);
		}
		governor_thread(NULL, THREAD_AWAKENED);         /* (this thread becomes the governor) */
	}
}

/*
 * THE GOVERNOR (dadacpu=3). With every core at its top sustained level and the 3D core at 734 MHz for good (dadacpu=2),
 * the phone ran hot in the hand. As Data A Live does it for SM8850 (pandora_cpu.c, patches 0201-0213), which is
 * Linux's schedutil:
 *
 *   CPU   every 20 ms, each domain's busiest CPU (idle time from the scheduler's own stamps: hakios_cpu_idle.c), and
 *         the lowest level that gives 1.25 x what it used at the clock it ran at; nearly always busy (over 85 %), at
 *         least twice that clock. Up at once, down when four windows in a row want less. Never above the sustained
 *         level (the boost levels are left alone) nor the thermal cap.
 *   GPU   every 20 ms the share of the window the 3D core spent on submissions (hakios_dada_gpu.c); over 75 % a speed
 *         up, under 35 % for ten windows a speed down; between 342 MHz and 832 MHz, and the thermal cap.
 *   heat  every 100 ms the hottest of the SoC's 47 sensors (qcom,tsens-v2: four controllers, DT tsens0-3; sensor S's
 *         reading at TM + 0xa0 + 4 S, bits 0-11 signed tenths of a degree, bit 21 valid). Over 85 C every cap one level
 *         down, under 75 C one back up; over 95 C every cap straight to half. Android's own trips are near 95-105 C;
 *         these are lower, for a phone that is held.
 *
 * Every 2 s: each domain's level and clock, its busiest CPU, the GPU's speed and busyness, the hottest sensor, the caps.
 */
extern uint64_t hakios_cpu_idle_mach(int cpu);
extern bool hakios_cpu_is_online(int cpu);
extern int hakios_cpu_cluster(int cpu);
extern uint64_t hakios_dada_gpu_busy_us(void);
extern uint32_t hakios_dada_gpu_speeds(uint32_t *mhz, uint32_t max);
extern bool hakios_dada_gpu_set_speed(uint32_t index);
extern void hakios_dada_gpu_set_thermal_cap(uint32_t cap_idx) __attribute__((weak));
extern bool hakios_dada_gpu_set_idle_bw(bool idle) __attribute__((weak));
extern bool hakios_dada_gpu_set_slumber(bool sleep) __attribute__((weak));
extern uint64_t hakios_dada_gpu_total_submits(void) __attribute__((weak));
extern uint64_t hakios_fb_presented(uint64_t *wait, uint64_t *slow) __attribute__((weak));
extern bool hakios_dada_gpu_is_slumbering(void) __attribute__((weak));
extern bool hakios_dada_gpu_is_idle_bw(void) __attribute__((weak));
extern int redwood_battery_temperature(void) __attribute__((weak));
extern int redwood_rm_fan_active_duty(void) __attribute__((weak));

#define WINDOW_MS               20
#define MAX_CPUS                8
#define GPU_LOW                 3               /* 342 MHz: the floor, so a frame that comes is not drawn slowly */
#define GPU_HIGH                10              /* 832 MHz (dadatherm=0; split: the table's fastest, gpu_high) */
#define HOT                     850             /* tenths of a degree */
#define COOL                    750
#define TOO_HOT                 950
/*
 * ... unless boot-args dadahot=, dadacool=, dadatoohot= (tenths of a degree) say otherwise: the hottest of 47 sensors is a
 * core's junction, at 80-90 C whenever the phone works, so with 85/75 the GPU sat at 342-443 MHz through most of a run
 * (g2k34). hot_where says which sensor it was (controller * 100 + sensor), in the 2 s line.
 */
static int32_t hot = HOT, cool = COOL, too_hot = TOO_HOT;
static uint32_t hot_where;
/*
 * dadatherm=1 (the default): each domain by its own sensors and at the limits Qualcomm's device tree gives this SoC (dt
 * thermal-zones, thermal-hal-config): the 3D core by gpuss-0..7 (tsens2 sensors 1-8), passive from 95 C; the CPU domains by
 * their cores' and cluster's sensors (tsens0 1-14: the six, tsens1 1-6: the two), passive from 120 C there -- here from 105,
 * the hardware's own limits (LMh) act on the CPUs too. Over 110 C anywhere every cap halves, as before. The thresholds of
 * the 3D core are hot/cool/too_hot (95/90/105 C unless the boot-args say otherwise), the CPUs' ten degrees higher.
 * dadatherm=0: the hottest of all the sensors for everything, at 85/75/95 C (before 29 October).
 */
static uint32_t therm_split = 1;
/*
 * dadaboost=MS (default 1500): for that long after a finger touches the screen, the 3D core is kept at gpu_boost (default 9,
 * 734 MHz) or above and every CPU domain at its top sustained level -- within the heat caps. The governor otherwise climbs one
 * speed per 20 ms window once the GPU is busy, and the first frames of a swipe met it at 342-443 MHz: the stutter as a finger
 * starts to move (Android's touch boost does the same). 0: off.
 */
extern uint64_t redwood_touch_last;
static uint32_t touch_boost_ms = 1500, gpu_boost = 10;
static int32_t any_too_hot = 950;   /* any sensor over this halves every cap (dadaanyhot, tenths; was 110 C) */
#define ANY_TOO_HOT             any_too_hot

/* the hottest valid sensor of controller c, sensors from..to, in tenths of a degree, or INT32_MIN */
static int32_t hottest_of(unsigned c, uint32_t from, uint32_t to);

static const uint64_t tsens_tm[] = { 0x0c228000, 0x0c229000, 0x0c22a000, 0x0c22b000 };
static const uint32_t tsens_count[] = { 15, 7, 16, 9 };
static vm_offset_t tsens_va[4];

static int32_t
hottest_of(unsigned c, uint32_t from, uint32_t to)
{
	int32_t best = INT32_MIN;

	if (tsens_va[c] == 0) {
		tsens_va[c] = ml_io_map(tsens_tm[c], 0x1000);
	}
	for (uint32_t s = from; tsens_va[c] != 0 && s <= to && s < tsens_count[c]; s++) {
		uint32_t v = rd(tsens_va[c] + 0xa0 + 4 * s);
		int32_t t = (int32_t)(v << 20) >> 20;

		if ((v & (1u << 21)) && t > best && t < 1500) {
			best = t;
		}
	}
	return best;
}

/* the hottest valid sensor, in tenths of a degree, or INT32_MIN */
static int32_t
hottest(void)
{
	int32_t best = INT32_MIN;

	for (unsigned c = 0; c < 4; c++) {
		if (tsens_va[c] == 0) {
			tsens_va[c] = ml_io_map(tsens_tm[c], 0x1000);
		}
		for (uint32_t s = 0; tsens_va[c] != 0 && s < tsens_count[c]; s++) {
			uint32_t v = rd(tsens_va[c] + 0xa0 + 4 * s);
			int32_t t = (int32_t)(v << 20) >> 20;

			if ((v & (1u << 21)) && t > best && t < 1500) {
				best = t;
				hot_where = c * 100 + s;
			}
		}
	}
	return best;
}

static bool
set_level(uint32_t d, uint32_t level)
{
	uint32_t in[2] = { d, level }, out[4], n = 0;

	return scmi(SCMI_PERF, 7, in, 2, out, 4, &n) == 0 && n >= 1 && out[0] == 0;
}

/* ---- Pure v28 bright-screen efficiency DVFS helpers (host-testable, FP_ARITH=0) ----------------- */

/*
 * Asymmetric integer EWMA of GPU busy in thousandths (0..1000):
 *   - Rising (sample >= prev_ema): alpha = 1/2 -> catches genuine heavy bursts in 2 windows (40 ms)
 *     while filtering single-window 20 ms frame-beat spikes (e.g. 200 -> 800 -> 200 only hits 500).
 *   - Falling (sample < prev_ema): alpha = 1/4 -> avoids premature drop on single-frame pauses.
 */
static inline uint32_t
dada_gpu_ema_update(uint32_t prev_ema, uint32_t sample)
{
	if (prev_ema > 1000u) {
		prev_ema = 1000u;
	}
	if (sample > 1000u) {
		sample = 1000u;
	}
	if (sample >= prev_ema) {
		return (prev_ema + sample + 1u) / 2u;
	}
	return (prev_ema * 3u + sample) / 4u;
}

/*
 * Two-stage touch boost classification (0=off, 1=stage1 active tap/drag, 2=stage2 coast inertia):
 *   - eff_mode <= 0 (v27 legacy): flat stage 1 for full touch_boost_ms (1500 ms).
 *   - eff_mode == 1 (v28 balanced default):
 *       * profile 2 (Gaming): stage 1 = 0..350 ms, stage 2 = 350..1000 ms.
 *       * profile 0/1 (Balanced/Perf): stage 1 = 0..240 ms, stage 2 = 240..700 ms.
 *   - eff_mode >= 2 (Eco): stage 1 = 0..180 ms, stage 2 = 180..450 ms.
 */
static inline uint32_t
dada_touch_boost_stage_v28(int eff_mode, int profile, uint64_t since_ns, uint32_t touch_boost_ms)
{
	if (touch_boost_ms == 0u) {
		return 0u;
	}
	uint64_t max_ns = (uint64_t)touch_boost_ms * 1000000ull;
	if (since_ns >= max_ns) {
		return 0u;
	}
	if (eff_mode <= 0) {
		return 1u;
	}
	uint32_t s1_ms, s2_ms;
	if (eff_mode >= 2) {
		s1_ms = 180u;
		s2_ms = 450u;
	} else if (profile == 2) {
		s1_ms = 350u;
		s2_ms = 1000u;
	} else {
		s1_ms = 240u;
		s2_ms = 700u;
	}
	if (s2_ms > touch_boost_ms) {
		s2_ms = touch_boost_ms;
	}
	if (s1_ms > s2_ms) {
		s1_ms = s2_ms;
	}
	if (since_ns < (uint64_t)s1_ms * 1000000ull) {
		return 1u;
	}
	if (since_ns < (uint64_t)s2_ms * 1000000ull) {
		return 2u;
	}
	return 0u;
}

/*
 * Two-stage decaying CPU touch boost floor (kHz):
 *   - eff_mode <= 0: exact legacy dada_cpu_effective_boost_khz().
 *   - eff_mode == 1 (Balanced/Perf): Stage-1 lands in SM8750 Oryon IPC/W sweet spot
 *     (Perf 1785.6 MHz L7 / Prime 2246.4 MHz L5) so 125 Hz Control Center keeps 101-117 FPS
 *     with >5 ms margin; Stage-2 coasts at 1152 / 1689.6 MHz; >=700 ms drops to pure schedutil.
 *     Real heavy bursts (>=55-68%) still scale immediately up to 3.07 / 3.53 GHz.
 */
static inline uint32_t
dada_cpu_touch_boost_khz_v28(int eff_mode, int profile, uint32_t base_boost_khz,
    uint32_t domain, uint32_t touch_stage)
{
	if (base_boost_khz == 0u || touch_stage == 0u) {
		return 0u;
	}
	uint32_t legacy = dada_cpu_effective_boost_khz(profile, base_boost_khz, domain);
	if (eff_mode <= 0) {
		return legacy;
	}
	uint32_t target;
	if (eff_mode >= 2) {
		if (touch_stage == 1u) {
			target = (domain == 1u) ? 1958400u : 1555200u;
		} else {
			target = (domain == 1u) ? 1363200u : 960000u;
		}
	} else if (profile == 2) {
		if (touch_stage == 1u) {
			target = legacy;
		} else {
			target = (domain == 1u) ? 2841600u : 2400000u;
		}
	} else {
		if (touch_stage == 1u) {
			target = (domain == 1u) ? 2246400u : 1785600u;
		} else {
			target = (domain == 1u) ? 1689600u : 1152000u;
		}
	}
	return MIN(target, legacy);
}

/* Two-stage decaying GPU touch boost OPP index: 734 MHz (idx 9, SVS_L1) -> 607 MHz (idx 7, SVS) -> 0. */
static inline uint32_t
dada_gpu_touch_boost_idx_v28(int eff_mode, int profile, uint32_t gpu_boost_lvl, uint32_t touch_stage)
{
	if (gpu_boost_lvl == 0u || touch_stage == 0u) {
		return 0u;
	}
	if (eff_mode <= 0) {
		return gpu_boost_lvl;
	}
	uint32_t target;
	if (eff_mode >= 2) {
		target = (touch_stage == 1u) ? 8u : 6u;
	} else if (profile == 2) {
		target = (touch_stage == 1u) ? gpu_boost_lvl : 9u;
	} else {
		target = (touch_stage == 1u) ? 9u : 7u;
	}
	return MIN(target, gpu_boost_lvl);
}

/*
 * Two-band EMA GPU DVFS:
 *   - Low/Mid efficient voltage band (< mid_idx, 342..660 MHz SVS/SVS_L0): keeps instant single-window
 *     >70% jump to mid_idx (734 MHz SVS_L1) for zero app-launch stutter.
 *   - High/Turbo voltage band (>= mid_idx, 832..1100 MHz SVS_L2/NOM/TURBO): requires sustained EMA
 *     (>62% +1, >76% +2) to climb into the high-voltage cliff and steps down cleanly when EMA <48%
 *     for 4 ticks (80 ms). Deadband [48%..62%] exceeds every OPP step ratio above 734 MHz -> 0 flap.
 */
static inline uint32_t
dada_gpu_next_level_v28(int eff_mode, bool panel_dark, uint32_t touch_stage, uint32_t gpu,
    uint32_t gpu_busy, uint32_t gpu_ema, uint32_t gpu_low, uint32_t gpu_cap,
    uint32_t eff_boost_lvl, uint32_t mid_idx, uint32_t gpu_speeds, uint32_t *gpu_down)
{
	uint32_t want = gpu;
	uint32_t hi_up1 = (eff_mode >= 2) ? 680u : 620u;
	uint32_t hi_up2 = (eff_mode >= 2) ? 800u : 760u;
	uint32_t hi_dn  = (eff_mode >= 2) ? 520u : 480u;

	if (mid_idx < gpu_low) {
		mid_idx = gpu_low;
	}
	if (mid_idx > gpu_cap) {
		mid_idx = gpu_cap;
	}
	if (panel_dark) {
		want = gpu_low;
		*gpu_down = 0u;
	} else if (gpu < mid_idx) {
		if (gpu_busy > 700u && gpu < gpu_cap) {
			want = MIN(MAX(gpu + 2u, mid_idx), gpu_cap);
			*gpu_down = 0u;
		} else if ((gpu_ema > 520u || gpu_busy > 600u) && gpu < gpu_cap) {
			want = gpu + 1u;
			*gpu_down = 0u;
		} else if (gpu_ema < 300u && gpu > gpu_low) {
			if (++(*gpu_down) >= (gpu_busy == 0u ? 3u : 5u)) {
				want = gpu - 1u;
				*gpu_down = 0u;
			}
		} else {
			*gpu_down = 0u;
		}
	} else {
		if (gpu_ema > hi_up2 && gpu < gpu_cap) {
			want = MIN(gpu + 2u, gpu_cap);
			*gpu_down = 0u;
		} else if (gpu_ema > hi_up1 && gpu < gpu_cap) {
			want = gpu + 1u;
			*gpu_down = 0u;
		} else if (gpu > mid_idx && gpu_ema < hi_dn) {
			if (++(*gpu_down) >= (gpu_busy == 0u ? 2u : 4u)) {
				want = gpu - 1u;
				*gpu_down = 0u;
			}
		} else if (gpu == mid_idx && gpu_ema < 300u && gpu > gpu_low) {
			if (++(*gpu_down) >= (gpu_busy == 0u ? 3u : 5u)) {
				want = gpu - 1u;
				*gpu_down = 0u;
			}
		} else {
			*gpu_down = 0u;
		}
	}
	if (!panel_dark && touch_stage != 0u && eff_boost_lvl != 0u &&
	    want < eff_boost_lvl && eff_boost_lvl < gpu_speeds) {
		want = eff_boost_lvl;
		*gpu_down = 0u;
	}
	return MIN(want, gpu_cap);
}

/*
 * Three-tier dynamic DDR/LLCC BCM floor when memlat is off (high 0x2000 -> mid 0x1000 -> idle 0x600 -> dark 0x200):
 *   - Camera streaming, Stage-1 touch (100% of Control Center continuous drag), GPU >= 734 MHz / EMA >= 35%,
 *     or heavy CPU (>=2.2 GHz / busy >65-75%) hold full ddr_active_ib.
 *   - Light bright UI / Stage-2 coast relaxes to 0x1000 (still well above Wi-Fi safe 0x600 floor).
 */
static inline uint32_t
dada_ddr_target_ib_v28(int eff_mode, bool panel_dark, bool cam_live, uint32_t touch_stage,
    uint32_t gpu_idx, uint32_t gpu_busy, uint32_t gpu_ema, uint32_t perf_lvl, uint32_t perf_khz,
    uint32_t perf_busy, uint32_t prime_lvl, uint32_t prime_khz, uint32_t prime_busy,
    uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib)
{
	if (panel_dark) {
		return cam_live ? ddr_active_ib : MIN(ddr_idle_ib, ddr_dark_ib);
	}
	if (eff_mode <= 0) {
		bool active = cam_live || (touch_stage != 0u || gpu_busy > 150u || perf_lvl >= 2u ||
		    perf_busy > 750u || prime_lvl >= 1u || prime_busy > 650u);
		return active ? ddr_active_ib : ddr_idle_ib;
	}
	bool high = cam_live || touch_stage == 1u || gpu_idx >= 9u || gpu_ema >= 350u ||
	    perf_khz >= 2200000u || prime_khz >= 2476800u || perf_busy > 750u || prime_busy > 650u;
	if (high) {
		return ddr_active_ib;
	}
	bool mid = (touch_stage == 2u || gpu_ema >= 100u || gpu_busy > 150u || perf_lvl >= 2u || prime_lvl >= 1u);
	if (mid) {
		uint32_t mid_ib = 0x1000u;
		if (mid_ib > ddr_active_ib) {
			mid_ib = ddr_active_ib;
		}
		if (mid_ib < ddr_idle_ib) {
			mid_ib = ddr_idle_ib;
		}
		return mid_ib;
	}
	return ddr_idle_ib;
}

/* ---- End pure v28 bright-screen efficiency DVFS helpers ----------------------------------------- */

/* ---- Pure v54 bright-screen GPU slumber, battery thermal & light-load C4 helpers (FP_ARITH=0) -- */

#define DADA_GPU_BRIGHT_IDLE_TICKS 100u /* 100 * 20 ms = 2.0 s continuous zero GPU work & no touch */

/*
 * Bright-screen GPU true-idle policy:
 *   Returns 0 = active/wake, 1 = idle_bw only (160 MHz + bw=0), 2 = idle_bw + IFPC GX slumber.
 *   NEVER drops ACV/SN4 (those remain strictly panel_dark-only in governor_thread).
 */
static inline uint32_t
dada_gpu_bright_idle_action_v54(int bright_mode, bool panel_dark, bool boosted,
    uint32_t gpu_busy, uint32_t gpu_ema, uint32_t idle_ticks)
{
	if (panel_dark || bright_mode <= 0 || boosted || gpu_busy != 0u || gpu_ema != 0u) {
		return 0u;
	}
	if (idle_ticks < DADA_GPU_BRIGHT_IDLE_TICKS) {
		return 0u;
	}
	return (bright_mode >= 2) ? 2u : 1u;
}

/*
 * Battery / chassis hysteresis thermal state machine (deci-C, 2.0 C hysteresis bands):
 *   - Gaming profile (profile == 2) or active high-speed fan (fan_duty >= 80%) gets +1.5 C headroom
 *     for levels 1..2 while preserving hard safety ceiling at 44.5 C (level 3).
 *   - Invalid/unavailable telemetry (<= -2000 or > 1000) fails safe to level 0 (no spurious throttle).
 */
static inline uint32_t
dada_batt_therm_next_level_v54(bool enabled, int profile, int fan_duty, int32_t batt_dc, uint32_t prev_lvl)
{
	if (!enabled || batt_dc <= -2000 || batt_dc > 1000) {
		return 0u;
	}
	if (prev_lvl > 3u) {
		prev_lvl = 3u;
	}
	int32_t bonus = (profile == 2 || fan_duty >= 80) ? 15 : 0;
	int32_t l1_up = 390 + bonus, l1_dn = 370 + bonus;
	int32_t l2_up = 415 + bonus, l2_dn = 395 + bonus;
	int32_t l3_up = 445,         l3_dn = 425;

	uint32_t lvl = prev_lvl;
	/* Step up immediately if temperature crosses a higher threshold */
	if (batt_dc >= l3_up) {
		return 3u;
	}
	if (batt_dc >= l2_up && lvl < 2u) {
		lvl = 2u;
	} else if (batt_dc >= l1_up && lvl < 1u) {
		lvl = 1u;
	}
	/* Step down cleanly with 2.0 C hysteresis */
	if (lvl == 3u && batt_dc <= l3_dn) {
		lvl = 2u;
	}
	if (lvl == 2u && batt_dc <= l2_dn) {
		lvl = 1u;
	}
	if (lvl == 1u && batt_dc <= l1_dn) {
		lvl = 0u;
	}
	return lvl;
}

struct dada_batt_therm_caps {
	uint32_t perf_max_khz;  /* 0 = no extra battery cap */
	uint32_t prime_max_khz; /* 0 = no extra battery cap */
	uint32_t gpu_max_idx;   /* 0 = no extra battery cap */
	uint32_t touch_cap;     /* 0 = normal, 1 = eco (180/450ms), 2 = short stage1 (120ms), 3 = off */
};

static inline void
dada_batt_therm_caps_v54(uint32_t batt_lvl, int profile, int fan_duty, struct dada_batt_therm_caps *out)
{
	bool gaming_headroom = (profile == 2 || fan_duty >= 80);

	out->perf_max_khz = 0u;
	out->prime_max_khz = 0u;
	out->gpu_max_idx = 0u;
	out->touch_cap = 0u;
	if (batt_lvl == 1u) {
		out->perf_max_khz = gaming_headroom ? 2745600u : 2400000u;
		out->prime_max_khz = gaming_headroom ? 3072000u : 2476800u;
		out->gpu_max_idx = gaming_headroom ? 10u : 9u; /* 832 MHz gaming / 734 MHz SVS_L1 normal */
		out->touch_cap = 1u;
	} else if (batt_lvl == 2u) {
		out->perf_max_khz = gaming_headroom ? 2227200u : 1785600u;
		out->prime_max_khz = gaming_headroom ? 2476800u : 1958400u;
		out->gpu_max_idx = gaming_headroom ? 8u : 7u;  /* 660 MHz gaming / 607 MHz SVS normal */
		out->touch_cap = 2u;
	} else if (batt_lvl >= 3u) {
		out->perf_max_khz = 1363200u;
		out->prime_max_khz = 1478400u;
		out->gpu_max_idx = 5u;                         /* 443 MHz safe cool-down */
		out->touch_cap = 3u;
	}
}

/*
 * Apply battery thermal touch-boost shortening while preserving 100% legacy behavior at batt_lvl==0.
 */
static inline uint32_t
dada_touch_boost_apply_batt_v54(uint32_t base_stage, uint32_t touch_cap, uint64_t since_ns, uint32_t touch_boost_ms)
{
	if (base_stage == 0u || touch_cap == 0u) {
		return base_stage;
	}
	if (touch_cap >= 3u) {
		return 0u;
	}
	if (touch_cap == 2u) {
		uint32_t lim_ms = touch_boost_ms < 120u ? touch_boost_ms : 120u;
		return (since_ns < (uint64_t)lim_ms * 1000000ull) ? 1u : 0u;
	}
	/* touch_cap == 1: eco duration (180 ms Stage-1 / 450 ms Stage-2) */
	return dada_touch_boost_stage_v28(2, 1, since_ns, touch_boost_ms);
}

/*
 * Refined PSCI interactive gate:
 *   - eff_mode <= 0: exact legacy (!panel_dark && (touch_stage != 0 || gpu_busy >= 100)).
 *   - eff_mode == 1 (balanced default): keep sub-1us WFI during active Stage-1 touch drag (0..240 ms,
 *     100% of 120 Hz Control Center / scroll) or sustained heavy GPU (gpu_ema >= 35%); let Stage-2
 *     coast and light 10..34% GPU (reading/video playback/status bar) enter 2.5 ms PSCI C4 retention!
 *   - eff_mode >= 2 (eco): interactive only on active heavy touch or sustained >= 50% GPU.
 */
static inline bool
dada_psci_interactive_v54(int eff_mode, bool panel_dark, uint32_t touch_stage,
    uint32_t gpu_busy, uint32_t gpu_ema)
{
	if (panel_dark) {
		return false;
	}
	if (eff_mode <= 0) {
		return (touch_stage != 0u || gpu_busy >= 100u);
	}
	if (eff_mode >= 2) {
		return (touch_stage == 1u && gpu_ema >= 250u) || (gpu_ema >= 500u);
	}
	return (touch_stage == 1u) || (gpu_ema >= 350u);
}

/*
 * Touch-aware CPU DVFS target:
 *   - Active touch/scroll inertia (touch_stage != 0), gaming (profile == 2), dark screen, or legacy
 *     eff_mode == 0 preserve exact Wave-4 dada_cpu_anti_hitch_target_khz() (1.55x + instant snaps).
 *   - Bright non-touch steady/light load (reading, video decode, background UI) uses a calmer 1.28x
 *     schedutil multiplier (1.22x eco) and higher Prime/Perf snap thresholds so light work stays in
 *     lower V^2*f operating points without hurting touch or 120 Hz scroll fluidity.
 */
static inline uint64_t
dada_cpu_target_khz_v54(int eff_mode, int profile, uint32_t domain, uint32_t cur_khz,
    uint32_t eff_busy, uint32_t busy_sum, bool panel_dark, uint32_t touch_stage)
{
	if (eff_mode <= 0 || panel_dark || touch_stage != 0u || profile == 2) {
		return dada_cpu_anti_hitch_target_khz(domain, cur_khz, eff_busy, busy_sum, panel_dark);
	}
	uint64_t mult = (eff_mode >= 2) ? 122ull : 128ull;
	uint64_t want_khz = (uint64_t)cur_khz * (uint64_t)eff_busy * mult / 100000ull;

	if (eff_busy > 820u) {
		uint64_t doubled = 2ull * (uint64_t)cur_khz;
		if (doubled > want_khz) {
			want_khz = doubled;
		}
	}
	if (domain == 0u) {
		if (eff_busy >= 780u) {
			if (want_khz < 1785600ull) {
				want_khz = 1785600ull;
			}
		} else if (eff_busy >= 550u && cur_khz < 1152000u) {
			if (want_khz < 1152000ull) {
				want_khz = 1152000ull;
			}
		}
		if (busy_sum >= 1400u && want_khz < 1363000ull) {
			want_khz = 1363000ull;
		}
	} else {
		if (eff_busy >= 700u || busy_sum >= 1250u) {
			if (want_khz < 2246400ull) {
				want_khz = 2246400ull;
			}
		} else if (eff_busy >= 500u || busy_sum >= 900u) {
			if (want_khz < 1689600ull) {
				want_khz = 1689600ull;
			}
		}
	}
	return want_khz;
}

static inline uint32_t
dada_cpu_down_hyst_v54(int eff_mode, bool panel_dark, uint32_t touch_stage)
{
	if (panel_dark) {
		return dada_cpu_down_hyst_ticks(true);
	}
	if (eff_mode >= 1 && touch_stage == 0u) {
		return 4u; /* 80 ms rapid drop after non-touch micro-burst */
	}
	return dada_cpu_down_hyst_ticks(false); /* 120 ms hold during active touch/scroll */
}

/* ---- End pure v54 bright-screen thermal, GPU slumber & light-load C4 helpers -------------------- */

/* ---- Pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers (FP_ARITH=0) -- */

#define DADA_QUIET_LIGHT_TICKS_V56 10u  /* 10 * 20 ms = 200 ms sustained quiet bright light load */
#define DADA_QUIET_LIGHT_CAP_V57   12u  /* +2-tick (40 ms) leaky-bucket hysteresis once settled */

/*
 * Touch- & cluster-aware effective busy (0..1000):
 *   - Legacy eff_mode <= 0, active touch (touch_stage != 0), or gaming (profile == 2):
 *     exact legacy busy + (busy_sum - busy) / 3.
 *   - Quiet bright non-touch or dark standby (where v54/v22 packs threads onto all 5 Perf cores):
 *     divide multi-core surplus by 6 on Perf (8 in eco) and 4 on Prime so 4..5 light Perf cores
 *     at 15..35% cannot fabricate a >82% 2x spike, while 5 saturated cores (>=85%) still hit 1000.
 */
static inline uint32_t
dada_cpu_eff_busy_v56(int eff_mode, int profile, uint32_t domain, uint32_t busy,
    uint32_t busy_sum, bool panel_dark, uint32_t touch_stage)
{
	if (busy > 1000u) {
		busy = 1000u;
	}
	uint32_t surplus = (busy_sum > busy) ? (busy_sum - busy) : 0u;
	if (surplus > 8000u) {
		surplus = 8000u;
	}
	uint32_t div = 3u;
	if (eff_mode >= 1 && profile != 2 && (panel_dark || touch_stage == 0u)) {
		if (domain == 0u) {
			div = (eff_mode >= 2) ? 8u : 6u;
		} else {
			div = 4u;
		}
	}
	uint32_t eff = busy + (surplus / div);
	return (eff > 1000u) ? 1000u : eff;
}

/*
 * Asymmetric integer EWMA of per-cluster effective CPU busy (0..1000):
 *   - Long windows (window_ms >= 100 ms, e.g. dark 160/500/2000 ms) already average 5..100 ticks:
 *     track directly with zero stale lag.
 *   - Rising (sample >= prev): alpha = 1/2 -> genuine sustained compute unlocks Turbo in 2 ticks
 *     (40 ms), while a single 20 ms micro-burst (0 -> 900 -> 100) peaks at 450 and never ratchets.
 *   - Falling into idle (sample < 200): alpha = 1/2 -> rapid exit out of high-voltage cliff.
 *   - Falling under active load (sample >= 200): alpha = 1/4 -> smooth, zero oscillation.
 */
static inline uint32_t
dada_cpu_ema_update_v56(uint32_t prev_ema, uint32_t sample, uint32_t window_ms)
{
	if (prev_ema > 1000u) {
		prev_ema = 1000u;
	}
	if (sample > 1000u) {
		sample = 1000u;
	}
	if (window_ms >= 100u) {
		return sample;
	}
	if (sample >= prev_ema) {
		return (prev_ema + sample + 1u) / 2u;
	}
	if (sample < 200u) {
		return (prev_ema + sample) / 2u;
	}
	return (prev_ema * 3u + sample) / 4u;
}

/*
 * Frequency-invariant cluster compute demand EWMA (in kHz, FP_ARITH=0):
 *   inst_khz = cur_khz * eff_busy / 1000 is invariant across OPPs (unlike raw busy, where
 *   357 MHz of light work looks like 64% at 556.8 MHz vs 13% at 2745.6 MHz).
 *   Prevents low-OPP efficiency operation from falsely tripping Turbo/DDR/quiet_light gates.
 */
static inline uint32_t
dada_cpu_demand_ema_v56(uint32_t prev_khz, uint32_t cur_khz, uint32_t eff_busy, uint32_t window_ms)
{
	if (eff_busy > 1000u) {
		eff_busy = 1000u;
	}
	uint32_t inst_khz = (uint32_t)(((uint64_t)cur_khz * (uint64_t)eff_busy) / 1000ull);
	if (window_ms >= 100u) {
		return inst_khz;
	}
	if (inst_khz >= prev_khz) {
		return (prev_khz + inst_khz + 1u) / 2u;
	}
	if (eff_busy < 200u) {
		return (prev_khz + inst_khz) / 2u;
	}
	return (uint32_t)(((uint64_t)prev_khz * 3ull + (uint64_t)inst_khz) / 4ull);
}

/*
 * SM8750 Oryon V^2*f efficiency knee (kHz) separating flat-voltage band from steep Turbo cliff:
 *   - Cool chassis or active RedMagic fan (>=40%): Perf 1785.6 MHz (L7), Prime 2246.4 MHz (L5).
 *   - Warm passive chassis (batt_dc >= 37.5 C with fan < 40%) or eco (eff_mode >= 2):
 *     Perf 1555.2 MHz (L6), Prime 1958.4 MHz (L4) for non-touch un-sustained bursts only.
 */
static inline uint32_t
dada_cpu_knee_khz_v56(int eff_mode, uint32_t domain, int32_t batt_dc, int fan_duty)
{
	bool warm_passive = (batt_dc >= 375 && batt_dc <= 1000 && fan_duty < 40);

	if (domain == 0u) {
		if (eff_mode >= 2 || warm_passive) {
			return 1555200u;
		}
		return 1785600u;
	}
	if (eff_mode >= 2 || warm_passive) {
		return 1958400u;
	}
	return 2246400u;
}

/*
 * Two-band frequency-invariant EMA-protected CPU DVFS target (kHz):
 *   - Active touch (touch_stage != 0), gaming (profile == 2), or legacy (eff_mode <= 0):
 *     100% bit-exact parity with dada_cpu_target_khz_v54 / Wave-4 anti-hitch.
 *   - Quiet bright non-touch & dark standby (eff_mode >= 1, profile != 2):
 *       * Calm 1.25x (1.20x dark/eco) schedutil multiplier matches upstream Linux schedutil and
 *         is mathematically flap-free across every SM8750 Oryon OPP step ratio.
 *       * Turbo cliff (>knee_khz) unlocks ONLY on true sustained saturation (eff_busy > 850 &&
 *         cpu_ema >= hi_ema) AND genuine high frequency-invariant demand (cur_khz >= knee_khz ||
 *         demand_ema_khz >= knee_khz * 70 / 100), so light/medium work running efficiently at
 *         556..960 MHz (high raw busy, low kHz demand) NEVER falsely ratchets to 1.5..3.07 GHz!
 *       * Sustained heavy compute (eff_busy >= 900 for >=2 ticks = 40..60 ms) climbs smoothly
 *         through knee_khz all the way to full 3.07 / 3.51 GHz peak (zero benchmark regression).
 */
static inline uint64_t
dada_cpu_target_khz_v56(int eff_mode, int profile, uint32_t domain, uint32_t cur_khz,
    uint32_t eff_busy, uint32_t cpu_ema, uint32_t demand_ema_khz, uint32_t busy_sum,
    bool panel_dark, uint32_t touch_stage, int32_t batt_dc, int fan_duty)
{
	if (eff_mode <= 0 || touch_stage != 0u || profile == 2) {
		return dada_cpu_target_khz_v54(eff_mode, profile, domain, cur_khz, eff_busy,
		    busy_sum, panel_dark, touch_stage);
	}
	if (eff_busy > 1000u) {
		eff_busy = 1000u;
	}
	if (cpu_ema > 1000u) {
		cpu_ema = 1000u;
	}
	uint32_t knee_khz = dada_cpu_knee_khz_v56(eff_mode, domain, batt_dc, fan_duty);
	bool warm_passive = (batt_dc >= 375 && batt_dc <= 1000 && fan_duty < 40);
	uint32_t hi_ema = (eff_mode >= 2) ? 740u : (warm_passive ? 720u : 680u);
	uint64_t mult = (panel_dark || eff_mode >= 2) ? 120ull : 125ull;
	/*
	 * v58-w17: require genuine frequency-invariant demand (>=70% of knee_khz) to unlock Turbo (>knee);
	 * removing the legacy (cur_khz >= knee_khz) bypass stops brief 40-60 ms non-touch bursts
	 * (dem=942..1042 MHz in v58-wave11) from self-ratcheting straight to 3.07 GHz + DDR 0x2000,
	 * while sustained Geekbench/3D loads still cross 70% demand and hit full peak in <=3-4 ticks.
	 */
	bool high_demand = ((uint64_t)demand_ema_khz * 100ull >= (uint64_t)knee_khz * 70ull);
	bool turbo_ok = (cpu_ema >= hi_ema) && high_demand;

	/*
	 * Anti-ratchet drive metric: above the V^2*f knee without sustained high demand,
	 * scale against MIN(eff_busy, cpu_ema) so a single 20 ms spike cannot re-lock Turbo.
	 */
	uint32_t drive = (cur_khz > knee_khz && !turbo_ok) ? MIN(eff_busy, cpu_ema) : eff_busy;
	uint64_t want_khz = (uint64_t)cur_khz * (uint64_t)drive * mult / 100000ull;

	if (eff_busy > 850u && turbo_ok) {
		uint64_t doubled = 2ull * (uint64_t)cur_khz;
		if (doubled > want_khz) {
			want_khz = doubled;
		}
	}
	if (!panel_dark) {
		if (domain == 0u) {
			/* v58-w17: step 384..556 MHz 2-tick saturation smoothly to 960 MHz (keeps DDR 0x600 & qlt=1);
			 * only snap to knee_khz (1.79 GHz) once already >=748.8 MHz so 40 ms bursts cannot teleport 3.2x. */
			if (eff_busy >= 900u && cpu_ema >= hi_ema && cur_khz >= 748800u) {
				if (want_khz < (uint64_t)knee_khz) {
					want_khz = (uint64_t)knee_khz;
				}
			} else if (eff_busy >= 900u && cpu_ema >= 480u && cur_khz >= 748800u) {
				if (want_khz < 1363200ull) {
					want_khz = 1363200ull;
				}
			} else if (eff_busy >= 900u && cpu_ema >= hi_ema) {
				if (want_khz < 960000ull) {
					want_khz = 960000ull;
				}
			}
			if (busy_sum >= 2800u && eff_busy >= 850u && cpu_ema >= hi_ema && want_khz < 1363200ull) {
				want_khz = 1363200ull;
			}
		} else {
			if (eff_busy >= 900u && cpu_ema >= hi_ema) {
				if (want_khz < (uint64_t)knee_khz) {
					want_khz = (uint64_t)knee_khz;
				}
			} else if (eff_busy >= 900u && cpu_ema >= 480u) {
				if (want_khz < 1958400ull) {
					want_khz = 1958400ull;
				}
			}
		}
	}
	if (!turbo_ok && want_khz > (uint64_t)knee_khz) {
		want_khz = (uint64_t)knee_khz;
	}
	return want_khz;
}

/*
 * Wall-time-scaled down-frequency hysteresis (ticks):
 *   - Fixes the dark/long-window tick bug where 4 ticks @ 500..2000 ms froze high clocks for 2..8 s!
 *   - Active touch (touch_stage != 0): exact 120 ms (6 ticks @ 20 ms) parity with v54/Wave-4.
 *   - Quiet bright non-touch: 40 ms (2 ticks) on light idle (<20%) or above-knee cooldown, 60 ms (3 ticks) moderate.
 *   - Dark screen: 20 ms on idle/above-knee (1 tick on >=20 ms windows), 60 ms moderate (1 tick on >=60 ms windows).
 */
static inline uint32_t
dada_cpu_down_hyst_v56(int eff_mode, bool panel_dark, uint32_t touch_stage,
    uint32_t cur_khz, uint32_t knee_khz, uint32_t eff_busy, uint32_t window_ms)
{
	if (eff_mode <= 0) {
		return dada_cpu_down_hyst_v54(eff_mode, panel_dark, touch_stage);
	}
	if (window_ms < WINDOW_MS) {
		window_ms = WINDOW_MS;
	}
	uint32_t target_ms;
	if (panel_dark) {
		target_ms = (cur_khz > knee_khz || eff_busy < 200u) ? 20u : 60u;
	} else if (touch_stage != 0u) {
		if (window_ms <= WINDOW_MS) {
			return dada_cpu_down_hyst_v54(eff_mode, false, touch_stage);
		}
		target_ms = 120u;
	} else if (eff_mode >= 2 || eff_busy < 200u || (cur_khz > knee_khz && eff_busy < 450u)) {
		target_ms = 40u;
	} else {
		target_ms = 60u;
	}
	uint32_t ticks = (target_ms + window_ms - 1u) / window_ms;
	return (ticks < 1u) ? 1u : ticks;
}

/*
 * Light-load DDR/LLCC BCM floor tiering (0x2000 high / 0x1000 mid / 0x600 Wi-Fi-safe idle / 0x200 dark):
 *   - Camera, Stage-1 touch, heavy GPU (>=734 MHz / ema>=35%), or sustained high-demand CPU
 *     (Perf >= 2.4 GHz or demand_ema >= 1.7 GHz; Prime >= 2.48 GHz or demand_ema >= 1.9 GHz) keep 0x2000.
 *   - Raises light bright mid-tier trigger from perf_lvl>=2 (748.8 MHz) / prime_lvl>=1 (1248 MHz)
 *     to Perf >= 1363.2 MHz (1555.2 MHz eco) / demand_ema >= 950 MHz so 384..1152 MHz light bright
 *     reading/UI stays on the Wi-Fi-safe 0x600 floor instead of holding 0x1000/0x2000.
 */
static inline uint32_t
dada_ddr_target_ib_v56(int eff_mode, bool panel_dark, bool cam_live, uint32_t touch_stage,
    uint32_t gpu_idx, uint32_t gpu_busy, uint32_t gpu_ema,
    uint32_t perf_lvl, uint32_t perf_khz, uint32_t perf_busy, uint32_t perf_demand_khz,
    uint32_t prime_lvl, uint32_t prime_khz, uint32_t prime_busy, uint32_t prime_demand_khz,
    uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib)
{
	if (panel_dark || eff_mode <= 0) {
		return dada_ddr_target_ib_v28(eff_mode, panel_dark, cam_live, touch_stage,
		    gpu_idx, gpu_busy, gpu_ema, perf_lvl, perf_khz, perf_busy,
		    prime_lvl, prime_khz, prime_busy, ddr_active_ib, ddr_idle_ib, ddr_dark_ib);
	}
	bool high = cam_live || touch_stage == 1u || gpu_idx >= 9u || gpu_ema >= 350u ||
	    perf_khz >= 2400000u || prime_khz >= 2476800u ||
	    perf_demand_khz >= 1700000u || prime_demand_khz >= 1900000u;
	if (high) {
		return ddr_active_ib;
	}
	uint32_t mid_perf_khz = (eff_mode >= 2) ? 1996800u : 1785600u;
	bool mid = (touch_stage == 2u || gpu_ema >= 100u || gpu_busy > 200u ||
	    perf_khz >= mid_perf_khz || prime_khz >= 1958400u ||
	    perf_demand_khz >= 950000u || prime_demand_khz >= 1150000u);
	if (mid) {
		uint32_t mid_ib = 0x1000u;
		if (mid_ib > ddr_active_ib) {
			mid_ib = ddr_active_ib;
		}
		if (mid_ib < ddr_idle_ib) {
			mid_ib = ddr_idle_ib;
		}
		return mid_ib;
	}
	return ddr_idle_ib;
}

static inline uint32_t
dada_ddr_hold_ticks_v56(int eff_mode, bool panel_dark, uint32_t touch_stage,
    uint32_t target_ib, uint32_t ddr_idle_ib, uint32_t gpu_ema, uint32_t window_ms)
{
	if (panel_dark) {
		return 1u;
	}
	if (window_ms < WINDOW_MS) {
		window_ms = WINDOW_MS;
	}
	uint32_t hold_ms;
	if (eff_mode <= 0) {
		hold_ms = 1500u;
	} else if (target_ib > ddr_idle_ib) {
		hold_ms = 200u;
	} else if (touch_stage == 0u && gpu_ema == 0u) {
		hold_ms = (eff_mode >= 2) ? 160u : 240u;
	} else {
		hold_ms = 800u;
	}
	uint32_t ticks = (hold_ms + window_ms - 1u) / window_ms;
	return (ticks < 1u) ? 1u : ticks;
}

/*
 * Quiet/mid RedMagic fan-aware battery thermal hysteresis (extends v54):
 *   - fan_duty < 40%, fan_duty >= 80%, or profile == 2: exact v54 parity.
 *   - Quiet/mid active fan (40% <= fan_duty < 80%, profile != 2): +0.8 C headroom on L1/L2
 *     (39.8/37.8 C, 42.3/40.3 C) and intermediate frequency caps while keeping hard 44.5 C L3.
 */
static inline uint32_t
dada_batt_therm_next_level_v56(bool enabled, int profile, int fan_duty, int32_t batt_dc, uint32_t prev_lvl)
{
	if (!enabled || batt_dc <= -2000 || batt_dc > 1000) {
		return 0u;
	}
	if (profile == 2 || fan_duty < 40 || fan_duty >= 80) {
		return dada_batt_therm_next_level_v54(enabled, profile, fan_duty, batt_dc, prev_lvl);
	}
	if (prev_lvl > 3u) {
		prev_lvl = 3u;
	}
	int32_t l1_up = 398, l1_dn = 378;
	int32_t l2_up = 423, l2_dn = 403;
	int32_t l3_up = 445, l3_dn = 425;

	uint32_t lvl = prev_lvl;
	if (batt_dc >= l3_up) {
		return 3u;
	}
	if (batt_dc >= l2_up && lvl < 2u) {
		lvl = 2u;
	} else if (batt_dc >= l1_up && lvl < 1u) {
		lvl = 1u;
	}
	if (lvl == 3u && batt_dc <= l3_dn) {
		lvl = 2u;
	}
	if (lvl == 2u && batt_dc <= l2_dn) {
		lvl = 1u;
	}
	if (lvl == 1u && batt_dc <= l1_dn) {
		lvl = 0u;
	}
	return lvl;
}

static inline void
dada_batt_therm_caps_v56(uint32_t batt_lvl, int profile, int fan_duty, struct dada_batt_therm_caps *out)
{
	dada_batt_therm_caps_v54(batt_lvl, profile, fan_duty, out);
	if (profile != 2 && fan_duty >= 40 && fan_duty < 80) {
		if (batt_lvl == 1u) {
			out->perf_max_khz = 2572800u;
			out->prime_max_khz = 2668800u;
			out->gpu_max_idx = 9u;
			out->touch_cap = 1u;
		} else if (batt_lvl == 2u) {
			out->perf_max_khz = 1996800u;
			out->prime_max_khz = 2246400u;
			out->gpu_max_idx = 8u;
			out->touch_cap = 2u;
		}
	}
}

/*
 * Sustained quiet-bright light-load detector for hakios_cpu_idle.c Prime consolidation (v56 + v57):
 *   - Uses frequency-invariant demand_ema_khz: enters ONLY after >=200 ms continuous !panel_dark,
 *     touch_stage==0, eff_mode>=1, profile!=2, perf_demand<650 MHz, prime_demand<400 MHz, gpu_ema<15%.
 *   - Once settled (quiet_ticks >= 10, capped at 12), an asymmetric 2-tick (40 ms) leaky-bucket
 *     hysteresis band (Perf 650..899 MHz or Prime 400..449 MHz) absorbs brief 1..2 tick background
 *     timer/chronod blips instead of collapsing qlt on a single 748 MHz tick, while sustained
 *     medium load (3rd tick in band) exits cleanly (*quiet_ticks = 0).
 *   - Hard 0 ms exit on touch, dark, gaming, eff=0, gpu_ema>=15%, perf_demand>=900 MHz, or
 *     prime_demand>=450 MHz (zero touch, 3D game, or Geekbench regression).
 */
static inline bool
dada_quiet_light_update_v56(int eff_mode, int profile, bool panel_dark, uint32_t touch_stage,
    uint32_t perf_demand_khz, uint32_t prime_demand_khz, uint32_t gpu_ema, uint32_t *quiet_ticks)
{
	if (eff_mode <= 0 || profile == 2 || panel_dark || touch_stage != 0u ||
	    gpu_ema >= 150u || perf_demand_khz >= 900000u || prime_demand_khz >= 450000u) {
		*quiet_ticks = 0u;
		return false;
	}
	if (perf_demand_khz < 650000u && prime_demand_khz < 400000u) {
		if (*quiet_ticks < DADA_QUIET_LIGHT_CAP_V57) {
			(*quiet_ticks)++;
		}
		return (*quiet_ticks >= DADA_QUIET_LIGHT_TICKS_V56);
	}
	if (*quiet_ticks > DADA_QUIET_LIGHT_TICKS_V56) {
		(*quiet_ticks)--;
		return true;
	}
	if (*quiet_ticks == DADA_QUIET_LIGHT_TICKS_V56) {
		*quiet_ticks = 0u;
		return false;
	}
	*quiet_ticks = (*quiet_ticks >= 2u) ? (*quiet_ticks - 2u) : 0u;
	return false;
}

/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers ------------ */

/* ---- Pure v58-w22 CPU CL5 anti-storm backoff, quiet-light & GPU ceiling helpers (host-testable, FP_ARITH=0) ---- */
#define DADA_CL5_BO_WIN_MS_W22          1000u   /* 1 s sliding denied-rate observation window */
#define DADA_CL5_BO_DEN_WIN_THRESH_W22  24u     /* >=24 CL5 DENIED in 1 s bright window arms backoff */
#define DADA_CL5_BO_DEN_BURST_W22       12u     /* >=12 CL5 DENIED in a single sample arms immediately */
#define DADA_CL5_BO_HOLD_L1_MS_W22      1500u   /* Tier 1 hold: 1.5 s */
#define DADA_CL5_BO_HOLD_L2_MS_W22      3000u   /* Tier 2 hold: 3.0 s */
#define DADA_CL5_BO_HOLD_L3_MS_W22      6000u   /* Tier 3 cap:  6.0 s */
#define DADA_CL5_BO_DECAY_QUIET_MS_W22  4000u   /* 4 s quiet after hold clears tier back to 0 */
#define DADA_CL5_BO_MAX_LVL_W22         3u

struct dada_cl5_backoff_w22 {
	uint64_t last_den;
	uint64_t last_storm;
	uint32_t win_ms;
	uint32_t win_den;
	uint32_t hold_ms;
	uint32_t quiet_ms;
	uint32_t lvl;
	uint32_t inited;
};

static inline bool
dada_cpu_touch_hint_allowed_w22(bool gov_running, bool panel_dark)
{
	return gov_running && !panel_dark;
}

/*
 * Wave-22 NX789J GPU ceiling default resolver (cmdline-diet readiness):
 *   - Explicit dadagpu_mhz=N (including 0 = unlimited or 660/832) always wins.
 *   - Without explicit boot-arg: NX789J defaults to 1100 MHz; other boards keep 660 MHz.
 */
static inline uint32_t
dada_gpu_max_mhz_resolve_w22(bool has_arg, uint32_t arg_mhz, bool is_nx789j)
{
	if (has_arg) {
		return arg_mhz;
	}
	return is_nx789j ? 1100u : 660u;
}

static inline uint32_t
dada_cl5_backoff_hold_for_lvl_w22(uint32_t lvl)
{
	if (lvl >= 3u) {
		return DADA_CL5_BO_HOLD_L3_MS_W22;
	}
	if (lvl == 2u) {
		return DADA_CL5_BO_HOLD_L2_MS_W22;
	}
	if (lvl == 1u) {
		return DADA_CL5_BO_HOLD_L1_MS_W22;
	}
	return 0u;
}

/*
 * Wave-22 bright-screen CL5 DENIED-storm hysteresis backoff (pure integer, FP_ARITH=0):
 *   - NEVER activates while panel_dark==true (preserves dark Core-0/Cluster-0/1 CL5 residency and
 *     c0_err=0 / c0_stray=0 invariants 100%).
 *   - Monitors delta cl5_den and cl5_storm from psci_smp.c; when bright Prime OSI CL5 hits a
 *     DENIED burst (>=12 in one sample, >=24 in 1 s, or storm_trips++), smoothly holds bright
 *     interactive=true for 1.5 s -> 3.0 s -> 6.0 s so psci_cl5_bright_prime_only_block_pure()
 *     suppresses redundant EL3 SMC DENIED traps before they happen.
 *   - Decays cleanly back to lvl=0 after 4 s quiet (or immediately upon entering panel_dark) so
 *     quiet-bright Prime CL5 and 1000 us C4 floor are restored with zero lingering wfiskip tax.
 */
static inline bool
dada_cl5_backoff_update_w22(struct dada_cl5_backoff_w22 *st, bool enabled, bool panel_dark,
    uint32_t window_ms, uint64_t cl5_den, uint64_t cl5_storm)
{
	if (st == NULL) {
		return false;
	}
	if (!st->inited) {
		st->last_den = cl5_den;
		st->last_storm = cl5_storm;
		st->win_ms = 0u;
		st->win_den = 0u;
		st->hold_ms = 0u;
		st->quiet_ms = 0u;
		st->lvl = 0u;
		st->inited = 1u;
		return false;
	}
	uint64_t d_den = (cl5_den >= st->last_den) ? (cl5_den - st->last_den) : 0ull;
	uint64_t d_storm = (cl5_storm >= st->last_storm) ? (cl5_storm - st->last_storm) : 0ull;
	st->last_den = cl5_den;
	st->last_storm = cl5_storm;

	if (!enabled || panel_dark) {
		st->win_ms = 0u;
		st->win_den = 0u;
		st->hold_ms = 0u;
		st->quiet_ms = 0u;
		st->lvl = 0u;
		return false;
	}
	if (window_ms == 0u) {
		window_ms = WINDOW_MS;
	}
	if (window_ms > 60000u) {
		window_ms = 60000u;
	}
	uint32_t d_den32 = (d_den > 0xffffffffull) ? 0xffffffffu : (uint32_t)d_den;
	if (st->win_ms >= DADA_CL5_BO_WIN_MS_W22) {
		st->win_ms = window_ms;
		st->win_den = d_den32;
	} else {
		st->win_ms += window_ms;
		st->win_den = (st->win_den > 0xffffffffu - d_den32) ? 0xffffffffu : (st->win_den + d_den32);
	}

	bool trip = (d_storm > 0ull) ||
	    (d_den32 >= DADA_CL5_BO_DEN_BURST_W22) ||
	    (st->win_den >= DADA_CL5_BO_DEN_WIN_THRESH_W22);
	if (trip) {
		if (st->lvl < DADA_CL5_BO_MAX_LVL_W22) {
			st->lvl++;
		}
		st->hold_ms = dada_cl5_backoff_hold_for_lvl_w22(st->lvl);
		st->quiet_ms = 0u;
		st->win_ms = 0u;
		st->win_den = 0u;
		return true;
	}

	if (st->hold_ms > 0u) {
		st->hold_ms = (window_ms >= st->hold_ms) ? 0u : (st->hold_ms - window_ms);
		st->quiet_ms = 0u;
	} else if (st->lvl > 0u) {
		if (d_den32 == 0u) {
			st->quiet_ms += window_ms;
			if (st->quiet_ms >= DADA_CL5_BO_DECAY_QUIET_MS_W22) {
				st->lvl = 0u;
				st->quiet_ms = 0u;
			}
		} else {
			st->quiet_ms = 0u;
		}
	}
	return false;
}

/*
 * Wave-22 PSCI interactive policy layered strictly over dada_psci_interactive_v54():
 *   - While panel_dark==true: ALWAYS false (exact v54 / Core-0 parity).
 *   - While bright: preserves v54 interactive, plus active CL5 storm backoff or Touch Stage-2
 *     coast while Prime is still actively busy (>=15%), closing the 240..700 ms Prime CL5 race.
 */
static inline bool
dada_psci_interactive_w22(int eff_mode, bool panel_dark, uint32_t touch_stage,
    uint32_t gpu_busy, uint32_t gpu_ema, uint32_t prime_busy, bool cl5_backoff_active)
{
	if (panel_dark) {
		return false;
	}
	if (dada_psci_interactive_v54(eff_mode, false, touch_stage, gpu_busy, gpu_ema)) {
		return true;
	}
	if (cl5_backoff_active) {
		return true;
	}
	if (eff_mode >= 1 && touch_stage == 2u && prime_busy >= 150u) {
		return true;
	}
	return false;
}

/*
 * Wave-22 wall-time-normalized quiet-bright light-load detector (wraps v56):
 *   - Under 20 ms sampling (window_ms <= 20 ms): bit-exact parity with dada_quiet_light_update_v56().
 *   - Under Wave 10/17 slow bright-idle sampling (60/100 ms): scales quiet tick accumulation by wall
 *     time so re-entry stays anchored at ~200 ms wall time instead of 600..1000 ms, trimming pmig
 *     churn while keeping exact 0 ms instant exit on touch/heavy/dark/gaming.
 */
static inline bool
dada_quiet_light_update_w22(int eff_mode, int profile, bool panel_dark, uint32_t touch_stage,
    uint32_t perf_demand_khz, uint32_t prime_demand_khz, uint32_t gpu_ema,
    uint32_t window_ms, uint32_t *quiet_ticks)
{
	if (window_ms <= WINDOW_MS) {
		return dada_quiet_light_update_v56(eff_mode, profile, panel_dark, touch_stage,
		    perf_demand_khz, prime_demand_khz, gpu_ema, quiet_ticks);
	}
	if (eff_mode <= 0 || profile == 2 || panel_dark || touch_stage != 0u ||
	    gpu_ema >= 150u || perf_demand_khz >= 900000u || prime_demand_khz >= 450000u) {
		*quiet_ticks = 0u;
		return false;
	}
	if (perf_demand_khz < 650000u && prime_demand_khz < 400000u) {
		uint32_t step = (window_ms + 10u) / WINDOW_MS;
		if (step < 1u) {
			step = 1u;
		} else if (step > 5u) {
			step = 5u;
		}
		uint32_t next = *quiet_ticks + step;
		*quiet_ticks = (next > DADA_QUIET_LIGHT_CAP_V57) ? DADA_QUIET_LIGHT_CAP_V57 : next;
		return (*quiet_ticks >= DADA_QUIET_LIGHT_TICKS_V56);
	}
	if (*quiet_ticks > DADA_QUIET_LIGHT_TICKS_V56) {
		(*quiet_ticks)--;
		return true;
	}
	if (*quiet_ticks == DADA_QUIET_LIGHT_TICKS_V56) {
		*quiet_ticks = 0u;
		return false;
	}
	*quiet_ticks = (*quiet_ticks >= 2u) ? (*quiet_ticks - 2u) : 0u;
	return false;
}
/* ---- End pure v58-w22 CPU CL5 anti-storm backoff, quiet-light & GPU ceiling helpers ---- */

/* ---- Pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping (host-testable, FP_ARITH=0) ---- */
#define DADA_CL5_INH_PRIME_EMA_HI_W24   250u    /* >=25% Prime EWMA inhibits bright Prime CL5 */
#define DADA_CL5_INH_PRIME_SUM_HI_W24   450u    /* >=45% combined dual-Prime load inhibits bright CL5 */
#define DADA_CL5_INH_PERF_EMA_HI_W24    550u    /* >=55% Perf EWMA (boot/compute IPI storm) inhibits bright CL5 */
#define DADA_CL5_INH_HOLD_MS_W24        400u    /* 400 ms cooldown after burst before re-arming bright CL5 */

#define DADA_PRIME_RAMP_HOT_DC_W24      780     /* 78.0 C passive SoC: tighten non-touch Prime step to +1 OPP/tick */
#define DADA_PRIME_SOFT_WARM_DC_W24     820     /* 82.0 C passive SoC: non-touch Prime pre-throttle soft cap */
#define DADA_PRIME_SOFT_HOT_DC_W24      850     /* 85.0 C passive SoC: tighter non-touch Prime pre-throttle soft cap */
#define DADA_PRIME_SOFT_WARM_KHZ_W24    2880000u
#define DADA_PRIME_SOFT_HOT_KHZ_W24     2668800u

struct dada_bright_cl5_inhibit_w24 {
	uint32_t hold_ms;
	uint8_t  active;
};

/*
 * Seed governor starting OPP from real SCMI hardware level (when valid and <= top_sustained)
 * instead of blindly assuming top_sustained (eliminates tick-1 3.07/3.53 GHz demand hallucination).
 */
static inline uint32_t
dada_cpu_init_level_w24(uint32_t hw_now, uint32_t top_sustained, uint32_t levels)
{
	if (levels > 0u && hw_now < levels && hw_now <= top_sustained) {
		return hw_now;
	}
	return top_sustained;
}

/*
 * Wave-24 bright-screen high-concurrency CL5 inhibit (decoupled from interactive C4 floor):
 *   - While panel_dark==true or disabled: ALWAYS false (100% preserves dark Core-0/CL5 residency).
 *   - While bright under active Prime/Perf concurrency (e.g. boot 34..44% Prime / 55..65% Perf):
 *     suppresses doomed bright Prime CL5 power-collapses & EL3 PSCI_DENIED traps while keeping
 *     C4 retention active at the 1000 us quiet floor.
 *   - Releases cleanly 400 ms after concurrency subsides so quiet-bright Prime CL5 resumes.
 */
static inline bool
dada_bright_cl5_inhibit_update_w24(struct dada_bright_cl5_inhibit_w24 *st, bool enabled,
    bool panel_dark, uint32_t window_ms, uint32_t prime_ema, uint32_t prime_busy_sum, uint32_t perf_ema)
{
	if (st == NULL) {
		return false;
	}
	if (!enabled || panel_dark) {
		st->hold_ms = 0u;
		st->active = 0u;
		return false;
	}
	bool high_conc = (prime_ema >= DADA_CL5_INH_PRIME_EMA_HI_W24) ||
	    (prime_busy_sum >= DADA_CL5_INH_PRIME_SUM_HI_W24) ||
	    (perf_ema >= DADA_CL5_INH_PERF_EMA_HI_W24);
	if (high_conc) {
		st->hold_ms = DADA_CL5_INH_HOLD_MS_W24;
		st->active = 1u;
		return true;
	}
	if (st->hold_ms > 0u) {
		uint32_t dt = (window_ms < WINDOW_MS) ? WINDOW_MS : (window_ms > 60000u ? 60000u : window_ms);
		st->hold_ms = (dt >= st->hold_ms) ? 0u : (st->hold_ms - dt);
		st->active = (st->hold_ms > 0u) ? 1u : 0u;
		return st->active != 0u;
	}
	st->active = 0u;
	return false;
}

/*
 * Wave-24 thermal-aware non-touch Prime ramp damping above V^2*f knee:
 *   - 100% bypassed for Perf (domain!=1), active touch (touch_stage!=0), Gaming (profile==2),
 *     legacy (eff_mode<=0), dark screen, or sub-knee requests (want_lvl<=knee_lvl).
 *   - Smooths 1-tick non-touch 2.25->3.53 GHz Prime teleports (+2 OPP/20ms cool -> full 3.53 GHz
 *     in 60 ms on sustained Geekbench/compute; +1 OPP/20ms at passive >=78 C) and applies a gentle
 *     pre-throttle soft ceiling (<=2.88 GHz @ >=82 C, <=2.67 GHz @ >=85 C, passive fan<40% only)
 *     to shave boot/burst junction spikes before hitting the 90 C hard thermal cliff.
 */
static inline uint32_t
dada_cpu_prime_ramp_damp_lvl_w24(int eff_mode, int profile, uint32_t domain, bool panel_dark,
    uint32_t touch_stage, int32_t soc_temp_dc, int fan_duty, uint32_t cur_lvl, uint32_t want_lvl,
    uint32_t knee_lvl, uint32_t max_lvl, const uint32_t *khz)
{
	if (domain != 1u || eff_mode <= 0 || profile == 2 || panel_dark || touch_stage != 0u ||
	    khz == NULL || max_lvl == 0u || want_lvl <= knee_lvl) {
		return want_lvl;
	}
	if (want_lvl > max_lvl) {
		want_lvl = max_lvl;
	}
	bool valid_temp = (soc_temp_dc > -2000 && soc_temp_dc < 1500);
	bool passive = (fan_duty < 40);
	bool hot_passive = valid_temp && passive && (soc_temp_dc >= DADA_PRIME_RAMP_HOT_DC_W24);

	if (want_lvl > cur_lvl) {
		uint32_t step = hot_passive ? 1u : 2u;
		uint32_t base = (cur_lvl > knee_lvl) ? cur_lvl : knee_lvl;
		uint32_t limit = (base <= max_lvl - step) ? (base + step) : max_lvl;
		if (want_lvl > limit) {
			want_lvl = limit;
		}
	}
	if (valid_temp && passive && soc_temp_dc >= DADA_PRIME_SOFT_WARM_DC_W24) {
		uint32_t soft_khz = (soc_temp_dc >= DADA_PRIME_SOFT_HOT_DC_W24)
		    ? DADA_PRIME_SOFT_HOT_KHZ_W24 : DADA_PRIME_SOFT_WARM_KHZ_W24;
		while (want_lvl > knee_lvl && khz[want_lvl] > soft_khz) {
			want_lvl--;
		}
	}
	return want_lvl;
}
/* ---- End pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping ---- */

/* ---- Pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure (host-testable, FP_ARITH=0) ---- */
#define DADA_BOOT_THERM_WINDOW_S_W25    45u     /* cold-boot non-touch thermal envelope duration (s) */
#define DADA_BOOT_PERF_BASE_KHZ_W25     2400000u/* cold-boot non-touch Perf sweet-spot cap (L10) */
#define DADA_BOOT_PERF_WARM_KHZ_W25     2227200u/* >=72.0 C cold-boot Perf cap (L9) */
#define DADA_BOOT_PERF_HOT_KHZ_W25      1996800u/* >=75.0 C cold-boot Perf cap (L8) */
#define DADA_BOOT_PRIME_BASE_KHZ_W25    2476800u/* cold-boot non-touch Prime sweet-spot cap (L6) */
#define DADA_BOOT_PRIME_WARM_KHZ_W25    2246400u/* >=72.0 C cold-boot Prime cap (L5 knee) */
#define DADA_BOOT_PRIME_HOT_KHZ_W25     1958400u/* >=75.0 C cold-boot Prime cap (L4) */

#define DADA_STEADY_SOFT_L1_DC_W25      740     /* 74.0 C passive steady-state pre-throttle L1 */
#define DADA_STEADY_SOFT_L2_DC_W25      770     /* 77.0 C passive steady-state pre-throttle L2 */
#define DADA_STEADY_SOFT_L3_DC_W25      800     /* 80.0 C passive steady-state pre-throttle L3 */

#define DADA_DARK_CL5_PERF_EMA_HI_W25   280u    /* >=28% dark Perf EWMA (post-boot indexing/backup) */
#define DADA_DARK_CL5_PRIME_EMA_HI_W25  220u    /* >=22% dark Prime EWMA */
#define DADA_DARK_CL5_PERF_SUM_HI_W25   1100u   /* >=110% sum across 5 Perf cores in dark */
#define DADA_DARK_CL5_PRIME_SUM_HI_W25  400u    /* >=40% sum across 2 Prime cores in dark */
#define DADA_DARK_CL5_LOAD_HOLD_MS_W25  600u    /* 600 ms cooldown after dark busy burst */
#define DADA_DARK_CL5_DEN_WIN_MS_W25    2000u   /* 2 s sliding dark DENIED observation window */
#define DADA_DARK_CL5_DEN_THRESH_W25    8u      /* >=8 CL5 DENIED in 2 s dark window -> 2 s pause */
#define DADA_DARK_CL5_DEN_HOLD_MS_W25   2000u   /* 2 s bounded pause (C4 stays at 600 us!) */

struct dada_dark_cl5_inhibit_w25 {
	uint64_t last_den;
	uint32_t win_ms;
	uint32_t win_den;
	uint32_t hold_ms;
	uint8_t  active;
	uint8_t  inited;
};

/*
 * Wave-25 cold-boot (<45 s) & steady-state passive non-touch thermal soft-cap (both Perf & Prime):
 *   - 100% bypassed for active touch (touch_stage!=0), Gaming (profile==2), legacy (eff_mode<=0),
 *     panel_dark, or active RedMagic fan (fan_duty>=40%).
 *   - During non-touch cold boot (<45 s), bounds simultaneous Perf/Prime clocks inside the Oryon
 *     V^2*f sweet spot (2.40 / 2.48 GHz, stepping smoothly to 2.23/2.25 @ 72 C and 2.00/1.96 @ 75 C)
 *     to converge the v58-wave17b 85.3 C sensor-104 boot spike safely below 78 C.
 *   - After 45 s (steady state), stays 100% transparent below 74 C (zero Geekbench/compute loss)
 *     and progressively damps passive non-touch spikes at 74/77/80 C before hitting the 90 C cliff.
 */
static inline uint32_t
dada_cpu_thermal_soft_cap_lvl_w25(int eff_mode, int profile, uint32_t domain, bool panel_dark,
    uint32_t touch_stage, uint32_t uptime_s, int32_t soc_temp_dc, int32_t dom_temp_dc,
    int fan_duty, uint32_t want_lvl, uint32_t knee_lvl, uint32_t max_lvl, const uint32_t *khz)
{
	if (eff_mode <= 0 || profile == 2 || panel_dark || touch_stage != 0u ||
	    fan_duty >= 40 || khz == NULL || max_lvl == 0u || domain > 1u) {
		return want_lvl;
	}
	if (want_lvl > max_lvl) {
		want_lvl = max_lvl;
	}
	int32_t eff_dc = -2730;
	if (soc_temp_dc > -2000 && soc_temp_dc < 1500) {
		eff_dc = soc_temp_dc;
	}
	if (dom_temp_dc > -2000 && dom_temp_dc < 1500 && dom_temp_dc > eff_dc) {
		eff_dc = dom_temp_dc;
	}
	bool valid_temp = (eff_dc > -2000 && eff_dc < 1500);
	uint32_t soft_khz = 0u;
	uint32_t floor_lvl = knee_lvl;

	if (uptime_s < DADA_BOOT_THERM_WINDOW_S_W25) {
		if (domain == 0u) {
			soft_khz = DADA_BOOT_PERF_BASE_KHZ_W25;
			if (valid_temp && eff_dc >= 750) {
				soft_khz = DADA_BOOT_PERF_HOT_KHZ_W25;
			} else if (valid_temp && eff_dc >= 720) {
				soft_khz = DADA_BOOT_PERF_WARM_KHZ_W25;
			}
		} else {
			soft_khz = DADA_BOOT_PRIME_BASE_KHZ_W25;
			if (valid_temp && eff_dc >= 750) {
				soft_khz = DADA_BOOT_PRIME_HOT_KHZ_W25;
				if (floor_lvl > 4u) {
					floor_lvl = 4u; /* L4 1958.4 MHz floor keeps boot snappy */
				}
			} else if (valid_temp && eff_dc >= 720) {
				soft_khz = DADA_BOOT_PRIME_WARM_KHZ_W25;
			}
		}
	} else if (valid_temp && eff_dc >= DADA_STEADY_SOFT_L1_DC_W25) {
		if (domain == 0u) {
			if (eff_dc >= DADA_STEADY_SOFT_L3_DC_W25) {
				soft_khz = 2227200u;
			} else if (eff_dc >= DADA_STEADY_SOFT_L2_DC_W25) {
				soft_khz = 2400000u;
			} else {
				soft_khz = 2745600u;
			}
		} else {
			if (eff_dc >= DADA_STEADY_SOFT_L3_DC_W25) {
				soft_khz = 2246400u;
			} else if (eff_dc >= DADA_STEADY_SOFT_L2_DC_W25) {
				soft_khz = 2476800u;
			} else {
				soft_khz = 2880000u;
			}
		}
	}
	if (soft_khz == 0u || want_lvl <= floor_lvl) {
		return want_lvl;
	}
	while (want_lvl > floor_lvl && khz[want_lvl] > soft_khz) {
		want_lvl--;
	}
	return want_lvl;
}

/*
 * Wave-25 dark-screen high-concurrency & DENIED-burst CL5 inhibit (host-testable, FP_ARITH=0):
 *   - Active ONLY while panel_dark==true (bright path stays 100% owned by Wave 22 + Wave 24).
 *   - Paired with hakios_psci_set_interactive(true, true): in psci_smp.c, dark==true ALWAYS locks
 *     the C4 floor at 600 us (zero extra wfiskip) and never invokes hakios_fb_touch_kick, while
 *     cleanly skipping doomed CL5 collapses and Core-0 c0_xnu_idle toggles during dark post-boot
 *     indexing bursts (v58-wave17b L8803/L9385: 27..64% busy, +484 cl5_den) or >=4/s DENIED bursts.
 *   - Decays back to active=0 in <=0.6..2.0 s once dark standby settles to idle, preserving 100%
 *     of deep dark Core-0 / Cluster-0 / Cluster-1 CL5 residency.
 */
static inline bool
dada_dark_cl5_inhibit_update_w25(struct dada_dark_cl5_inhibit_w25 *st, bool enabled, bool panel_dark,
    uint32_t window_ms, uint32_t perf_ema, uint32_t perf_busy_sum, uint32_t prime_ema,
    uint32_t prime_busy_sum, uint64_t cl5_den, bool *newly_armed)
{
	if (newly_armed != NULL) {
		*newly_armed = false;
	}
	if (st == NULL) {
		return false;
	}
	if (!st->inited) {
		st->last_den = cl5_den;
		st->win_ms = 0u;
		st->win_den = 0u;
		st->hold_ms = 0u;
		st->active = 0u;
		st->inited = 1u;
		return false;
	}
	uint64_t d_den = (cl5_den >= st->last_den) ? (cl5_den - st->last_den) : 0ull;
	st->last_den = cl5_den;

	if (!enabled || !panel_dark) {
		st->win_ms = 0u;
		st->win_den = 0u;
		st->hold_ms = 0u;
		st->active = 0u;
		return false;
	}
	uint32_t dt = (window_ms < WINDOW_MS) ? WINDOW_MS : (window_ms > 60000u ? 60000u : window_ms);
	uint32_t d_den32 = (d_den > 0xffffffffull) ? 0xffffffffu : (uint32_t)d_den;
	if (st->win_ms >= DADA_DARK_CL5_DEN_WIN_MS_W25) {
		st->win_ms = dt;
		st->win_den = d_den32;
	} else {
		st->win_ms += dt;
		st->win_den = (st->win_den > 0xffffffffu - d_den32) ? 0xffffffffu : (st->win_den + d_den32);
	}

	bool high_conc = (perf_ema >= DADA_DARK_CL5_PERF_EMA_HI_W25) ||
	    (prime_ema >= DADA_DARK_CL5_PRIME_EMA_HI_W25) ||
	    (perf_busy_sum >= DADA_DARK_CL5_PERF_SUM_HI_W25) ||
	    (prime_busy_sum >= DADA_DARK_CL5_PRIME_SUM_HI_W25);
	bool den_burst = (st->win_den >= DADA_DARK_CL5_DEN_THRESH_W25);
	uint8_t was_active = st->active;

	if (den_burst) {
		if (st->hold_ms < DADA_DARK_CL5_DEN_HOLD_MS_W25) {
			st->hold_ms = DADA_DARK_CL5_DEN_HOLD_MS_W25;
		}
		st->win_ms = 0u;
		st->win_den = 0u;
		st->active = 1u;
		if (!was_active && newly_armed != NULL) {
			*newly_armed = true;
		}
		return true;
	}
	if (high_conc) {
		if (st->hold_ms < DADA_DARK_CL5_LOAD_HOLD_MS_W25) {
			st->hold_ms = DADA_DARK_CL5_LOAD_HOLD_MS_W25;
		}
		st->active = 1u;
		if (!was_active && newly_armed != NULL) {
			*newly_armed = true;
		}
		return true;
	}
	if (st->hold_ms > 0u) {
		st->hold_ms = (dt >= st->hold_ms) ? 0u : (st->hold_ms - dt);
		st->active = (st->hold_ms > 0u) ? 1u : 0u;
		return st->active != 0u;
	}
	st->active = 0u;
	return false;
}

/*
 * Wave-25 iOS OSThermalPressureLevel (0=nominal, 1=moderate, 2=heavy, 3=trapping, 4=sleeping)
 * synthesized directly from SM8750 TSENS + battery thermal + active throttling (zero extra wakeups).
 */
static inline int
dada_ios_thermal_pressure_w25(int32_t soc_dc, int32_t gpu_dc, uint32_t batt_lvl,
    bool perf_throttled, bool prime_throttled, bool gpu_throttled)
{
	bool s_ok = (soc_dc > -2000 && soc_dc < 1500);
	bool g_ok = (gpu_dc > -2000 && gpu_dc < 1500);

	if ((s_ok && soc_dc >= 980) || (g_ok && gpu_dc >= 900)) {
		return 4; /* sleeping */
	}
	if ((s_ok && soc_dc >= 920) || (g_ok && gpu_dc >= 850) || batt_lvl >= 3u) {
		return 3; /* trapping */
	}
	if ((s_ok && soc_dc >= 850) || (g_ok && gpu_dc >= 780) || batt_lvl >= 2u ||
	    (perf_throttled && prime_throttled)) {
		return 2; /* heavy */
	}
	if ((s_ok && soc_dc >= 750) || (g_ok && gpu_dc >= 700) || batt_lvl >= 1u ||
	    perf_throttled || prime_throttled || gpu_throttled) {
		return 1; /* moderate */
	}
	return 0; /* nominal */
}
/* ---- End pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure ---- */

/* ---- Pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers (host-testable, FP_ARITH=0) ---- */
#define DADA_DDR_DARK_FADEOUT_TICKS_W26 5u      /* 100 ms screen-off fadeout before 0x600 -> 0x200 drop */

/*
 * Absorb 1-tick (20 ms) non-touch raw gpu_busy blips while calmly at ddr_idle_ib (0x600) so brief
 * micro-blips (gpu_ema < 80, low CPU freq/demand) do not flap MC0/SH0 0x600 <-> 0x1000 via RPMh.
 */
static inline uint32_t
dada_ddr_smooth_target_ib_w26(int eff_mode, bool panel_dark, bool cam_live, uint32_t touch_stage,
    uint32_t cur_ib, uint32_t base_target_ib, uint32_t gpu_ema,
    uint32_t perf_khz, uint32_t perf_demand_khz, uint32_t prime_khz, uint32_t prime_demand_khz,
    uint32_t ddr_active_ib, uint32_t ddr_idle_ib)
{
	if (eff_mode <= 0 || panel_dark || cam_live || touch_stage != 0u) {
		return base_target_ib;
	}
	uint32_t mid_ib = 0x1000u;
	if (mid_ib > ddr_active_ib) {
		mid_ib = ddr_active_ib;
	}
	if (mid_ib < ddr_idle_ib) {
		mid_ib = ddr_idle_ib;
	}
	uint32_t mid_perf_khz = (eff_mode >= 2) ? 1996800u : 1785600u;
	if (cur_ib <= ddr_idle_ib && base_target_ib == mid_ib && mid_ib > ddr_idle_ib &&
	    gpu_ema < 80u && perf_khz < mid_perf_khz && prime_khz < 1958400u &&
	    perf_demand_khz < 950000u && prime_demand_khz < 1150000u) {
		return ddr_idle_ib;
	}
	return base_target_ib;
}

/*
 * Smooth multi-tier DDR IB step-down (eliminates 3.3x bright 0x2000->0x600 & 10x dark tick-0
 * 0x2000->0x200 cliffs while preserving 100% instant upward scaling and steady-state 0x200 dark):
 *   - Upward (target_ib >= cur_ib): immediate jump (zero latency penalty).
 *   - Bright downward: 0x2000 -> 0x1000 intermediate step before 0x1000 -> 0x600.
 *   - Dark downward: during first 5 ticks (100 ms screen-off fadeout), step 0x2000 -> 0x600;
 *     once dark_ticks >= 5 (well before dark_ticks>=15 ACV drop), drop cleanly to ddr_dark_ib (0x200).
 */
static inline uint32_t
dada_ddr_step_down_ib_w26(int eff_mode, bool panel_dark, uint32_t dark_ticks,
    uint32_t cur_ib, uint32_t target_ib, uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib)
{
	if (eff_mode <= 0 || target_ib >= cur_ib) {
		return target_ib;
	}
	if (panel_dark) {
		uint32_t dark_floor = (ddr_dark_ib < ddr_idle_ib) ? ddr_dark_ib : ddr_idle_ib;
		if (dark_ticks < DADA_DDR_DARK_FADEOUT_TICKS_W26 &&
		    cur_ib > ddr_idle_ib && target_ib < ddr_idle_ib) {
			return ddr_idle_ib;
		}
		return (target_ib < dark_floor) ? dark_floor : target_ib;
	}
	uint32_t mid_ib = 0x1000u;
	if (mid_ib > ddr_active_ib) {
		mid_ib = ddr_active_ib;
	}
	if (mid_ib < ddr_idle_ib) {
		mid_ib = ddr_idle_ib;
	}
	if (cur_ib > mid_ib && target_ib < mid_ib) {
		return mid_ib;
	}
	return target_ib;
}
/* ---- End pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers ---- */

/* ---- Pure v58-w28 camera/wake responsiveness & smart governor log cadence helpers (host-testable, FP_ARITH=0) ---- */
#define DADA_GOV_W28_WAKE_GRACE_TICKS       25u     /* 500 ms bright wake animation grace (25 * 20 ms) */
#define DADA_GOV_W28_LOG_VERBOSE_MS         2000u   /* dadacpu_log=1: exact 2 s verbose cadence */
#define DADA_GOV_W28_LOG_BRIGHT_EVT_MS      10000u  /* bright cold-boot/thermal/state-change: exact 10 s */
#define DADA_GOV_W28_LOG_BRIGHT_STEADY_MS   30000u  /* bright calm steady: 30 s (-66.7% console spam) */
#define DADA_GOV_W28_LOG_DARK_EVT_MS        24000u  /* dark cold-boot/thermal/state-change: exact 24 s */
#define DADA_GOV_W28_LOG_DARK_STEADY_MS     120000u /* dark deep standby steady: 120 s (-80% console spam) */
#define DADA_GOV_W28_LOG_TEMP_ALERT_DC      700     /* >=70.0 C always logs at full cadence */
#define DADA_GOV_W28_LOG_TEMP_DELTA_DC      30      /* >=3.0 C shift since last log triggers full cadence */

static inline uint32_t
dada_gov_sleep_ms_w28(uint32_t sleep_ms, bool dark_sleep, bool cam_live, bool wake_grace)
{
	if (!dark_sleep && (cam_live || wake_grace) && sleep_ms > WINDOW_MS) {
		return WINDOW_MS;
	}
	return sleep_ms;
}

static inline bool
dada_quiet_light_guard_w28(bool quiet_light, bool panel_dark, bool cam_live, bool wake_grace)
{
	if (!panel_dark && (cam_live || wake_grace)) {
		return false;
	}
	return quiet_light;
}

static inline bool
dada_gov_log_has_event_w28(int32_t temp, int32_t last_temp, int32_t gpu_temp, int32_t last_gpu_temp,
    int tpress, uint32_t batt_lvl, bool throttled, bool panel_dark, bool last_dark,
    bool acv_dropped, bool last_acv, uint32_t ddr_ib, uint32_t last_ddr_ib,
    uint64_t perr, uint64_t c0_err, uint64_t c0_stray, uint64_t cl5_storm)
{
	if (tpress > 0 || batt_lvl > 0u || throttled) {
		return true;
	}
	if (temp >= DADA_GOV_W28_LOG_TEMP_ALERT_DC || gpu_temp >= DADA_GOV_W28_LOG_TEMP_ALERT_DC) {
		return true;
	}
	if (perr != 0ull || c0_err != 0ull || c0_stray != 0ull || cl5_storm != 0ull) {
		return true;
	}
	if (panel_dark != last_dark || acv_dropped != last_acv || ddr_ib != last_ddr_ib) {
		return true;
	}
	if (last_temp != INT32_MIN && temp != INT32_MIN) {
		int64_t dt = (int64_t)temp - (int64_t)last_temp;
		if (dt < 0) dt = -dt;
		if (dt >= DADA_GOV_W28_LOG_TEMP_DELTA_DC) {
			return true;
		}
	}
	if (last_gpu_temp != INT32_MIN && gpu_temp != INT32_MIN) {
		int64_t dg = (int64_t)gpu_temp - (int64_t)last_gpu_temp;
		if (dg < 0) dg = -dg;
		if (dg >= DADA_GOV_W28_LOG_TEMP_DELTA_DC) {
			return true;
		}
	}
	return false;
}

static inline uint32_t
dada_gov_log_span_ms_w28(bool gov_log, bool panel_dark, uint32_t emits, bool has_event)
{
	if (gov_log) {
		return DADA_GOV_W28_LOG_VERBOSE_MS;
	}
	if (emits < 2u || has_event) {
		return panel_dark ? DADA_GOV_W28_LOG_DARK_EVT_MS : DADA_GOV_W28_LOG_BRIGHT_EVT_MS;
	}
	return panel_dark ? DADA_GOV_W28_LOG_DARK_STEADY_MS : DADA_GOV_W28_LOG_BRIGHT_STEADY_MS;
}
/* ---- End pure v58-w28 camera/wake responsiveness & smart governor log cadence helpers ---- */

/* ---- Pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers (host-testable, FP_ARITH=0) ---- */
#define DADA_BOOT_DELAY_NX789J_MS_W29       500u    /* NX789J early SCMI CPU/DDR bring-up (saves 2.5 s cold boot) */
#define DADA_BOOT_DELAY_LEGACY_MS_W29       3000u   /* non-NX789J fallback delay */
#define DADA_BOOT_COOL_DC_W29               660     /* <66.0 C cool cold boot -> headroom unlock (L12 / L8) */
#define DADA_BOOT_WARM_DC_W29               710     /* 66.0..70.9 C warming -> mid step (L11 / L7) */
#define DADA_BOOT_HOT_DC_W29                745     /* >=74.5 C approaching ceiling -> tight guard (L8 / L4) */
#define DADA_BOOT_PERF_COOL_KHZ_W29         2745600u/* L12 Perf (+14.4% vs W25 flat 2.40 GHz while cool) */
#define DADA_BOOT_PERF_MID_KHZ_W29          2572800u/* L11 Perf (+7.2% while warming) */
#define DADA_BOOT_PRIME_COOL_KHZ_W29        2880000u/* L8 Prime (+16.5% vs W25 flat 2.48 GHz while cool) */
#define DADA_BOOT_PRIME_MID_KHZ_W29         2688000u/* L7 Prime (+8.7% while warming) */
#define DADA_STEADY_SOFT_L1_DC_W29          730     /* 73.0 C passive steady-state pre-throttle L1 (keeps <78 C) */
#define DADA_STEADY_SOFT_L2_DC_W29          755     /* 75.5 C passive steady-state pre-throttle L2 */
#define DADA_STEADY_SOFT_L3_DC_W29          780     /* 78.0 C passive steady-state pre-throttle L3 */
#define DADA_BOOT_BOOST_MAX_S_W29           30u     /* max cold-boot scheduler Prime boost window (s) */
#define DADA_BOOT_BOOST_MIN_SETTLE_S_W29    12u     /* earliest idle-settle cutoff (s) */
#define DADA_BOOT_BOOST_QUIET_MS_W29        2000u   /* continuous low EMA to mark boot settled */
#define DADA_BOOT_BOOST_MAX_TEMP_DC_W29     740     /* pause cold-boot boost above 74.0 C */
#define DADA_DARK_GPU_SLUMBER_TICKS_W29     15u     /* 300 ms continuous dark gpu_busy==0 before ACV/SN4 drop */

struct dada_cold_boot_boost_w29 {
	uint32_t quiet_ms;
	uint8_t  settled;
};

static inline uint32_t
dada_cpu_boot_delay_ms_w29(bool has_arg, uint32_t arg_ms, bool nx789j)
{
	if (has_arg) {
		return arg_ms > 30000u ? 30000u : arg_ms;
	}
	return nx789j ? DADA_BOOT_DELAY_NX789J_MS_W29 : DADA_BOOT_DELAY_LEGACY_MS_W29;
}

static inline uint32_t
dada_cpu_boot_init_max_khz_w29(bool has_arg, uint32_t arg_khz, uint32_t domain, bool nx789j)
{
	if (has_arg) {
		return arg_khz;
	}
	if (!nx789j) {
		return 2400000u;
	}
	return (domain == 1u) ? DADA_BOOT_PRIME_COOL_KHZ_W29 : DADA_BOOT_PERF_COOL_KHZ_W29;
}

/*
 * Wave-29 thermal-headroom-aware cold-boot & steady-state passive non-touch soft-cap:
 *   - Real v58-wave20/21 silicon ran all 7 CPUs 75-86% saturated during cold boot at only 58-70 C
 *     while Wave-25 unconditionally held Perf/Prime at 2.40/2.44 GHz for 45 s; unlocking 2.75/2.88 GHz
 *     below 66 C and 2.57/2.69 GHz in 66..71 C recovers +14..17% boot throughput while stepping down
 *     strictly above 71 C / 74.5 C to hold peak junction temperature well under 78 C.
 *   - Steady-state (>=45 s) stays 100% transparent below 73 C and tightens passive non-touch caps at
 *     73/75.5/78 C so post-boot spikes (v58-wave19 80.6 C at T+100s) stay cleanly below 78 C.
 */
static inline uint32_t
dada_cpu_thermal_soft_cap_lvl_w29(int eff_mode, int profile, uint32_t domain, bool panel_dark,
    uint32_t touch_stage, uint32_t uptime_s, int32_t soc_temp_dc, int32_t dom_temp_dc,
    int fan_duty, uint32_t want_lvl, uint32_t knee_lvl, uint32_t max_lvl, const uint32_t *khz)
{
	if (eff_mode <= 0 || profile == 2 || panel_dark || touch_stage != 0u ||
	    fan_duty >= 40 || khz == NULL || max_lvl == 0u || domain > 1u) {
		return want_lvl;
	}
	if (want_lvl > max_lvl) {
		want_lvl = max_lvl;
	}
	int32_t eff_dc = -2730;
	if (soc_temp_dc > -2000 && soc_temp_dc < 1500) {
		eff_dc = soc_temp_dc;
	}
	if (dom_temp_dc > -2000 && dom_temp_dc < 1500 && dom_temp_dc > eff_dc) {
		eff_dc = dom_temp_dc;
	}
	bool valid_temp = (eff_dc > -2000 && eff_dc < 1500);
	uint32_t soft_khz = 0u;
	uint32_t floor_lvl = knee_lvl;

	if (uptime_s < DADA_BOOT_THERM_WINDOW_S_W25) {
		if (!valid_temp || eff_dc < DADA_BOOT_COOL_DC_W29) {
			soft_khz = (domain == 0u) ? DADA_BOOT_PERF_COOL_KHZ_W29 : DADA_BOOT_PRIME_COOL_KHZ_W29;
		} else if (eff_dc < DADA_BOOT_WARM_DC_W29) {
			soft_khz = (domain == 0u) ? DADA_BOOT_PERF_MID_KHZ_W29 : DADA_BOOT_PRIME_MID_KHZ_W29;
		} else if (eff_dc < DADA_BOOT_HOT_DC_W29) {
			soft_khz = (domain == 0u) ? DADA_BOOT_PERF_WARM_KHZ_W25 : DADA_BOOT_PRIME_WARM_KHZ_W25;
		} else {
			soft_khz = (domain == 0u) ? DADA_BOOT_PERF_HOT_KHZ_W25 : DADA_BOOT_PRIME_HOT_KHZ_W25;
			if (domain == 1u && floor_lvl > 4u) {
				floor_lvl = 4u;
			}
		}
	} else if (valid_temp && eff_dc >= DADA_STEADY_SOFT_L1_DC_W29) {
		if (eff_dc >= DADA_STEADY_SOFT_L3_DC_W29) {
			return dada_cpu_thermal_soft_cap_lvl_w25(eff_mode, profile, domain, panel_dark,
			    touch_stage, uptime_s, DADA_STEADY_SOFT_L3_DC_W25, DADA_STEADY_SOFT_L3_DC_W25,
			    fan_duty, want_lvl, knee_lvl, max_lvl, khz);
		}
		if (eff_dc >= DADA_STEADY_SOFT_L2_DC_W29) {
			soft_khz = (domain == 0u) ? DADA_BOOT_PERF_BASE_KHZ_W25 : DADA_BOOT_PRIME_BASE_KHZ_W25;
		} else {
			soft_khz = (domain == 0u) ? DADA_BOOT_PERF_COOL_KHZ_W29 : DADA_BOOT_PRIME_COOL_KHZ_W29;
		}
	}
	if (soft_khz == 0u || want_lvl <= floor_lvl) {
		return want_lvl;
	}
	while (want_lvl > floor_lvl && khz[want_lvl] > soft_khz) {
		want_lvl--;
	}
	return want_lvl;
}

static inline bool
dada_cold_boot_boost_update_w29(struct dada_cold_boot_boost_w29 *st, int eff_mode, bool panel_dark,
    uint32_t uptime_s, int32_t soc_temp_dc, uint32_t perf_ema, uint32_t prime_ema, uint32_t window_ms)
{
	if (st == NULL || st->settled != 0u || eff_mode <= 0) {
		return false;
	}
	if (panel_dark || uptime_s >= DADA_BOOT_BOOST_MAX_S_W29) {
		st->settled = 1u;
		st->quiet_ms = 0u;
		return false;
	}
	if (soc_temp_dc > -2000 && soc_temp_dc < 1500 && soc_temp_dc >= DADA_BOOT_BOOST_MAX_TEMP_DC_W29) {
		return false;
	}
	uint32_t dt = (window_ms < WINDOW_MS) ? WINDOW_MS : (window_ms > 60000u ? 60000u : window_ms);
	if (uptime_s >= DADA_BOOT_BOOST_MIN_SETTLE_S_W29 && perf_ema < 200u && prime_ema < 150u) {
		st->quiet_ms = (st->quiet_ms > 60000u - dt) ? 60000u : (st->quiet_ms + dt);
		if (st->quiet_ms >= DADA_BOOT_BOOST_QUIET_MS_W29) {
			st->settled = 1u;
			return false;
		}
	} else {
		st->quiet_ms = 0u;
	}
	return true;
}

/*
 * Wave-29 dark GPU slumber / ACV+SN4 drop hysteresis:
 *   Requires 15 continuous ticks (300 ms) of panel_dark && gpu_busy == 0 before re-entering
 *   gpu_dark_idle + dropping ACV/SN4 via RPMh. Eliminates back-to-back 20 ms dark GPU blip
 *   flap storms (v58-wave20 L7628-L7642) without delaying true screen-off standby entry.
 */
static inline bool
dada_dark_gpu_slumber_ready_w29(bool panel_dark, uint32_t gpu_busy, bool short_sample,
    uint32_t *dark_gpu_idle_ticks)
{
	if (dark_gpu_idle_ticks == NULL) {
		return false;
	}
	if (!panel_dark || gpu_busy != 0u) {
		*dark_gpu_idle_ticks = 0u;
		return false;
	}
	if (!short_sample && *dark_gpu_idle_ticks < 1000u) {
		(*dark_gpu_idle_ticks)++;
	}
	return *dark_gpu_idle_ticks >= DADA_DARK_GPU_SLUMBER_TICKS_W29;
}
/* ---- End pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers ---- */

/* ---- Pure v58-w23e post-tap & Ring-1 GPU-burst CPU floor helpers (host-testable, FP_ARITH=0) ---- */
/*
 * Prevents foreground synchronous CPU media decode (e.g. ImageIO CMPhoto/AppleJPEG right after
 * tapping an HDR photo, or feeding a heavy Ring-1 GPU compute burst) from getting trapped in the
 * v58-w17 quiet-bright 556..960 MHz anti-ratchet step while a core is saturated (eff_busy >= 850):
 *   - Strictly inactive on dark screen, eco (eff_mode >= 2), or warm thermal L2/L3 (batt_lvl >= 2).
 *   - Strictly inactive during quiet bright idle / reading (touch_since >= 900 ms AND gburst_since
 *     >= 350 ms, OR eff_busy < 750) -> 0 MHz impact on quiet-bright idle power & v56 unit tests.
 *   - Always bounded by eff_cap[d] (thermal + battery safety ceilings stay supreme).
 */
#define DADA_POST_TAP_CPU_WIN_NS_W23E       900000000ULL    /* 900 ms post-tap app/photo-open window */
#define DADA_GPU_BURST_CPU_WIN_NS_W23E      350000000ULL    /* 350 ms active Ring-1 compute burst window */

static inline uint64_t
dada_cpu_burst_floor_khz_w23e(int eff_mode, int profile, uint32_t domain, uint32_t eff_busy,
    uint32_t knee_khz, bool panel_dark, uint32_t batt_lvl, uint64_t touch_since_ns,
    uint64_t gburst_since_ns)
{
	if (panel_dark || eff_mode <= 0 || eff_mode >= 2 || profile == 2 || batt_lvl >= 2u) {
		return 0ull;
	}
	bool post_tap = (touch_since_ns < DADA_POST_TAP_CPU_WIN_NS_W23E && eff_busy >= 850u);
	bool gpu_burst = (gburst_since_ns < DADA_GPU_BURST_CPU_WIN_NS_W23E && eff_busy >= 750u);
	if (!post_tap && !gpu_burst) {
		return 0ull;
	}
	if (domain == 0u) {
		if (eff_busy >= 920u) {
			return (knee_khz > 2227200u) ? (uint64_t)knee_khz : 2227200ull;
		}
		return (uint64_t)knee_khz;
	}
	if (domain == 1u) {
		return (uint64_t)knee_khz;
	}
	return 0ull;
}
/* ---- End pure v58-w23e post-tap & Ring-1 GPU-burst CPU floor helpers ---------------------------- */

/* ---- Pure v58-w30 NX789J battery thermal calibration, w23e burst guard & bright CL5 inhibit helpers (host-testable, FP_ARITH=0) ---- */
/*
 * Root-cause evidence from v58-wave6..wave23e live silicon & redwood_adsp.c:
 *   - ADSP qcom_battmgr (BATT_TEMP - 1 = 12) reports real uncapped battery temperature in raw_batt_deci_c
 *     (30.0..40.0 C across cool..USB-HDR loads), while redwood_adsp.c deliberately caps the copy sent to
 *     iOS (kern.redwood.battery_temperature_c / hw.nx789j_fan_stats:batt_c) at battmgr_tempcap=35 C so
 *     iOS thermalmonitord will not dim the display.
 *   - On NX789J (dual-cell 2S 7050 mAh Li-Po on USB), 39.0..40.0 C is normal operating temperature, yet
 *     v54/v56 batt_therm tripped L1 at 39.0 C (even during 56.2 C cold boot!), capping CPU to 2400/2438 MHz,
 *     GPU to 734 MHz, touch boost to 180 ms, and raising iOS tpress=1 prematurely.
 *   - Wave-30 calibrates NX789J thresholds (L1 41.5/42.5/43.0 C, L2 43.5/44.5/45.0 C, L3 45.5/45.5/46.0 C
 *     with 2.0 C hysteresis + 2-sample step-up glitch filter + cold-boot L1 bypass <43.5 C), shifts passive
 *     knee warm_passive to >=40.5 C, protects active w23e foreground bursts from <78 C steady soft-caps,
 *     and extends bright Prime CL5 inhibit to cover moderate GPU+Prime UI bursts (zero dark/quiet impact).
 */
#define DADA_BATT_THERM_CONFIRM_W30         2u      /* 2 consecutive 500 ms samples (1.0 s) for L1/L2 step-up */
#define DADA_BATT_KNEE_WARM_DC_W30          405     /* 40.5 C passive knee threshold on NX789J 2S pack */
#define DADA_SOFT_CAP_BURST_CEIL_DC_W30     780     /* 78.0 C ceiling where w29 soft-cap overrides w23e burst */
#define DADA_CL5_INH_W30_PRIME_GPU_EMA      150u    /* >=15% Prime + >=10% GPU active UI burst -> inhibit bright CL5 */
#define DADA_CL5_INH_W30_GPU_EMA            100u
#define DADA_CL5_INH_W30_PERF_EMA           400u    /* >=40% Perf + >=12% Prime multi-core UI decode -> inhibit bright CL5 */
#define DADA_CL5_INH_W30_PRIME_MID_EMA      120u

struct dada_batt_therm_state_w30 {
	uint8_t up_streak;
	uint8_t pending_lvl;
};

static inline int32_t
dada_batt_temp_select_w30(int32_t raw_deci_c, int32_t cap_c)
{
	if (raw_deci_c > -2000 && raw_deci_c < 1000) {
		return raw_deci_c;
	}
	if (cap_c > -200 && cap_c < 100) {
		return cap_c * 10;
	}
	return -2730;
}

static inline int32_t
dada_batt_dc_for_knee_w30(int32_t batt_dc)
{
	if (batt_dc <= -2000 || batt_dc > 1000) {
		return batt_dc;
	}
	if (batt_dc < DADA_BATT_KNEE_WARM_DC_W30) {
		return (batt_dc >= 375) ? 374 : batt_dc;
	}
	return batt_dc;
}

static inline uint32_t
dada_batt_therm_next_level_w30(struct dada_batt_therm_state_w30 *st, bool enabled, int profile,
    int fan_duty, int32_t batt_dc, uint32_t uptime_s, uint32_t prev_lvl)
{
	if (!enabled || batt_dc <= -2000 || batt_dc > 1000) {
		if (st != NULL) {
			st->up_streak = 0u;
			st->pending_lvl = 0u;
		}
		return 0u;
	}
	if (prev_lvl > 3u) {
		prev_lvl = 3u;
	}
	int32_t l1_up, l1_dn, l2_up, l2_dn, l3_up, l3_dn;
	if (profile == 2 || fan_duty >= 80) {
		l1_up = 430; l1_dn = 410;
		l2_up = 450; l2_dn = 430;
		l3_up = 460; l3_dn = 440;
	} else if (fan_duty >= 40) {
		l1_up = 425; l1_dn = 405;
		l2_up = 445; l2_dn = 425;
		l3_up = 455; l3_dn = 435;
	} else {
		l1_up = 415; l1_dn = 395;
		l2_up = 435; l2_dn = 415;
		l3_up = 455; l3_dn = 435;
	}

	uint32_t target = prev_lvl;
	if (batt_dc >= l3_up) {
		target = 3u;
	} else if (batt_dc >= l2_up && target < 2u) {
		target = 2u;
	} else if (batt_dc >= l1_up && target < 1u) {
		target = 1u;
	}
	if (target == 3u && batt_dc <= l3_dn) {
		target = 2u;
	}
	if (target == 2u && batt_dc <= l2_dn) {
		target = 1u;
	}
	if (target == 1u && batt_dc <= l1_dn) {
		target = 0u;
	}
	/* During 45 s cold-boot window, do not trip mild L1 below L2 so warm USB boots keep Wave-29 boost. */
	if (uptime_s < DADA_BOOT_THERM_WINDOW_S_W25 && prev_lvl == 0u && target == 1u) {
		target = 0u;
	}
	/* Emergency L3 commits immediately; L1/L2 step-up requires 2 consecutive samples (1.0 s glitch filter). */
	if (target > prev_lvl && target < 3u && st != NULL) {
		if (st->pending_lvl == (uint8_t)target) {
			if (st->up_streak < 255u) {
				st->up_streak++;
			}
		} else {
			st->pending_lvl = (uint8_t)target;
			st->up_streak = 1u;
		}
		if (st->up_streak < DADA_BATT_THERM_CONFIRM_W30) {
			return prev_lvl;
		}
		st->up_streak = 0u;
		st->pending_lvl = 0u;
		return target;
	}
	if (st != NULL) {
		st->up_streak = 0u;
		st->pending_lvl = 0u;
	}
	return target;
}

static inline void
dada_batt_therm_caps_w30(uint32_t batt_lvl, int profile, int fan_duty, struct dada_batt_therm_caps *out)
{
	dada_batt_therm_caps_v56(batt_lvl, profile, fan_duty, out);
	if (batt_lvl == 1u) {
		if (profile == 2 || fan_duty >= 80) {
			out->perf_max_khz = 2745600u;
			out->prime_max_khz = 3072000u;
			out->gpu_max_idx = 11u; /* 900 MHz gaming/high-fan mild headroom */
		} else if (fan_duty >= 40) {
			out->perf_max_khz = 2745600u;
			out->prime_max_khz = 2880000u;
			out->gpu_max_idx = 10u; /* 832 MHz mid-fan mild headroom */
		} else {
			out->perf_max_khz = 2572800u;
			out->prime_max_khz = 2668800u;
			out->gpu_max_idx = 10u; /* 832 MHz passive mild headroom (vs 734 MHz v54) */
		}
		out->touch_cap = 1u;
	}
}

static inline uint32_t
dada_soft_cap_touch_stage_w30(uint32_t touch_stage, uint64_t burst_floor_khz,
    int32_t soc_temp_dc, int32_t dom_temp_dc)
{
	if (touch_stage != 0u || burst_floor_khz == 0ull) {
		return touch_stage;
	}
	int32_t eff_dc = -2730;
	if (soc_temp_dc > -2000 && soc_temp_dc < 1500) {
		eff_dc = soc_temp_dc;
	}
	if (dom_temp_dc > -2000 && dom_temp_dc < 1500 && dom_temp_dc > eff_dc) {
		eff_dc = dom_temp_dc;
	}
	if (eff_dc >= DADA_SOFT_CAP_BURST_CEIL_DC_W30) {
		return 0u;
	}
	return 1u;
}

static inline bool
dada_bright_cl5_inhibit_ext_w30(struct dada_bright_cl5_inhibit_w24 *st, bool enabled, bool panel_dark,
    uint32_t perf_ema, uint32_t prime_ema, uint32_t gpu_ema,
    uint64_t touch_since_ns, uint64_t gburst_since_ns)
{
	if (st == NULL) {
		return false;
	}
	if (!enabled || panel_dark) {
		return st->active != 0u;
	}
	bool fg_burst = (touch_since_ns < DADA_POST_TAP_CPU_WIN_NS_W23E) ||
	    (gburst_since_ns < DADA_GPU_BURST_CPU_WIN_NS_W23E) ||
	    (prime_ema >= DADA_CL5_INH_W30_PRIME_GPU_EMA && gpu_ema >= DADA_CL5_INH_W30_GPU_EMA) ||
	    (perf_ema >= DADA_CL5_INH_W30_PERF_EMA && prime_ema >= DADA_CL5_INH_W30_PRIME_MID_EMA);
	if (fg_burst) {
		st->hold_ms = DADA_CL5_INH_HOLD_MS_W24;
		st->active = 1u;
		return true;
	}
	return st->active != 0u;
}
/* ---- End pure v58-w30 NX789J battery thermal calibration, w23e burst guard & bright CL5 inhibit helpers ---- */

/* ---- Pure v58-w32 GPU-burst Prime lease thermal gate & short-sample cap-clamping helpers (host-testable, FP_ARITH=0) ---- */
/*
 * Adapted from upstream UniXNU-sheng#177 thermal-precedence & GPU render-lease discipline:
 *   1. GPU-burst Prime scheduler lease is permitted ONLY while the governor is active, the panel is
 *      lit, and severe thermal safety (iOS thermal_pressure >= 3 TRAPPING/SLEEPING or battery L3) is
 *      NOT active — thermal safety strictly overrides scheduler boost.
 *   2. Early sub-window wakes (short_sample && (touch_woken || gpu_burst_woken)) still refuse to
 *      step down on incomplete load samples, but NEVER hold CPU/GPU clocks above a freshly lowered
 *      thermal/battery ceiling eff_cap.
 */
static inline bool
dada_gpu_burst_sched_lease_allowed_w32(bool gov_running, bool panel_dark, int thermal_pressure,
    uint32_t batt_therm_lvl)
{
	return gov_running && !panel_dark && thermal_pressure < 3 && batt_therm_lvl < 3u;
}

static inline uint32_t
dada_short_sample_floor_lvl_w32(uint32_t want, uint32_t cur, uint32_t eff_cap)
{
	uint32_t hold = (cur < eff_cap) ? cur : eff_cap;
	return (want < hold) ? hold : want;
}
/* ---- End pure v58-w32 GPU-burst Prime lease thermal gate & short-sample cap-clamping helpers ---- */

/* ---- Pure v58-w46 WALT compute-burst, deadlock-free DVFS & thermal headroom helpers (host-testable, FP_ARITH=0) ---- */
#define DADA_CBURST_PERF_HI_W46         850u    /* >=85% Perf single-core busy starts burst confirm */
#define DADA_CBURST_PRIME_HI_W46        800u    /* >=80% Prime single-core busy starts burst confirm */
#define DADA_CBURST_KEEP_W46            600u    /* >=60% keeps active compute burst alive */
#define DADA_CBURST_ARM_MS_W46          40u     /* 2x 20 ms continuous saturation rejects timer blips */
#define DADA_CBURST_REL_MS_W46          100u    /* 100 ms release hysteresis bridges sub-test gaps */
#define DADA_CBURST_DOWN_HYST_MS_W46    100u    /* 100 ms non-touch compute-burst down-hyst (vs 40 ms) */
#define DADA_PRIME_DAMP_COOL_DC_W46     750     /* <75.0 C cool burst bypasses Prime ramp damping */
#define DADA_STEADY_SOFT_L1_DC_W46      780     /* 78.0 C steady passive soft-cap L1 (vs 73.0 C w29) */
#define DADA_STEADY_SOFT_L2_DC_W46      820     /* 82.0 C steady passive soft-cap L2 (vs 75.5 C w29) */
#define DADA_STEADY_SOFT_L3_DC_W46      860     /* 86.0 C steady passive soft-cap L3 (vs 78.0 C w29) */
#define DADA_STEADY_PERF_L1_KHZ_W46     2745600u
#define DADA_STEADY_PERF_L2_KHZ_W46     2400000u
#define DADA_STEADY_PERF_L3_KHZ_W46     1996800u
#define DADA_STEADY_PRIME_L1_KHZ_W46    3513600u
#define DADA_STEADY_PRIME_L2_KHZ_W46    2880000u
#define DADA_STEADY_PRIME_L3_KHZ_W46    2476800u
#define DADA_PRIME_SC_MAX_KHZ_W46       4089600u/* profile=1 cool 1T Prime boost cap (L13 hw_sustained) */
#define DADA_PRIME_SC_MAX_SOC_DC_W46    780     /* <78.0 C SoC for profile=1 1T 4.09 GHz boost */
#define DADA_PRIME_SC_MAX_BATT_DC_W46   395     /* <39.5 C battery for profile=1 1T 4.09 GHz boost */

struct dada_compute_burst_w46 {
	uint16_t hi_ms;
	uint16_t lo_ms;
	uint8_t  active;
};

static inline bool
dada_compute_burst_update_w46(struct dada_compute_burst_w46 *st, int eff_mode, bool panel_dark,
    uint32_t window_ms, uint32_t perf_busy, uint32_t prime_busy)
{
	if (st == NULL) {
		return false;
	}
	if (eff_mode <= 0 || panel_dark) {
		st->hi_ms = 0u;
		st->lo_ms = 0u;
		st->active = 0u;
		return false;
	}
	uint32_t dt = (window_ms < WINDOW_MS) ? WINDOW_MS : (window_ms > 60000u ? 60000u : window_ms);
	bool sat = (perf_busy >= DADA_CBURST_PERF_HI_W46) || (prime_busy >= DADA_CBURST_PRIME_HI_W46);
	bool keep = (perf_busy >= DADA_CBURST_KEEP_W46) || (prime_busy >= DADA_CBURST_KEEP_W46);

	if (st->active == 0u) {
		if (sat) {
			uint32_t next_hi = (uint32_t)st->hi_ms + dt;
			st->hi_ms = (next_hi > 60000u) ? 60000u : (uint16_t)next_hi;
			if (st->hi_ms >= DADA_CBURST_ARM_MS_W46) {
				st->active = 1u;
				st->lo_ms = 0u;
			}
		} else {
			st->hi_ms = 0u;
		}
	} else {
		if (keep) {
			st->lo_ms = 0u;
		} else {
			uint32_t next_lo = (uint32_t)st->lo_ms + dt;
			st->lo_ms = (next_lo > 60000u) ? 60000u : (uint16_t)next_lo;
			if (st->lo_ms >= DADA_CBURST_REL_MS_W46) {
				st->active = 0u;
				st->hi_ms = 0u;
				st->lo_ms = 0u;
			}
		}
	}
	return st->active != 0u;
}

static inline uint32_t
dada_gov_sleep_ms_w46(uint32_t base_sleep_ms, bool panel_dark, bool compute_burst)
{
	if (!panel_dark && compute_burst && base_sleep_ms > WINDOW_MS) {
		return WINDOW_MS;
	}
	return base_sleep_ms;
}

static inline bool
dada_quiet_light_guard_w46(bool quiet_light, bool compute_burst)
{
	return compute_burst ? false : quiet_light;
}

/*
 * Wave-46 deadlock-free CPU target frequency (wraps dada_cpu_target_khz_v56):
 *   - Fixes two Wave-45 live-silicon deadlocks during bright non-touch sustained compute:
 *       (a) Perf at 1785.6 MHz / 100% busy blocked from Turbo by lagging demand_ema (<70% knee);
 *       (b) Prime at 1017.6 MHz / 80% busy fixed-point (1017.6 * 0.8 * 1.25 == 1017.6).
 *   - Requires compute_burst==true (>=40 ms continuous saturation), so bright idle & <=20 ms timer
 *     blips remain 100% identical to v56 (Perf 384 MHz, Prime C4/CL5, qlt=1).
 */
static inline uint64_t
dada_cpu_target_khz_w46(int eff_mode, int profile, uint32_t domain, uint32_t cur_khz,
    uint32_t eff_busy, uint32_t cpu_ema, uint32_t demand_ema_khz, uint32_t busy_sum,
    bool panel_dark, uint32_t touch_stage, int32_t batt_dc, int fan_duty, bool compute_burst)
{
	uint64_t want_khz = dada_cpu_target_khz_v56(eff_mode, profile, domain, cur_khz,
	    eff_busy, cpu_ema, demand_ema_khz, busy_sum, panel_dark, touch_stage, batt_dc, fan_duty);

	if (eff_mode <= 0 || panel_dark || touch_stage != 0u || profile == 2 || !compute_burst) {
		return want_khz;
	}
	uint32_t knee_khz = dada_cpu_knee_khz_v56(eff_mode, domain, batt_dc, fan_duty);
	if (eff_busy >= 800u && cpu_ema >= 500u) {
		if (cur_khz < knee_khz) {
			if (want_khz < (uint64_t)knee_khz) {
				want_khz = (uint64_t)knee_khz;
			}
		} else {
			uint64_t doubled = 2ull * (uint64_t)cur_khz;
			if (doubled > want_khz) {
				want_khz = doubled;
			}
		}
	} else if (eff_busy >= 750u && cpu_ema >= 400u && cur_khz < knee_khz) {
		uint64_t step_up = ((uint64_t)cur_khz * 150ull) / 100ull;
		if (step_up > (uint64_t)knee_khz) {
			step_up = (uint64_t)knee_khz;
		}
		if (step_up > want_khz) {
			want_khz = step_up;
		}
	}
	return want_khz;
}

static inline uint32_t
dada_cpu_down_hyst_w46(int eff_mode, bool panel_dark, uint32_t touch_stage,
    uint32_t cur_khz, uint32_t knee_khz, uint32_t eff_busy, uint32_t window_ms, bool compute_burst)
{
	if (!panel_dark && eff_mode > 0 && touch_stage == 0u && compute_burst) {
		uint32_t w = (window_ms < WINDOW_MS) ? WINDOW_MS : window_ms;
		uint32_t ticks = (DADA_CBURST_DOWN_HYST_MS_W46 + w - 1u) / w;
		return (ticks < 1u) ? 1u : ticks;
	}
	return dada_cpu_down_hyst_v56(eff_mode, panel_dark, touch_stage, cur_khz, knee_khz, eff_busy, window_ms);
}

static inline uint32_t
dada_cpu_prime_ramp_damp_lvl_w46(int eff_mode, int profile, uint32_t domain, bool panel_dark,
    uint32_t touch_stage, int32_t soc_temp_dc, int fan_duty, uint32_t cur_lvl, uint32_t want_lvl,
    uint32_t knee_lvl, uint32_t max_lvl, const uint32_t *khz, bool compute_burst)
{
	if (fan_duty >= 40) {
		return want_lvl;
	}
	bool valid_temp = (soc_temp_dc > -2000 && soc_temp_dc < 1500);
	if (compute_burst && (!valid_temp || soc_temp_dc < DADA_PRIME_DAMP_COOL_DC_W46)) {
		return want_lvl;
	}
	return dada_cpu_prime_ramp_damp_lvl_w24(eff_mode, profile, domain, panel_dark,
	    touch_stage, soc_temp_dc, fan_duty, cur_lvl, want_lvl, knee_lvl, max_lvl, khz);
}

/* A fan duty request during startup does not imply that the die has cooled.
 * Hold the existing boot ceilings across short wakes until the hotspot falls
 * below the lower threshold. Keep all tighter domain and battery limits. */
static inline bool
dada_boot_hot(bool was_hot, uint32_t uptime_s, int32_t soc_dc)
{
	if (uptime_s >= DADA_BOOT_THERM_WINDOW_S_W25 || soc_dc <= -2000 || soc_dc >= 1500) {
		return false;
	}
	return soc_dc >= (was_hot ? DADA_STEADY_SOFT_L2_DC_W46 : DADA_STEADY_SOFT_L3_DC_W46);
}

static inline uint32_t
dada_cpu_thermal_soft_cap_lvl_w46(int eff_mode, int profile, uint32_t domain, bool panel_dark,
    uint32_t touch_stage, uint32_t uptime_s, int32_t soc_temp_dc, int32_t dom_temp_dc,
    int fan_duty, uint32_t want_lvl, uint32_t knee_lvl, uint32_t max_lvl, const uint32_t *khz)
{
	if (uptime_s < DADA_BOOT_THERM_WINDOW_S_W25) {
		return dada_cpu_thermal_soft_cap_lvl_w29(eff_mode, profile, domain, panel_dark,
		    touch_stage, uptime_s, soc_temp_dc, dom_temp_dc, fan_duty, want_lvl,
		    knee_lvl, max_lvl, khz);
	}
	if (eff_mode <= 0 || profile == 2 || panel_dark || touch_stage != 0u ||
	    fan_duty >= 40 || khz == NULL || max_lvl == 0u || domain > 1u) {
		return want_lvl;
	}
	if (want_lvl > max_lvl) {
		want_lvl = max_lvl;
	}
	int32_t eff_dc = -2730;
	if (soc_temp_dc > -2000 && soc_temp_dc < 1500) {
		eff_dc = soc_temp_dc;
	}
	if (dom_temp_dc > -2000 && dom_temp_dc < 1500 && dom_temp_dc > eff_dc) {
		eff_dc = dom_temp_dc;
	}
	if (eff_dc <= -2000 || eff_dc >= 1500 || eff_dc < DADA_STEADY_SOFT_L1_DC_W46) {
		return want_lvl;
	}
	uint32_t soft_khz;
	if (eff_dc >= DADA_STEADY_SOFT_L3_DC_W46) {
		soft_khz = (domain == 0u) ? DADA_STEADY_PERF_L3_KHZ_W46 : DADA_STEADY_PRIME_L3_KHZ_W46;
	} else if (eff_dc >= DADA_STEADY_SOFT_L2_DC_W46) {
		soft_khz = (domain == 0u) ? DADA_STEADY_PERF_L2_KHZ_W46 : DADA_STEADY_PRIME_L2_KHZ_W46;
	} else {
		soft_khz = (domain == 0u) ? DADA_STEADY_PERF_L1_KHZ_W46 : DADA_STEADY_PRIME_L1_KHZ_W46;
	}
	if (want_lvl <= knee_lvl) {
		return want_lvl;
	}
	while (want_lvl > knee_lvl && khz[want_lvl] > soft_khz) {
		want_lvl--;
	}
	return want_lvl;
}

/*
 * Wave-46 cool single-core Prime burst unlock in profile == 1:
 *   - Multi-core / warm workloads keep profile=1's 3.53 GHz thermal envelope.
 *   - A genuine cool 1-thread burst (prime_busy_sum <= 1250, perf_busy_sum <= 1500, SoC < 78 C,
 *     batt < 39.5 C, batt_therm_lvl == 0, no manual override, unthrottled cap >= top_sustained)
 *     unlocks up to hw_sustained (4.09 GHz L13) for race-to-idle single-core parity.
 */
static inline uint32_t
dada_cpu_prime_sc_boost_cap_w46(int profile, bool panel_dark, bool compute_burst,
    uint32_t cur_cap, uint32_t top_sustained, uint32_t hw_sustained, uint32_t levels,
    const uint32_t *khz, uint32_t prime_override_khz, uint32_t perf_busy_sum,
    uint32_t prime_busy_sum, int32_t soc_temp_dc, int32_t batt_dc, uint32_t batt_therm_lvl)
{
	if (profile != 1 || panel_dark || !compute_burst || prime_override_khz != 0u ||
	    batt_therm_lvl != 0u || khz == NULL || levels == 0u) {
		return cur_cap;
	}
	if (cur_cap < top_sustained || hw_sustained <= cur_cap) {
		return cur_cap;
	}
	if (prime_busy_sum > 1250u || perf_busy_sum > 1500u) {
		return cur_cap;
	}
	if (soc_temp_dc > -2000 && soc_temp_dc < 1500 && soc_temp_dc >= DADA_PRIME_SC_MAX_SOC_DC_W46) {
		return cur_cap;
	}
	if (batt_dc > -2000 && batt_dc < 1500 && batt_dc >= DADA_PRIME_SC_MAX_BATT_DC_W46) {
		return cur_cap;
	}
	uint32_t sc_lvl = dada_cpu_level_for_max_khz(khz, levels, hw_sustained, DADA_PRIME_SC_MAX_KHZ_W46);
	return (sc_lvl > cur_cap) ? sc_lvl : cur_cap;
}
/* ---- End pure v58-w46 WALT compute-burst, deadlock-free DVFS & thermal headroom helpers ---- */

/* ---- Pure v58-w47 thermal-guarded 1T 4.32 GHz Prime turbo & stock-aligned DDR/LLCC peak IB (host-testable, FP_ARITH=0) ---- */
#define DADA_PRIME_TURBO_MAX_KHZ_W47    4320000u/* SM8750 L15 official 4.32 GHz single-core Prime turbo */
#define DADA_PRIME_TURBO_SOC_DC_W47     740     /* <74.0 C SoC required for >hw_sustained 1T turbo */
#define DADA_PRIME_TURBO_BATT_DC_W47    385     /* <38.5 C battery required for >hw_sustained 1T turbo */
#define DADA_DDR_PEAK_MIN_IB_W47        0x2000u
#define DADA_DDR_PEAK_MAX_IB_W47        0x3fffu

/*
 * Wave-47 cool single-core Prime turbo above hw_sustained (L14 4.20 GHz / L15 4.32 GHz):
 *   - Strictly single-core (prime_busy_sum <= 1250, perf_busy_sum <= 1500), bright (!panel_dark),
 *     cool (SoC < 74.0 C, batt < 38.5 C, batt_therm_lvl == 0), unthrottled (cap >= top_sustained),
 *     no manual prime_override_khz, and active compute_burst (profile==1) or gaming (profile==2).
 *   - Falls back cleanly to dada_cpu_prime_sc_boost_cap_w46() (4.09 GHz) whenever turbo_en==0,
 *     multi-core, warm, or dark.
 */
static inline uint32_t
dada_cpu_prime_sc_turbo_cap_w47(bool turbo_en, int profile, bool panel_dark, bool compute_burst,
    uint32_t cur_cap, uint32_t top_sustained, uint32_t hw_sustained, uint32_t levels,
    const uint32_t *khz, uint32_t prime_override_khz, uint32_t perf_busy_sum,
    uint32_t prime_busy_sum, int32_t soc_temp_dc, int32_t batt_dc, uint32_t batt_therm_lvl)
{
	uint32_t base_cap = dada_cpu_prime_sc_boost_cap_w46(profile, panel_dark, compute_burst,
	    cur_cap, top_sustained, hw_sustained, levels, khz, prime_override_khz,
	    perf_busy_sum, prime_busy_sum, soc_temp_dc, batt_dc, batt_therm_lvl);

	if (!turbo_en || panel_dark || prime_override_khz != 0u || batt_therm_lvl != 0u ||
	    khz == NULL || levels == 0u || (profile != 1 && profile != 2)) {
		return base_cap;
	}
	if (profile == 1 && !compute_burst) {
		return base_cap;
	}
	if (cur_cap < top_sustained || levels - 1u <= base_cap) {
		return base_cap;
	}
	if (prime_busy_sum > 1250u || perf_busy_sum > 1500u) {
		return base_cap;
	}
	if (soc_temp_dc > -2000 && soc_temp_dc < 1500 && soc_temp_dc >= DADA_PRIME_TURBO_SOC_DC_W47) {
		return base_cap;
	}
	if (batt_dc > -2000 && batt_dc < 1500 && batt_dc >= DADA_PRIME_TURBO_BATT_DC_W47) {
		return base_cap;
	}
	uint32_t top = levels - 1u;
	while (top > base_cap && khz[top] > DADA_PRIME_TURBO_MAX_KHZ_W47) {
		top--;
	}
	return (top > base_cap) ? top : base_cap;
}

/*
 * Wave-47 stock-aligned peak DDR/LLCC BCM IB scaling (wraps dada_ddr_target_ib_v56):
 *   - Aligns peak MC0/SH0 vote with SM8750 LPDDR5X-9600 (4761 MHz) / LLCC (1211 MHz) during
 *     sustained heavy Prime (>=3.51 GHz), heavy compute-burst Perf (>=3.07 GHz), or heavy GPU
 *     (>=900 MHz, idx>=11) bursts ONLY.
 *   - Preserves 100% bit-exact parity for dark standby (0x200), bright idle (0x600), and
 *     light/mid active tiers (0x1000 / 0x2000).
 */
static inline uint32_t
dada_ddr_target_ib_w47(int eff_mode, bool panel_dark, bool cam_live, uint32_t touch_stage,
    bool compute_burst, uint32_t gpu_idx, uint32_t gpu_busy, uint32_t gpu_ema,
    uint32_t perf_lvl, uint32_t perf_khz, uint32_t perf_busy, uint32_t perf_demand_khz,
    uint32_t prime_lvl, uint32_t prime_khz, uint32_t prime_busy, uint32_t prime_demand_khz,
    uint32_t ddr_peak_ib, uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib)
{
	uint32_t base = dada_ddr_target_ib_v56(eff_mode, panel_dark, cam_live, touch_stage,
	    gpu_idx, gpu_busy, gpu_ema, perf_lvl, perf_khz, perf_busy, perf_demand_khz,
	    prime_lvl, prime_khz, prime_busy, prime_demand_khz,
	    ddr_active_ib, ddr_idle_ib, ddr_dark_ib);

	if (panel_dark || eff_mode <= 0 || ddr_peak_ib <= ddr_active_ib) {
		return base;
	}
	uint32_t peak = (ddr_peak_ib > DADA_DDR_PEAK_MAX_IB_W47) ? DADA_DDR_PEAK_MAX_IB_W47 : ddr_peak_ib;
	bool heavy_peak = (prime_khz >= 3513600u && (prime_busy >= 500u || compute_burst)) ||
	    (compute_burst && perf_khz >= 3072000u && perf_busy >= 800u) ||
	    (gpu_idx >= 11u && gpu_ema >= 450u);
	if (heavy_peak && base >= ddr_active_ib) {
		return peak;
	}
	return base;
}

static inline uint32_t
dada_ddr_step_down_ib_w47(int eff_mode, bool panel_dark, uint32_t dark_ticks,
    uint32_t cur_ib, uint32_t target_ib, uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib)
{
	if (!panel_dark && eff_mode > 0 && cur_ib > ddr_active_ib && target_ib < ddr_active_ib) {
		return ddr_active_ib;
	}
	return dada_ddr_step_down_ib_w26(eff_mode, panel_dark, dark_ticks, cur_ib, target_ib,
	    ddr_active_ib, ddr_idle_ib, ddr_dark_ib);
}
/* ---- End pure v58-w47 thermal-guarded 1T 4.32 GHz Prime turbo & stock-aligned DDR/LLCC peak IB ---- */

/* ---- Pure v58-w48 Ring-1 GPU compute-burst instant floor & fast saturation ramp (host-testable, FP_ARITH=0) ---- */
static inline uint32_t
dada_gpu_next_level_w48(int eff_mode, bool panel_dark, uint32_t touch_stage,
    bool gpu_burst_active, uint32_t gpu, uint32_t gpu_busy, uint32_t gpu_ema,
    uint32_t gpu_low, uint32_t gpu_cap, uint32_t eff_boost_lvl, uint32_t mid_idx,
    uint32_t gpu_speeds, uint32_t *gpu_down)
{
	uint32_t want = dada_gpu_next_level_v28(eff_mode, panel_dark, touch_stage, gpu,
	    gpu_busy, gpu_ema, gpu_low, gpu_cap, eff_boost_lvl, mid_idx, gpu_speeds, gpu_down);

	if (panel_dark || eff_mode <= 0) {
		return want;
	}
	uint32_t eff_mid = mid_idx;
	if (eff_mid < gpu_low) {
		eff_mid = gpu_low;
	}
	if (eff_mid > gpu_cap) {
		eff_mid = gpu_cap;
	}
	/* Ring-1 heavy compute/3D burst (NEVER Ring-0 UI/reading/video): jump immediately to mid_idx (734 MHz). */
	if (gpu_burst_active && want < eff_mid) {
		want = eff_mid;
		*gpu_down = 0u;
	}
	/* Genuine heavy GPU saturation (>=85% busy & >=65% EMA): climb +4 OPP/tick straight to cap (1100 MHz). */
	if (gpu_busy >= 850u && gpu_ema >= 650u && want < gpu_cap) {
		uint32_t fast = (gpu + 4u < gpu_cap) ? (gpu + 4u) : gpu_cap;
		if (fast > want) {
			want = fast;
		}
		*gpu_down = 0u;
	}
	return MIN(want, gpu_cap);
}
/* ---- End pure v58-w48 Ring-1 GPU compute-burst instant floor & fast saturation ramp ---- */

/* ---- Pure v58-w49 dark-standby Oryon efficiency cap & fast post-burst DDR peak release (host-testable, FP_ARITH=0) ---- */
#define DADA_DARK_PERF_MAX_KHZ_W49      1785600u/* SM8750 Perf L7 efficiency sweet spot while panel is off */
#define DADA_DARK_PRIME_MAX_KHZ_W49     1958400u/* SM8750 Prime L4 efficiency sweet spot while panel is off */
#define DADA_DDR_PEAK_DROP_HOLD_MS_W49  100u    /* crisp 100 ms hold when releasing 0x3fff peak into idle */

/*
 * Wave-49 dark-standby Oryon CPU frequency efficiency ceiling:
 *   - Active ONLY while panel_dark==true, eff_mode>0, profile!=2, and enabled (hw.nx789j_dark_cap=1).
 *   - Prevents unattended dark-standby daemon bursts (chronod/CloudKit/SpringBoard) from spiking
 *     Oryon Prime to 3.51 GHz or Perf to 3.07 GHz (>3x V^2*f power) while the OLED panel is off.
 *   - 0 ms instant release on !panel_dark (zero bright-screen latency or benchmark impact).
 */
static inline uint32_t
dada_cpu_dark_cap_lvl_w49(bool enabled, int eff_mode, int profile, uint32_t domain, bool panel_dark,
    uint32_t cur_cap, uint32_t levels, const uint32_t *khz)
{
	if (!enabled || !panel_dark || eff_mode <= 0 || profile == 2 || domain > 1u ||
	    khz == NULL || levels == 0u) {
		return cur_cap;
	}
	uint32_t cap = (cur_cap < levels) ? cur_cap : (levels - 1u);
	uint32_t lim_khz = (domain == 0u) ? DADA_DARK_PERF_MAX_KHZ_W49 : DADA_DARK_PRIME_MAX_KHZ_W49;
	while (cap > 0u && khz[cap] > lim_khz) {
		cap--;
	}
	return cap;
}

/*
 * Wave-49 fast post-burst DDR peak (0x3fff) release hold & step-down:
 *   - When cur_ib > ddr_active_ib (0x3fff peak) and bright load has already collapsed to idle
 *     (target_ib <= ddr_idle_ib, touch_stage == 0), hold only 100 ms and step directly 0x3fff -> 0x1000
 *     (1 intermediate step before 0x600), cutting elevated LPDDR5X PHY/MC0/SH0 rail dwell by >60%.
 *   - Active step-downs (target_ib > ddr_idle_ib) and dark standby keep exact Wave 47/26 parity.
 */
static inline uint32_t
dada_ddr_hold_ticks_w49(int eff_mode, bool panel_dark, uint32_t touch_stage,
    uint32_t cur_ib, uint32_t target_ib, uint32_t ddr_active_ib, uint32_t ddr_idle_ib,
    uint32_t gpu_ema, uint32_t window_ms)
{
	if (!panel_dark && eff_mode > 0 && touch_stage == 0u &&
	    cur_ib > ddr_active_ib && target_ib <= ddr_idle_ib) {
		uint32_t w = (window_ms < WINDOW_MS) ? WINDOW_MS : window_ms;
		uint32_t ticks = (DADA_DDR_PEAK_DROP_HOLD_MS_W49 + w - 1u) / w;
		return (ticks < 1u) ? 1u : ticks;
	}
	return dada_ddr_hold_ticks_v56(eff_mode, panel_dark, touch_stage, target_ib,
	    ddr_idle_ib, gpu_ema, window_ms);
}

static inline uint32_t
dada_ddr_step_down_ib_w49(int eff_mode, bool panel_dark, uint32_t dark_ticks,
    uint32_t cur_ib, uint32_t target_ib, uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib)
{
	if (!panel_dark && eff_mode > 0 && cur_ib > ddr_active_ib && target_ib <= ddr_idle_ib) {
		uint32_t mid_ib = 0x1000u;
		if (mid_ib > ddr_active_ib) {
			mid_ib = ddr_active_ib;
		}
		if (mid_ib < ddr_idle_ib) {
			mid_ib = ddr_idle_ib;
		}
		return mid_ib;
	}
	return dada_ddr_step_down_ib_w47(eff_mode, panel_dark, dark_ticks, cur_ib, target_ib,
	    ddr_active_ib, ddr_idle_ib, ddr_dark_ib);
}
/* ---- End pure v58-w49 dark-standby Oryon efficiency cap & fast post-burst DDR peak release ---- */

/* ---- Pure v58-w51 sustained compute-burst bridge, fan-aware 4.32 GHz turbo & tick-1 Prime snap (host-testable, FP_ARITH=0) ---- */
#define DADA_CBURST_SUST_ARM_MS_W51     400u    /* >=400 ms continuous compute arms inter-workload bridge */
#define DADA_CBURST_SUST_REL_MS_W51     1300u   /* 1300 ms release spans Geekbench 1000 ms workload_gap */
#define DADA_PRIME_TURBO_FAN_SOC_W51    800     /* <80.0 C SoC for 1T 4.32 GHz when RedMagic fan >= 40% */
#define DADA_PRIME_TURBO_FAN_BATT_W51   410     /* <41.0 C battery for 1T 4.32 GHz when RedMagic fan >= 40% */

struct dada_compute_burst_w51 {
	struct dada_compute_burst_w46 base;
	uint16_t sust_ms;
	uint8_t  sustained;
};

/*
 * Wave-51 sustained compute-burst detector (wraps dada_compute_burst_update_w46):
 *   - Brief bursts (<400 ms active, e.g. short UI/background spikes) keep exact 100 ms release
 *     so bright idle & reading power stay bit-identical to Wave 46/49.
 *   - Genuine sustained compute (>=400 ms continuous active compute, e.g. Geekbench/render/build)
 *     arms a 1300 ms inter-workload release bridge, preventing 1000 ms sub-test gaps from
 *     dropping compute_burst, re-enabling quiet_light, or demoting pri=31 threads back to Perf.
 *   - Clears in 0 ms on panel_dark == true or eff_mode <= 0.
 */
static inline bool
dada_compute_burst_update_w51(struct dada_compute_burst_w51 *st, int eff_mode, bool panel_dark,
    uint32_t window_ms, uint32_t perf_busy, uint32_t prime_busy)
{
	if (st == NULL) {
		return false;
	}
	if (eff_mode <= 0 || panel_dark) {
		st->base.hi_ms = 0u;
		st->base.lo_ms = 0u;
		st->base.active = 0u;
		st->sust_ms = 0u;
		st->sustained = 0u;
		return false;
	}
	uint32_t dt = (window_ms < WINDOW_MS) ? WINDOW_MS : (window_ms > 60000u ? 60000u : window_ms);
	bool sat = (perf_busy >= DADA_CBURST_PERF_HI_W46) || (prime_busy >= DADA_CBURST_PRIME_HI_W46);
	bool keep = (perf_busy >= DADA_CBURST_KEEP_W46) || (prime_busy >= DADA_CBURST_KEEP_W46);

	if (st->base.active == 0u) {
		st->sust_ms = 0u;
		st->sustained = 0u;
		if (sat) {
			uint32_t next_hi = (uint32_t)st->base.hi_ms + dt;
			st->base.hi_ms = (next_hi > 60000u) ? 60000u : (uint16_t)next_hi;
			if (st->base.hi_ms >= DADA_CBURST_ARM_MS_W46) {
				st->base.active = 1u;
				st->base.lo_ms = 0u;
				st->sust_ms = st->base.hi_ms;
				if (st->sust_ms >= DADA_CBURST_SUST_ARM_MS_W51) {
					st->sustained = 1u;
				}
			}
		} else {
			st->base.hi_ms = 0u;
		}
	} else {
		if (keep) {
			st->base.lo_ms = 0u;
			uint32_t next_sust = (uint32_t)st->sust_ms + dt;
			st->sust_ms = (next_sust > 60000u) ? 60000u : (uint16_t)next_sust;
			if (st->sust_ms >= DADA_CBURST_SUST_ARM_MS_W51) {
				st->sustained = 1u;
			}
		} else {
			uint32_t rel_ms = (st->sustained != 0u) ? DADA_CBURST_SUST_REL_MS_W51 : DADA_CBURST_REL_MS_W46;
			uint32_t next_lo = (uint32_t)st->base.lo_ms + dt;
			st->base.lo_ms = (next_lo > 60000u) ? 60000u : (uint16_t)next_lo;
			if (st->base.lo_ms >= rel_ms) {
				st->base.active = 0u;
				st->base.hi_ms = 0u;
				st->base.lo_ms = 0u;
				st->sust_ms = 0u;
				st->sustained = 0u;
			}
		}
	}
	return st->base.active != 0u;
}

/*
 * Wave-51 fan-aware single-core 4.32 GHz Prime turbo gate (wraps dada_cpu_prime_sc_turbo_cap_w47):
 *   - Passive cooling (fan_duty < 40%): bit-exact Wave-47 parity (SoC < 74.0 C, batt < 38.5 C).
 *   - Active RedMagic fan (fan_duty >= 40%): unlocks 1T 4.32 GHz up to SoC < 80.0 C and
 *     batt < 41.0 C while still requiring strict 1T load (prime_sum <= 1250, perf_sum <= 1500),
 *     bright panel, batt_therm_lvl == 0, and no manual prime_override_khz.
 */
static inline uint32_t
dada_cpu_prime_sc_turbo_cap_w51(bool turbo_en, int profile, bool panel_dark, bool compute_burst,
    uint32_t cur_cap, uint32_t top_sustained, uint32_t hw_sustained, uint32_t levels,
    const uint32_t *khz, uint32_t prime_override_khz, uint32_t perf_busy_sum,
    uint32_t prime_busy_sum, int32_t soc_temp_dc, int32_t batt_dc, uint32_t batt_therm_lvl,
    int fan_duty)
{
	if (fan_duty < 40) {
		return dada_cpu_prime_sc_turbo_cap_w47(turbo_en, profile, panel_dark, compute_burst,
		    cur_cap, top_sustained, hw_sustained, levels, khz, prime_override_khz,
		    perf_busy_sum, prime_busy_sum, soc_temp_dc, batt_dc, batt_therm_lvl);
	}
	uint32_t base_cap = dada_cpu_prime_sc_boost_cap_w46(profile, panel_dark, compute_burst,
	    cur_cap, top_sustained, hw_sustained, levels, khz, prime_override_khz,
	    perf_busy_sum, prime_busy_sum, soc_temp_dc, batt_dc, batt_therm_lvl);
	if (!turbo_en || panel_dark || prime_override_khz != 0u || batt_therm_lvl != 0u ||
	    khz == NULL || levels == 0u || (profile != 1 && profile != 2)) {
		return base_cap;
	}
	if (profile == 1 && !compute_burst) {
		return base_cap;
	}
	if (cur_cap < top_sustained || levels - 1u <= base_cap) {
		return base_cap;
	}
	if (prime_busy_sum > 1250u || perf_busy_sum > 1500u) {
		return base_cap;
	}
	if (soc_temp_dc > -2000 && soc_temp_dc < 1500 && soc_temp_dc >= DADA_PRIME_TURBO_FAN_SOC_W51) {
		return base_cap;
	}
	if (batt_dc > -2000 && batt_dc < 1500 && batt_dc >= DADA_PRIME_TURBO_FAN_BATT_W51) {
		return base_cap;
	}
	uint32_t top = levels - 1u;
	while (top > base_cap && khz[top] > DADA_PRIME_TURBO_MAX_KHZ_W47) {
		top--;
	}
	return (top > base_cap) ? top : base_cap;
}

/*
 * Wave-51 tick-1 Prime saturation snap (wraps dada_cpu_target_khz_w46):
 *   - Eliminates 2-3 tick (40-60 ms) Prime ramp lag from 1017 MHz -> 2246 MHz -> 4320 MHz
 *     when Prime is genuinely saturated (>=80% busy) under active compute_burst or profile==2.
 *   - Caller still strictly clamps to eff_cap[1] (thermal/battery/profile ceiling) and ramp damping.
 *   - Never triggers when panel_dark==true, domain!=1, or eff_busy < 800 (0 idle/light regression).
 */
static inline uint64_t
dada_cpu_target_khz_w51(int eff_mode, int profile, uint32_t domain, uint32_t cur_khz,
    uint32_t eff_busy, uint32_t cpu_ema, uint32_t demand_ema_khz, uint32_t busy_sum,
    bool panel_dark, uint32_t touch_stage, int32_t batt_dc, int fan_duty, bool compute_burst)
{
	uint64_t want_khz = dada_cpu_target_khz_w46(eff_mode, profile, domain, cur_khz,
	    eff_busy, cpu_ema, demand_ema_khz, busy_sum, panel_dark, touch_stage,
	    batt_dc, fan_duty, compute_burst);

	if (!panel_dark && domain == 1u && eff_busy >= 800u &&
	    (profile == 2 || (eff_mode > 0 && compute_burst))) {
		if (want_khz < (uint64_t)DADA_PRIME_TURBO_MAX_KHZ_W47) {
			want_khz = (uint64_t)DADA_PRIME_TURBO_MAX_KHZ_W47;
		}
	}
	return want_khz;
}
/* ---- End pure v58-w51 sustained compute-burst bridge, fan-aware 4.32 GHz turbo & tick-1 Prime snap ---- */

/* ---- Pure v58-w52 smooth per-domain thermal step-down, 3-tier 4.32->4.20->4.09 GHz turbo, calibrated tpress & 160 ms bridge (host-testable, FP_ARITH=0) ---- */
#define DADA_CBURST_SUST_ARM_MS_W52     160u    /* >=160 ms sustained compute arms 1300 ms bridge (covers short GB5 tests, rejects <150 ms UI blips) */
#define DADA_CBURST_P2_DOWN_HYST_MS_W52 200u    /* 200 ms gaming compute-burst down-hyst bridges SQLite/MC sync pauses */
#define DADA_PRIME_TURBO_L14_KHZ_W52    4204800u/* SM8750 Prime L14 intermediate turbo OPP */
#define DADA_PRIME_TURBO_L15_FAN_DC_W52 920     /* <92.0 C Prime junction for 4.32 GHz with active fan >= 40% */
#define DADA_PRIME_TURBO_L14_FAN_DC_W52 980     /* <98.0 C Prime junction for 4.20 GHz with active fan >= 40% */
#define DADA_PRIME_TURBO_L13_FAN_DC_W52 1010    /* Active-cooled gaming profile */
#define DADA_PRIME_TURBO_BATT_FAN_W52   415     /* <41.5 C battery for active-fan Prime turbo */
#define DADA_PRIME_TURBO_L15_PAS_DC_W52 820     /* <82.0 C Prime junction for passive 4.32 GHz */
#define DADA_PRIME_TURBO_L14_PAS_DC_W52 880     /* <88.0 C Prime junction for passive 4.20 GHz */
#define DADA_PRIME_TURBO_L13_PAS_DC_W52 920     /* <92.0 C Prime junction for passive profile=1 4.09 GHz */
#define DADA_PRIME_TURBO_BATT_PAS_W52   395     /* <39.5 C battery for passive Prime turbo */
#define DADA_THERM_CRIT_HALVE_DC_W52    1150    /* >=115.0 C true critical (10 C under SM8750 DT 125 C critical) halves cap */

/*
 * Wave-52 SM8750 cross-domain emergency backstop (tenths of a degree):
 *   - Legacy trial-56 hardcoded any_too_hot=950 (95.0 C), which on 3nm Oryon Prime (stock SM8750
 *     DT passive 120 C / critical 125 C / HW reset 130 C + CPUCP LMh) fired during normal 4.09/4.32 GHz
 *     bursts when tsens1-4 (s104) spiked 95-103.5 C for 100 ms, needlessly halving cold 55 C Perf cores
 *     to 1.78 GHz and cold 50 C GPU to 525 MHz for ~1 full second.
 *   - Respects explicit dadaanyhot= boot-arg and non-NX789J legacy default unchanged.
 */
static inline int32_t
dada_any_too_hot_dc_w52(bool nx789j, bool explicit_arg, int32_t base_any_too_hot, int profile, int fan_duty)
{
	if (!nx789j || explicit_arg) {
		return base_any_too_hot;
	}
	if (profile == 2 || fan_duty >= 40) {
		return 1120; /* 112.0 C: 13 C under SM8750 critical, 18 C under HW reset */
	}
	if (profile == 1) {
		return 1080; /* 108.0 C passive Performance backstop */
	}
	return 1050; /* 105.0 C Balanced backstop */
}

/*
 * Wave-52 smooth per-domain CPU thermal ceiling controller (replaces 95 C nuclear halving):
 *   - Uses per-domain TSENS (tsens0 1-14 for Perf, tsens1 1-6 for Prime) so a single localized
 *     Prime die hotspot never cripples cold Perf cores unless the true emergency backstop fires.
 *   - Smooth proportional step-down (-1 OPP over hot, -2 OPPs over too_hot, halve only >=115 C)
 *     and fast 2x recovery (+2 OPPs/tick when cooled >=8 C below cool_dc) eliminate the 1-second
 *     post-spike frequency trough while keeping battery thermal L1/L2/L3 safety supreme.
 */
static inline uint32_t
dada_cpu_thermal_step_cap_w52(bool nx789j, bool therm_split, int profile, int fan_duty,
    uint32_t domain, int32_t dom_temp_dc, int32_t soc_temp_dc,
    int32_t base_hot_dc, int32_t base_cool_dc, int32_t base_too_hot_dc, int32_t any_too_hot_dc,
    uint32_t cur_cap, uint32_t top_sustained)
{
	(void)domain;
	int32_t h = base_hot_dc;
	int32_t k = base_cool_dc;
	int32_t th = base_too_hot_dc;

	if (nx789j && therm_split) {
		if (profile == 2) {
			if (fan_duty >= 40) {
				h = MAX(h, 1030);
				k = MAX(k, 940);
				th = MAX(th, 1100);
			} else {
				h = MAX(h, 990);
				k = MAX(k, 900);
				th = MAX(th, 1070);
			}
		} else if (profile == 1) {
			if (fan_duty >= 40) {
				h = MAX(h, 1000);
				k = MAX(k, 910);
				th = MAX(th, 1080);
			} else {
				h = MAX(h, 950);
				k = MAX(k, 860);
				th = MAX(th, 1040);
			}
		}
	}

	bool valid_dom = (dom_temp_dc > -2000 && dom_temp_dc < 1500);
	bool valid_soc = (soc_temp_dc > -2000 && soc_temp_dc < 1500);
	int32_t t = valid_dom ? dom_temp_dc : (valid_soc ? soc_temp_dc : -2730);
	bool any_crit = (therm_split && valid_soc && soc_temp_dc > any_too_hot_dc);

	if ((valid_dom && t >= DADA_THERM_CRIT_HALVE_DC_W52) ||
	    (therm_split && valid_soc && soc_temp_dc >= DADA_THERM_CRIT_HALVE_DC_W52)) {
		uint32_t half = top_sustained / 2u;
		return (cur_cap < half) ? cur_cap : half;
	}
	if ((valid_dom && t > th) || any_crit) {
		if (!nx789j) {
			uint32_t half = top_sustained / 2u;
			return (cur_cap < half) ? cur_cap : half;
		}
		return (cur_cap > 2u) ? (cur_cap - 2u) : 0u;
	}
	if (valid_dom && t > h) {
		return (cur_cap > 0u) ? (cur_cap - 1u) : 0u;
	}
	if (valid_dom && t < k && cur_cap < top_sustained) {
		uint32_t step = (nx789j && t <= (k - 80)) ? 2u : 1u;
		uint32_t next = cur_cap + step;
		return (next > top_sustained) ? top_sustained : next;
	}
	return cur_cap;
}

static inline uint32_t
dada_gpu_thermal_step_cap_w52(bool therm_split, int32_t gpu_temp_dc, int32_t soc_temp_dc,
    int32_t hot_dc, int32_t cool_dc, int32_t too_hot_dc, int32_t any_too_hot_dc,
    uint32_t cur_cap, uint32_t gpu_low, uint32_t gpu_high)
{
	bool valid_g = (gpu_temp_dc > -2000 && gpu_temp_dc < 1500);
	bool valid_s = (soc_temp_dc > -2000 && soc_temp_dc < 1500);

	if ((valid_g && gpu_temp_dc > too_hot_dc) || (therm_split && valid_s && soc_temp_dc > any_too_hot_dc)) {
		return gpu_low;
	}
	if (valid_g && gpu_temp_dc > hot_dc && cur_cap > gpu_low) {
		return cur_cap - 1u;
	}
	if (valid_g && gpu_temp_dc < cool_dc && cur_cap < gpu_high) {
		return cur_cap + 1u;
	}
	return cur_cap;
}

/*
 * Wave-68 SM8750-calibrated smooth GPU thermal ceiling controller (host-testable, FP_ARITH=0):
 *   - Aligns NX789J Adreno 830 (3nm SM8750 + vapor chamber/fan) GPU thermal thresholds with
 *     dada_cpu_thermal_step_cap_w52 and above hakios_dada_gpu.c floor_hot_dc (81.0 C), eliminating
 *     the 75 C gpu_cap=342 MHz vs 81 C active_floor=1100 MHz bang-bang sawtooth during sustained
 *     compute/3D workloads while preserving battery thermal L1/L2/L3 and >=105 C critical safety.
 *   - Smooth proportional step-down (-1 OPP over hot, -2 OPPs over too_hot, drop to gpu_low only
 *     at >=105 C or cross-domain emergency any_too_hot_dc) and fast +2 recovery when cooled.
 */
#define DADA_GPU_THERM_CRIT_DC_V68      1050    /* 105.0 C true Adreno 830 critical drop to gpu_low */

static inline uint32_t
dada_gpu_thermal_step_cap_v68(bool nx789j, bool therm_split, int profile, int fan_duty,
    int32_t gpu_temp_dc, int32_t soc_temp_dc,
    int32_t base_hot_dc, int32_t base_cool_dc, int32_t base_too_hot_dc, int32_t any_too_hot_dc,
    uint32_t cur_cap, uint32_t gpu_low, uint32_t gpu_high)
{
	if (!nx789j || !therm_split) {
		return dada_gpu_thermal_step_cap_w52(therm_split, gpu_temp_dc, soc_temp_dc,
		    base_hot_dc, base_cool_dc, base_too_hot_dc, any_too_hot_dc,
		    cur_cap, gpu_low, gpu_high);
	}
	int32_t h = base_hot_dc;
	int32_t k = base_cool_dc;
	int32_t th = base_too_hot_dc;

	if (profile == 2) {
		if (fan_duty >= 40) {
			h = MAX(h, 900);
			k = MAX(k, 820);
			th = MAX(th, 970);
		} else {
			h = MAX(h, 880);
			k = MAX(k, 800);
			th = MAX(th, 950);
		}
	} else if (profile == 1) {
		if (fan_duty >= 40) {
			h = MAX(h, 880);
			k = MAX(k, 800);
			th = MAX(th, 950);
		} else {
			h = MAX(h, 850);
			k = MAX(k, 780);
			th = MAX(th, 920);
		}
	} else {
		h = MAX(h, 820);
		k = MAX(k, 750);
		th = MAX(th, 900);
	}

	bool valid_g = (gpu_temp_dc > -2000 && gpu_temp_dc < 1500);
	bool valid_s = (soc_temp_dc > -2000 && soc_temp_dc < 1500);

	if ((valid_g && gpu_temp_dc >= DADA_GPU_THERM_CRIT_DC_V68) ||
	    (valid_s && soc_temp_dc > any_too_hot_dc)) {
		return gpu_low;
	}
	if (valid_g && gpu_temp_dc > th) {
		return (cur_cap > gpu_low + 2u) ? (cur_cap - 2u) : gpu_low;
	}
	if (valid_g && gpu_temp_dc > h) {
		return (cur_cap > gpu_low) ? (cur_cap - 1u) : gpu_low;
	}
	if (valid_g && gpu_temp_dc < k && cur_cap < gpu_high) {
		uint32_t step = (gpu_temp_dc <= (k - 60)) ? 2u : 1u;
		uint32_t next = cur_cap + step;
		return (next > gpu_high) ? gpu_high : next;
	}
	return cur_cap;
}

/*
 * Wave-52 SM8750-calibrated iOS OSThermalPressureLevel (wraps dada_ios_thermal_pressure_w25):
 *   - Prevents normal 85-102 C single-core Oryon die junction spikes (on a cool 38 C battery with
 *     20,000 RPM fan) from broadcasting TRAPPING (3) / SLEEPING (4) thermal emergencies to iOS
 *     frameworks (WebKit, CoreText, SQLite, GCD).
 *   - Preserves battery thermal safety (batt_lvl 1/2/3) and non-NX789J behavior identically.
 */
static inline int
dada_ios_thermal_pressure_w52(bool nx789j, int fan_duty, int32_t soc_dc, int32_t gpu_dc,
    uint32_t batt_lvl, bool perf_throttled, bool prime_throttled, bool gpu_throttled)
{
	if (!nx789j) {
		return dada_ios_thermal_pressure_w25(soc_dc, gpu_dc, batt_lvl,
		    perf_throttled, prime_throttled, gpu_throttled);
	}
	bool s_ok = (soc_dc > -2000 && soc_dc < 1500);
	bool g_ok = (gpu_dc > -2000 && gpu_dc < 1500);
	bool active_fan = (fan_duty >= 40);
	int32_t s4 = active_fan ? 1150 : 1100;
	int32_t s3 = active_fan ? 1100 : 1040;
	int32_t s2 = active_fan ? 1050 : 960;
	int32_t s1 = active_fan ? 980  : 880;
	int32_t g4 = active_fan ? 950  : 920;
	int32_t g3 = active_fan ? 900  : 860;
	int32_t g2 = active_fan ? 840  : 800;
	int32_t g1 = active_fan ? 760  : 720;

	if ((s_ok && soc_dc >= s4) || (g_ok && gpu_dc >= g4)) {
		return 4; /* sleeping */
	}
	if ((s_ok && soc_dc >= s3) || (g_ok && gpu_dc >= g3) || batt_lvl >= 3u) {
		return 3; /* trapping */
	}
	if ((s_ok && soc_dc >= s2) || (g_ok && gpu_dc >= g2) || batt_lvl >= 2u ||
	    (perf_throttled && prime_throttled)) {
		return 2; /* heavy */
	}
	if ((s_ok && soc_dc >= s1) || (g_ok && gpu_dc >= g1) || batt_lvl >= 1u ||
	    perf_throttled || prime_throttled || gpu_throttled) {
		return 1; /* moderate */
	}
	return 0; /* nominal */
}

/*
 * Wave-52 sustained compute-burst detector (160 ms sustained arm -> 1300 ms release bridge):
 *   - Short <150 ms UI/timer blips keep exact 100 ms release (0 bright-idle power regression).
 *   - 160 ms arm covers short 200-310 ms Geekbench sub-tests (HTML5, SQLite, Camera, Face, Ray Tracing)
 *     so their 1000 ms inter-workload gap never drops compute_burst / DDR / Prime readiness.
 */
static inline bool
dada_compute_burst_update_w52(struct dada_compute_burst_w51 *st, int eff_mode, bool panel_dark,
    uint32_t window_ms, uint32_t perf_busy, uint32_t prime_busy)
{
	if (st == NULL) {
		return false;
	}
	if (eff_mode <= 0 || panel_dark) {
		st->base.hi_ms = 0u;
		st->base.lo_ms = 0u;
		st->base.active = 0u;
		st->sust_ms = 0u;
		st->sustained = 0u;
		return false;
	}
	uint32_t dt = (window_ms < WINDOW_MS) ? WINDOW_MS : (window_ms > 60000u ? 60000u : window_ms);
	bool sat = (perf_busy >= DADA_CBURST_PERF_HI_W46) || (prime_busy >= DADA_CBURST_PRIME_HI_W46);
	bool keep = (perf_busy >= DADA_CBURST_KEEP_W46) || (prime_busy >= DADA_CBURST_KEEP_W46);

	if (st->base.active == 0u) {
		st->sust_ms = 0u;
		st->sustained = 0u;
		if (sat) {
			uint32_t next_hi = (uint32_t)st->base.hi_ms + dt;
			st->base.hi_ms = (next_hi > 60000u) ? 60000u : (uint16_t)next_hi;
			if (st->base.hi_ms >= DADA_CBURST_ARM_MS_W46) {
				st->base.active = 1u;
				st->base.lo_ms = 0u;
				st->sust_ms = st->base.hi_ms;
				if (st->sust_ms >= DADA_CBURST_SUST_ARM_MS_W52) {
					st->sustained = 1u;
				}
			}
		} else {
			st->base.hi_ms = 0u;
		}
	} else {
		if (keep) {
			st->base.lo_ms = 0u;
			uint32_t next_sust = (uint32_t)st->sust_ms + dt;
			st->sust_ms = (next_sust > 60000u) ? 60000u : (uint16_t)next_sust;
			if (st->sust_ms >= DADA_CBURST_SUST_ARM_MS_W52) {
				st->sustained = 1u;
			}
		} else {
			uint32_t rel_ms = (st->sustained != 0u) ? DADA_CBURST_SUST_REL_MS_W51 : DADA_CBURST_REL_MS_W46;
			uint32_t next_lo = (uint32_t)st->base.lo_ms + dt;
			st->base.lo_ms = (next_lo > 60000u) ? 60000u : (uint16_t)next_lo;
			if (st->base.lo_ms >= rel_ms) {
				st->base.active = 0u;
				st->base.hi_ms = 0u;
				st->base.lo_ms = 0u;
				st->sust_ms = 0u;
				st->sustained = 0u;
			}
		}
	}
	return st->base.active != 0u;
}

/*
 * Wave-52 smooth 3-tier 1T Prime turbo glide (4.32 GHz L15 -> 4.20 GHz L14 -> 4.09 GHz L13):
 *   - Driven by Prime's OWN live junction temp (tsens1 1-6, refreshed every 20 ms above the profile ceiling)
 *     so sustained NEON/FP bursts smoothly glide 4.32 -> 4.20 -> 4.09 GHz before overheating instead
 *     of overshooting into a hard thermal throttle.
 *   - Strictly requires 1T load (prime_sum <= 1250, perf_sum <= 1500), bright panel, batt_therm_lvl==0,
 *     no manual prime_override_khz, and unthrottled cur_cap >= top_sustained.
 */
static inline uint32_t
dada_cpu_prime_sc_turbo_cap_w52(bool turbo_en, int profile, bool panel_dark, bool compute_burst,
    uint32_t cur_cap, uint32_t top_sustained, uint32_t hw_sustained, uint32_t levels,
    const uint32_t *khz, uint32_t prime_override_khz, uint32_t perf_busy_sum,
    uint32_t prime_busy_sum, int32_t prime_temp_dc, int32_t batt_dc, uint32_t batt_therm_lvl,
    int fan_duty)
{
	if (!turbo_en) {
		return dada_cpu_prime_sc_boost_cap_w46(profile, panel_dark, compute_burst,
		    cur_cap, top_sustained, hw_sustained, levels, khz, prime_override_khz,
		    perf_busy_sum, prime_busy_sum, prime_temp_dc, batt_dc, batt_therm_lvl);
	}
	if (panel_dark || prime_override_khz != 0u || batt_therm_lvl != 0u ||
	    khz == NULL || levels == 0u || (profile != 1 && profile != 2)) {
		return cur_cap;
	}
	if (profile == 1 && !compute_burst) {
		return cur_cap;
	}
	if (cur_cap < top_sustained) {
		return cur_cap;
	}
	if (prime_busy_sum > 1250u || perf_busy_sum > 1500u) {
		return cur_cap;
	}
	bool active_fan = (fan_duty >= 40);
	int32_t batt_lim = active_fan ? DADA_PRIME_TURBO_BATT_FAN_W52 : DADA_PRIME_TURBO_BATT_PAS_W52;
	if (batt_dc > -2000 && batt_dc < 1500 && batt_dc >= batt_lim) {
		return cur_cap;
	}
	/* A cold app launch reached 99.6 C at 4.09 GHz with the fan at 100%.
	 * Use the 82/88/92 C ladder for profile 1 to leave headroom below
	 * the 98 C pressure threshold. The battery limit still tracks the fan. */
	bool cooled_gaming = active_fan && profile == 2;
	int32_t l15_lim = cooled_gaming ? DADA_PRIME_TURBO_L15_FAN_DC_W52 : DADA_PRIME_TURBO_L15_PAS_DC_W52;
	int32_t l14_lim = cooled_gaming ? DADA_PRIME_TURBO_L14_FAN_DC_W52 : DADA_PRIME_TURBO_L14_PAS_DC_W52;
	int32_t l13_lim = cooled_gaming ? DADA_PRIME_TURBO_L13_FAN_DC_W52 : DADA_PRIME_TURBO_L13_PAS_DC_W52;
	bool valid_t = (prime_temp_dc > -2000 && prime_temp_dc < 1500);
	uint32_t target_khz = 0u;

	if (!valid_t || prime_temp_dc < l15_lim) {
		target_khz = DADA_PRIME_TURBO_MAX_KHZ_W47; /* 4.32 GHz L15 */
	} else if (prime_temp_dc < l14_lim) {
		target_khz = DADA_PRIME_TURBO_L14_KHZ_W52; /* 4.20 GHz L14 */
	} else if (prime_temp_dc < l13_lim) {
		target_khz = DADA_PRIME_SC_MAX_KHZ_W46;    /* 4.09 GHz L13 hw_sustained */
	} else {
		return cur_cap;
	}

	uint32_t top = levels - 1u;
	if (target_khz <= DADA_PRIME_SC_MAX_KHZ_W46 && hw_sustained < top) {
		top = hw_sustained;
	}
	while (top > cur_cap && khz[top] > target_khz) {
		top--;
	}
	return (top > cur_cap) ? top : cur_cap;
}

/*
 * Wave-52 tick-1 compute snap (wraps dada_cpu_target_khz_w51):
 *   - Prime (domain 1): snaps immediately at eff_busy >= 600 during profile==2 or compute_burst,
 *     eliminating 1-tick ramp lag when a short sub-test starts mid-window.
 *   - Perf (domain 0): snaps immediately to 3.53 GHz ceiling at eff_busy >= 750 during profile==2
 *     or compute_burst, eliminating 2-tick Perf ramp lag at Multi-Core sub-test launch.
 *   - Strictly inactive on panel_dark==true or idle/non-compute profile==0/1 (0 idle power impact).
 */
static inline uint64_t
dada_cpu_target_khz_w52(int eff_mode, int profile, uint32_t domain, uint32_t cur_khz,
    uint32_t eff_busy, uint32_t cpu_ema, uint32_t demand_ema_khz, uint32_t busy_sum,
    bool panel_dark, uint32_t touch_stage, int32_t batt_dc, int fan_duty, bool compute_burst)
{
	uint64_t want_khz = dada_cpu_target_khz_w51(eff_mode, profile, domain, cur_khz,
	    eff_busy, cpu_ema, demand_ema_khz, busy_sum, panel_dark, touch_stage,
	    batt_dc, fan_duty, compute_burst);

	if (panel_dark || !(profile == 2 || (eff_mode > 0 && compute_burst))) {
		return want_khz;
	}
	if (domain == 1u && eff_busy >= 600u) {
		if (want_khz < (uint64_t)DADA_PRIME_TURBO_MAX_KHZ_W47) {
			want_khz = (uint64_t)DADA_PRIME_TURBO_MAX_KHZ_W47;
		}
	} else if (domain == 0u && eff_busy >= 750u) {
		if (want_khz < 3532800ull) {
			want_khz = 3532800ull;
		}
	}
	return want_khz;
}

static inline uint32_t
dada_cpu_down_hyst_w52(int eff_mode, int profile, bool panel_dark, uint32_t touch_stage,
    uint32_t cur_khz, uint32_t knee_khz, uint32_t eff_busy, uint32_t window_ms, bool compute_burst)
{
	if (!panel_dark && profile == 2 && compute_burst && touch_stage == 0u) {
		uint32_t w = (window_ms < WINDOW_MS) ? WINDOW_MS : window_ms;
		uint32_t ticks = (DADA_CBURST_P2_DOWN_HYST_MS_W52 + w - 1u) / w;
		return (ticks < 1u) ? 1u : ticks;
	}
	return dada_cpu_down_hyst_w46(eff_mode, panel_dark, touch_stage, cur_khz, knee_khz,
	    eff_busy, window_ms, compute_burst);
}
/* ---- End pure v58-w52 smooth per-domain thermal step-down, 3-tier turbo, calibrated tpress & 160 ms bridge ---- */

/* ---- Pure v58-w54 sustained Ring-1 GPU compute-burst bridge, instant 1100 MHz snap & DDR peak (host-testable, FP_ARITH=0) ---- */
/*
 * Root-cause evidence from live NX789J Geekbench 5 Metal Compute telemetry:
 *   - Between sub-tests (1.0-1.4 s gap), GPU dropped to 342 MHz and gpu_ema decayed to 0.
 *   - On short 13-35 ms sub-tests (SFFT 13 ms, Sobel 15 ms, Histogram 22 ms, Face Detection 33 ms),
 *     dada_gpu_next_level_w48 jumped only to mid_idx (734 MHz) and required gpu_busy>=850 && gpu_ema>=650
 *     (60-80 ms of 20 ms ticks) to reach 1100 MHz, while DDR peak 0x3fff waited for gpu_ema>=450.
 *   - Wave-54 mirrors Wave-51/52's proven sustained compute bridge for Ring-1 GPU compute/3D workloads:
 *       * Arms ONLY after >=140 ms continuous active Ring-1/heavy GPU load (filters out <120 ms UI anims).
 *       * Holds a 1500 ms inter-workload bridge (clears in 0 ms on panel_dark or eff_mode<=0).
 *       * Strictly gated by thermal safety (batt_therm_lvl==0 && gpu_temp_dc < 70.0 C): warm/throttled
 *         states fall back identically to Wave-48 without relaxing any thermal ceiling.
 */
#define DADA_GBURST_ARM_MS_W54          140u    /* >=140 ms active Ring-1/heavy GPU load arms sustained bridge */
#define DADA_GBURST_REL_MS_W54          1500u   /* 1500 ms release spans GB5 Compute inter-test pauses */
#define DADA_GBURST_GPU_COOL_DC_W54     700     /* <70.0 C GPU junction required for instant 1100 MHz snap */

struct dada_gpu_bridge_w54 {
	uint16_t hi_ms;
	uint16_t lo_ms;
	uint8_t  sustained;
};

static inline bool
dada_gpu_bridge_update_w54(struct dada_gpu_bridge_w54 *st, int eff_mode, bool panel_dark,
    uint32_t window_ms, bool gpu_burst_active, uint32_t gpu_busy)
{
	if (st == NULL) {
		return false;
	}
	if (eff_mode <= 0 || panel_dark) {
		st->hi_ms = 0u;
		st->lo_ms = 0u;
		st->sustained = 0u;
		return false;
	}
	uint32_t dt = (window_ms < WINDOW_MS) ? WINDOW_MS : (window_ms > 60000u ? 60000u : window_ms);
	bool heavy = (gpu_busy >= 500u) || (gpu_burst_active && gpu_busy >= 200u);
	bool keep = (gpu_busy >= 250u) || gpu_burst_active;

	if (st->sustained == 0u) {
		st->lo_ms = 0u;
		if (heavy) {
			uint32_t next_hi = (uint32_t)st->hi_ms + dt;
			st->hi_ms = (next_hi > 60000u) ? 60000u : (uint16_t)next_hi;
			if (st->hi_ms >= DADA_GBURST_ARM_MS_W54) {
				st->sustained = 1u;
			}
		} else {
			st->hi_ms = 0u;
		}
	} else {
		if (keep) {
			st->lo_ms = 0u;
		} else {
			uint32_t next_lo = (uint32_t)st->lo_ms + dt;
			st->lo_ms = (next_lo > 60000u) ? 60000u : (uint16_t)next_lo;
			if (st->lo_ms >= DADA_GBURST_REL_MS_W54) {
				st->sustained = 0u;
				st->hi_ms = 0u;
				st->lo_ms = 0u;
			}
		}
	}
	return st->sustained != 0u;
}

static inline uint32_t
dada_gpu_next_level_w54(int eff_mode, int profile, bool panel_dark, uint32_t touch_stage,
    bool gpu_burst_active, bool gpu_sustained, uint32_t batt_therm_lvl, int32_t gpu_temp_dc,
    uint32_t gpu, uint32_t gpu_busy, uint32_t gpu_ema, uint32_t gpu_low, uint32_t gpu_cap,
    uint32_t eff_boost_lvl, uint32_t mid_idx, uint32_t gpu_speeds, uint32_t *gpu_down)
{
	uint32_t want = dada_gpu_next_level_w48(eff_mode, panel_dark, touch_stage, gpu_burst_active,
	    gpu, gpu_busy, gpu_ema, gpu_low, gpu_cap, eff_boost_lvl, mid_idx, gpu_speeds, gpu_down);

	if (panel_dark || eff_mode <= 0) {
		return want;
	}
	bool cool_ok = (batt_therm_lvl == 0u) &&
	    (gpu_temp_dc <= -2000 || gpu_temp_dc >= 1500 || gpu_temp_dc < DADA_GBURST_GPU_COOL_DC_W54);
	if (!cool_ok) {
		return MIN(want, gpu_cap);
	}
	uint32_t eff_mid = mid_idx;
	if (eff_mid < gpu_low) {
		eff_mid = gpu_low;
	}
	if (eff_mid > gpu_cap) {
		eff_mid = gpu_cap;
	}
	if (gpu_sustained) {
		if (gpu_burst_active || gpu_busy >= 300u) {
			/* Active sub-test inside sustained compute/3D workload: snap straight to cap (1100 MHz). */
			want = gpu_cap;
			*gpu_down = 0u;
		} else if (want < eff_mid) {
			/* Inter-workload pause (<1500 ms): hold warm mid_idx (734 MHz) instead of collapsing to 342 MHz. */
			want = eff_mid;
			*gpu_down = 0u;
		}
	} else if (gpu_burst_active && want < gpu_cap) {
		if (profile == 2 || (gpu_busy >= 650u && gpu_ema >= 250u)) {
			/* Cold-start heavy Ring-1 burst or Gaming profile: fast +4 OPP/tick ramp to cap. */
			uint32_t fast = (gpu + 4u < gpu_cap) ? (gpu + 4u) : gpu_cap;
			if (fast > want) {
				want = fast;
			}
			*gpu_down = 0u;
		}
	}
	return MIN(want, gpu_cap);
}

static inline uint32_t
dada_ddr_target_ib_w54(int eff_mode, bool panel_dark, bool cam_live, uint32_t touch_stage,
    bool compute_burst, bool gpu_burst_active, bool gpu_sustained,
    uint32_t gpu_idx, uint32_t gpu_busy, uint32_t gpu_ema,
    uint32_t perf_lvl, uint32_t perf_khz, uint32_t perf_busy, uint32_t perf_demand_khz,
    uint32_t prime_lvl, uint32_t prime_khz, uint32_t prime_busy, uint32_t prime_demand_khz,
    uint32_t ddr_peak_ib, uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib)
{
	uint32_t base = dada_ddr_target_ib_w47(eff_mode, panel_dark, cam_live, touch_stage,
	    compute_burst, gpu_idx, gpu_busy, gpu_ema, perf_lvl, perf_khz, perf_busy, perf_demand_khz,
	    prime_lvl, prime_khz, prime_busy, prime_demand_khz,
	    ddr_peak_ib, ddr_active_ib, ddr_idle_ib, ddr_dark_ib);

	if (panel_dark || eff_mode <= 0 || ddr_peak_ib <= ddr_active_ib) {
		return base;
	}
	uint32_t peak = (ddr_peak_ib > DADA_DDR_PEAK_MAX_IB_W47) ? DADA_DDR_PEAK_MAX_IB_W47 : ddr_peak_ib;
	if (gpu_sustained && (gpu_burst_active || gpu_busy >= 300u) && gpu_idx >= 11u && base >= ddr_active_ib) {
		return peak;
	}
	return base;
}
/* ---- End pure v58-w54 sustained Ring-1 GPU compute-burst bridge, instant 1100 MHz snap & DDR peak ---- */

/* ---- Pure v70 aligned GPU sustained-bridge thermal envelope (host-testable, FP_ARITH=0) ---- */
/*
 * Aligns the sustained GPU compute-burst bridge cool gate with v68b's NX789J thermal curve
 * (85.0 C GPU hot / 81.0 C active-floor cutoff) so back-to-back GPU workloads at 70-79.9 C
 * (still well below throttle & batt_therm_lvl == 0) keep the warm 734 MHz inter-workload bridge
 * and instant 1100 MHz snap instead of collapsing to 342 MHz at 70.0 C.
 */
#define DADA_GBURST_GPU_COOL_DC_V70     800     /* <80.0 C GPU junction (aligned under 81 C floor & 85 C hot) */

static inline uint32_t
dada_gpu_next_level_v70(int eff_mode, int profile, bool panel_dark, uint32_t touch_stage,
    bool gpu_burst_active, bool gpu_sustained, uint32_t batt_therm_lvl, int32_t gpu_temp_dc,
    uint32_t gpu, uint32_t gpu_busy, uint32_t gpu_ema, uint32_t gpu_low, uint32_t gpu_cap,
    uint32_t eff_boost_lvl, uint32_t mid_idx, uint32_t gpu_speeds, uint32_t *gpu_down)
{
	uint32_t want = dada_gpu_next_level_w54(eff_mode, profile, panel_dark, touch_stage,
	    gpu_burst_active, gpu_sustained, batt_therm_lvl, gpu_temp_dc, gpu, gpu_busy, gpu_ema,
	    gpu_low, gpu_cap, eff_boost_lvl, mid_idx, gpu_speeds, gpu_down);

	if (panel_dark || eff_mode <= 0 || batt_therm_lvl != 0u) {
		return want;
	}
	if (gpu_temp_dc < DADA_GBURST_GPU_COOL_DC_W54 || gpu_temp_dc >= DADA_GBURST_GPU_COOL_DC_V70) {
		return want;
	}
	uint32_t eff_mid = mid_idx;
	if (eff_mid < gpu_low) {
		eff_mid = gpu_low;
	}
	if (eff_mid > gpu_cap) {
		eff_mid = gpu_cap;
	}
	if (gpu_sustained) {
		if (gpu_burst_active || gpu_busy >= 300u) {
			want = gpu_cap;
			*gpu_down = 0u;
		} else if (want < eff_mid) {
			want = eff_mid;
			*gpu_down = 0u;
		}
	} else if (gpu_burst_active && want < gpu_cap) {
		if (profile == 2 || (gpu_busy >= 650u && gpu_ema >= 250u)) {
			uint32_t fast = (gpu + 4u < gpu_cap) ? (gpu + 4u) : gpu_cap;
			if (fast > want) {
				want = fast;
			}
			*gpu_down = 0u;
		}
	}
	return MIN(want, gpu_cap);
}
/* ---- End pure v70 aligned GPU sustained-bridge thermal envelope ---- */

/* ---- Pure v72 frequency-scaled compute-burst & light-load bright CL5 guard (host-testable, FP_ARITH=0) ---- */
/*
 * Root-cause evidence from live NX789J Bilibili 1080p playback telemetry:
 *   - Under ~20-25% total CPU light video playback (GPU slumber=1 160 MHz, Iris HW decode active),
 *     Perf sitting at 384 MHz or Prime at 1017.6 MHz reported 65-95% frequency-unscaled raw busy
 *     for only 300-500 MHz of real compute, falsely arming w52 compute_burst (cbst=1/1, 1300 ms
 *     bridge), snapping Prime to 4.32 GHz / Perf to 3.07 GHz, slamming DDR MC0/SH0 to 0x3fff, and
 *     inhibiting bright Cluster-1 CL5 (cl5_inh=1), causing ~6.5 W board draw & 40 C chassis heat.
 *   - v72 gates compute_burst arm/keep, w52 tick-1 turbo snap, and bright CL5 busy-inhibit on real
 *     frequency-scaled compute demand / OPP band while preserving 100% of Geekbench 5 CPU/GPU peak
 *     clocks (4.32 GHz 1T Prime, 3.07/3.53 GHz Perf, 0x3fff DDR, 1300 ms inter-test bridge).
 */
#define DADA_CBURST_PERF_MIN_KHZ_V72      1555200u /* >=1.56 GHz Perf OPP required for compute_burst */
#define DADA_CBURST_PERF_MIN_DEM_KHZ_V72  1200000u /* or >=1.20 GHz freq-invariant Perf demand */
#define DADA_CBURST_PRIME_MIN_KHZ_V72     1958400u /* >=1.96 GHz Prime OPP required for compute_burst */
#define DADA_CBURST_PRIME_MIN_DEM_KHZ_V72 1350000u /* or >=1.35 GHz freq-invariant Prime demand */
#define DADA_CBURST_PRIME_FAST_KHZ_V72    1401600u /* >=1.40 GHz Prime + >=92% pegged 1T fast arm */
#define DADA_CBURST_PRIME_FAST_BUSY_V72   920u
#define DADA_CBURST_KEEP_PERF_DEM_V72     1000000u /* >=1.00 GHz Perf demand keeps active burst */
#define DADA_CBURST_KEEP_PRIME_DEM_V72    1200000u /* >=1.20 GHz Prime demand keeps active burst */
#define DADA_CL5_INH_PERF_MIN_KHZ_V72     1363200u /* light <=1.15 GHz Perf playback allows Prime CL5 */
#define DADA_CL5_INH_PERF_MIN_DEM_V72     900000u
#define DADA_CL5_INH_PRIME_MIN_KHZ_V72    1401600u /* light 1.02 GHz Prime <350 MHz demand allows CL5 */
#define DADA_CL5_INH_PRIME_MIN_DEM_V72    350000u

static inline bool
dada_compute_burst_update_v72(struct dada_compute_burst_w51 *st, int eff_mode, bool panel_dark,
    uint32_t window_ms, uint32_t perf_busy, uint32_t perf_khz, uint32_t perf_demand_khz,
    uint32_t prime_busy, uint32_t prime_khz, uint32_t prime_demand_khz)
{
	if (st == NULL) {
		return false;
	}
	bool active = (st->base.active != 0u);
	bool perf_qual = active
	    ? (perf_khz >= DADA_CBURST_PERF_MIN_KHZ_V72 || perf_demand_khz >= DADA_CBURST_KEEP_PERF_DEM_V72)
	    : (perf_khz >= DADA_CBURST_PERF_MIN_KHZ_V72 || perf_demand_khz >= DADA_CBURST_PERF_MIN_DEM_KHZ_V72);
	bool prime_qual = active
	    ? (prime_khz >= DADA_CBURST_PRIME_MIN_KHZ_V72 || prime_demand_khz >= DADA_CBURST_KEEP_PRIME_DEM_V72)
	    : (prime_khz >= DADA_CBURST_PRIME_MIN_KHZ_V72 || prime_demand_khz >= DADA_CBURST_PRIME_MIN_DEM_KHZ_V72 ||
	       (prime_busy >= DADA_CBURST_PRIME_FAST_BUSY_V72 && prime_khz >= DADA_CBURST_PRIME_FAST_KHZ_V72));
	uint32_t eff_p0 = perf_qual ? perf_busy : 0u;
	uint32_t eff_p1 = prime_qual ? prime_busy : 0u;
	return dada_compute_burst_update_w52(st, eff_mode, panel_dark, window_ms, eff_p0, eff_p1);
}

static inline uint64_t
dada_cpu_target_khz_v72(int eff_mode, int profile, uint32_t domain, uint32_t cur_khz,
    uint32_t eff_busy, uint32_t cpu_ema, uint32_t demand_ema_khz, uint32_t busy_sum,
    bool panel_dark, uint32_t touch_stage, int32_t batt_dc, int fan_duty, bool compute_burst)
{
	if (panel_dark || profile == 2) {
		return dada_cpu_target_khz_w52(eff_mode, profile, domain, cur_khz, eff_busy,
		    cpu_ema, demand_ema_khz, busy_sum, panel_dark, touch_stage,
		    batt_dc, fan_duty, compute_burst);
	}
	uint64_t want_khz = dada_cpu_target_khz_w51(eff_mode, profile, domain, cur_khz,
	    eff_busy, cpu_ema, demand_ema_khz, busy_sum, panel_dark, touch_stage,
	    batt_dc, fan_duty, compute_burst);
	if (!(eff_mode > 0 && compute_burst)) {
		return want_khz;
	}
	if (domain == 1u && eff_busy >= 600u &&
	    (cur_khz >= DADA_CBURST_PRIME_MIN_KHZ_V72 ||
	     demand_ema_khz >= DADA_CBURST_KEEP_PRIME_DEM_V72 || eff_busy >= 850u)) {
		if (want_khz < (uint64_t)DADA_PRIME_TURBO_MAX_KHZ_W47) {
			want_khz = (uint64_t)DADA_PRIME_TURBO_MAX_KHZ_W47;
		}
	} else if (domain == 0u && eff_busy >= 750u &&
	    (cur_khz >= DADA_CBURST_PERF_MIN_KHZ_V72 ||
	     demand_ema_khz >= DADA_CBURST_KEEP_PERF_DEM_V72 || eff_busy >= 900u)) {
		if (want_khz < 3532800ull) {
			want_khz = 3532800ull;
		}
	}
	return want_khz;
}

static inline bool
dada_bright_cl5_inhibit_update_v72(struct dada_bright_cl5_inhibit_w24 *st, bool enabled,
    bool panel_dark, uint32_t window_ms, uint32_t prime_ema, uint32_t prime_busy_sum,
    uint32_t prime_khz, uint32_t prime_demand_khz, uint32_t perf_ema, uint32_t perf_khz,
    uint32_t perf_demand_khz)
{
	bool p0_real = (perf_khz >= DADA_CL5_INH_PERF_MIN_KHZ_V72 ||
	    perf_demand_khz >= DADA_CL5_INH_PERF_MIN_DEM_V72);
	bool p1_real = (prime_khz >= DADA_CL5_INH_PRIME_MIN_KHZ_V72 ||
	    prime_demand_khz >= DADA_CL5_INH_PRIME_MIN_DEM_V72);
	return dada_bright_cl5_inhibit_update_w24(st, enabled, panel_dark, window_ms,
	    p1_real ? prime_ema : 0u, p1_real ? prime_busy_sum : 0u, p0_real ? perf_ema : 0u);
}
/* ---- End pure v72 frequency-scaled compute-burst & light-load bright CL5 guard ---- */

/* ---- Pure v78 SM8750 GPU thermal envelope, sustained bridge, DDR & CPU feed floor (host-testable, FP_ARITH=0) ---- */
/*
 * Root-cause evidence from live NX789J Geekbench 7 Metal telemetry & nx789j-stock.dts (gpuss-0..7):
 *   1. Stock DT gpuss passive tj_cfg = 110.0 C (reset 125.0 C), whereas v68 passive hot=85 C /
 *      too_hot=92 C throttled Adreno 830 down to 607 MHz and DDR to 0x2000 at 88-94 C while battery
 *      remained cool (38-39 C, bth=0), and w52 tpress broadcast SLEEPING(4) at 92 C.
 *   2. v70 sustained GPU bridge disabled at 80.0 C and required gpu_busy>=300, causing 1100 -> 734 MHz
 *      drops during CPU/GPU alternation (Feature Matching) and 80-82 C runs (Fluid Simulation).
 *   3. w23e CPU burst floor required eff_busy>=750, starving CPU submission threads (25-60% busy
 *      waiting on GPU fences at 180 submits/s) down to 384-960 MHz (1.20x Background Blur slowdown).
 *   - All v78 helpers are strictly bounded by battery thermal L1/L2/L3, >=105 C GPU critical safety,
 *     and inactive on panel_dark, bright idle, reading, scrolling, or light video (gpu_sustained==false).
 */
#define DADA_GBURST_GPU_COOL_DC_V78         880     /* <88.0 C GPU junction (aligned under 92 C passive hot) */
#define DADA_GBURST_ACTIVE_BUSY_V78         150u    /* >=15% GPU busy inside sustained Ring-1 bridge holds cap */
#define DADA_GPU_FEED_PERF_HI_KHZ_V78       2745600u
#define DADA_GPU_FEED_PERF_MID_KHZ_V78      2227200u
#define DADA_GPU_FEED_PERF_LO_KHZ_V78       1785600u
#define DADA_GPU_FEED_PRIME_HI_KHZ_V78      2880000u
#define DADA_GPU_FEED_PRIME_LO_KHZ_V78      2246400u

/* At 120 Hz the frame budget is 8.33 ms. Require half a second of
 * full-rate swaps with spare GPU time before easing the sustained boost.
 * Check more often while capped so a missed deadline quickly restores it. */
static inline bool
dada_gpu_frame_headroom(bool capped, uint64_t elapsed_us, uint64_t frames, uint64_t wait_us)
{
	if (elapsed_us == 0 || elapsed_us > 750000u || frames == 0 || frames > 100u) {
		return false;
	}
	uint64_t min_fps = capped ? 112u : 118u;
	uint64_t max_wait_us = capped ? 5200u : 4000u;
	return frames * 1000000ull >= min_fps * elapsed_us &&
	    frames * 1000000ull <= 128u * elapsed_us && wait_us <= frames * max_wait_us;
}

/* The governor timestamps its sample before it reads the input queue's clock. */
static inline uint64_t
dada_touch_age_ticks(uint64_t now, uint64_t last)
{
	return now > last ? now - last : 0;
}

/* After the first half second at full rate, allow another half second
 * at 900 MHz before trying 832. Keep the short-window FPS tolerance
 * for integer frame counts, and leave the lower OPP on rising wait. */
static inline uint32_t
dada_gpu_frame_cap(uint32_t current_cap, uint32_t *spare_us, bool slow,
    uint64_t elapsed_us, uint64_t frames, uint64_t wait_us, uint32_t gpu_ema)
{
	if (slow || !dada_gpu_frame_headroom(current_cap != 0, elapsed_us, frames, wait_us)) {
		*spare_us = 0;
		return 0;
	}
	uint32_t wait_limit = current_cap == 10u ? 4400u : 3800u;
	if (current_cap == 0 || gpu_ema >= 750u || wait_us > frames * wait_limit) {
		*spare_us = 0;
		return 11u;
	}
	*spare_us = MIN(*spare_us + (uint32_t)elapsed_us, 500000u);
	return *spare_us >= 500000u ? 10u : 11u;
}

static inline uint32_t
dada_gpu_thermal_step_cap_v78(bool enabled, bool nx789j, bool therm_split, int profile, int fan_duty,
    int32_t gpu_temp_dc, int32_t soc_temp_dc,
    int32_t base_hot_dc, int32_t base_cool_dc, int32_t base_too_hot_dc, int32_t any_too_hot_dc,
    uint32_t cur_cap, uint32_t gpu_low, uint32_t gpu_high)
{
	if (!enabled || !nx789j || !therm_split) {
		return dada_gpu_thermal_step_cap_v68(nx789j, therm_split, profile, fan_duty,
		    gpu_temp_dc, soc_temp_dc, base_hot_dc, base_cool_dc, base_too_hot_dc,
		    any_too_hot_dc, cur_cap, gpu_low, gpu_high);
	}
	int32_t h = base_hot_dc;
	int32_t k = base_cool_dc;
	int32_t th = base_too_hot_dc;

	if (profile == 2) {
		if (fan_duty >= 40) {
			h = MAX(h, 960);
			k = MAX(k, 880);
			th = MAX(th, 1020);
		} else {
			h = MAX(h, 930);
			k = MAX(k, 850);
			th = MAX(th, 990);
		}
	} else if (profile == 1) {
		if (fan_duty >= 40) {
			h = MAX(h, 950);
			k = MAX(k, 870);
			th = MAX(th, 1010);
		} else {
			h = MAX(h, 920);
			k = MAX(k, 840);
			th = MAX(th, 980);
		}
	} else {
		h = MAX(h, 860);
		k = MAX(k, 790);
		th = MAX(th, 940);
	}

	bool valid_g = (gpu_temp_dc > -2000 && gpu_temp_dc < 1500);
	bool valid_s = (soc_temp_dc > -2000 && soc_temp_dc < 1500);

	if ((valid_g && gpu_temp_dc >= DADA_GPU_THERM_CRIT_DC_V68) ||
	    (valid_s && soc_temp_dc > any_too_hot_dc)) {
		return gpu_low;
	}
	if (valid_g && gpu_temp_dc > th) {
		return (cur_cap > gpu_low + 2u) ? (cur_cap - 2u) : gpu_low;
	}
	if (valid_g && gpu_temp_dc > h) {
		return (cur_cap > gpu_low) ? (cur_cap - 1u) : gpu_low;
	}
	if (valid_g && gpu_temp_dc < k && cur_cap < gpu_high) {
		uint32_t step = (gpu_temp_dc <= (k - 60)) ? 2u : 1u;
		uint32_t next = cur_cap + step;
		return (next > gpu_high) ? gpu_high : next;
	}
	return cur_cap;
}

static inline int
dada_ios_thermal_pressure_v78(bool enabled, bool nx789j, int fan_duty, int32_t soc_dc, int32_t gpu_dc,
    uint32_t batt_lvl, bool perf_throttled, bool prime_throttled, bool gpu_throttled)
{
	if (!enabled || !nx789j) {
		return dada_ios_thermal_pressure_w52(nx789j, fan_duty, soc_dc, gpu_dc,
		    batt_lvl, perf_throttled, prime_throttled, gpu_throttled);
	}
	bool s_ok = (soc_dc > -2000 && soc_dc < 1500);
	bool g_ok = (gpu_dc > -2000 && gpu_dc < 1500);
	bool active_fan = (fan_duty >= 40);
	int32_t s4 = active_fan ? 1150 : 1100;
	int32_t s3 = active_fan ? 1100 : 1040;
	int32_t s2 = active_fan ? 1050 : 960;
	int32_t s1 = active_fan ? 980  : 880;
	int32_t g4 = active_fan ? 1020 : 990;
	int32_t g3 = active_fan ? 970  : 940;
	int32_t g2 = active_fan ? 910  : 880;
	int32_t g1 = active_fan ? 840  : 800;

	if ((s_ok && soc_dc >= s4) || (g_ok && gpu_dc >= g4)) {
		return 4; /* sleeping */
	}
	if ((s_ok && soc_dc >= s3) || (g_ok && gpu_dc >= g3) || batt_lvl >= 3u) {
		return 3; /* trapping */
	}
	if ((s_ok && soc_dc >= s2) || (g_ok && gpu_dc >= g2) || batt_lvl >= 2u ||
	    (perf_throttled && prime_throttled)) {
		return 2; /* heavy */
	}
	if ((s_ok && soc_dc >= s1) || (g_ok && gpu_dc >= g1) || batt_lvl >= 1u ||
	    perf_throttled || prime_throttled || gpu_throttled) {
		return 1; /* moderate */
	}
	return 0; /* nominal */
}

static inline uint32_t
dada_gpu_next_level_v78(bool enabled, int eff_mode, int profile, bool panel_dark, uint32_t touch_stage,
    bool gpu_burst_active, bool gpu_sustained, uint32_t batt_therm_lvl, int32_t gpu_temp_dc,
    uint32_t gpu, uint32_t gpu_busy, uint32_t gpu_ema, uint32_t gpu_low, uint32_t gpu_cap,
    uint32_t eff_boost_lvl, uint32_t mid_idx, uint32_t gpu_speeds, uint32_t *gpu_down)
{
	uint32_t want = dada_gpu_next_level_v70(eff_mode, profile, panel_dark, touch_stage,
	    gpu_burst_active, gpu_sustained, batt_therm_lvl, gpu_temp_dc, gpu, gpu_busy, gpu_ema,
	    gpu_low, gpu_cap, eff_boost_lvl, mid_idx, gpu_speeds, gpu_down);

	if (!enabled || panel_dark || eff_mode <= 0 || batt_therm_lvl != 0u) {
		return want;
	}
	bool cool_ok = (gpu_temp_dc <= -2000 || gpu_temp_dc >= 1500 ||
	    gpu_temp_dc < DADA_GBURST_GPU_COOL_DC_V78);
	if (!cool_ok) {
		return MIN(want, gpu_cap);
	}
	uint32_t eff_mid = mid_idx;
	if (eff_mid < gpu_low) {
		eff_mid = gpu_low;
	}
	if (eff_mid > gpu_cap) {
		eff_mid = gpu_cap;
	}
	if (gpu_sustained) {
		if (gpu_burst_active || gpu_busy >= DADA_GBURST_ACTIVE_BUSY_V78) {
			want = gpu_cap;
			*gpu_down = 0u;
		} else if (want < eff_mid) {
			want = eff_mid;
			*gpu_down = 0u;
		}
	} else if (gpu_burst_active && want < gpu_cap) {
		if (profile == 2 || (gpu_busy >= 650u && gpu_ema >= 250u)) {
			uint32_t fast = (gpu + 4u < gpu_cap) ? (gpu + 4u) : gpu_cap;
			if (fast > want) {
				want = fast;
			}
			*gpu_down = 0u;
		}
	}
	return MIN(want, gpu_cap);
}

static inline uint32_t
dada_ddr_target_ib_v78(bool enabled, int eff_mode, bool panel_dark, bool cam_live, uint32_t touch_stage,
    bool compute_burst, bool gpu_burst_active, bool gpu_sustained,
    uint32_t gpu_idx, uint32_t gpu_busy, uint32_t gpu_ema,
    uint32_t perf_lvl, uint32_t perf_khz, uint32_t perf_busy, uint32_t perf_demand_khz,
    uint32_t prime_lvl, uint32_t prime_khz, uint32_t prime_busy, uint32_t prime_demand_khz,
    uint32_t ddr_peak_ib, uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib)
{
	uint32_t base = dada_ddr_target_ib_w54(eff_mode, panel_dark, cam_live, touch_stage,
	    compute_burst, gpu_burst_active, gpu_sustained, gpu_idx, gpu_busy, gpu_ema,
	    perf_lvl, perf_khz, perf_busy, perf_demand_khz,
	    prime_lvl, prime_khz, prime_busy, prime_demand_khz,
	    ddr_peak_ib, ddr_active_ib, ddr_idle_ib, ddr_dark_ib);

	if (!enabled || panel_dark || eff_mode <= 0 || ddr_peak_ib <= ddr_active_ib || base < ddr_active_ib) {
		return base;
	}
	uint32_t peak = (ddr_peak_ib > DADA_DDR_PEAK_MAX_IB_W47) ? DADA_DDR_PEAK_MAX_IB_W47 : ddr_peak_ib;
	if (gpu_idx >= 9u &&
	    (gpu_ema >= 600u || (gpu_sustained && (gpu_burst_active || gpu_busy >= DADA_GBURST_ACTIVE_BUSY_V78)))) {
		return peak;
	}
	return base;
}

static inline bool
dada_gpu_bridge_update_v79(struct dada_gpu_bridge_w54 *st, bool v78_en, int eff_mode,
    bool panel_dark, uint32_t window_ms, bool gpu_burst_active, uint32_t gpu_busy)
{
	if (!v78_en) {
		return dada_gpu_bridge_update_w54(st, eff_mode, panel_dark, window_ms,
		    gpu_burst_active, gpu_busy);
	}
	if (st == NULL) {
		return false;
	}
	if (eff_mode <= 0 || panel_dark) {
		st->hi_ms = 0u;
		st->lo_ms = 0u;
		st->sustained = 0u;
		return false;
	}
	uint32_t dt = (window_ms < 20u) ? 20u : (window_ms > 60000u ? 60000u : window_ms);
	/* v79: High-frequency short-CB GPU pipelines (e.g. 148 submits/s @ 2.75 ms,
	 * gpu_busy ~38-45%, gburst_active=false) still saturate CPU command encoding.
	 * Arm sustained bridge at >=35% continuous GPU load for >=140 ms; light video
	 * (4-12%) and bright idle (0-2%) stay 3x below threshold and never arm. */
	bool heavy = (gpu_busy >= 350u) || (gpu_burst_active && gpu_busy >= 200u);
	bool keep = (gpu_busy >= 220u) || gpu_burst_active;

	if (st->sustained == 0u) {
		st->lo_ms = 0u;
		if (heavy) {
			uint32_t next_hi = (uint32_t)st->hi_ms + dt;
			st->hi_ms = (next_hi > 60000u) ? 60000u : (uint16_t)next_hi;
			if (st->hi_ms >= 140u) {
				st->sustained = 1u;
			}
		} else {
			st->hi_ms = 0u;
		}
	} else {
		if (keep) {
			st->lo_ms = 0u;
		} else {
			uint32_t next_lo = (uint32_t)st->lo_ms + dt;
			st->lo_ms = (next_lo > 60000u) ? 60000u : (uint16_t)next_lo;
			if (st->lo_ms >= 1500u) {
				st->sustained = 0u;
				st->hi_ms = 0u;
				st->lo_ms = 0u;
			}
		}
	}
	return st->sustained != 0u;
}

static inline uint64_t
dada_cpu_burst_floor_khz_v78(bool enabled, int eff_mode, int profile, uint32_t domain,
    uint32_t eff_busy, uint32_t knee_khz, bool panel_dark, uint32_t batt_lvl,
    uint64_t touch_since_ns, uint64_t gburst_since_ns, bool gpu_sustained)
{
	uint64_t base = dada_cpu_burst_floor_khz_w23e(eff_mode, profile, domain, eff_busy,
	    knee_khz, panel_dark, batt_lvl, touch_since_ns, gburst_since_ns);

	/* v79: Gate strictly on gpu_sustained (already requires >=140 ms continuous >=35% GPU
	 * load, so idle/reading/scrolling/video never arm it). Do NOT require gburst_since_ns
	 * (<15 ms high-rate short submits like Background Blur & 3D frames never trigger gburst). */
	if (!enabled || panel_dark || eff_mode != 1 || profile == 2 || batt_lvl >= 2u ||
	    !gpu_sustained) {
		return base;
	}
	uint64_t feed = 0ull;
	if (domain == 0u) {
		if (eff_busy >= 700u) {
			feed = (uint64_t)DADA_GPU_FEED_PERF_HI_KHZ_V78;
		} else if (eff_busy >= 450u) {
			feed = (uint64_t)DADA_GPU_FEED_PERF_MID_KHZ_V78;
		} else if (eff_busy >= 200u) {
			feed = (uint64_t)DADA_GPU_FEED_PERF_LO_KHZ_V78;
		}
	} else if (domain == 1u) {
		if (eff_busy >= 550u) {
			feed = (uint64_t)DADA_GPU_FEED_PRIME_HI_KHZ_V78;
		} else if (eff_busy >= 250u) {
			feed = (uint64_t)DADA_GPU_FEED_PRIME_LO_KHZ_V78;
		}
	}
	return (feed > base) ? feed : base;
}

/* Pure-integer Wave-58 frequency-scaled GPU sustained-bridge & CPU feed-floor demand guards (FP_ARITH=0):
 *   - Eliminates the light 30 FPS menu / floating-overlay positive-feedback power leak where ~165 MHz
 *     of real GPU work (e.g. 22.5% @ 734 MHz or 48% @ 342 MHz) false-armed gbr=1 -> DDR 0x3fff ->
 *     Perf 2.23-2.40 GHz -> Prime cl5_inh=1 (~4.0 W, 40 C battery) despite <800 MHz CPU demand.
 *   - Preserves 100% of Geekbench 5/7 Compute (including Background Blur 300-495 MHz GPU demand &
 *     >=1.2 GHz CPU feed demand), heavy 3D gaming (>=260 MHz GPU demand), and >=15 ms bursts. */
#define DADA_GBURST_ARM_DEM_MHZ_W58         300u    /* >=300 MHz instant GPU demand to arm sustained bridge */
#define DADA_GBURST_ARM_EMA_DEM_MHZ_W58     240u    /* >=240 MHz smoothed GPU EMA demand to arm sustained bridge */
#define DADA_GBURST_KEEP_EMA_DEM_MHZ_W58    260u    /* >=260 MHz smoothed GPU EMA demand to keep bridge (kills 30fps aliasing) */
#define DADA_GPU_FEED_PERF_MIN_KHZ_W58      1152000u
#define DADA_GPU_FEED_PERF_MIN_DEM_W58      500000u /* >=500 MHz real Perf demand for GPU feed floor */
#define DADA_GPU_FEED_PRIME_MIN_KHZ_W58     1401600u
#define DADA_GPU_FEED_PRIME_MIN_DEM_W58     450000u /* >=450 MHz real Prime demand for GPU feed floor */

static inline uint32_t
dada_gpu_bridge_eff_busy_w58(uint32_t gpu_busy, uint32_t gpu_ema, uint32_t cur_gpu_mhz,
    bool gpu_burst_active, bool already_sustained)
{
	if (gpu_burst_active || cur_gpu_mhz == 0u) {
		return gpu_busy;
	}
	uint32_t dem_mhz = (uint32_t)(((uint64_t)gpu_busy * (uint64_t)cur_gpu_mhz) / 1000ull);
	uint32_t ema_dem_mhz = (uint32_t)(((uint64_t)gpu_ema * (uint64_t)cur_gpu_mhz) / 1000ull);
	if (already_sustained) {
		/* Use smoothed gpu_ema demand so 30 FPS single-frame 20ms aliasing spikes
		 * (e.g. 27% spike on 16-18% avg RE4 menu) release cleanly, while sustained
		 * >=38% GB7 Background Blur (418-495 MHz) and heavy 3D stay locked at cap. */
		return (ema_dem_mhz >= DADA_GBURST_KEEP_EMA_DEM_MHZ_W58) ? gpu_ema : 0u;
	}
	return (dem_mhz >= DADA_GBURST_ARM_DEM_MHZ_W58 && ema_dem_mhz >= DADA_GBURST_ARM_EMA_DEM_MHZ_W58)
	    ? gpu_busy : 0u;
}

static inline uint32_t
dada_cpu_feed_eff_busy_w58(uint32_t domain, uint32_t eff_busy, uint32_t cur_khz, uint32_t demand_khz)
{
	if (domain == 0u) {
		if (cur_khz < DADA_GPU_FEED_PERF_MIN_KHZ_W58 && demand_khz < DADA_GPU_FEED_PERF_MIN_DEM_W58) {
			return 0u;
		}
		return eff_busy;
	}
	if (domain == 1u) {
		if (cur_khz < DADA_GPU_FEED_PRIME_MIN_KHZ_W58 && demand_khz < DADA_GPU_FEED_PRIME_MIN_DEM_W58) {
			return 0u;
		}
		return eff_busy;
	}
	return eff_busy;
}
/* ---- End pure v78 SM8750 GPU thermal envelope, sustained bridge, DDR & CPU feed floor ---- */

/* ---- Pure Wave-66 stock-aligned 6-tier smooth thermal envelope, slew glider & dark profile-2 cap (host-testable, FP_ARITH=0) ---- */
/*
 * Root-cause evidence from Stock RedMagic 10 Pro thermal-engine.conf (SKIN_CPU_MONITOR 6 tiers +
 * SKIN_GPU_MONITOR 4 tiers) vs legacy w30 3-tier battery guard:
 *   1. Legacy w30 jumped abruptly L0->L1 (-24% GPU 1100->832 MHz in 1 tick), L1->L2 (-27% 832->607),
 *      L2->L3 (-27% 607->443), causing visible FPS cliff drops & power-wall sawtooth in long games.
 *   2. Wave-66 replaces those 3 cliffs with 6 stock-aligned smooth tiers (T1..T6, 1.5 C hysteresis,
 *      fan/profile headroom, CPU-first pre-trim at T1 before trimming GPU) plus a 500 ms +/-1 OPP
 *      thermal ceiling slew-rate glider (T6 emergency safety bypasses slew and cuts immediately).
 *   3. Also applies Wave-49 dark-standby CPU efficiency cap to profile==2 after 500 ms screen-off
 *      so forgetting Gaming mode overnight never burns 3.53/4.32 GHz on background wakeups.
 */
#define DADA_THERM_W66_MAX_TIER         6u
#define DADA_THERM_W66_CONFIRM          2u      /* 2 consecutive 500 ms samples (1.0 s) for T1..T5 step-up */
#define DADA_DARK_P2_SETTLE_TICKS_W66   25u     /* 500 ms dark-screen settle before capping profile==2 */

struct dada_therm_smooth_state_w66 {
	uint8_t  up_streak;
	uint8_t  pending_tier;
	uint32_t slew_p0_lvl;    /* 0 = unthrottled/inactive; else active slewed level + 1 */
	uint32_t slew_p1_lvl;    /* 0 = unthrottled/inactive; else active slewed level + 1 */
	uint32_t slew_gpu_idx;   /* 0 = unthrottled/inactive; else active slewed GPU idx */
};

static inline uint32_t
dada_batt_therm_tier_w66(struct dada_therm_smooth_state_w66 *st, bool enabled, int profile,
    int fan_duty, int32_t batt_dc, uint32_t uptime_s, uint32_t prev_tier)
{
	if (!enabled || batt_dc <= -2000 || batt_dc > 1000) {
		if (st != NULL) {
			st->up_streak = 0u;
			st->pending_tier = 0u;
		}
		return 0u;
	}
	if (prev_tier > DADA_THERM_W66_MAX_TIER) {
		prev_tier = DADA_THERM_W66_MAX_TIER;
	}
	int32_t up[6];
	if (profile == 2 || fan_duty >= 80) {
		up[0] = 418; up[1] = 430; up[2] = 440; up[3] = 448; up[4] = 454; up[5] = 460;
	} else if (fan_duty >= 40) {
		up[0] = 412; up[1] = 424; up[2] = 435; up[3] = 444; up[4] = 451; up[5] = 457;
	} else {
		up[0] = 405; up[1] = 418; up[2] = 430; up[3] = 440; up[4] = 448; up[5] = 455;
	}

	uint32_t target = prev_tier;
	for (uint32_t t = DADA_THERM_W66_MAX_TIER; t >= 1u; t--) {
		if (batt_dc >= up[t - 1u]) {
			if (t > target) {
				target = t;
			}
			break;
		}
	}
	while (target > 0u) {
		int32_t hyst = (target == DADA_THERM_W66_MAX_TIER) ? 20 : 15;
		if (batt_dc <= up[target - 1u] - hyst) {
			target--;
		} else {
			break;
		}
	}
	/* During 45 s cold-boot window, do not trip mild T1/T2 pre-trim so warm USB boots stay snappy. */
	if (uptime_s < DADA_BOOT_THERM_WINDOW_S_W25 && prev_tier == 0u && target <= 2u) {
		target = 0u;
	}
	/* Emergency T6 commits immediately; T1..T5 step-up requires 2 consecutive 500 ms samples. */
	if (target > prev_tier && target < DADA_THERM_W66_MAX_TIER && st != NULL) {
		if (st->pending_tier == (uint8_t)target) {
			if (st->up_streak < 255u) {
				st->up_streak++;
			}
		} else {
			st->pending_tier = (uint8_t)target;
			st->up_streak = 1u;
		}
		if (st->up_streak < DADA_THERM_W66_CONFIRM) {
			return prev_tier;
		}
		st->up_streak = 0u;
		st->pending_tier = 0u;
		return target;
	}
	if (st != NULL) {
		st->up_streak = 0u;
		st->pending_tier = 0u;
	}
	return target;
}

/* Map 7-level smooth tier (0..6) to iOS/legacy batt_lvl (0..3) for thermal_pressure & telemetry. */
static inline uint32_t
dada_batt_therm_ios_lvl_w66(uint32_t tier)
{
	if (tier >= 6u) {
		return 3u;
	}
	if (tier >= 4u) {
		return 2u;
	}
	if (tier >= 2u) {
		return 1u;
	}
	return 0u;
}

/*
 * Stock-aligned 6-tier CPU-first power-budget caps (thermal-engine.conf SKIN_CPU + SKIN_GPU):
 *   - T1 trims excess high-V^2*f Prime/Perf turbo first while holding GPU >=960/1050 MHz (0 FPS cliff).
 *   - T2..T5 glide smoothly across single-OPP GPU increments (900 -> 832 -> 734 -> 660/607 MHz)
 *     and matched Oryon Perf/Prime OPPs so 3D game frame pacing stays flat.
 *   - T6 preserves the exact hard safety redline (Perf 1.36G, Prime 1.48G, GPU 443 MHz).
 */
static inline void
dada_batt_therm_caps_w66(uint32_t tier, int profile, int fan_duty, bool gpu_sustained,
    struct dada_batt_therm_caps *out)
{
	bool high_headroom = (profile == 2 || fan_duty >= 80);
	bool game_bias = high_headroom || (gpu_sustained && fan_duty >= 40);

	out->perf_max_khz = 0u;
	out->prime_max_khz = 0u;
	out->gpu_max_idx = 0u;
	out->touch_cap = 0u;
	if (tier == 0u) {
		return;
	}
	if (tier == 1u) {
		out->perf_max_khz = high_headroom ? 2880000u : 2745600u;
		out->prime_max_khz = high_headroom ? 3283200u : 3072000u;
		out->gpu_max_idx = game_bias ? 13u : 12u; /* ~1050 / ~960 MHz: CPU-first trim preserves GPU */
		out->touch_cap = 0u;
	} else if (tier == 2u) {
		out->perf_max_khz = high_headroom ? 2745600u : 2572800u;
		out->prime_max_khz = high_headroom ? 3072000u : 2880000u;
		out->gpu_max_idx = game_bias ? 11u : 10u; /* 900 MHz gaming/fan / 832 MHz passive */
		out->touch_cap = 1u;
	} else if (tier == 3u) {
		out->perf_max_khz = high_headroom ? 2572800u : 2400000u;
		out->prime_max_khz = high_headroom ? 2880000u : 2668800u;
		out->gpu_max_idx = 10u; /* 832 MHz stock SKIN_GPU_MONITOR #1 sweet spot */
		out->touch_cap = 1u;
	} else if (tier == 4u) {
		out->perf_max_khz = high_headroom ? 2400000u : 2227200u;
		out->prime_max_khz = high_headroom ? 2668800u : 2476800u;
		out->gpu_max_idx = 9u;  /* 734 MHz SVS_L1 sustained */
		out->touch_cap = 2u;
	} else if (tier == 5u) {
		out->perf_max_khz = high_headroom ? 2227200u : 1996800u;
		out->prime_max_khz = high_headroom ? 2476800u : 2246400u;
		out->gpu_max_idx = high_headroom ? 8u : 7u; /* 660 / 607 MHz stock SKIN_GPU_MONITOR #2 */
		out->touch_cap = 2u;
	} else {
		out->perf_max_khz = 1363200u;
		out->prime_max_khz = 1478400u;
		out->gpu_max_idx = 5u;  /* 443 MHz emergency cool-down */
		out->touch_cap = 3u;
	}
}

/*
 * 500 ms +/-1 OPP thermal ceiling slew-rate glider (host-testable, FP_ARITH=0):
 *   - State is encoded as 0 = inactive/unthrottled, or (level + 1) when active.
 *   - Target == 0 or target >= unthrottled_max means "release to unthrottled".
 *   - Emergency (T6): commits immediately without slew delay.
 *   - Non-emergency: steps at most -1 OPP down or +1 OPP up per 500 ms call, eliminating
 *     single-tick -25..-30% FPS drops and thermal sawtooth re-heating spikes.
 *   - Returns effective slewed level (bounded by [min_lvl, unthrottled_max]), or unthrottled_max
 *     when unthrottled. Sets *stepped = true whenever slew actively damped a multi-OPP jump.
 */
static inline uint32_t
dada_therm_cap_slew_w66(uint32_t *state_p1, bool target_active, uint32_t target_lvl,
    bool emergency, uint32_t min_lvl, uint32_t unthrottled_max, bool *stepped)
{
	if (stepped != NULL) {
		*stepped = false;
	}
	if (unthrottled_max < min_lvl) {
		unthrottled_max = min_lvl;
	}
	uint32_t goal = target_active ? target_lvl : unthrottled_max;
	if (goal < min_lvl) {
		goal = min_lvl;
	}
	if (goal > unthrottled_max) {
		goal = unthrottled_max;
	}
	if (state_p1 == NULL) {
		return goal;
	}
	uint32_t cur_enc = *state_p1;
	if (cur_enc == 0u && goal >= unthrottled_max) {
		return unthrottled_max;
	}
	uint32_t cur = (cur_enc == 0u) ? unthrottled_max : (cur_enc - 1u);
	if (cur > unthrottled_max) {
		cur = unthrottled_max;
	}
	if (cur < min_lvl) {
		cur = min_lvl;
	}
	uint32_t next;
	if (emergency) {
		next = goal;
	} else if (goal < cur) {
		next = (cur > goal + 1u) ? (cur - 1u) : goal;
		if (next != goal && stepped != NULL) {
			*stepped = true;
		}
	} else if (goal > cur) {
		next = (cur + 1u < goal) ? (cur + 1u) : goal;
		if (next != goal && stepped != NULL) {
			*stepped = true;
		}
	} else {
		next = cur;
	}
	if (next >= unthrottled_max && goal >= unthrottled_max) {
		*state_p1 = 0u;
		return unthrottled_max;
	}
	*state_p1 = next + 1u;
	return next;
}

/*
 * Wave-66 dark-standby efficiency cap extension for profile==2 (wraps dada_cpu_dark_cap_lvl_w49):
 *   - For profile != 2: 100% identical to Wave-49.
 *   - For profile == 2 (Gaming): once panel_dark persists >=500 ms (25 ticks), enforces the same
 *     1.79 / 1.96 GHz dark efficiency cap so leaving Gaming mode on overnight never wastes power.
 */
static inline uint32_t
dada_cpu_dark_cap_lvl_w66(bool enabled, int eff_mode, int profile, uint32_t domain, bool panel_dark,
    uint32_t dark_ticks, uint32_t cur_cap, uint32_t levels, const uint32_t *khz, bool *p2_clamped)
{
	if (p2_clamped != NULL) {
		*p2_clamped = false;
	}
	if (profile != 2) {
		return dada_cpu_dark_cap_lvl_w49(enabled, eff_mode, profile, domain, panel_dark,
		    cur_cap, levels, khz);
	}
	if (!enabled || !panel_dark || eff_mode <= 0 || dark_ticks < DADA_DARK_P2_SETTLE_TICKS_W66 ||
	    domain > 1u || khz == NULL || levels == 0u) {
		return cur_cap;
	}
	uint32_t capped = dada_cpu_dark_cap_lvl_w49(enabled, eff_mode, 1, domain, panel_dark,
	    cur_cap, levels, khz);
	if (capped < cur_cap && p2_clamped != NULL) {
		*p2_clamped = true;
	}
	return capped;
}
/* ---- End pure Wave-66 stock-aligned 6-tier smooth thermal envelope, slew glider & dark profile-2 cap ---- */

/* ---- Pure Wave-73 frame-paced 30/60/90/120 FPS gaming efficiency governor (host-testable, FP_ARITH=0) ---- */
/*
 * Root-cause evidence from live NX789J Wuthering Waves (60 FPS sustained 3D) telemetry on Wave-72:
 *   1. dada_gpu_next_level_v78() pinned GPU to 1100 MHz (TURBO_L2) / 832 MHz whenever gpu_sustained
 *      was active with gpu_busy >= 15%, while dada_gpu_frame_cap() only recognized 118-128 FPS (120 Hz)
 *      and disabled itself whenever eff_gpu_cap <= 11 (900 MHz). A 60 FPS game using only 43-50% of
 *      832 MHz (~416 MHz real GPU work) therefore burned 9.6-10.8 W until battery reached 46.0 C (T6
 *      emergency cliff to 443 MHz / 1.36 GHz).
 *   2. dada_ddr_target_ib_v78() pinned MC0/SH0 to peak 0x3fff (4800 MHz TURBO) at >=15% GPU busy even
 *      when frame-capped with headroom or at 44 C battery.
 *   3. dada_cpu_burst_floor_khz_v78() floored Perf/Prime to 2.23-2.88 GHz despite 1.04/1.64 GHz real
 *      CPU demand.
 *
 * Wave-73 preserves 100% of Geekbench 5/7 Compute (which runs off-screen <25 FPS or with gpu_burst_active,
 * keeping 1100 MHz + 0x3fff DDR + full v78 CPU feed) and profile==2 (explicit Gaming mode), while giving
 * frame-capped 30/60/90/120 FPS games demand-matched GPU OPPs (660-734 MHz SVS+/SVS_L1 for 60 FPS),
 * active-tier 0x2000 DDR, demand-scaled CPU feed floors (+35% headroom), 20 ms spike fast-release, and
 * earlier smooth profile==1 thermal equilibrium (40.8..44.8 C) to prevent 46.0 C cliffs.
 */
#define DADA_GP_W73_SPARE_STEP_US      500000u  /* 500 ms steady headroom per -1 OPP glide */
#define DADA_GP_W73_FAST_BUSY          880u     /* 20 ms instant release threshold on busy spike */
#define DADA_GP_W73_FAST_EMA           820u     /* 20 ms instant release threshold on EMA saturation */
#define DADA_GP_W73_DDR_COOL_DC        425      /* relax 0x3fff peak DDR at >=42.5 C unless burst */
#define DADA_GP_W73_DDR_BURST_DC       435      /* keep 0x3fff for active compute bursts up to 43.5 C */
#define DADA_GP_W73_CPU_WARM_DC        415      /* demand-scale CPU feed floor at >=41.5 C or paced */
#define DADA_GP_W73_CPU_HEADROOM_PCT   135ull   /* +35% headroom above smoothed CPU demand */
#define DADA_GP_W73_PERF_MIN_FLOOR     1555200ull
#define DADA_GP_W73_PRIME_MIN_FLOOR    1785600ull

struct dada_game_pace_state_w73 {
	uint32_t cap_idx;     /* 0 = unthrottled; else active GPU OPP ceiling index */
	uint32_t spare_us;    /* accumulated steady-headroom window (0..500000 us) */
	uint8_t  fps_band;    /* 0 = none, 30, 60, 90, or 120 */
	uint8_t  pad[3];
};

static inline uint8_t
dada_game_pace_detect_band_w73(uint64_t elapsed_us, uint64_t frames, bool was_capped, uint8_t prev_band)
{
	if (elapsed_us == 0ull || elapsed_us > 750000ull || frames == 0ull || frames > 120ull) {
		return 0u;
	}
	uint64_t fps_x10 = (frames * 10000000ull) / elapsed_us;
	if (was_capped && prev_band == 120u) {
		if (fps_x10 >= 1120ull && fps_x10 <= 1280ull) return 120u;
	} else if (fps_x10 >= 1160ull && fps_x10 <= 1280ull) {
		return 120u;
	}
	if (was_capped && prev_band == 90u) {
		if (fps_x10 >= 840ull && fps_x10 <= 960ull) return 90u;
	} else if (fps_x10 >= 870ull && fps_x10 <= 950ull) {
		return 90u;
	}
	if (was_capped && prev_band == 60u) {
		if (fps_x10 >= 540ull && fps_x10 <= 660ull) return 60u;
	} else if (fps_x10 >= 570ull && fps_x10 <= 650ull) {
		return 60u;
	}
	if (was_capped && prev_band == 30u) {
		if (fps_x10 >= 265ull && fps_x10 <= 335ull) return 30u;
	} else if (fps_x10 >= 280ull && fps_x10 <= 330ull) {
		return 30u;
	}
	return 0u;
}

static inline bool
dada_game_pace_fast_release_w73(struct dada_game_pace_state_w73 *st, bool gpu_burst_active,
    uint32_t gpu_busy, uint32_t gpu_ema)
{
	if (st == NULL || st->cap_idx == 0u) {
		return false;
	}
	if (gpu_burst_active || gpu_busy >= DADA_GP_W73_FAST_BUSY || gpu_ema >= DADA_GP_W73_FAST_EMA) {
		st->cap_idx = 0u;
		st->spare_us = 0u;
		st->fps_band = 0u;
		return true;
	}
	return false;
}

static inline uint32_t
dada_game_pace_update_w73(struct dada_game_pace_state_w73 *st, bool enabled, bool gpu_burst_active,
    bool slow_120, uint64_t elapsed_us, uint64_t frames, uint64_t wait_us,
    uint32_t gpu_ema, uint32_t gpu_busy, uint32_t gpu_low, uint32_t gpu_cap,
    bool *released_out)
{
	if (released_out != NULL) {
		*released_out = false;
	}
	if (st == NULL) {
		return 0u;
	}
	bool had_cap = (st->cap_idx != 0u);
	if (!enabled || gpu_burst_active || gpu_ema >= 840u || gpu_busy >= 900u || gpu_cap <= gpu_low) {
		st->cap_idx = 0u;
		st->spare_us = 0u;
		st->fps_band = 0u;
		if (had_cap && released_out != NULL) {
			*released_out = true;
		}
		return 0u;
	}
	uint8_t band = dada_game_pace_detect_band_w73(elapsed_us, frames, had_cap, st->fps_band);
	if (band == 0u || (band == 120u && slow_120)) {
		st->cap_idx = 0u;
		st->spare_us = 0u;
		st->fps_band = 0u;
		if (had_cap && released_out != NULL) {
			*released_out = true;
		}
		return 0u;
	}
	/* Moving to a higher FPS lock (e.g. 30 FPS cutscene -> 60 FPS play): release immediately. */
	if (had_cap && st->fps_band != 0u && band > st->fps_band) {
		st->cap_idx = 0u;
		st->spare_us = 0u;
		st->fps_band = 0u;
		if (released_out != NULL) {
			*released_out = true;
		}
		return 0u;
	}

	uint32_t floor_idx, start_idx, ema_dn, ema_up;
	uint64_t wait_enter, wait_hold;
	if (band == 120u) {
		floor_idx = 10u; start_idx = 11u;
		wait_enter = 3800ull; wait_hold = 4400ull;
		ema_dn = 680u; ema_up = 760u;
	} else if (band == 90u) {
		floor_idx = 9u; start_idx = 11u;
		wait_enter = 5000ull; wait_hold = 5800ull;
		ema_dn = 660u; ema_up = 760u;
	} else if (band == 60u) {
		floor_idx = 8u; start_idx = 10u;
		wait_enter = 6500ull; wait_hold = 7800ull;
		ema_dn = 650u; ema_up = 760u;
	} else {
		floor_idx = 6u; start_idx = 9u;
		wait_enter = 9500ull; wait_hold = 12000ull;
		ema_dn = 600u; ema_up = 720u;
	}
	if (floor_idx < gpu_low) {
		floor_idx = gpu_low;
	}
	if (floor_idx >= gpu_cap) {
		st->cap_idx = 0u;
		st->spare_us = 0u;
		st->fps_band = 0u;
		return 0u;
	}

	if (!had_cap) {
		if (gpu_ema >= ema_dn || wait_us > frames * wait_enter) {
			st->spare_us = 0u;
			st->fps_band = 0u;
			return 0u;
		}
		uint32_t init_cap = (start_idx < gpu_cap) ? start_idx : (gpu_cap - 1u);
		if (init_cap < floor_idx) {
			init_cap = floor_idx;
		}
		st->cap_idx = init_cap;
		st->spare_us = 0u;
		st->fps_band = band;
		return st->cap_idx;
	}

	if (st->cap_idx > gpu_cap) {
		st->cap_idx = gpu_cap;
	}
	st->fps_band = band;

	/* Pressure detected: immediately step UP by +1 OPP (or release to unthrottled). */
	if (gpu_ema >= ema_up || gpu_busy >= 840u || wait_us > frames * wait_hold) {
		st->spare_us = 0u;
		if (released_out != NULL) {
			*released_out = true;
		}
		if (st->cap_idx + 1u >= gpu_cap) {
			st->cap_idx = 0u;
			st->fps_band = 0u;
			return 0u;
		}
		st->cap_idx++;
		return st->cap_idx;
	}

	/* Plentiful headroom: accumulate 500 ms before gliding down by -1 OPP toward floor_idx. */
	if (gpu_ema < ema_dn && wait_us <= frames * wait_enter) {
		uint32_t add = (elapsed_us > DADA_GP_W73_SPARE_STEP_US)
		    ? DADA_GP_W73_SPARE_STEP_US : (uint32_t)elapsed_us;
		uint32_t next_spare = st->spare_us + add;
		if (next_spare >= DADA_GP_W73_SPARE_STEP_US) {
			if (st->cap_idx > floor_idx) {
				st->cap_idx--;
				st->spare_us = 0u;
			} else {
				st->spare_us = DADA_GP_W73_SPARE_STEP_US;
			}
		} else {
			st->spare_us = next_spare;
		}
		return st->cap_idx;
	}

	/* In sweet spot (between ema_dn and ema_up): hold steady, zero oscillation. */
	st->spare_us = 0u;
	return st->cap_idx;
}

static inline uint32_t
dada_ddr_target_ib_w73(uint32_t base_ib, bool enabled, int profile, bool panel_dark,
    bool gpu_burst_active, uint32_t game_pace_cap, uint32_t gpu_ema, int32_t batt_dc,
    uint32_t ddr_active_ib, bool *saved_out)
{
	if (saved_out != NULL) {
		*saved_out = false;
	}
	if (!enabled || panel_dark || profile == 2 || base_ib <= ddr_active_ib) {
		return base_ib;
	}
	bool valid_batt = (batt_dc > -2000 && batt_dc <= 1000);
	if (gpu_burst_active && (!valid_batt || batt_dc < DADA_GP_W73_DDR_BURST_DC)) {
		return base_ib;
	}
	if (game_pace_cap == 0u && gpu_ema >= 600u && (!valid_batt || batt_dc < DADA_GP_W73_DDR_COOL_DC)) {
		return base_ib;
	}
	if (saved_out != NULL) {
		*saved_out = true;
	}
	return ddr_active_ib;
}

static inline uint64_t
dada_cpu_burst_floor_khz_w73(uint64_t base_floor_khz, bool enabled, int profile, uint32_t domain,
    uint32_t demand_khz, bool panel_dark, bool gpu_burst_active, uint32_t game_pace_cap,
    int32_t batt_dc, bool *saved_out)
{
	if (saved_out != NULL) {
		*saved_out = false;
	}
	if (!enabled || panel_dark || profile == 2 || base_floor_khz == 0ull || gpu_burst_active ||
	    domain > 1u) {
		return base_floor_khz;
	}
	bool warm = (batt_dc >= DADA_GP_W73_CPU_WARM_DC && batt_dc <= 1000);
	if (game_pace_cap == 0u && !warm) {
		return base_floor_khz;
	}
	uint64_t min_floor = (domain == 1u) ? DADA_GP_W73_PRIME_MIN_FLOOR : DADA_GP_W73_PERF_MIN_FLOOR;
	uint64_t dem_headroom = ((uint64_t)demand_khz * DADA_GP_W73_CPU_HEADROOM_PCT) / 100ull;
	uint64_t paced = (dem_headroom > min_floor) ? dem_headroom : min_floor;
	if (paced < base_floor_khz) {
		if (saved_out != NULL) {
			*saved_out = true;
		}
		return paced;
	}
	return base_floor_khz;
}

static inline uint32_t
dada_batt_therm_tier_w73(struct dada_therm_smooth_state_w66 *st, bool enabled, bool w73_en,
    int profile, int fan_duty, int32_t batt_dc, uint32_t uptime_s, uint32_t prev_tier)
{
	if (!w73_en || profile == 2) {
		return dada_batt_therm_tier_w66(st, enabled, profile, fan_duty, batt_dc, uptime_s, prev_tier);
	}
	if (!enabled || batt_dc <= -2000 || batt_dc > 1000) {
		if (st != NULL) {
			st->up_streak = 0u;
			st->pending_tier = 0u;
		}
		return 0u;
	}
	if (prev_tier > DADA_THERM_W66_MAX_TIER) {
		prev_tier = DADA_THERM_W66_MAX_TIER;
	}
	int32_t up[6];
	if (fan_duty >= 80) {
		up[0] = 408; up[1] = 418; up[2] = 428; up[3] = 438; up[4] = 448; up[5] = 460;
	} else if (fan_duty >= 40) {
		up[0] = 405; up[1] = 415; up[2] = 425; up[3] = 435; up[4] = 445; up[5] = 457;
	} else {
		up[0] = 400; up[1] = 412; up[2] = 424; up[3] = 434; up[4] = 444; up[5] = 455;
	}

	uint32_t target = prev_tier;
	for (uint32_t t = DADA_THERM_W66_MAX_TIER; t >= 1u; t--) {
		if (batt_dc >= up[t - 1u]) {
			if (t > target) {
				target = t;
			}
			break;
		}
	}
	while (target > 0u) {
		int32_t hyst = (target == DADA_THERM_W66_MAX_TIER) ? 20 : 15;
		if (batt_dc <= up[target - 1u] - hyst) {
			target--;
		} else {
			break;
		}
	}
	if (uptime_s < DADA_BOOT_THERM_WINDOW_S_W25 && prev_tier == 0u && target <= 2u) {
		target = 0u;
	}
	if (target > prev_tier && target < DADA_THERM_W66_MAX_TIER && st != NULL) {
		if (st->pending_tier == (uint8_t)target) {
			if (st->up_streak < 255u) {
				st->up_streak++;
			}
		} else {
			st->pending_tier = (uint8_t)target;
			st->up_streak = 1u;
		}
		if (st->up_streak < DADA_THERM_W66_CONFIRM) {
			return prev_tier;
		}
		st->up_streak = 0u;
		st->pending_tier = 0u;
		return target;
	}
	if (st != NULL) {
		st->up_streak = 0u;
		st->pending_tier = 0u;
	}
	return target;
}

static inline void
dada_batt_therm_caps_w73(uint32_t tier, bool w73_en, int profile, int fan_duty, bool gpu_sustained,
    struct dada_batt_therm_caps *out)
{
	if (!w73_en || profile == 2) {
		dada_batt_therm_caps_w66(tier, profile, fan_duty, gpu_sustained, out);
		return;
	}
	bool high_fan = (fan_duty >= 80);
	bool mid_fan = (fan_duty >= 40);

	out->perf_max_khz = 0u;
	out->prime_max_khz = 0u;
	out->gpu_max_idx = 0u;
	out->touch_cap = 0u;
	if (tier == 0u) {
		return;
	}
	if (tier == 1u) {
		out->perf_max_khz = high_fan ? 2745600u : 2572800u;
		out->prime_max_khz = high_fan ? 3072000u : 2880000u;
		out->gpu_max_idx = (high_fan || (gpu_sustained && mid_fan)) ? 12u : 11u; /* 967 / 900 MHz */
		out->touch_cap = 0u;
	} else if (tier == 2u) {
		out->perf_max_khz = high_fan ? 2572800u : 2400000u;
		out->prime_max_khz = high_fan ? 2880000u : 2668800u;
		out->gpu_max_idx = 10u; /* 832 MHz SVS_L2 */
		out->touch_cap = 1u;
	} else if (tier == 3u) {
		out->perf_max_khz = high_fan ? 2400000u : 2227200u;
		out->prime_max_khz = high_fan ? 2668800u : 2476800u;
		out->gpu_max_idx = 9u;  /* 734 MHz SVS_L1 equilibrium */
		out->touch_cap = 1u;
	} else if (tier == 4u) {
		out->perf_max_khz = high_fan ? 2227200u : 1996800u;
		out->prime_max_khz = high_fan ? 2476800u : 2246400u;
		out->gpu_max_idx = 8u;  /* 660 MHz SVS+ steady 60 FPS cool zone */
		out->touch_cap = 2u;
	} else if (tier == 5u) {
		out->perf_max_khz = high_fan ? 1996800u : 1785600u;
		out->prime_max_khz = high_fan ? 2246400u : 1958400u;
		out->gpu_max_idx = 7u;  /* 607 MHz SVS smooth cool-down glide */
		out->touch_cap = 2u;
	} else {
		out->perf_max_khz = 1363200u;
		out->prime_max_khz = 1478400u;
		out->gpu_max_idx = 5u;  /* 443 MHz emergency redline */
		out->touch_cap = 3u;
	}
}
/* ---- End pure Wave-73 frame-paced 30/60/90/120 FPS gaming efficiency governor ---- */

/* ---- Pure Wave-80 generic on-demand CPU full headroom & pure-CPU DDR preservation (host-testable, FP_ARITH=0) ---- */
/*
 * Physics-driven generic CPU & DDR policy (100% workload-agnostic, zero app/benchmark whitelisting):
 *   1. Idle / light UI / reading / video / dark standby keep compute_burst == false (Wave-72
 *      frequency-scaled demand gate), preserving 100% of Perf 384 MHz / Prime CL5 / DDR 0x600 savings.
 *   2. Any genuine sustained heavy CPU workload (compute_burst == true: heavy games, loading/shader
 *      compile, video export, compilation, or CPU benchmarks) in default profile=1 unlocks hardware
 *      sustained headroom (Perf 3.53 GHz, Prime 2T+ 4.09 GHz with smooth 3.80/3.51 GHz thermal glide)
 *      and fan-aware 1T Prime turbo (92/98/101 C with fan >= 40%, 88/93/97 C passive) instead of
 *      ignoring the active RedMagic fan or clamping at a static 3.07/3.51 GHz wall.
 *   3. Strictly subordinate to per-domain TSENS junction limits, Wave-66/73 6-tier smooth chassis
 *      thermal envelope (batt_therm_lvl == 0 && batt_cap_khz == 0), battery temp gate (<40.0 C passive,
 *      <41.5 C fan), cold-boot <45 s envelope, and panel_dark == false.
 *   4. Preserves peak 0x3fff LPDDR5X for cool pure-CPU compute bursts (game_pace_cap == 0) while
 *      retaining 100% of Wave-73 frame-paced (30/60/90/120 FPS) gaming DDR savings.
 */
#define DADA_CPU_W80_BATT_PAS_DC        400     /* <40.0 C passive battery gate (under W73 T1 40.8 C) */
#define DADA_CPU_W80_PERF_FAN_DC        980     /* <98.0 C Perf junction for 3.53 GHz with active fan */
#define DADA_CPU_W80_PERF_PAS_DC        930     /* <93.0 C Perf junction for 3.53 GHz passive */
#define DADA_CPU_W80_PRIME_MC_L13_FAN   990     /* <99.0 C Prime MC junction for 4.09 GHz with fan */
#define DADA_CPU_W80_PRIME_MC_L12_FAN   1020    /* <102.0 C Prime MC junction for 3.80 GHz with fan */
#define DADA_CPU_W80_PRIME_MC_L13_PAS   940     /* <94.0 C Prime MC junction for 4.09 GHz passive */
#define DADA_CPU_W80_PRIME_MC_L12_PAS   970     /* <97.0 C Prime MC junction for 3.80 GHz passive */
#define DADA_CPU_W80_PRIME_MC_L12_KHZ   3801600u/* SM8750 Prime L12 smooth intermediate OPP */
#define DADA_CPU_W80_PRIME_1T_L15_PAS   880     /* <88.0 C passive 1T 4.32 GHz glide (vs W52 82 C cliff) */
#define DADA_CPU_W80_PRIME_1T_L14_PAS   930     /* <93.0 C passive 1T 4.20 GHz glide */
#define DADA_CPU_W80_PRIME_1T_L13_PAS   970     /* <97.0 C passive 1T 4.09 GHz glide */

static inline uint32_t
dada_cpu_burst_cap_w80(bool full_headroom, bool turbo_en, int profile, uint32_t domain,
    bool panel_dark, bool compute_burst, uint32_t cur_cap, uint32_t top_sustained,
    uint32_t hw_sustained, uint32_t levels, const uint32_t *khz, uint32_t override_khz,
    uint32_t perf_busy_sum, uint32_t prime_busy_sum, int32_t dom_temp_dc, int32_t batt_dc,
    uint32_t batt_therm_lvl, uint32_t batt_cap_khz, int fan_duty,
    bool *perf_unlocked_out, bool *prime_unlocked_out)
{
	if (perf_unlocked_out != NULL) {
		*perf_unlocked_out = false;
	}
	if (prime_unlocked_out != NULL) {
		*prime_unlocked_out = false;
	}
	if (!full_headroom) {
		if (domain == 1u) {
			return dada_cpu_prime_sc_turbo_cap_w52(turbo_en, profile, panel_dark,
			    compute_burst, cur_cap, top_sustained, hw_sustained, levels, khz,
			    override_khz, perf_busy_sum, prime_busy_sum, dom_temp_dc, batt_dc,
			    batt_therm_lvl, fan_duty);
		}
		return cur_cap;
	}
	if (panel_dark || override_khz != 0u || batt_therm_lvl != 0u || batt_cap_khz != 0u ||
	    khz == NULL || levels == 0u || (profile != 1 && profile != 2) || domain > 1u) {
		return cur_cap;
	}
	if (profile == 1 && !compute_burst) {
		return cur_cap;
	}
	if (cur_cap < top_sustained || cur_cap >= levels) {
		return cur_cap;
	}
	bool active_fan = (fan_duty >= 40);
	int32_t batt_lim = active_fan ? DADA_PRIME_TURBO_BATT_FAN_W52 : DADA_CPU_W80_BATT_PAS_DC;
	if (batt_dc > -2000 && batt_dc < 1500 && batt_dc >= batt_lim) {
		return cur_cap;
	}
	bool valid_t = (dom_temp_dc > -2000 && dom_temp_dc < 1500);
	uint32_t max_hw = (hw_sustained < levels) ? hw_sustained : (levels - 1u);

	if (domain == 0u) {
		if (profile != 1 || max_hw <= cur_cap) {
			return cur_cap;
		}
		int32_t perf_lim = active_fan ? DADA_CPU_W80_PERF_FAN_DC : DADA_CPU_W80_PERF_PAS_DC;
		if (valid_t && dom_temp_dc >= perf_lim) {
			return cur_cap;
		}
		if (perf_unlocked_out != NULL) {
			*perf_unlocked_out = true;
		}
		return max_hw;
	}

	/* domain == 1u (Prime): fan-aware 1T 4.32->4.20->4.09 GHz glide OR 2T+ 4.09->3.80->3.51 GHz glide */
	bool is_1t = (prime_busy_sum <= 1250u && perf_busy_sum <= 1500u);
	uint32_t target_khz = 0u;
	uint32_t top = levels - 1u;

	if (is_1t && turbo_en) {
		int32_t l15_lim = active_fan ? DADA_PRIME_TURBO_L15_FAN_DC_W52 : DADA_CPU_W80_PRIME_1T_L15_PAS;
		int32_t l14_lim = active_fan ? DADA_PRIME_TURBO_L14_FAN_DC_W52 : DADA_CPU_W80_PRIME_1T_L14_PAS;
		int32_t l13_lim = active_fan ? DADA_PRIME_TURBO_L13_FAN_DC_W52 : DADA_CPU_W80_PRIME_1T_L13_PAS;
		if (!valid_t || dom_temp_dc < l15_lim) {
			target_khz = DADA_PRIME_TURBO_MAX_KHZ_W47; /* 4.32 GHz L15 */
		} else if (dom_temp_dc < l14_lim) {
			target_khz = DADA_PRIME_TURBO_L14_KHZ_W52; /* 4.20 GHz L14 */
		} else if (dom_temp_dc < l13_lim) {
			target_khz = DADA_PRIME_SC_MAX_KHZ_W46;    /* 4.09 GHz L13 */
		} else {
			return cur_cap;
		}
		if (target_khz <= DADA_PRIME_SC_MAX_KHZ_W46 && max_hw < top) {
			top = max_hw;
		}
	} else {
		if (max_hw <= cur_cap) {
			return cur_cap;
		}
		int32_t l13_lim = active_fan ? DADA_CPU_W80_PRIME_MC_L13_FAN : DADA_CPU_W80_PRIME_MC_L13_PAS;
		int32_t l12_lim = active_fan ? DADA_CPU_W80_PRIME_MC_L12_FAN : DADA_CPU_W80_PRIME_MC_L12_PAS;
		if (!valid_t || dom_temp_dc < l13_lim) {
			target_khz = DADA_PRIME_SC_MAX_KHZ_W46;    /* 4.09 GHz L13 */
		} else if (dom_temp_dc < l12_lim) {
			target_khz = DADA_CPU_W80_PRIME_MC_L12_KHZ;/* 3.80 GHz L12 */
		} else {
			return cur_cap;
		}
		top = max_hw;
	}

	while (top > cur_cap && khz[top] > target_khz) {
		top--;
	}
	if (top > cur_cap) {
		if (prime_unlocked_out != NULL) {
			*prime_unlocked_out = true;
		}
		return top;
	}
	return cur_cap;
}

static inline uint32_t
dada_cpu_prime_ramp_damp_lvl_w80(bool full_headroom, int eff_mode, int profile, uint32_t domain,
    bool panel_dark, uint32_t touch_stage, int32_t soc_temp_dc, int fan_duty,
    uint32_t cur_lvl, uint32_t want_lvl, uint32_t knee_lvl, uint32_t max_lvl,
    const uint32_t *khz, bool compute_burst, uint32_t batt_therm_lvl, uint32_t batt_cap_khz)
{
	if (full_headroom && !panel_dark && compute_burst &&
	    batt_therm_lvl == 0u && batt_cap_khz == 0u) {
		return (want_lvl > max_lvl) ? max_lvl : want_lvl;
	}
	return dada_cpu_prime_ramp_damp_lvl_w46(eff_mode, profile, domain, panel_dark,
	    touch_stage, soc_temp_dc, fan_duty, cur_lvl, want_lvl, knee_lvl, max_lvl,
	    khz, compute_burst);
}

static inline uint32_t
dada_cpu_thermal_soft_cap_lvl_w80(bool full_headroom, int eff_mode, int profile, uint32_t domain,
    bool panel_dark, uint32_t touch_stage, uint32_t uptime_s, int32_t soc_temp_dc,
    int32_t dom_temp_dc, int fan_duty, uint32_t want_lvl, uint32_t knee_lvl,
    uint32_t max_lvl, const uint32_t *khz, bool compute_burst,
    uint32_t batt_therm_lvl, uint32_t batt_cap_khz)
{
	if (full_headroom && !panel_dark && compute_burst &&
	    uptime_s >= DADA_BOOT_THERM_WINDOW_S_W25 &&
	    batt_therm_lvl == 0u && batt_cap_khz == 0u) {
		return (want_lvl > max_lvl) ? max_lvl : want_lvl;
	}
	return dada_cpu_thermal_soft_cap_lvl_w46(eff_mode, profile, domain, panel_dark,
	    touch_stage, uptime_s, soc_temp_dc, dom_temp_dc, fan_duty, want_lvl,
	    knee_lvl, max_lvl, khz);
}

static inline uint32_t
dada_ddr_target_ib_w80(uint32_t base_ib, bool w73_en, bool full_headroom, int profile,
    bool panel_dark, bool compute_burst, bool gpu_burst_active, uint32_t game_pace_cap,
    uint32_t gpu_ema, int32_t batt_dc, int fan_duty, uint32_t ddr_active_ib,
    bool *saved_out, bool *kept_out)
{
	if (kept_out != NULL) {
		*kept_out = false;
	}
	uint32_t w73_ib = dada_ddr_target_ib_w73(base_ib, w73_en, profile, panel_dark,
	    gpu_burst_active, game_pace_cap, gpu_ema, batt_dc, ddr_active_ib, saved_out);
	if (full_headroom && w73_en && !panel_dark && compute_burst && game_pace_cap == 0u &&
	    base_ib > ddr_active_ib && w73_ib < base_ib) {
		int32_t ddr_lim = (fan_duty >= 40) ? DADA_PRIME_TURBO_BATT_FAN_W52 : DADA_CPU_W80_BATT_PAS_DC;
		bool valid_batt = (batt_dc > -2000 && batt_dc < 1500);
		if (!valid_batt || batt_dc < ddr_lim) {
			if (saved_out != NULL) {
				*saved_out = false;
			}
			if (kept_out != NULL) {
				*kept_out = true;
			}
			return base_ib;
		}
	}
	return w73_ib;
}
/* ---- End pure Wave-80 generic on-demand CPU full headroom & pure-CPU DDR preservation ---- */

/* Pure-integer GPU DVFS step helper: when screen is on and GPU load spikes >70%
 * (e.g. app-launch zoom/blur after tap boost ends), jump immediately to at least
 * gpu_boost (734 MHz) instead of crawling from 342 MHz over 100+ ms, while keeping
 * idle/dark-screen drop-back to gpu_low unchanged. */
static uint32_t
dada_gpu_next_level(bool panel_dark, bool boosted, uint32_t gpu, uint32_t gpu_busy,
    uint32_t gpu_low, uint32_t gpu_cap, uint32_t gpu_boost_lvl, uint32_t gpu_speeds,
    uint32_t *gpu_down)
{
	uint32_t want = gpu;

	if (panel_dark) {
		want = gpu_low;
		*gpu_down = 0;
	} else if (gpu_busy > 700 && gpu < gpu_cap) {
		uint32_t fast = gpu_boost_lvl < gpu_speeds ? gpu_boost_lvl : gpu_cap;
		want = MIN(MAX(gpu + 2u, fast), gpu_cap);
		*gpu_down = 0;
	} else if (gpu_busy > 500 && gpu < gpu_cap) {
		want = gpu + 1u;
		*gpu_down = 0;
	} else if (gpu_busy < 300 && gpu > gpu_low) {
		if (++(*gpu_down) >= (gpu_busy == 0 ? 5u : 10u)) {
			want = gpu - 1u;
			*gpu_down = 0;
		}
	} else {
		*gpu_down = 0;
	}
	if (!panel_dark && boosted && want < gpu_boost_lvl && gpu_boost_lvl < gpu_speeds) {
		want = gpu_boost_lvl;
		*gpu_down = 0;
	}
	return MIN(want, gpu_cap);
}

static void
governor_thread(void *arg __unused, wait_result_t w __unused)
{
	uint64_t idle_was[MAX_CPUS] = { 0 }, at_was, gpu_was, window;
	uint32_t level[4], cap[4], down[4] = { 0 }, cpu_ema[4] = { 0 }, cpu_demand_khz[4] = { 0 }, cpus = MIN(ml_get_cpu_count(), (unsigned)MAX_CPUS);
	uint32_t gpu_mhz[16] = { 0 }, gpu_speeds = hakios_dada_gpu_speeds(gpu_mhz, 16), gpu = 10, gpu_cap = GPU_HIGH;
	uint32_t gpu_down = 0, gpu_ema = 0, gpu_busy_sum = 0, ticks = 0, stat_samples = 0, busy_shown[4] = { 0 }, gpu_busy_shown = 0, cpu_busy_sum[MAX_CPUS] = { 0 };
	uint32_t last_max_cpu_busy = 0, last_gpu_busy = 0, quiet_light_ticks = 0, cpu_online_mask = 0u;
	uint64_t stat_t0 = 0, gov_t0 = 0;
	int cluster[MAX_CPUS];
	int32_t temp = INT32_MIN, gpu_temp = INT32_MIN;
	int32_t dom_temp[4] = { INT32_MIN, INT32_MIN, INT32_MIN, INT32_MIN };
	uint32_t gpu_high = GPU_HIGH, gpu_low = GPU_LOW, boost_khz = 2227200;
	bool nx789j = is_nx789j_board();
	uint32_t ddr_active_ib = nx789j ? NX789J_DDR_DEF_ACTIVE_IB : 0x1000u;
	uint32_t ddr_idle_ib = nx789j ? NX789J_DDR_DEF_IDLE_IB : 0x200u;
	uint32_t ddr_dark_ib = nx789j ? NX789J_DDR_DEF_DARK_IB : 0x400u;
	uint32_t ddr_acv_dark = 1, ddr_quiet = 0, gov_log = 0;
	uint32_t dark_ticks = 0, dark_gpu_idle_ticks = 0, bright_gpu_idle_ticks = 0, cur_ddr_ib = 0, batt_therm_lvl = 0;
	struct dada_batt_therm_state_w30 batt_therm_st = { 0, 0 };
	struct dada_therm_smooth_state_w66 therm_w66_st = { 0, 0, 0u, 0u, 0u };
	uint32_t therm_tier_w66 = 0u;
	bool therm_slew_tick_w66 = false;
	uint32_t wake_grace_ticks = 0u, gov_log_emits = 0u;
	int32_t last_log_temp = INT32_MIN, last_log_gpu_temp = INT32_MIN;
	bool last_log_dark = false, last_log_acv = false;
	uint32_t last_log_ddr_ib = 0u;
	int32_t batt_dc = -2730;
	extern bool hakios_dada_camera_streaming(void) __attribute__((weak));
	uint64_t gpu_submits_was = (hakios_dada_gpu_total_submits != NULL) ? hakios_dada_gpu_total_submits() : 0ull;
	bool gpu_dark_idle = false, gpu_bright_idle = false, acv_dropped = false, quiet_light = false;
	bool cold_boot_boost = true, compute_burst = false;
	bool boot_hot = false;
	struct dada_cl5_backoff_w22 cl5_bo = { 0 };
	struct dada_bright_cl5_inhibit_w24 cl5_inh = { 0 };
	struct dada_dark_cl5_inhibit_w25 dark_cl5_bo = { 0 };
	struct dada_cold_boot_boost_w29 boot_boost_st = { 0 };
	struct dada_compute_burst_w51 cburst_st = { { 0 }, 0u, 0u };
	struct dada_gpu_bridge_w54 gbridge_st = { 0u, 0u, 0u };
	bool gpu_sustained = false;
	uint32_t frame_cap = 0, spare_us = 0;
	struct dada_game_pace_state_w73 gp_w73_st = { 0u, 0u, 0u, { 0u, 0u, 0u } };
	uint64_t slow_start = 0;
	uint64_t frame_start = 0, frames_start = 0, wait_start = 0;
	uint32_t ddr_dark_arg = ddr_dark_ib;
	bool ddr_dark_explicit = false;
	(void)PE_parse_boot_argn("dadacpu_log", &gov_log, sizeof(gov_log));
	ddr_dark_explicit = PE_parse_boot_argn("dadaddr_dark", &ddr_dark_arg, sizeof(ddr_dark_arg));
	if (ddr_dark_explicit) {
		ddr_dark_ib = ddr_dark_arg;
	}
	(void)PE_parse_boot_argn("dadaddr_acv_dark", &ddr_acv_dark, sizeof(ddr_acv_dark));
	bool ddr_dynamic = false;
	extern bool hakios_rpmh_write(const char *name, uint32_t value);

	nanoseconds_to_absolutetime((uint64_t)WINDOW_MS * NSEC_PER_MSEC, &window);
	PE_parse_boot_argn("dadatherm", &therm_split, sizeof(therm_split));
	PE_parse_boot_argn("dadaboost", &touch_boost_ms, sizeof(touch_boost_ms));
	PE_parse_boot_argn("dadaboost_gpu", &gpu_boost, sizeof(gpu_boost));
	PE_parse_boot_argn("dadaboost_khz", &boost_khz, sizeof(boost_khz));
	PE_parse_boot_argn("dadagpu_low", &gpu_low, sizeof(gpu_low));
	if (gpu_low >= gpu_speeds) {
		gpu_low = GPU_LOW;
	}
	if (!memlat_running) {
		uint32_t wifi_on = 0, active_arg = 0, idle_arg = 0;
		bool active_explicit, idle_explicit;

		PE_parse_boot_argn("dadawifi", &wifi_on, sizeof(wifi_on));
		active_explicit = PE_parse_boot_argn("dadaddr", &active_arg, sizeof(active_arg));
		idle_explicit = PE_parse_boot_argn("dadaddr_idle", &idle_arg, sizeof(idle_arg));
		dada_cpu_ddr_gov_resolve(nx789j, wifi_on != 0,
		    active_explicit, active_arg,
		    idle_explicit, idle_arg,
		    ddr_dark_explicit, ddr_dark_arg,
		    &ddr_active_ib, &ddr_idle_ib, &ddr_dark_ib, &ddr_dynamic);
		if (ddr_dynamic) {
			say("the governor: dynamic DDR/LLCC floor %#x -> %#x at idle (dadaddr/dadaddr_idle)\n",
			    ddr_active_ib, ddr_idle_ib);
		}
	}
	if (therm_split) {
		gpu_high = gpu_speeds > 1 ? gpu_speeds - 1 : GPU_HIGH;
		gpu_cap = gpu_high;
		hot = 750;              /* the GPU's; the CPU domains' are 10 C higher (the phone ran too hot at 95/105, 30 Oct) */
		cool = 700;
		too_hot = 850;
	}
	bool any_too_hot_explicit = PE_parse_boot_argn("dadaanyhot", &any_too_hot, sizeof(any_too_hot));
	PE_parse_boot_argn("dadahot", &hot, sizeof(hot));
	PE_parse_boot_argn("dadacool", &cool, sizeof(cool));
	PE_parse_boot_argn("dadatoohot", &too_hot, sizeof(too_hot));
	for (uint32_t c = 0; c < cpus; c++) {
		bool online = hakios_cpu_is_online((int)c);

		cluster[c] = hakios_cpu_cluster((int)c);
		if (online) {
			idle_was[c] = hakios_cpu_idle_mach((int)c);
			if (c < 32u) {
				cpu_online_mask |= (1u << c);
			}
		} else {
			idle_was[c] = 0ull;
		}
	}
	/* frequency ceilings, for heat: every CPU domain at most dadacpu_khz (0: none), the GPU at most dadagpu_mhz */
	uint32_t boot_max_khz = 2400000;
	struct dada_cpu_profile_cfg pcfg;
	uint32_t cfg_gen_seen = g_cpu_cfg_gen;
	{
		uint32_t max_mhz = 660;
		uint32_t boot_prof_arg = 1;
		bool has_prof_arg = PE_parse_boot_argn("dadacpu_profile", &boot_prof_arg, sizeof(boot_prof_arg));

		if (g_cpu_cfg_gen == 0u) {
			g_cpu_profile = dada_cpu_default_boot_profile(has_prof_arg, boot_prof_arg);
		}
		PE_parse_boot_argn("dadacpu_khz", &boot_max_khz, sizeof(boot_max_khz));
		{
			bool has_gpu_mhz = PE_parse_boot_argn("dadagpu_mhz", &max_mhz, sizeof(max_mhz));
			max_mhz = dada_gpu_max_mhz_resolve_w22(has_gpu_mhz, max_mhz, nx789j);
		}
		dada_cpu_profile_params(g_cpu_profile, boot_max_khz, g_cpu_max_khz_override,
		    g_prime_max_khz_override, hot, cool, too_hot, therm_split != 0, &pcfg);
		for (uint32_t d = 0; d < domains; d++) {
			uint32_t lim = (d == 1) ? pcfg.prime_max_khz : pcfg.perf_max_khz;
			dom[d].top_sustained = dada_cpu_level_for_max_khz(dom[d].khz, dom[d].levels,
			    dom[d].hw_sustained, lim);
		}
		while (max_mhz != 0 && gpu_high > GPU_LOW && gpu_mhz[gpu_high] > max_mhz) {
			gpu_high--;
		}
		gpu_cap = MIN(gpu_cap, gpu_high);
		gpu = MIN(gpu, gpu_cap);
		if (hakios_dada_gpu_set_thermal_cap != NULL) {
			hakios_dada_gpu_set_thermal_cap(gpu_cap);
		}
		(void)hakios_dada_gpu_set_speed(gpu);  /* (a dadagpu_speed= start may be above the ceiling) */
		say("the governor: ceilings: CPU %u/%u kHz (profile %d, therm %d/%d/%d), GPU %u MHz (low %u MHz, boost %u ms/%u kHz, dadacpu_khz, dadagpu_mhz)\n",
		    pcfg.perf_max_khz, pcfg.prime_max_khz, g_cpu_profile, pcfg.cpu_hot_dc, pcfg.cpu_cool_dc,
		    pcfg.cpu_too_hot_dc, gpu_mhz[gpu_high], gpu_mhz[gpu_low], touch_boost_ms, boost_khz);
	}
	for (uint32_t d = 0; d < domains; d++) {
		level[d] = dada_cpu_init_level_w24(dom[d].now, dom[d].top_sustained, dom[d].levels);
		cap[d] = dom[d].top_sustained;
	}
	if (domains > 1u && dom[1].levels > 0u) {
		g_stat_prime_max_opp_khz = dom[1].khz[dom[1].levels - 1u];
	}
	g_gov_running = true;
	g_stat_ddr_ib = cur_ddr_ib;
	at_was = mach_absolute_time();
	stat_t0 = at_was;
	gov_t0 = at_was;
	gpu_was = hakios_dada_gpu_busy_us();
	say("the governor: heat caps over %d, back under %d, halved over %d (tenths of a degree)\n", hot, cool, too_hot);
	say("the governor: %u CPUs (clusters %d %d %d %d %d %d %d %d), %u domains, GPU %u speeds\n", cpus, cluster[0],
	    cluster[1], cluster[2], cluster[3], cluster[4], cluster[5], cluster[6], cluster[7], domains, gpu_speeds);
	say("the governor: online cpu mask %#x (%u configured)\n", cpu_online_mask, cpus);
	uint32_t gov_dark_idle_ms = DADA_GOV_V26_DARK_DEFAULT_MS;
	uint32_t v26_coal = 1u;
	(void)PE_parse_boot_argn("gov_dark_idle_ms", &gov_dark_idle_ms, sizeof(gov_dark_idle_ms));
	(void)PE_parse_boot_argn("v26_dark_coalesce", &v26_coal, sizeof(v26_coal));
	{
		uint32_t eff_arg = 1u;
		if (PE_parse_boot_argn("dadacpu_eff", &eff_arg, sizeof(eff_arg))) {
			g_gov_eff = (eff_arg > 2u) ? 2 : (int)eff_arg;
		}
		uint32_t bslumb_arg = 2u;
		if (PE_parse_boot_argn("dadagpu_bright_slumber", &bslumb_arg, sizeof(bslumb_arg))) {
			g_gpu_bright_slumber = (bslumb_arg > 2u) ? 2 : (int)bslumb_arg;
		}
		uint32_t btherm_arg = 1u;
		if (PE_parse_boot_argn("dadabatt_therm", &btherm_arg, sizeof(btherm_arg))) {
			g_batt_therm_en = (btherm_arg != 0u) ? 1 : 0;
		}
		uint32_t cl5_bo_arg = 1u;
		if (PE_parse_boot_argn("dadacl5_backoff", &cl5_bo_arg, sizeof(cl5_bo_arg))) {
			g_cl5_backoff_en = (cl5_bo_arg != 0u) ? 1 : 0;
		}
	}
	for (;;) {
		uint64_t now, elapsed, gpu_now;
		uint32_t busy[4] = { 0 }, busy_sum[4] = { 0 }, gpu_busy, max_cpu_busy = 0;
		extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
		bool dark_sleep = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
		bool coalesce = (v26_coal != 0u);
		uint32_t base_sleep_ms = dada_gov_sleep_ms(dark_sleep, dark_ticks, last_max_cpu_busy, last_gpu_busy);
		uint32_t sleep_ms = dada_gov_sleep_ms_v26(base_sleep_ms, dark_sleep, dark_ticks,
		    last_max_cpu_busy, last_gpu_busy, gov_dark_idle_ms);
		uint32_t leeway_ms = dada_gov_dark_leeway_ms(sleep_ms, dark_sleep, coalesce);
		{
			bool w10_touch = false;
			uint64_t last_touch = __atomic_load_n(&redwood_touch_last, __ATOMIC_RELAXED);
			if (!dark_sleep && touch_boost_ms != 0 && last_touch != 0) {
				uint64_t t_now = mach_absolute_time(), t_since = 0;
				absolutetime_to_nanoseconds(dada_touch_age_ticks(t_now, last_touch), &t_since);
				w10_touch = (t_since < (uint64_t)touch_boost_ms * NSEC_PER_MSEC);
			}
			if (!dark_sleep && !w10_touch) {
				uint64_t gb_abs = __atomic_load_n(&g_gov_gpu_burst_last_abs, __ATOMIC_ACQUIRE);
				if (gb_abs != 0ull) {
					uint64_t t_now = mach_absolute_time(), gb_since = 0;
					if (t_now >= gb_abs) {
						absolutetime_to_nanoseconds(t_now - gb_abs, &gb_since);
						if (gb_since < DADA_GPU_BURST_CPU_WIN_NS_W23E) {
							w10_touch = true;
						}
					}
				}
			}
			sleep_ms = dada_gov_bright_sleep_ms_w10(sleep_ms, dark_sleep, g_gov_eff, g_cpu_profile,
			    quiet_light, gpu_bright_idle, last_max_cpu_busy, last_gpu_busy, w10_touch);
			sleep_ms = dada_gov_bright_sleep_ms_w17(sleep_ms, dark_sleep, g_gov_eff, g_cpu_profile,
			    quiet_light, domains > 0 ? cpu_demand_khz[0] : 0u, domains > 1 ? cpu_demand_khz[1] : 0u,
			    last_gpu_busy, gpu_ema, w10_touch);
			bool cam_live_sleep = (!dark_sleep && hakios_dada_camera_streaming != NULL &&
			    hakios_dada_camera_streaming());
			sleep_ms = dada_gov_sleep_ms_w28(sleep_ms, dark_sleep, cam_live_sleep || cold_boot_boost, wake_grace_ticks > 0u);
			sleep_ms = dada_gov_sleep_ms_w46(sleep_ms, dark_sleep, compute_burst);
			if (sleep_ms <= WINDOW_MS) {
				leeway_ms = 0u;
			} else if (leeway_ms == 0u) {
				leeway_ms = dada_gov_bright_leeway_ms_w10(sleep_ms, dark_sleep, coalesce);
				leeway_ms = dada_gov_bright_leeway_ms_w17(leeway_ms, sleep_ms, dark_sleep, coalesce);
			}
		}
		g_stat_gov_sleep_ms = sleep_ms;

		if (!__atomic_load_n(&g_gov_touch_pending, __ATOMIC_ACQUIRE) &&
		    !__atomic_load_n(&g_gov_panel_wake_pending, __ATOMIC_ACQUIRE) &&
		    !__atomic_load_n(&g_gov_gpu_burst_pending, __ATOMIC_ACQUIRE)) {
			if (leeway_ms != 0u) {
				uint64_t deadline = 0, leeway_abs = 0;
				clock_interval_to_deadline(sleep_ms, NSEC_PER_MSEC, &deadline);
				nanoseconds_to_absolutetime((uint64_t)leeway_ms * NSEC_PER_MSEC, &leeway_abs);
				assert_wait_deadline_with_leeway((event_t)&g_gov_wake_event, THREAD_UNINT,
				    TIMEOUT_URGENCY_SYS_BACKGROUND | TIMEOUT_URGENCY_LEEWAY, deadline, leeway_abs);
			} else {
				assert_wait_timeout((event_t)&g_gov_wake_event, THREAD_UNINT, sleep_ms, NSEC_PER_MSEC);
			}
			if (__atomic_load_n(&g_gov_touch_pending, __ATOMIC_ACQUIRE) ||
			    __atomic_load_n(&g_gov_panel_wake_pending, __ATOMIC_ACQUIRE) ||
			    __atomic_load_n(&g_gov_gpu_burst_pending, __ATOMIC_ACQUIRE)) {
				clear_wait(current_thread(), THREAD_AWAKENED);
			} else {
				thread_block(THREAD_CONTINUE_NULL);
			}
		}
		bool touch_woken = (__atomic_exchange_n(&g_gov_touch_pending, 0u, __ATOMIC_ACQ_REL) != 0u);
		bool panel_woken = (__atomic_exchange_n(&g_gov_panel_wake_pending, 0u, __ATOMIC_ACQ_REL) != 0u);
		bool gpu_burst_woken = (__atomic_exchange_n(&g_gov_gpu_burst_pending, 0u, __ATOMIC_ACQ_REL) != 0u);
		if (touch_woken) {
			__atomic_add_fetch(&g_stat_touch_wakes, 1ull, __ATOMIC_RELAXED);
		}
		now = mach_absolute_time();
		elapsed = now - at_was;
		bool short_sample = (elapsed < window / 2);
		if (short_sample && !touch_woken && !panel_woken && !gpu_burst_woken) {
			continue;
		}
		uint32_t window_ms = WINDOW_MS;
		if (!short_sample) {
			/* each domain's busiest CPU and aggregate concurrent load, in thousandths */
			for (uint32_t c = 0; c < cpus; c++) {
				bool online = hakios_cpu_is_online((int)c);
				bool was_online = (c < 32u) && ((cpu_online_mask & (1u << c)) != 0u);
				uint64_t idle = online ? hakios_cpu_idle_mach((int)c) : 0ull;
				uint32_t b = dada_cpu_sample_busy_online_w16(online, was_online, elapsed, idle, &idle_was[c]);

				if (c < 32u) {
					if (online) {
						cpu_online_mask |= (1u << c);
					} else {
						cpu_online_mask &= ~(1u << c);
					}
				}
				if (!online) {
					continue;
				}
				cpu_busy_sum[c] += b;
				if (b > max_cpu_busy) {
					max_cpu_busy = b;
				}
				if (cluster[c] >= 0 && (uint32_t)cluster[c] < domains) {
					uint32_t d = (uint32_t)cluster[c];

					if (b > busy[d]) {
						busy[d] = b;
					}
					busy_sum[d] += b;
				}
			}
			stat_samples++;
			gpu_now = hakios_dada_gpu_busy_us();
			{
				uint64_t ns;

				absolutetime_to_nanoseconds(elapsed, &ns);
				gpu_busy = ns ? (uint32_t)MIN((gpu_now - gpu_was) * 1000000 / ns, 1000ull) : 0;
				window_ms = (uint32_t)MIN(ns / NSEC_PER_MSEC, 60000ull);
				if (window_ms == 0u) {
					window_ms = WINDOW_MS;
				}
			}
			last_max_cpu_busy = max_cpu_busy;
			last_gpu_busy = gpu_busy;
			gpu_was = gpu_now;
			at_was = now;
		} else {
			/* Early touch-boost wake: boost CPU/GPU/DDR immediately without skewing 20 ms load accounting. */
			gpu_busy = last_gpu_busy;
		}

		int fan_duty_now = (redwood_rm_fan_active_duty != NULL) ? redwood_rm_fan_active_duty() : 0;
		int32_t any_too_hot_eff = dada_any_too_hot_dc_w52(nx789j, any_too_hot_explicit,
		    any_too_hot, g_cpu_profile, fan_duty_now);

		/* Live CPU profile / frequency ceiling update via sysctl hw.nx789j_cpu_* (0 B cmdline) */
		{
			uint32_t gen = g_cpu_cfg_gen;
			if (gen != cfg_gen_seen) {
				cfg_gen_seen = gen;
				dada_cpu_profile_params(g_cpu_profile, boot_max_khz, g_cpu_max_khz_override,
				    g_prime_max_khz_override, hot, cool, too_hot, therm_split != 0, &pcfg);
				any_too_hot_eff = dada_any_too_hot_dc_w52(nx789j, any_too_hot_explicit,
				    any_too_hot, g_cpu_profile, fan_duty_now);
				for (uint32_t d = 0; d < domains; d++) {
					uint32_t lim = (d == 1) ? pcfg.prime_max_khz : pcfg.perf_max_khz;
					uint32_t new_top = dada_cpu_level_for_max_khz(dom[d].khz, dom[d].levels,
					    dom[d].hw_sustained, lim);
					dom[d].top_sustained = new_top;
					if (cap[d] > new_top) {
						cap[d] = new_top;
					} else if (temp <= pcfg.cpu_hot_dc && !(therm_split && temp > any_too_hot_eff)) {
						cap[d] = new_top;
					}
				}
				say("the governor: profile=%d applied -> perf<=%u kHz (L%u) prime<=%u kHz (L%u) therm=%d/%d/%d\n",
				    g_cpu_profile,
				    domains > 0 ? dom[0].khz[dom[0].top_sustained] : 0u,
				    domains > 0 ? dom[0].top_sustained : 0u,
				    domains > 1 ? dom[1].khz[dom[1].top_sustained] : 0u,
				    domains > 1 ? dom[1].top_sustained : 0u,
				    pcfg.cpu_hot_dc, pcfg.cpu_cool_dc, pcfg.cpu_too_hot_dc);
			}
		}

		/* heat, every fifth full window (or every tick when sleeping >=1 s in deep dark idle);
		 * skip on short_sample early touch/GPU-burst wakes so ticks % 5 / % 25 never double-step. */
		if (!short_sample) {
			if (ticks % 5 == 0 || sleep_ms >= 1000u) {
				temp = hottest();
				if (temp > -2000 && temp < 1500) {
					g_soc_temp_dc = temp;
				}
				for (uint32_t d = 0; d < domains; d++) {
					/* (split: the six by tsens0 1-14, the two by tsens1 1-6; more domains go by everything) */
					int32_t t = !therm_split ? temp : d == 0 ? hottest_of(0, 1, 14) : d == 1 ? hottest_of(1, 1, 6) : temp;
					dom_temp[d] = t;
					cap[d] = dada_cpu_thermal_step_cap_w52(nx789j, therm_split != 0,
					    g_cpu_profile, fan_duty_now, d, t, temp,
					    pcfg.cpu_hot_dc, pcfg.cpu_cool_dc, pcfg.cpu_too_hot_dc,
					    any_too_hot_eff, cap[d], dom[d].top_sustained);
				}
				gpu_temp = therm_split ? hottest_of(2, 1, 8) : temp;
				if (gpu_temp > -2000 && gpu_temp < 1500) {
					g_gpu_temp_dc = gpu_temp;
				}
				gpu_cap = dada_gpu_thermal_step_cap_v78(g_gpu_therm_v78 != 0, nx789j, therm_split != 0,
				    g_cpu_profile, fan_duty_now, gpu_temp, temp,
				    hot, cool, too_hot, any_too_hot_eff, gpu_cap, GPU_LOW, gpu_high);
				/* Battery / chassis closed-loop thermal state (sampled every 500 ms bright / every deep tick) */
				therm_slew_tick_w66 = false;
				if (ticks % 25 == 0 || sleep_ms >= 1000u) {
					therm_slew_tick_w66 = true;
					int32_t cap_c = (redwood_battery_temperature != NULL) ? redwood_battery_temperature() : -273;
					struct hakios_battmgr_telem btelem;
					bzero(&btelem, sizeof(btelem));
					btelem.raw_batt_deci_c = -2730;
					hakios_battmgr_telemetry(&btelem);
					int32_t cur_batt_dc = dada_batt_temp_select_w30(btelem.raw_batt_deci_c, cap_c);
					batt_dc = cur_batt_dc;
					g_batt_temp_dc = cur_batt_dc;
					g_batt_cap_c = cap_c;
					uint32_t therm_uptime_s = 0u;
					if (now >= gov_t0) {
						uint64_t up_ns = 0ull;
						absolutetime_to_nanoseconds(now - gov_t0, &up_ns);
						therm_uptime_s = (uint32_t)MIN(up_ns / NSEC_PER_SEC, 0xffffffffull);
					}
					bool use_w66 = nx789j && (__atomic_load_n(&g_therm_smooth_w66, __ATOMIC_ACQUIRE) != 0);
					bool use_w73_t = (__atomic_load_n(&g_game_pace_w73, __ATOMIC_ACQUIRE) != 0);
					uint32_t next_blvl;
					if (use_w66) {
						uint32_t next_tier = dada_batt_therm_tier_w73(&therm_w66_st,
						    g_batt_therm_en != 0, use_w73_t, g_cpu_profile, fan_duty_now,
						    batt_dc, therm_uptime_s, therm_tier_w66);
						if (next_tier != therm_tier_w66) {
							say("the governor: w66 smooth_therm T%u -> T%u (batt=%d.%d C iOS_cap=%d C profile=%d fan=%d%% gbr=%u)\n",
							    therm_tier_w66, next_tier, batt_dc / 10,
							    (batt_dc < 0 ? -batt_dc : batt_dc) % 10, cap_c,
							    g_cpu_profile, fan_duty_now, gpu_sustained ? 1u : 0u);
							therm_tier_w66 = next_tier;
						}
						__atomic_store_n(&g_stat_therm_tier_w66, therm_tier_w66, __ATOMIC_RELEASE);
						next_blvl = dada_batt_therm_ios_lvl_w66(therm_tier_w66);
					} else {
						therm_tier_w66 = 0u;
						therm_w66_st.up_streak = 0u;
						therm_w66_st.pending_tier = 0u;
						therm_w66_st.slew_p0_lvl = 0u;
						therm_w66_st.slew_p1_lvl = 0u;
						therm_w66_st.slew_gpu_idx = 0u;
						__atomic_store_n(&g_stat_therm_tier_w66, 0u, __ATOMIC_RELEASE);
						__atomic_store_n(&g_stat_slew_p0_khz_w66, 0u, __ATOMIC_RELEASE);
						__atomic_store_n(&g_stat_slew_p1_khz_w66, 0u, __ATOMIC_RELEASE);
						__atomic_store_n(&g_stat_slew_gpu_mhz_w66, 0u, __ATOMIC_RELEASE);
						next_blvl = nx789j
						    ? dada_batt_therm_next_level_w30(&batt_therm_st, g_batt_therm_en != 0,
						          g_cpu_profile, fan_duty_now, batt_dc, therm_uptime_s, batt_therm_lvl)
						    : dada_batt_therm_next_level_v56(g_batt_therm_en != 0,
						          g_cpu_profile, fan_duty_now, batt_dc, batt_therm_lvl);
					}
					if (next_blvl != batt_therm_lvl) {
						say("the governor: batt_therm L%u -> L%u (batt=%d.%d C iOS_cap=%d C profile=%d fan=%d%%)\n",
						    batt_therm_lvl, next_blvl, batt_dc / 10,
						    (batt_dc < 0 ? -batt_dc : batt_dc) % 10, cap_c, g_cpu_profile, fan_duty_now);
						batt_therm_lvl = next_blvl;
					}
					__atomic_store_n(&g_batt_therm_lvl, batt_therm_lvl, __ATOMIC_RELEASE);
				}
				{
					extern void hakios_cpu_idle_set_gpu_burst(bool active) __attribute__((weak));
					bool p0_thr = (domains > 0u && cap[0] < dom[0].top_sustained);
					bool p1_thr = (domains > 1u && cap[1] < dom[1].top_sustained);
					bool g_thr = (gpu_cap < gpu_high);
					uint32_t eff_blvl = (g_batt_therm_en != 0) ? batt_therm_lvl : 0u;
					int tpress = dada_ios_thermal_pressure_v78(g_gpu_therm_v78 != 0, nx789j, fan_duty_now,
					    temp, gpu_temp, eff_blvl, p0_thr, p1_thr, g_thr);
					__atomic_store_n(&g_thermal_pressure, tpress, __ATOMIC_RELEASE);
					if (hakios_cpu_idle_set_gpu_burst != NULL &&
					    !dada_gpu_burst_sched_lease_allowed_w32(true, false, tpress, eff_blvl)) {
						hakios_cpu_idle_set_gpu_burst(false);
					}
				}
			} else if (therm_split && domains > 1u && level[1] > dom[1].top_sustained) {
				/* Include 4.09 GHz when it is a boost above the profile ceiling. */
				int32_t pt = hottest_of(1, 1, 6);
				if (pt > -2000 && pt < 1500) {
					dom_temp[1] = pt;
				}
			}
			if (ticks % 5 != 0 && sleep_ms < 1000u && therm_split &&
			    domains > 0u && level[0] > dom[0].top_sustained) {
				int32_t pt0 = hottest_of(0, 1, 14);
				if (pt0 > -2000 && pt0 < 1500) {
					dom_temp[0] = pt0;
				}
			}
		}

		/* touch boost (dadaboost); suppressed when display is off & shortened when chassis is warm */
		bool panel_dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
		bool cam_live = (!panel_dark && hakios_dada_camera_streaming != NULL && hakios_dada_camera_streaming());
		if (panel_dark) {
			if (dark_ticks < 1000) dark_ticks++;
			wake_grace_ticks = 0u;
		} else {
			if (dark_ticks > 0u || panel_woken) {
				wake_grace_ticks = DADA_GOV_W28_WAKE_GRACE_TICKS;
			} else if (!short_sample && wake_grace_ticks > 0u) {
				wake_grace_ticks--;
			}
			dark_ticks = 0;
		}
		int eff_mode = g_gov_eff;
		if (panel_dark) {
			gpu_ema = 0u;
		} else if (!short_sample) {
			gpu_ema = dada_gpu_ema_update(gpu_ema, gpu_busy);
			gpu_busy_sum += gpu_busy;
		}
		struct dada_batt_therm_caps bcaps;
		bool use_w66_caps = nx789j && (__atomic_load_n(&g_therm_smooth_w66, __ATOMIC_ACQUIRE) != 0);
		bool use_w73 = nx789j && (__atomic_load_n(&g_game_pace_w73, __ATOMIC_ACQUIRE) != 0);
		if (use_w66_caps) {
			dada_batt_therm_caps_w73(g_batt_therm_en != 0 ? therm_tier_w66 : 0u,
			    use_w73, g_cpu_profile, fan_duty_now, gpu_sustained, &bcaps);
			if (therm_slew_tick_w66) {
				bool emerg_w66 = (g_batt_therm_en != 0 && therm_tier_w66 >= DADA_THERM_W66_MAX_TIER);
				if (domains > 0u) {
					bool stp = false;
					bool act = (bcaps.perf_max_khz != 0u);
					uint32_t t_lvl = act ? dada_cpu_level_for_max_khz(dom[0].khz, dom[0].levels,
					    dom[0].top_sustained, bcaps.perf_max_khz) : dom[0].top_sustained;
					uint32_t sl = dada_therm_cap_slew_w66(&therm_w66_st.slew_p0_lvl, act, t_lvl,
					    emerg_w66, 0u, dom[0].top_sustained, &stp);
					if (stp) {
						__atomic_add_fetch(&g_stat_slew_steps_w66, 1ull, __ATOMIC_RELAXED);
					}
					__atomic_store_n(&g_stat_slew_p0_khz_w66,
					    therm_w66_st.slew_p0_lvl != 0u ? dom[0].khz[sl] : 0u, __ATOMIC_RELEASE);
				}
				if (domains > 1u) {
					bool stp = false;
					bool act = (bcaps.prime_max_khz != 0u);
					uint32_t t_lvl = act ? dada_cpu_level_for_max_khz(dom[1].khz, dom[1].levels,
					    dom[1].top_sustained, bcaps.prime_max_khz) : dom[1].top_sustained;
					uint32_t sl = dada_therm_cap_slew_w66(&therm_w66_st.slew_p1_lvl, act, t_lvl,
					    emerg_w66, 0u, dom[1].top_sustained, &stp);
					if (stp) {
						__atomic_add_fetch(&g_stat_slew_steps_w66, 1ull, __ATOMIC_RELAXED);
					}
					__atomic_store_n(&g_stat_slew_p1_khz_w66,
					    therm_w66_st.slew_p1_lvl != 0u ? dom[1].khz[sl] : 0u, __ATOMIC_RELEASE);
				}
				{
					bool stp = false;
					bool act = (bcaps.gpu_max_idx != 0u);
					uint32_t sl = dada_therm_cap_slew_w66(&therm_w66_st.slew_gpu_idx, act,
					    bcaps.gpu_max_idx, emerg_w66, gpu_low, gpu_high, &stp);
					if (stp) {
						__atomic_add_fetch(&g_stat_slew_steps_w66, 1ull, __ATOMIC_RELAXED);
					}
					__atomic_store_n(&g_stat_slew_gpu_mhz_w66,
					    (therm_w66_st.slew_gpu_idx != 0u && sl < gpu_speeds) ? gpu_mhz[sl] : 0u,
					    __ATOMIC_RELEASE);
				}
			}
			if (domains > 0u && therm_w66_st.slew_p0_lvl != 0u) {
				uint32_t sl0 = MIN(therm_w66_st.slew_p0_lvl - 1u, dom[0].top_sustained);
				bcaps.perf_max_khz = dom[0].khz[sl0];
			}
			if (domains > 1u && therm_w66_st.slew_p1_lvl != 0u) {
				uint32_t sl1 = MIN(therm_w66_st.slew_p1_lvl - 1u, dom[1].top_sustained);
				bcaps.prime_max_khz = dom[1].khz[sl1];
			}
			if (therm_w66_st.slew_gpu_idx != 0u) {
				uint32_t slg = MIN(therm_w66_st.slew_gpu_idx - 1u, gpu_high);
				bcaps.gpu_max_idx = MAX(slg, gpu_low);
			}
		} else if (nx789j) {
			dada_batt_therm_caps_w30(g_batt_therm_en != 0 ? batt_therm_lvl : 0u,
			    g_cpu_profile, fan_duty_now, &bcaps);
		} else {
			dada_batt_therm_caps_v56(g_batt_therm_en != 0 ? batt_therm_lvl : 0u,
			    g_cpu_profile, fan_duty_now, &bcaps);
		}
		uint32_t touch_stage = 0u;
		uint64_t touch_since_ns = UINT64_MAX;
		uint64_t gburst_since_ns = UINT64_MAX;
		uint64_t last_touch = __atomic_load_n(&redwood_touch_last, __ATOMIC_RELAXED);
		if (!panel_dark && touch_boost_ms != 0 && last_touch != 0) {
			uint64_t since;

			absolutetime_to_nanoseconds(dada_touch_age_ticks(now, last_touch), &since);
			touch_since_ns = since;
			touch_stage = dada_touch_boost_stage_v28(eff_mode, g_cpu_profile, since, touch_boost_ms);
			touch_stage = dada_touch_boost_apply_batt_v54(touch_stage, bcaps.touch_cap, since, touch_boost_ms);
		}
		if (!panel_dark) {
			uint64_t gb_abs = __atomic_load_n(&g_gov_gpu_burst_last_abs, __ATOMIC_ACQUIRE);
			if (gb_abs != 0ull && now >= gb_abs) {
				absolutetime_to_nanoseconds(now - gb_abs, &gburst_since_ns);
			}
		}
		bool boosted = (touch_stage != 0u);
		if (!short_sample || panel_dark) {
			extern void hakios_cpu_idle_set_compute_burst(bool active) __attribute__((weak));
			uint32_t p0_b = domains > 0u ? busy[0] : 0u;
			uint32_t p0_k = domains > 0u ? dom[0].khz[level[0]] : 0u;
			uint32_t p0_d = domains > 0u ? cpu_demand_khz[0] : 0u;
			uint32_t p1_b = domains > 1u ? busy[1] : 0u;
			uint32_t p1_k = domains > 1u ? dom[1].khz[level[1]] : 0u;
			uint32_t p1_d = domains > 1u ? cpu_demand_khz[1] : 0u;
			compute_burst = dada_compute_burst_update_v72(&cburst_st, eff_mode, panel_dark,
			    short_sample ? 0u : window_ms, p0_b, p0_k, p0_d, p1_b, p1_k, p1_d);
			g_stat_compute_burst = compute_burst ? 1u : 0u;
			if (hakios_cpu_idle_set_compute_burst != NULL) {
				hakios_cpu_idle_set_compute_burst(compute_burst);
			}
		}

		/* the CPU domains: v56 two-band EMA DVFS + time-scaled down_hyst + fan-aware battery thermal cap */
		bool cpu_below_boost = false;
		uint32_t gov_uptime_s = 0u;
		if (now >= gov_t0) {
			uint64_t up_ns = 0ull;
			absolutetime_to_nanoseconds(now - gov_t0, &up_ns);
			gov_uptime_s = (uint32_t)MIN(up_ns / NSEC_PER_SEC, 0xffffffffull);
		}
		boot_hot = nx789j && g_cpu_profile == 1 && eff_mode == 1 &&
		    dada_boot_hot(boot_hot, gov_uptime_s, temp);
		{
			extern void hakios_psci_set_interactive(bool interactive, bool dark) __attribute__((weak));
			extern void psci_smp_cl5_detail_stats(uint64_t *c0_cl5, uint64_t *c1_cl5, uint64_t *denied, uint32_t *osi_active) __attribute__((weak));
			extern void psci_smp_cl5_guard_stats(uint64_t *trips, uint32_t *bright) __attribute__((weak));
			if (!short_sample || panel_dark) {
				uint64_t cl5_c0_s = 0, cl5_c1_s = 0, cl5_den_s = 0, cl5_st_s = 0;
				uint32_t cl5_osi_s = 0, cl5_br_s = 0;
				if (psci_smp_cl5_detail_stats != NULL) {
					psci_smp_cl5_detail_stats(&cl5_c0_s, &cl5_c1_s, &cl5_den_s, &cl5_osi_s);
				}
				if (psci_smp_cl5_guard_stats != NULL) {
					psci_smp_cl5_guard_stats(&cl5_st_s, &cl5_br_s);
				}
				if (dada_cl5_backoff_update_w22(&cl5_bo, g_cl5_backoff_en != 0, panel_dark,
				    short_sample ? 0u : window_ms, cl5_den_s, cl5_st_s)) {
					__atomic_add_fetch(&g_stat_cl5_backoff_trips, 1ull, __ATOMIC_RELAXED);
				}
				g_stat_cl5_backoff_lvl = (cl5_bo.hold_ms > 0u) ? cl5_bo.lvl : 0u;
				{
					bool d_armed = false;
					uint32_t p0_ema = domains > 0u ? cpu_ema[0] : 0u;
					uint32_t p0_sum = domains > 0u ? busy_sum[0] : 0u;
					uint32_t p1_ema = domains > 1u ? cpu_ema[1] : 0u;
					uint32_t p1_sum = domains > 1u ? busy_sum[1] : 0u;
					bool d_inh = dada_dark_cl5_inhibit_update_w25(&dark_cl5_bo,
					    g_cl5_backoff_en != 0, panel_dark, short_sample ? 0u : window_ms,
					    p0_ema, p0_sum, p1_ema, p1_sum, cl5_den_s, &d_armed);
					if (d_armed) {
						__atomic_add_fetch(&g_stat_dark_cl5_trips, 1ull, __ATOMIC_RELAXED);
					}
					g_stat_dark_cl5_inh = d_inh ? 1u : 0u;
				}
			}
			if (hakios_psci_set_interactive != NULL) {
				uint32_t prime_busy_now = (domains > 1) ? busy[1] : 0u;
				bool base_interactive = dada_psci_interactive_v54(eff_mode, panel_dark, touch_stage, gpu_busy, gpu_ema);
				bool interactive = base_interactive || dada_psci_interactive_w22(eff_mode, panel_dark, touch_stage,
				    gpu_busy, gpu_ema, prime_busy_now, (g_cl5_backoff_en != 0 && cl5_bo.hold_ms > 0u)) ||
				    (panel_dark && g_cl5_backoff_en != 0 && dark_cl5_bo.active != 0u);
				hakios_psci_set_interactive(interactive, panel_dark);
			}
		}
		bool use_w80_headroom = nx789j && (__atomic_load_n(&g_cpu_full_headroom_w80, __ATOMIC_ACQUIRE) != 0);
		uint32_t eff_cap[4] = { 0 };
		for (uint32_t d = 0; d < domains; d++) {
			uint32_t b_khz = (d == 1u) ? bcaps.prime_max_khz : bcaps.perf_max_khz;
			uint32_t eff_blvl_cpu = (g_batt_therm_en != 0) ? batt_therm_lvl : 0u;
			eff_cap[d] = cap[d];
			if (boot_hot && d <= 1u) {
				uint32_t boot_khz = d == 0 ? DADA_BOOT_PERF_BASE_KHZ_W25 : DADA_BOOT_PRIME_BASE_KHZ_W25;
				b_khz = b_khz == 0 ? boot_khz : MIN(b_khz, boot_khz);
			}
			if (d <= 1u) {
				int32_t dom_t = (dom_temp[d] > -2000 && dom_temp[d] < 1500) ? dom_temp[d] : temp;
				uint32_t ov_khz = (d == 1u) ? g_prime_max_khz_override : g_cpu_max_khz_override;
				bool w80_p0_u = false, w80_p1_u = false;
				eff_cap[d] = dada_cpu_burst_cap_w80(use_w80_headroom, g_prime_turbo_en != 0,
				    g_cpu_profile, d, panel_dark, compute_burst, eff_cap[d],
				    dom[d].top_sustained, dom[d].hw_sustained, dom[d].levels, dom[d].khz,
				    ov_khz, domains > 0u ? busy_sum[0] : 0u,
				    domains > 1u ? busy_sum[1] : 0u, dom_t, batt_dc,
				    eff_blvl_cpu, b_khz, fan_duty_now, &w80_p0_u, &w80_p1_u);
				if (!short_sample) {
					if (w80_p0_u) {
						__atomic_add_fetch(&g_stat_w80_perf_unlocks, 1ull, __ATOMIC_RELAXED);
					}
					if (w80_p1_u) {
						__atomic_add_fetch(&g_stat_w80_prime_unlocks, 1ull, __ATOMIC_RELAXED);
					}
				}
			}
			if (b_khz != 0u) {
				uint32_t b_lvl = dada_cpu_level_for_max_khz(dom[d].khz, dom[d].levels,
				    dom[d].top_sustained, b_khz);
				if (b_lvl < eff_cap[d]) {
					eff_cap[d] = b_lvl;
				}
			}
			uint32_t pre_dark_cap = eff_cap[d];
			bool p2_dark_clamped = false;
			eff_cap[d] = dada_cpu_dark_cap_lvl_w66(g_dark_cap_en != 0, eff_mode, g_cpu_profile, d,
			    panel_dark, dark_ticks, eff_cap[d], dom[d].levels, dom[d].khz, &p2_dark_clamped);
			if (p2_dark_clamped) {
				__atomic_add_fetch(&g_stat_dark_p2_caps_w66, 1ull, __ATOMIC_RELAXED);
			}
			uint32_t eff_busy = dada_cpu_eff_busy_v56(eff_mode, g_cpu_profile, d,
			    busy[d], busy_sum[d], panel_dark, touch_stage);
			if (!short_sample) {
				cpu_ema[d] = dada_cpu_ema_update_v56(cpu_ema[d], eff_busy, window_ms);
				cpu_demand_khz[d] = dada_cpu_demand_ema_v56(cpu_demand_khz[d],
				    dom[d].khz[level[d]], eff_busy, window_ms);
			}
			int32_t knee_batt_dc = nx789j ? dada_batt_dc_for_knee_w30(batt_dc) : batt_dc;
			uint32_t knee_khz = dada_cpu_knee_khz_v56(eff_mode, d, knee_batt_dc, fan_duty_now);
			uint32_t down_hyst = dada_cpu_down_hyst_w52(eff_mode, g_cpu_profile, panel_dark, touch_stage,
			    dom[d].khz[level[d]], knee_khz, eff_busy, window_ms, compute_burst);
			uint64_t want_khz = dada_cpu_target_khz_v72(eff_mode, g_cpu_profile, d,
			    dom[d].khz[level[d]], eff_busy, cpu_ema[d], cpu_demand_khz[d], busy_sum[d],
			    panel_dark, touch_stage, knee_batt_dc, fan_duty_now, compute_burst);
			uint32_t feed_busy = dada_cpu_feed_eff_busy_w58(d, eff_busy,
			    dom[d].khz[level[d]], cpu_demand_khz[d]);
			uint64_t burst_floor_khz = dada_cpu_burst_floor_khz_v78(g_gpu_feed_floor != 0,
			    eff_mode, g_cpu_profile, d, feed_busy, knee_khz, panel_dark,
			    g_batt_therm_en != 0 ? batt_therm_lvl : 0u,
			    touch_since_ns, gburst_since_ns, gpu_sustained);
			{
				bool cpu_saved_w73 = false;
				bool gburst_cpu_w73 = (!panel_dark && gburst_since_ns < DADA_GPU_BURST_CPU_WIN_NS_W23E);
				uint32_t gp_cap_cpu = (gpu_sustained && !panel_dark) ? gp_w73_st.cap_idx : 0u;
				burst_floor_khz = dada_cpu_burst_floor_khz_w73(burst_floor_khz,
				    use_w73, g_cpu_profile, d, cpu_demand_khz[d], panel_dark,
				    gburst_cpu_w73, gp_cap_cpu, batt_dc, &cpu_saved_w73);
				if (cpu_saved_w73 && !short_sample) {
					__atomic_add_fetch(&g_stat_gp_cpu_saved_w73, 1ull, __ATOMIC_RELAXED);
				}
			}
			if (burst_floor_khz > want_khz) {
				want_khz = burst_floor_khz;
			}
			uint32_t want = 0;
			uint32_t bwant = 0;
			uint32_t s1_bwant = 0;
			uint32_t dom_top = MAX(dom[d].top_sustained, eff_cap[d]);

			while (want < dom_top && dom[d].khz[want] < want_khz) {
				want++;
			}
			if (boost_khz != 0) {
				uint32_t s1_khz = dada_cpu_touch_boost_khz_v28(eff_mode, g_cpu_profile, boost_khz, d, 1u);
				uint32_t eff_boost = dada_cpu_touch_boost_khz_v28(eff_mode, g_cpu_profile, boost_khz, d, touch_stage);

				while (s1_bwant < dom[d].top_sustained && dom[d].khz[s1_bwant] < s1_khz) {
					s1_bwant++;
				}
				while (bwant < dom[d].top_sustained && dom[d].khz[bwant] < eff_boost) {
					bwant++;
				}
				if (boosted) {
					want = MAX(want, bwant);
				}
			}
			if (eff_cap[d] < pre_dark_cap && want > eff_cap[d]) {
				__atomic_add_fetch(&g_stat_dark_caps, 1ull, __ATOMIC_RELAXED);
			}
			want = MIN(want, eff_cap[d]);
			if (d == 1u) {
				uint32_t knee_lvl = dada_cpu_level_for_max_khz(dom[d].khz, dom[d].levels,
				    dom[d].top_sustained, knee_khz);
				uint32_t damped = dada_cpu_prime_ramp_damp_lvl_w80(use_w80_headroom,
				    eff_mode, g_cpu_profile, d, panel_dark, touch_stage, temp,
				    fan_duty_now, level[d], want, knee_lvl, eff_cap[d], dom[d].khz,
				    compute_burst, eff_blvl_cpu, b_khz);
				if (damped < want) {
					want = damped;
					__atomic_add_fetch(&g_stat_prime_ramp_damps, 1ull, __ATOMIC_RELAXED);
				}
			}
			if (d <= 1u) {
				uint32_t knee_lvl = dada_cpu_level_for_max_khz(dom[d].khz, dom[d].levels,
				    dom[d].top_sustained, knee_khz);
				uint32_t soft_touch = dada_soft_cap_touch_stage_w30(touch_stage, burst_floor_khz,
				    temp, dom_temp[d]);
				uint32_t capped = dada_cpu_thermal_soft_cap_lvl_w80(use_w80_headroom,
				    eff_mode, g_cpu_profile, d, panel_dark, soft_touch, gov_uptime_s,
				    temp, dom_temp[d], fan_duty_now, want, knee_lvl, eff_cap[d],
				    dom[d].khz, compute_burst, eff_blvl_cpu, b_khz);
				if (capped < want) {
					want = capped;
					__atomic_add_fetch(&g_stat_boot_therm_caps, 1ull, __ATOMIC_RELAXED);
				}
			}
			if (short_sample && (touch_woken || gpu_burst_woken)) {
				/* Early touch/GPU-burst wake only boosts upward; never step down on a sub-window wake (bounded by eff_cap). */
				want = dada_short_sample_floor_lvl_w32(want, level[d], eff_cap[d]);
			}
			if (want > level[d] || level[d] > eff_cap[d]) {
				down[d] = 0;
			} else if (want < level[d] && ++down[d] >= down_hyst) {
				down[d] = 0;
			} else {
				want = level[d];
			}
			if (want != level[d]) {
				if (set_level(d, want)) {
					level[d] = want;
					if (d == 1u && level[d] > dom[d].hw_sustained) {
						__atomic_add_fetch(&g_stat_prime_turbo_hits, 1u, __ATOMIC_RELAXED);
					}
				} else if (d == 1u && want > dom[d].hw_sustained) {
					/* CPUCP refused >hw_sustained turbo OPP: gracefully fall back to hw_sustained */
					if (level[d] != dom[d].hw_sustained && set_level(d, dom[d].hw_sustained)) {
						level[d] = dom[d].hw_sustained;
					}
				}
			}
			if (boost_khz != 0 && level[d] < MIN(s1_bwant, eff_cap[d])) {
				cpu_below_boost = true;
			}
			if (!short_sample) {
				busy_shown[d] = MAX(busy_shown[d], busy[d]);
			}
		}
		if (!short_sample || panel_dark || boosted || touch_woken) {
			extern void hakios_cpu_idle_set_quiet_light(bool quiet_light) __attribute__((weak));
			extern void hakios_cpu_idle_set_boot_boost(bool active) __attribute__((weak));
			uint32_t p0_dem = domains > 0 ? cpu_demand_khz[0] : 0u;
			uint32_t p1_dem = domains > 1 ? cpu_demand_khz[1] : 0u;
			uint32_t p0_ema_bb = domains > 0 ? cpu_ema[0] : 0u;
			uint32_t p1_ema_bb = domains > 1 ? cpu_ema[1] : 0u;
			cold_boot_boost = dada_cold_boot_boost_update_w29(&boot_boost_st, eff_mode, panel_dark,
			    gov_uptime_s, temp, p0_ema_bb, p1_ema_bb, short_sample ? 0u : window_ms);
			if (hakios_cpu_idle_set_boot_boost != NULL) {
				hakios_cpu_idle_set_boot_boost(cold_boot_boost);
			}
			quiet_light = (window_ms <= WINDOW_MS)
			    ? dada_quiet_light_update_v56(eff_mode, g_cpu_profile, panel_dark,
			          touch_stage, p0_dem, p1_dem, gpu_ema, &quiet_light_ticks)
			    : dada_quiet_light_update_w22(eff_mode, g_cpu_profile, panel_dark,
			          touch_stage, p0_dem, p1_dem, gpu_ema, window_ms, &quiet_light_ticks);
			quiet_light = dada_quiet_light_guard_w28(quiet_light, panel_dark, cam_live || cold_boot_boost,
			    wake_grace_ticks > 0u);
			quiet_light = dada_quiet_light_guard_w46(quiet_light, compute_burst);
			if (hakios_cpu_idle_set_quiet_light != NULL) {
				hakios_cpu_idle_set_quiet_light(quiet_light);
			}
			{
				extern void hakios_psci_set_bright_cl5_inhibit(bool inhibit) __attribute__((weak));
				uint32_t p0_ema = domains > 0 ? cpu_ema[0] : 0u;
				uint32_t p0_khz_c = domains > 0 ? dom[0].khz[level[0]] : 0u;
				uint32_t p1_ema = domains > 1 ? cpu_ema[1] : 0u;
				uint32_t p1_sum = domains > 1 ? busy_sum[1] : 0u;
				uint32_t p1_khz_c = domains > 1 ? dom[1].khz[level[1]] : 0u;
				bool p0_real_c = (p0_khz_c >= DADA_CL5_INH_PERF_MIN_KHZ_V72 ||
				    p0_dem >= DADA_CL5_INH_PERF_MIN_DEM_V72);
				bool p1_real_c = (p1_khz_c >= DADA_CL5_INH_PRIME_MIN_KHZ_V72 ||
				    p1_dem >= DADA_CL5_INH_PRIME_MIN_DEM_V72);
				bool inh = dada_bright_cl5_inhibit_update_v72(&cl5_inh, g_cl5_backoff_en != 0,
				    panel_dark, short_sample ? 0u : window_ms, p1_ema, p1_sum, p1_khz_c, p1_dem,
				    p0_ema, p0_khz_c, p0_dem);
				inh = dada_bright_cl5_inhibit_ext_w30(&cl5_inh, g_cl5_backoff_en != 0,
				    panel_dark, p0_real_c ? p0_ema : 0u, p1_real_c ? p1_ema : 0u, gpu_ema,
				    touch_since_ns, gburst_since_ns);
				g_stat_cl5_busy_inh = inh ? 1u : 0u;
				if (hakios_psci_set_bright_cl5_inhibit != NULL) {
					hakios_psci_set_bright_cl5_inhibit(inh);
				}
			}
		}

		/* the 3D core: v28 two-band EMA DVFS + v54 battery thermal cap + w54 sustained GPU bridge + bright-screen true-idle slumber */
		uint32_t eff_gpu_cap = gpu_cap;
		if (bcaps.gpu_max_idx != 0u && bcaps.gpu_max_idx < eff_gpu_cap) {
			eff_gpu_cap = MAX(bcaps.gpu_max_idx, gpu_low);
		}
		uint32_t s1_gpu_boost = dada_gpu_touch_boost_idx_v28(eff_mode, g_cpu_profile, gpu_boost, 1u);
		bool gburst_active = (!panel_dark && gburst_since_ns < DADA_GPU_BURST_CPU_WIN_NS_W23E);
		{
			uint32_t eff_gpu_boost = dada_gpu_touch_boost_idx_v28(eff_mode, g_cpu_profile, gpu_boost, touch_stage);
			uint32_t eff_gpu_mid = (eff_mode >= 2) ? 8u : 9u;
			if (!short_sample || panel_dark) {
				uint32_t bridge_gpu_busy = dada_gpu_bridge_eff_busy_w58(gpu_busy, gpu_ema, gpu_mhz[gpu],
				    gburst_active, gbridge_st.sustained != 0u);
				gpu_sustained = dada_gpu_bridge_update_v79(&gbridge_st, g_gpu_therm_v78 != 0,
				    eff_mode, panel_dark, short_sample ? 0u : window_ms, gburst_active, bridge_gpu_busy);
				g_stat_gpu_bridge = gpu_sustained ? 1u : 0u;
			}
			/* OPPs 10 and 11 share bus level 10 on the NX789J 0xe8 bin.
			 * Share the limit with the driver's asynchronous Ring-1 floor. */
			if (use_w73) {
				frame_cap = 0;
				spare_us = 0;
				if (!nx789j || g_cpu_profile != 1 || eff_mode != 1 || !g_gpu_therm_v78 ||
				    !gpu_sustained || cam_live || panel_dark || hakios_fb_presented == NULL ||
				    eff_gpu_cap <= gpu_low || gpu_low > 11u || gpu_mhz[11] != 900u) {
					gp_w73_st.cap_idx = 0u;
					gp_w73_st.spare_us = 0u;
					gp_w73_st.fps_band = 0u;
					frame_start = 0;
				} else {
					if (dada_game_pace_fast_release_w73(&gp_w73_st, gburst_active, gpu_busy, gpu_ema)) {
						__atomic_add_fetch(&g_stat_gp_releases_w73, 1ull, __ATOMIC_RELAXED);
						frame_start = 0;
					} else if (!short_sample) {
						uint64_t elapsed_ns, wait, slow;
						uint64_t frames = hakios_fb_presented(&wait, &slow);
						absolutetime_to_nanoseconds(now - frame_start, &elapsed_ns);
						bool reset = (frame_start == 0);
						uint64_t win_ms = (gp_w73_st.cap_idx != 0u) ? 125u : 500u;
						if (reset || elapsed_ns >= win_ms * NSEC_PER_MSEC) {
							if (!reset && elapsed_ns > 0ull) {
								uint64_t wait_ns = 0ull;
								uint64_t df = (frames >= frames_start) ? (frames - frames_start) : 0ull;
								uint64_t dw = (wait >= wait_start) ? (wait - wait_start) : 0ull;
								bool rel = false;
								absolutetime_to_nanoseconds(dw, &wait_ns);
								uint64_t el_us = elapsed_ns / NSEC_PER_USEC;
								uint64_t wt_us = wait_ns / NSEC_PER_USEC;
								(void)dada_game_pace_update_w73(&gp_w73_st, true, gburst_active,
								    slow != slow_start, el_us, df, wt_us,
								    gpu_ema, gpu_busy, gpu_low, eff_gpu_cap, &rel);
								if (rel) {
									__atomic_add_fetch(&g_stat_gp_releases_w73, 1ull, __ATOMIC_RELAXED);
								}
								__atomic_store_n(&g_stat_gp_fps10_w73,
								    (el_us > 0ull && df <= 120ull) ? (uint32_t)((df * 10000000ull) / el_us) : 0u,
								    __ATOMIC_RELAXED);
								__atomic_store_n(&g_stat_gp_wait_us_w73,
								    (df > 0ull) ? (uint32_t)(wt_us / df) : 0u,
								    __ATOMIC_RELAXED);
							}
							slow_start = slow;
							frame_start = now;
							frames_start = frames;
							wait_start = wait;
						}
					}
				}
				if (gp_w73_st.cap_idx != 0u) {
					uint32_t gp_eff = MAX(gp_w73_st.cap_idx, gpu_low);
					if (gp_eff < eff_gpu_cap) {
						eff_gpu_cap = gp_eff;
					}
				}
				__atomic_store_n(&g_stat_gp_cap_idx_w73, gp_w73_st.cap_idx, __ATOMIC_RELAXED);
				__atomic_store_n(&g_stat_gp_cap_mhz_w73,
				    (gp_w73_st.cap_idx != 0u && gp_w73_st.cap_idx < gpu_speeds) ? gpu_mhz[gp_w73_st.cap_idx] : 0u,
				    __ATOMIC_RELAXED);
				__atomic_store_n(&g_stat_gp_band_w73, (uint32_t)gp_w73_st.fps_band, __ATOMIC_RELAXED);
			} else {
				gp_w73_st.cap_idx = 0u;
				gp_w73_st.spare_us = 0u;
				gp_w73_st.fps_band = 0u;
				__atomic_store_n(&g_stat_gp_cap_idx_w73, 0u, __ATOMIC_RELAXED);
				__atomic_store_n(&g_stat_gp_cap_mhz_w73, 0u, __ATOMIC_RELAXED);
				__atomic_store_n(&g_stat_gp_band_w73, 0u, __ATOMIC_RELAXED);
				if (!nx789j || g_cpu_profile != 1 || eff_mode != 1 || !g_gpu_therm_v78 ||
				    !gpu_sustained || cam_live || panel_dark || hakios_fb_presented == NULL ||
				    eff_gpu_cap <= 11u || gpu_low > 11u || gpu_mhz[11] != 900u || gpu_ema >= 850u) {
					frame_cap = 0;
					spare_us = 0;
					frame_start = 0;
				} else if (!short_sample) {
					uint64_t elapsed_ns, wait, slow;
					uint64_t frames = hakios_fb_presented(&wait, &slow);
					absolutetime_to_nanoseconds(now - frame_start, &elapsed_ns);
					bool reset = frame_start == 0 || slow != slow_start;
					if (reset || elapsed_ns >= (frame_cap ? 125u : 500u) * NSEC_PER_MSEC) {
						uint64_t wait_ns;
						absolutetime_to_nanoseconds(wait - wait_start, &wait_ns);
						frame_cap = dada_gpu_frame_cap(frame_cap, &spare_us, reset,
						    elapsed_ns / NSEC_PER_USEC, frames - frames_start, wait_ns / NSEC_PER_USEC, gpu_ema);
						slow_start = slow;
						frame_start = now;
						frames_start = frames;
						wait_start = wait;
					}
				}
				if (frame_cap != 0) {
					eff_gpu_cap = gpu_low <= 10u && gpu_mhz[10] == 832u ? frame_cap : 11u;
				}
			}
			if (hakios_dada_gpu_set_thermal_cap != NULL) {
				hakios_dada_gpu_set_thermal_cap(eff_gpu_cap);
			}
			uint32_t eff_blvl_gpu = (g_batt_therm_en != 0) ? batt_therm_lvl : 0u;
			uint32_t want = (eff_mode <= 0)
			    ? dada_gpu_next_level(panel_dark, boosted, gpu, gpu_busy,
			          gpu_low, eff_gpu_cap, gpu_boost, gpu_speeds, &gpu_down)
			    : dada_gpu_next_level_v78(g_gpu_therm_v78 != 0, eff_mode, g_cpu_profile, panel_dark, touch_stage, gburst_active,
			          gpu_sustained, eff_blvl_gpu, gpu_temp, gpu, gpu_busy, gpu_ema,
			          gpu_low, eff_gpu_cap, eff_gpu_boost, eff_gpu_mid, gpu_speeds, &gpu_down);
			if (short_sample && (touch_woken || gpu_burst_woken)) {
				want = dada_short_sample_floor_lvl_w32(want, gpu, eff_gpu_cap);
			}
			uint64_t submits_now = (hakios_dada_gpu_total_submits != NULL) ? hakios_dada_gpu_total_submits() : gpu_submits_was;
			bool gpu_new_submit = (submits_now != gpu_submits_was);
			if (!short_sample) {
				gpu_submits_was = submits_now;
			}
			if (panel_dark || boosted || touch_woken || gpu_busy != 0u || gpu_ema != 0u || gpu_new_submit || gpu_sustained) {
				bright_gpu_idle_ticks = 0u;
			} else if (!short_sample && bright_gpu_idle_ticks < 1000u) {
				bright_gpu_idle_ticks++;
			}
			/* Sync local gpu_bright_idle if submit_rings() already auto-woke GPU between ticks */
			if (gpu_bright_idle &&
			    ((hakios_dada_gpu_is_slumbering != NULL && !hakios_dada_gpu_is_slumbering()) &&
			     (hakios_dada_gpu_is_idle_bw != NULL && !hakios_dada_gpu_is_idle_bw()))) {
				gpu_bright_idle = false;
			}
			uint32_t bright_action = dada_gpu_bright_idle_action_v54(g_gpu_bright_slumber,
			    panel_dark, boosted, gpu_busy, gpu_ema, bright_gpu_idle_ticks);

			bool dark_gpu_ready = dada_dark_gpu_slumber_ready_w29(panel_dark, gpu_busy, short_sample,
			    &dark_gpu_idle_ticks);
			if (dark_gpu_ready && dark_ticks >= 15) {
				extern void ufshc_v31_poke_dark_idle(void) __attribute__((weak));
				if (ufshc_v31_poke_dark_idle != NULL) {
					ufshc_v31_poke_dark_idle();
				}
				gpu_bright_idle = false;
				if (!gpu_dark_idle) {
					if (hakios_dada_gpu_set_idle_bw != NULL) {
						(void)hakios_dada_gpu_set_idle_bw(true);
					}
					if (hakios_dada_gpu_set_slumber != NULL) {
						(void)hakios_dada_gpu_set_slumber(true);
					}
					if (ddr_acv_dark && !acv_dropped) {
						uint32_t sn4 = 1u << 30 | 1u << 29 | (ddr_dark_ib & 0x3fff) << 14 | (ddr_dark_ib & 0x3fff);
						(void)hakios_rpmh_write("SN4", sn4);
						(void)hakios_rpmh_write("ACV", 1u << 30); /* commit, valid=0: release active-only DDR/CX lock */
						acv_dropped = true;
					}
					gpu_dark_idle = true;
				}
			} else {
				if (acv_dropped) {
					uint32_t on = 1u << 30 | 1u << 29 | 1u << 14 | 1u;
					uint32_t sn4 = 1u << 30 | 1u << 29 | (0x1000u & 0x3fff) << 14 | (0x1000u & 0x3fff);
					(void)hakios_rpmh_write("ACV", on);
					(void)hakios_rpmh_write("SN4", sn4);
					acv_dropped = false;
				}
				if (gpu_dark_idle) {
					if (hakios_dada_gpu_set_slumber != NULL) {
						(void)hakios_dada_gpu_set_slumber(false);
					}
					if (hakios_dada_gpu_set_idle_bw != NULL) {
						(void)hakios_dada_gpu_set_idle_bw(false);
					}
					gpu_dark_idle = false;
				}
				if (bright_action != 0u) {
					/* Bright true-idle (>=2s zero GPU work): drop GPU bus vote & optionally IFPC GX (NEVER ACV/SN4). */
					if (!gpu_bright_idle) {
						bool bw_ok = (hakios_dada_gpu_set_idle_bw != NULL) && hakios_dada_gpu_set_idle_bw(true);
						bool sl_ok = (bright_action >= 2u && hakios_dada_gpu_set_slumber != NULL)
						    ? hakios_dada_gpu_set_slumber(true) : false;
						if (bw_ok || sl_ok) {
							gpu_bright_idle = true;
							__atomic_add_fetch(&g_stat_gpu_bright_slumbers, 1ull, __ATOMIC_RELAXED);
						}
					} else if (bright_action == 1u &&
					    hakios_dada_gpu_is_slumbering != NULL && hakios_dada_gpu_is_slumbering()) {
						/* Live sysctl downgrade 2 -> 1: wake GX slumber while keeping idle_bw. */
						(void)hakios_dada_gpu_set_slumber(false);
					} else if (bright_action >= 2u &&
					    hakios_dada_gpu_is_slumbering != NULL && !hakios_dada_gpu_is_slumbering() &&
					    hakios_dada_gpu_set_slumber != NULL) {
						(void)hakios_dada_gpu_set_slumber(true);
					}
				} else {
					if (gpu_bright_idle) {
						if (hakios_dada_gpu_set_slumber != NULL) {
							(void)hakios_dada_gpu_set_slumber(false);
						}
						if (hakios_dada_gpu_set_idle_bw != NULL) {
							(void)hakios_dada_gpu_set_idle_bw(false);
						}
						gpu_bright_idle = false;
					}
					if (want != gpu && hakios_dada_gpu_set_speed(want)) {
						gpu = want;
					}
				}
			}
			gpu_busy_shown = MAX(gpu_busy_shown, gpu_busy);
		}

		/* dynamic RPMh DDR/LLCC floor when memlat is off: active -> mid -> idle -> dark */
		if (ddr_dynamic) {
			uint32_t p0_khz = domains > 0 ? dom[0].khz[level[0]] : 0u;
			uint32_t p0_dem = domains > 0 ? cpu_demand_khz[0] : 0u;
			uint32_t p1_lvl = domains > 1 ? level[1] : 0u;
			uint32_t p1_khz = domains > 1 ? dom[1].khz[level[1]] : 0u;
			uint32_t p1_busy = domains > 1 ? busy[1] : 0u;
			uint32_t p1_dem = domains > 1 ? cpu_demand_khz[1] : 0u;
			uint32_t peak_ib = nx789j ? g_ddr_peak_ib : ddr_active_ib;
			uint32_t base_target_ib = dada_ddr_target_ib_v78(g_gpu_therm_v78 != 0, eff_mode, panel_dark, cam_live, touch_stage,
			    compute_burst, gburst_active, gpu_sustained, gpu, gpu_busy, gpu_ema, level[0], p0_khz, busy[0], p0_dem,
			    p1_lvl, p1_khz, p1_busy, p1_dem, peak_ib, ddr_active_ib, ddr_idle_ib, ddr_dark_ib);
			{
				bool ddr_saved_w73 = false;
				bool ddr_kept_w80 = false;
				base_target_ib = dada_ddr_target_ib_w80(base_target_ib, use_w73,
				    use_w80_headroom, g_cpu_profile, panel_dark, compute_burst,
				    gburst_active, gp_w73_st.cap_idx, gpu_ema, batt_dc, fan_duty_now,
				    ddr_active_ib, &ddr_saved_w73, &ddr_kept_w80);
				if (ddr_saved_w73 && !short_sample) {
					__atomic_add_fetch(&g_stat_gp_ddr_saved_w73, 1ull, __ATOMIC_RELAXED);
				}
				if (ddr_kept_w80 && !short_sample) {
					__atomic_add_fetch(&g_stat_w80_ddr_kept, 1ull, __ATOMIC_RELAXED);
				}
			}
			uint32_t target_ib = dada_ddr_smooth_target_ib_w26(eff_mode, panel_dark, cam_live, touch_stage,
			    cur_ddr_ib, base_target_ib, gpu_ema, p0_khz, p0_dem, p1_khz, p1_dem,
			    ddr_active_ib, ddr_idle_ib);
			if (target_ib != base_target_ib) {
				__atomic_add_fetch(&g_stat_ddr_steps, 1ull, __ATOMIC_RELAXED);
			}

			if (target_ib > cur_ddr_ib) {
				uint32_t v = 1u << 30 | 1u << 29 | (target_ib & 0x3fff) << 14 | (target_ib & 0x3fff);
				ddr_quiet = 0;
				(void)hakios_rpmh_write("MC0", v);
				(void)hakios_rpmh_write("SH0", v);
				cur_ddr_ib = target_ib;
			} else if (target_ib == cur_ddr_ib) {
				ddr_quiet = 0;
			} else {
				uint32_t hold_ticks = dada_ddr_hold_ticks_w49(eff_mode, panel_dark, touch_stage,
				    cur_ddr_ib, target_ib, ddr_active_ib, ddr_idle_ib, gpu_ema, window_ms);
				if (panel_dark || ++ddr_quiet >= hold_ticks) {
					uint32_t next_ib = dada_ddr_step_down_ib_w49(eff_mode, panel_dark, dark_ticks,
					    cur_ddr_ib, target_ib, ddr_active_ib, ddr_idle_ib, ddr_dark_ib);
					if (next_ib != target_ib) {
						__atomic_add_fetch(&g_stat_ddr_steps, 1ull, __ATOMIC_RELAXED);
					}
					uint32_t v = 1u << 30 | 1u << 29 | (next_ib & 0x3fff) << 14 | (next_ib & 0x3fff);
					ddr_quiet = 0;
					(void)hakios_rpmh_write("MC0", v);
					(void)hakios_rpmh_write("SH0", v);
					cur_ddr_ib = next_ib;
				}
			}
		}

		/* Arm instant touch-boost wakeup only when clocks/GPU/DDR are below actual Stage-1 boost floor */
		{
			bool gpu_below_boost = (gpu_speeds > 0 && s1_gpu_boost > 0 && gpu < MIN(s1_gpu_boost, eff_gpu_cap));
			bool ddr_below_boost = (ddr_dynamic && cur_ddr_ib < ddr_active_ib);
			bool need_wake = (touch_boost_ms != 0) &&
			    (panel_dark || gpu_dark_idle || gpu_bright_idle || cpu_below_boost || gpu_below_boost ||
			     ddr_below_boost || g_stat_gov_sleep_ms > WINDOW_MS);
			__atomic_store_n(&g_gov_boost_armed, need_wake ? 1u : 0u, __ATOMIC_RELEASE);
		}

		/* Update lightweight live sysctl telemetry snapshot */
		if (domains > 0) {
			g_stat_perf_khz = dom[0].khz[level[0]];
			g_stat_perf_cap_khz = dom[0].khz[eff_cap[0]];
			g_stat_perf_busy = busy[0] / 10u;
			g_stat_perf_ema = cpu_ema[0] / 10u;
			g_stat_perf_demand_mhz = cpu_demand_khz[0] / 1000u;
		}
		if (domains > 1) {
			g_stat_prime_khz = dom[1].khz[level[1]];
			g_stat_prime_cap_khz = dom[1].khz[eff_cap[1]];
			g_stat_prime_busy = busy[1] / 10u;
			g_stat_prime_ema = cpu_ema[1] / 10u;
			g_stat_prime_demand_mhz = cpu_demand_khz[1] / 1000u;
		}
		g_stat_quiet_light = quiet_light ? 1u : 0u;
		g_stat_gpu_mhz = gpu_mhz[gpu];
		g_stat_gpu_cap_mhz = gpu_mhz[eff_gpu_cap];
		g_stat_gpu_busy = gpu_busy / 10u;
		g_stat_gpu_ema_busy = gpu_ema / 10u;
		g_stat_ddr_ib = cur_ddr_ib;

		if (!short_sample) {
			ticks++;
		}
		{
			uint64_t stat_ns = 0;
			uint64_t base_span_ns = (uint64_t)(gov_log ? DADA_GOV_W28_LOG_VERBOSE_MS :
			    (panel_dark ? DADA_GOV_W28_LOG_DARK_EVT_MS : DADA_GOV_W28_LOG_BRIGHT_EVT_MS)) * NSEC_PER_MSEC;

			absolutetime_to_nanoseconds(now - stat_t0, &stat_ns);
			if (stat_ns >= base_span_ns && stat_samples > 0u) {
				extern void psci_smp_idle_stats(uint64_t *c4, uint64_t *cl5, uint64_t *err, int64_t *last_err) __attribute__((weak));
				extern void psci_smp_cl5_detail_stats(uint64_t *c0_cl5, uint64_t *c1_cl5, uint64_t *denied, uint32_t *osi_active) __attribute__((weak));
				extern void psci_smp_cl5_guard_stats(uint64_t *trips, uint32_t *bright) __attribute__((weak));
				extern void redwood_ufs_core0_stats(uint32_t *mode, uint32_t *fb, uint64_t *c4, uint64_t *cl5,
				    uint64_t *sgi, uint64_t *tmr, uint64_t *err, uint64_t *stray, int64_t *last_err) __attribute__((weak));
				uint64_t c4 = 0, cl5 = 0, perr = 0; int64_t lerr = 0;
				uint64_t cl5_c0 = 0, cl5_c1 = 0, cl5_den = 0, cl5_st_now = 0; uint32_t osi_on = 0, cl5_br_now = 0;
				uint32_t c0_m = 0, c0_fb = 0;
				uint64_t c0_c4 = 0, c0_cl5 = 0, c0_sgi = 0, c0_tmr = 0, c0_err = 0, c0_st = 0;
				int64_t c0_lerr = 0;
				if (psci_smp_idle_stats != NULL) {
					psci_smp_idle_stats(&c4, &cl5, &perr, &lerr);
					if (psci_smp_cl5_detail_stats != NULL) {
						psci_smp_cl5_detail_stats(&cl5_c0, &cl5_c1, &cl5_den, &osi_on);
					}
					if (psci_smp_cl5_guard_stats != NULL) {
						psci_smp_cl5_guard_stats(&cl5_st_now, &cl5_br_now);
					}
					if (redwood_ufs_core0_stats != NULL) {
						redwood_ufs_core0_stats(&c0_m, &c0_fb, &c0_c4, &c0_cl5, &c0_sgi, &c0_tmr, &c0_err, &c0_st, &c0_lerr);
					}
				}
				bool throttled_now = (domains > 0u && cap[0] < dom[0].top_sustained) ||
				    (domains > 1u && cap[1] < dom[1].top_sustained) || (gpu_cap < gpu_high);
				bool has_evt = dada_gov_log_has_event_w28(temp, last_log_temp, gpu_temp, last_log_gpu_temp,
				    g_thermal_pressure, batt_therm_lvl, throttled_now, panel_dark, last_log_dark,
				    acv_dropped, last_log_acv, cur_ddr_ib, last_log_ddr_ib,
				    perr, c0_err, c0_st, cl5_st_now);
				uint64_t eff_span_ns = (uint64_t)dada_gov_log_span_ms_w28(gov_log != 0u, panel_dark,
				    gov_log_emits, has_evt) * NSEC_PER_MSEC;
				if (stat_ns >= eff_span_ns) {
					uint32_t span_s = (uint32_t)((stat_ns + (NSEC_PER_SEC / 2u)) / NSEC_PER_SEC);
					uint32_t gpu_avg_pct = gpu_busy_sum / stat_samples / 10u;
					if (span_s == 0u) {
						span_s = 1u;
					}
					if (gpu_avg_pct > 100u) {
						gpu_avg_pct = 100u;
					}
					g_stat_gpu_avg_busy = gpu_avg_pct;
					say("governor: cpu %u kHz (level %u/%u, busiest %u%%) prime %u kHz (level %u/%u, busiest %u%%); GPU %u MHz "
					    "(cap %u MHz, busiest %u%%); hottest %d.%d C (sensor %u), the GPU's %d C (gavg %u%% eff=%d ddr=%#x)\n",
					    dom[0].khz[level[0]], level[0], cap[0],
					    busy_shown[0] / 10, domains > 1 ? dom[1].khz[level[1]] : 0, domains > 1 ? level[1] : 0,
					    domains > 1 ? cap[1] : 0, busy_shown[1] / 10, gpu_mhz[gpu], gpu_mhz[gpu_cap], gpu_busy_shown / 10,
					    temp / 10, (temp < 0 ? -temp : temp) % 10, hot_where, gpu_temp / 10,
					    gpu_avg_pct, eff_mode, cur_ddr_ib);
					{
						char each[96];
						int at = 0;

						for (uint32_t c = 0; c < cpus; c++) {
							uint32_t pct = cpu_busy_sum[c] / stat_samples / 10u;
							if (pct > 100u) {
								pct = 100u;
							}
							at += snprintf(each + at, sizeof(each) - (size_t)at, " %u", pct);
							cpu_busy_sum[c] = 0;
						}
						if (psci_smp_idle_stats != NULL) {
							if (c0_m != 0u) {
								say("governor: each CPU busy %% over %u s:%s | psci c4=%llu cl5=%llu(%llu/%llu,d=%llu,osi=%u) err=%llu(%lld) acv=%d c0(m=%u,fb=%u,c4=%llu,cl5=%llu,sgi=%llu,tmr=%llu,st=%llu)\n",
								    span_s, each, c4, cl5, cl5_c0, cl5_c1, cl5_den, osi_on, perr, lerr, acv_dropped ? 0 : 1,
								    c0_m, c0_fb, c0_c4, c0_cl5, c0_sgi, c0_tmr, c0_st);
							} else {
								say("governor: each CPU busy %% over %u s:%s | psci c4=%llu cl5=%llu err=%llu(%lld) acv=%d\n",
								    span_s, each, c4, cl5, perr, lerr, acv_dropped ? 0 : 1);
							}
						} else {
							say("governor: each CPU busy %% over %u s:%s\n", span_s, each);
						}
					}
					if (memlat_running && memlat_readback) {
						memlat_votes("now");
					}
					if (gov_log_emits < UINT32_MAX) {
						gov_log_emits++;
					}
					last_log_temp = temp;
					last_log_gpu_temp = gpu_temp;
					last_log_dark = panel_dark;
					last_log_acv = acv_dropped;
					last_log_ddr_ib = cur_ddr_ib;
					busy_shown[0] = busy_shown[1] = busy_shown[2] = busy_shown[3] = 0;
					gpu_busy_shown = 0;
					gpu_busy_sum = 0;
					stat_samples = 0;
					stat_t0 = now;
				}
			}
		}
	}
}

static int
sysctl_nx789j_cpu_profile(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_cpu_profile;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 2) {
		return EINVAL;
	}
	if (val != g_cpu_profile) {
		extern void hakios_prime_bias_set(int mode) __attribute__((weak));
		g_cpu_profile = val;
		if (!g_prime_bias_explicit && hakios_prime_bias_set != NULL) {
			hakios_prime_bias_set(val == 2 ? 2 : 1);
		}
		g_cpu_cfg_gen++;
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cpu_profile, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_cpu_profile, "I",
    "NX789J Oryon CPU DVFS profile (0=balanced 2.4G, 1=perf 3.07/3.53G, 2=gaming 3.53/4.09G)");

static int
sysctl_nx789j_prime_bias(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	extern int hakios_prime_bias_get(void) __attribute__((weak));
	extern void hakios_prime_bias_set(int mode) __attribute__((weak));
	int val = hakios_prime_bias_get != NULL ? hakios_prime_bias_get() : 0;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 2) {
		return EINVAL;
	}
	if (hakios_prime_bias_set == NULL) {
		return ENXIO;
	}
	g_prime_bias_explicit = true;
	hakios_prime_bias_set(val);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_prime_bias, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_prime_bias, "I",
    "NX789J Oryon Prime-core scheduling bias (0=off, 1=smart balanced, 2=gaming)");

static int
sysctl_nx789j_cpu_max_khz(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)g_cpu_max_khz_override;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val != 0 && (val < 384000 || val > 4320000)) {
		return EINVAL;
	}
	if ((uint32_t)val != g_cpu_max_khz_override) {
		g_cpu_max_khz_override = (uint32_t)val;
		g_cpu_cfg_gen++;
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cpu_max_khz, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_cpu_max_khz, "I",
    "NX789J Perf cluster frequency cap in kHz (0=follow profile, else 384000..4320000)");

static int
sysctl_nx789j_prime_max_khz(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)g_prime_max_khz_override;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val != 0 && (val < 384000 || val > 4320000)) {
		return EINVAL;
	}
	if ((uint32_t)val != g_prime_max_khz_override) {
		g_prime_max_khz_override = (uint32_t)val;
		g_cpu_cfg_gen++;
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_prime_max_khz, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_prime_max_khz, "I",
    "NX789J Prime cluster frequency cap in kHz (0=follow profile, else 384000..4320000)");

static int
sysctl_nx789j_cpu_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	extern void psci_smp_idle_stats(uint64_t *c4, uint64_t *cl5, uint64_t *err, int64_t *last_err) __attribute__((weak));
	extern void psci_smp_cl5_detail_stats(uint64_t *c0_cl5, uint64_t *c1_cl5, uint64_t *denied, uint32_t *osi_active) __attribute__((weak));
	extern uint64_t psci_smp_wfi_skips(void) __attribute__((weak));
	extern void redwood_ufs_core0_stats(uint32_t *mode, uint32_t *fb, uint64_t *c4, uint64_t *cl5,
	    uint64_t *sgi, uint64_t *tmr, uint64_t *err, uint64_t *stray, int64_t *last_err) __attribute__((weak));
	extern int hakios_prime_bias_get(void) __attribute__((weak));
	extern uint64_t hakios_prime_cpu_mask(void) __attribute__((weak));
	extern void hakios_prime_sched_stats(uint64_t *to_prime, uint64_t *to_perf, uint64_t *hint_migr) __attribute__((weak));
	char buf[1024];
	uint64_t c4 = 0, cl5 = 0, perr = 0;
	uint64_t cl5_c0 = 0, cl5_c1 = 0, cl5_den = 0;
	uint32_t osi_on = 0, c0_m = 0, c0_fb = 0;
	uint64_t c0_c4 = 0, c0_cl5 = 0, c0_sgi = 0, c0_tmr = 0, c0_err = 0, c0_st = 0;
	int64_t c0_lerr = 0;
	uint64_t wfi_skips = psci_smp_wfi_skips != NULL ? psci_smp_wfi_skips() : 0ULL;
	int64_t lerr = 0;
	int pbias = hakios_prime_bias_get != NULL ? hakios_prime_bias_get() : 0;
	uint64_t pmask = hakios_prime_cpu_mask != NULL ? hakios_prime_cpu_mask() : 0ULL;
	uint64_t p2p = 0, p2e = 0, pmig = 0;

	if (psci_smp_idle_stats != NULL) {
		psci_smp_idle_stats(&c4, &cl5, &perr, &lerr);
	}
	if (psci_smp_cl5_detail_stats != NULL) {
		psci_smp_cl5_detail_stats(&cl5_c0, &cl5_c1, &cl5_den, &osi_on);
	}
	if (redwood_ufs_core0_stats != NULL) {
		redwood_ufs_core0_stats(&c0_m, &c0_fb, &c0_c4, &c0_cl5, &c0_sgi, &c0_tmr, &c0_err, &c0_st, &c0_lerr);
	}
	if (hakios_prime_sched_stats != NULL) {
		hakios_prime_sched_stats(&p2p, &p2e, &pmig);
	}
	int len = snprintf(buf, sizeof(buf),
	    "gov=%u profile=%d perf_khz=%u/%u busy0=%u%% prime_khz=%u/%u busy1=%u%% "
	    "gpu_mhz=%u/%u gbusy=%u%% soc_dc=%d gpu_dc=%d hot_s=%u ddr_ib=%#x "
	    "psci_c4=%llu cl5=%llu cl5_c0=%llu cl5_c1=%llu cl5_den=%llu osi=%u perr=%llu(%lld) wfiskip=%llu "
	    "pbias=%d pmask=%#llx p2p=%llu p2e=%llu pmig=%llu twake=%llu "
	    "c0_m=%u c0_fb=%u c0_c4=%llu c0_cl5=%llu c0_sgi=%llu c0_tmr=%llu c0_err=%llu(%lld) c0_stray=%llu",
	    g_gov_running ? 1u : 0u, g_cpu_profile,
	    g_stat_perf_khz, g_stat_perf_cap_khz, g_stat_perf_busy,
	    g_stat_prime_khz, g_stat_prime_cap_khz, g_stat_prime_busy,
	    g_stat_gpu_mhz, g_stat_gpu_cap_mhz, g_stat_gpu_busy,
	    (int)g_soc_temp_dc, (int)g_gpu_temp_dc, hot_where, g_stat_ddr_ib,
	    c4, cl5, (unsigned long long)cl5_c0, (unsigned long long)cl5_c1,
	    (unsigned long long)cl5_den, osi_on, perr, lerr, (unsigned long long)wfi_skips,
	    pbias, (unsigned long long)pmask,
	    (unsigned long long)p2p, (unsigned long long)p2e, (unsigned long long)pmig,
	    (unsigned long long)__atomic_load_n(&g_stat_touch_wakes, __ATOMIC_RELAXED),
	    c0_m, c0_fb, (unsigned long long)c0_c4, (unsigned long long)c0_cl5,
	    (unsigned long long)c0_sgi, (unsigned long long)c0_tmr,
	    (unsigned long long)c0_err, (long long)c0_lerr, (unsigned long long)c0_st);
	if (len > 0 && (size_t)len < sizeof(buf) - 1u) {
		/* v25: CL5 storm-guard trips + psci_cl5_bright (appended: existing keys keep their order) */
		extern void psci_smp_cl5_guard_stats(uint64_t *trips, uint32_t *bright) __attribute__((weak));
		uint64_t g_trips = 0;
		uint32_t g_bright = 0;
		if (psci_smp_cl5_guard_stats != NULL) {
			psci_smp_cl5_guard_stats(&g_trips, &g_bright);
		}
		int extra = snprintf(buf + len, sizeof(buf) - (size_t)len,
		    " cl5_storm=%llu cl5_bright=%u gavg=%u%% gema=%u%% gov_eff=%d"
		    " batt_dc=%d btherm=%u/%d bslumb=%d/%llu cema=%u/%u qlt=%u",
		    (unsigned long long)g_trips, g_bright,
		    g_stat_gpu_avg_busy, g_stat_gpu_ema_busy, g_gov_eff,
		    (int)g_batt_temp_dc, g_batt_therm_lvl, g_batt_therm_en,
		    g_gpu_bright_slumber,
		    (unsigned long long)__atomic_load_n(&g_stat_gpu_bright_slumbers, __ATOMIC_RELAXED),
		    g_stat_perf_ema, g_stat_prime_ema, g_stat_quiet_light);
		if (extra > 0) {
			len += extra;
		}
	}
	if (len > 0 && (size_t)len < sizeof(buf) - 1u) {
		int extra2 = snprintf(buf + len, sizeof(buf) - (size_t)len,
		    " dem=%u/%u", g_stat_perf_demand_mhz, g_stat_prime_demand_mhz);
		if (extra2 > 0) {
			len += extra2;
		}
	}
	if (len > 0 && (size_t)len < sizeof(buf) - 1u) {
		int extra3 = snprintf(buf + len, sizeof(buf) - (size_t)len,
		    " gslp=%u", g_stat_gov_sleep_ms);
		if (extra3 > 0) {
			len += extra3;
		}
	}
	if (len > 0 && (size_t)len < sizeof(buf) - 1u) {
		extern uint64_t psci_smp_cl5_busy_skips(void) __attribute__((weak));
		extern void psci_smp_w27_stats(uint64_t *c0_den, uint64_t *c1_den, uint64_t *mb_skips) __attribute__((weak));
		extern void psci_smp_w23_stats(uint64_t *short_c4_kept, uint64_t *sib_skips, uint64_t *cool_blocks) __attribute__((weak));
		extern uint64_t psci_smp_cl5_prime_gate_skips(void) __attribute__((weak));
		uint64_t cl5_bsk = (psci_smp_cl5_busy_skips != NULL) ? psci_smp_cl5_busy_skips() : 0ull;
		uint64_t cl5_p1g = (psci_smp_cl5_prime_gate_skips != NULL) ? psci_smp_cl5_prime_gate_skips() : 0ull;
		uint64_t cl5_d0 = 0ull, cl5_d1 = 0ull, cl5_mb = 0ull;
		uint64_t cl5_sh = 0ull, cl5_sib = 0ull, cl5_cb = 0ull;
		if (psci_smp_w27_stats != NULL) {
			psci_smp_w27_stats(&cl5_d0, &cl5_d1, &cl5_mb);
		}
		if (psci_smp_w23_stats != NULL) {
			psci_smp_w23_stats(&cl5_sh, &cl5_sib, &cl5_cb);
		}
		int extra4 = snprintf(buf + len, sizeof(buf) - (size_t)len,
		    " cl5_bo=%u/%llu td_ign=%llu cl5_inh=%u/%llu pr_damp=%llu dcl5_inh=%u/%llu tpress=%d bcap=%llu ddr_st=%llu cl5_d01=%llu/%llu cl5_mb=%llu batt_cap=%d cl5_sib=%llu cl5_sh=%llu cl5_p1g=%llu",
		    g_stat_cl5_backoff_lvl,
		    (unsigned long long)__atomic_load_n(&g_stat_cl5_backoff_trips, __ATOMIC_RELAXED),
		    (unsigned long long)__atomic_load_n(&g_stat_touch_dark_ignored, __ATOMIC_RELAXED),
		    g_stat_cl5_busy_inh, (unsigned long long)cl5_bsk,
		    (unsigned long long)__atomic_load_n(&g_stat_prime_ramp_damps, __ATOMIC_RELAXED),
		    g_stat_dark_cl5_inh,
		    (unsigned long long)__atomic_load_n(&g_stat_dark_cl5_trips, __ATOMIC_RELAXED),
		    g_thermal_pressure,
		    (unsigned long long)__atomic_load_n(&g_stat_boot_therm_caps, __ATOMIC_RELAXED),
		    (unsigned long long)__atomic_load_n(&g_stat_ddr_steps, __ATOMIC_RELAXED),
		    (unsigned long long)cl5_d0, (unsigned long long)cl5_d1, (unsigned long long)cl5_mb,
		    (int)g_batt_cap_c, (unsigned long long)cl5_sib, (unsigned long long)cl5_sh,
		    (unsigned long long)cl5_p1g);
		if (extra4 > 0) {
			len += extra4;
		}
	}
	if (len > 0 && (size_t)len < sizeof(buf) - 1u) {
		extern void hakios_prime_sched_stats_w46(uint64_t *compute_mig, uint32_t *compute_burst) __attribute__((weak));
		uint64_t cmig = 0ull;
		uint32_t scbst = 0u;
		if (hakios_prime_sched_stats_w46 != NULL) {
			hakios_prime_sched_stats_w46(&cmig, &scbst);
		}
		int extra5 = snprintf(buf + len, sizeof(buf) - (size_t)len,
		    " cbst=%u/%u cmig=%llu pmax=%u ptbo=%u/%d ddrpk=%#x dcap=%llu/%d gbr=%u",
		    g_stat_compute_burst, scbst, (unsigned long long)cmig,
		    g_stat_prime_max_opp_khz,
		    __atomic_load_n(&g_stat_prime_turbo_hits, __ATOMIC_RELAXED),
		    g_prime_turbo_en, g_ddr_peak_ib,
		    (unsigned long long)__atomic_load_n(&g_stat_dark_caps, __ATOMIC_RELAXED),
		    g_dark_cap_en, g_stat_gpu_bridge);
		if (extra5 > 0) {
			len += extra5;
		}
	}
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cpu_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_cpu_stats, "A", "NX789J CPU/GPU DVFS, TSENS and PSCI idle telemetry");

static int
sysctl_nx789j_gov_eff(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_gov_eff;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 2) {
		return EINVAL;
	}
	g_gov_eff = val;
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gov_eff, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_gov_eff, "I",
    "NX789J bright-screen DVFS efficiency mode (0=v27 legacy, 1=v28/v54 balanced default, 2=eco)");

static int
sysctl_nx789j_gpu_bright_slumber(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_gpu_bright_slumber;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 2) {
		return EINVAL;
	}
	g_gpu_bright_slumber = val;
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_bright_slumber, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_gpu_bright_slumber, "I",
    "NX789J bright-screen true-idle GPU power saving (0=off, 1=idle_bw only, 2=idle_bw+IFPC slumber)");

static int
sysctl_nx789j_batt_therm(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_batt_therm_en;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	g_batt_therm_en = val;
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_batt_therm, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_batt_therm, "I",
    "NX789J closed-loop battery/chassis thermal throttling (0=off, 1=on)");

static int
sysctl_nx789j_cl5_backoff(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_cl5_backoff_en;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	g_cl5_backoff_en = val;
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cl5_backoff, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_cl5_backoff, "I",
    "NX789J Wave-22 bright-screen CL5 DENIED-storm hysteresis backoff (0=off, 1=on)");

static int
sysctl_nx789j_prime_turbo(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_prime_turbo_en;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	g_prime_turbo_en = val;
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_prime_turbo, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_prime_turbo, "I",
    "NX789J Wave-47 cool 1T Prime >hw_sustained 4.32 GHz turbo (0=4.09G cap, 1=4.32G cool 1T)");

static int
sysctl_nx789j_ddr_peak_ib(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)g_ddr_peak_ib;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < (int)DADA_DDR_PEAK_MIN_IB_W47 || val > (int)DADA_DDR_PEAK_MAX_IB_W47) {
		return EINVAL;
	}
	g_ddr_peak_ib = (uint32_t)val;
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_ddr_peak_ib, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_ddr_peak_ib, "I",
    "NX789J Wave-47 peak MC0/SH0 BCM IB vote under heavy compute/GPU burst (0x2000..0x3fff)");

static int
sysctl_nx789j_dark_cap(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_dark_cap_en;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	g_dark_cap_en = val;
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_dark_cap, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_dark_cap, "I",
    "NX789J Wave-49 dark-standby Oryon CPU frequency efficiency ceiling (0=off, 1=1.79/1.96G sweet spot)");

static int
sysctl_nx789j_gpu_therm_v78(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = __atomic_load_n(&g_gpu_therm_v78, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	__atomic_store_n(&g_gpu_therm_v78, val, __ATOMIC_RELEASE);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_therm_v78, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_gpu_therm_v78, "I",
    "NX789J v78 SM8750-aligned GPU thermal envelope, sustained bridge, DDR & tpress (0=v68/v70 legacy, 1=on)");

static int
sysctl_nx789j_gpu_feed_floor(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = __atomic_load_n(&g_gpu_feed_floor, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	__atomic_store_n(&g_gpu_feed_floor, val, __ATOMIC_RELEASE);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_feed_floor, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_gpu_feed_floor, "I",
    "NX789J v78 GPU-sustained CPU submission-feed floor (0=w23e legacy, 1=on)");

static int
sysctl_nx789j_therm_smooth(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = __atomic_load_n(&g_therm_smooth_w66, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	__atomic_store_n(&g_therm_smooth_w66, val, __ATOMIC_RELEASE);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_therm_smooth, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_therm_smooth, "I",
    "NX789J Wave-66 stock-aligned 6-tier smooth thermal envelope & 500ms cap slew glider (0=w30 legacy, 1=on)");

static int
sysctl_nx789j_bg_prime_iso(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	extern int hakios_bg_prime_iso_get(void) __attribute__((weak));
	extern void hakios_bg_prime_iso_set(int mode) __attribute__((weak));
	int val = (hakios_bg_prime_iso_get != NULL) ? hakios_bg_prime_iso_get() : 0;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	if (hakios_bg_prime_iso_set == NULL) {
		return ENXIO;
	}
	hakios_bg_prime_iso_set(val);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bg_prime_iso, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bg_prime_iso, "I",
    "NX789J Wave-66 strict background-thread (pri<=20) Prime core isolation (0=off, 1=on)");

static int
sysctl_nx789j_therm_w66_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	extern int hakios_bg_prime_iso_get(void) __attribute__((weak));
	extern void hakios_bg_sched_stats_w66(uint64_t *bg_prime_blk) __attribute__((weak));
	char buf[384];
	int fan_now = (redwood_rm_fan_active_duty != NULL) ? redwood_rm_fan_active_duty() : 0;
	int bg_iso = (hakios_bg_prime_iso_get != NULL) ? hakios_bg_prime_iso_get() : 0;
	uint64_t bg_pblk = 0ull;
	if (hakios_bg_sched_stats_w66 != NULL) {
		hakios_bg_sched_stats_w66(&bg_pblk);
	}
	int len = snprintf(buf, sizeof(buf),
	    "smooth=%d tier=%u/6 blvl=%u batt_dc=%d soc_dc=%d gpu_dc=%d fan=%d prof=%d gbr=%u "
	    "slew_p0=%u slew_p1=%u slew_g=%u slew_steps=%llu dark_p2=%llu bg_iso=%d bg_pblk=%llu",
	    __atomic_load_n(&g_therm_smooth_w66, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_stat_therm_tier_w66, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_batt_therm_lvl, __ATOMIC_RELAXED),
	    (int)g_batt_temp_dc, (int)g_soc_temp_dc, (int)g_gpu_temp_dc, fan_now,
	    g_cpu_profile, g_stat_gpu_bridge,
	    __atomic_load_n(&g_stat_slew_p0_khz_w66, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_stat_slew_p1_khz_w66, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_stat_slew_gpu_mhz_w66, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&g_stat_slew_steps_w66, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&g_stat_dark_p2_caps_w66, __ATOMIC_RELAXED),
	    bg_iso, (unsigned long long)bg_pblk);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_therm_w66_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_therm_w66_stats, "A",
    "NX789J Wave-66 smooth 6-tier gaming thermal & background Prime isolation telemetry");

static int
sysctl_nx789j_game_pace(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = __atomic_load_n(&g_game_pace_w73, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	__atomic_store_n(&g_game_pace_w73, val, __ATOMIC_RELEASE);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_game_pace, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_game_pace, "I",
    "NX789J Wave-73 frame-paced 30/60/90/120 FPS gaming efficiency governor (0=legacy v78/w66, 1=on)");

static int
sysctl_nx789j_game_pace_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[320];
	uint32_t fps10 = __atomic_load_n(&g_stat_gp_fps10_w73, __ATOMIC_RELAXED);
	int len = snprintf(buf, sizeof(buf),
	    "en=%d cap_idx=%u cap_mhz=%u band=%u fps=%u.%u wait_us=%u gema=%u "
	    "ddr_ib=%#x batt_dc=%d tier=%u/6 ddr_saved=%llu cpu_saved=%llu rel=%llu",
	    __atomic_load_n(&g_game_pace_w73, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_stat_gp_cap_idx_w73, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_stat_gp_cap_mhz_w73, __ATOMIC_RELAXED),
	    __atomic_load_n(&g_stat_gp_band_w73, __ATOMIC_RELAXED),
	    fps10 / 10u, fps10 % 10u,
	    __atomic_load_n(&g_stat_gp_wait_us_w73, __ATOMIC_RELAXED),
	    g_stat_gpu_ema_busy, g_stat_ddr_ib, (int)g_batt_temp_dc,
	    __atomic_load_n(&g_stat_therm_tier_w66, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&g_stat_gp_ddr_saved_w73, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&g_stat_gp_cpu_saved_w73, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&g_stat_gp_releases_w73, __ATOMIC_RELAXED));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_game_pace_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_game_pace_stats, "A",
    "NX789J Wave-73 frame-paced gaming GPU/DDR/CPU efficiency telemetry");

static int
sysctl_nx789j_cpu_full_headroom(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = __atomic_load_n(&g_cpu_full_headroom_w80, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	__atomic_store_n(&g_cpu_full_headroom_w80, val, __ATOMIC_RELEASE);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cpu_full_headroom, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_cpu_full_headroom, "I",
    "NX789J Wave-80 generic on-demand CPU full headroom & pure-CPU DDR preservation (0=legacy, 1=on)");

static int
sysctl_nx789j_cpu_headroom_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[288];
	int fan_now = (redwood_rm_fan_active_duty != NULL) ? redwood_rm_fan_active_duty() : 0;
	int len = snprintf(buf, sizeof(buf),
	    "en=%d prof=%d cbst=%u p0=%u/%u p1=%u/%u ddr_ib=%#x fan=%d soc_dc=%d batt_dc=%d "
	    "tier=%u/6 p0_u=%llu p1_u=%llu ddr_kept=%llu",
	    __atomic_load_n(&g_cpu_full_headroom_w80, __ATOMIC_RELAXED),
	    g_cpu_profile, g_stat_compute_burst,
	    g_stat_perf_khz, g_stat_perf_cap_khz,
	    g_stat_prime_khz, g_stat_prime_cap_khz,
	    g_stat_ddr_ib, fan_now, (int)g_soc_temp_dc, (int)g_batt_temp_dc,
	    __atomic_load_n(&g_stat_therm_tier_w66, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&g_stat_w80_perf_unlocks, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&g_stat_w80_prime_unlocks, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&g_stat_w80_ddr_kept, __ATOMIC_RELAXED));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cpu_headroom_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_cpu_headroom_stats, "A",
    "NX789J Wave-80 generic on-demand CPU full headroom & pure-CPU DDR telemetry");

/*
 * Wave-25 kern.redwood.thermal* compatibility sysctls for SM8750 (replaces SM7325 redwood_thermal.c):
 *   - kern.redwood.thermal_pressure (RD, 0..4): live iOS OSThermalPressureLevel from TSENS + battery.
 *   - kern.redwood.thermal (RD, string): live thermal summary table (powers `thermald show`).
 *   - kern.redwood.thermal_running (RW, default 0): kept 0 by default so legacy /redwood/bin/thermald
 *     (which polls usleep(1000000) = 1 Hz unconditionally even in dark standby) does not add 3600/h
 *     dark wakeups; can be toggled to 1 live via sysctl if user explicitly starts thermald forwarding.
 */
SYSCTL_DECL(_kern_redwood);

static int
sysctl_kern_redwood_thermal_running(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_thermal_running;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	g_thermal_running = val;
	return 0;
}

SYSCTL_PROC(_kern_redwood, OID_AUTO, thermal_running, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_kern_redwood_thermal_running, "I",
    "SM8750 thermald daemon opt-in (0=passive kernel-only zero-wakeup default, 1=enable 1Hz thermald)");

static int
sysctl_kern_redwood_thermal_pressure(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = g_thermal_pressure;
	return sysctl_handle_int(oidp, &val, 0, req);
}

SYSCTL_PROC(_kern_redwood, OID_AUTO, thermal_pressure, CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_kern_redwood_thermal_pressure, "I",
    "SM8750 iOS thermal pressure level (0=nominal, 1=moderate, 2=heavy, 3=trapping, 4=sleeping)");

static int
sysctl_kern_redwood_thermal(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	static const char *const pnames[5] = { "nominal", "moderate", "heavy", "trapping", "sleeping" };
	char buf[384];
	int p = g_thermal_pressure;
	if (p < 0 || p > 4) {
		p = 0;
	}
	int len = snprintf(buf, sizeof(buf),
	    "sm8750 thermal (governor=%u, thermal_running=%d)\n"
	    "  pressure: %d (%s)\n"
	    "  soc_hottest: %d.%d C (sensor %u), gpu: %d.%d C, batt: %d.%d C (L%u)\n"
	    "  perf: %u/%u kHz, prime: %u/%u kHz, gpu: %u/%u MHz, boot_caps: %llu\n",
	    g_gov_running ? 1u : 0u, g_thermal_running,
	    p, pnames[p],
	    (int)(g_soc_temp_dc / 10), (int)((g_soc_temp_dc < 0 ? -g_soc_temp_dc : g_soc_temp_dc) % 10), hot_where,
	    (int)(g_gpu_temp_dc / 10), (int)((g_gpu_temp_dc < 0 ? -g_gpu_temp_dc : g_gpu_temp_dc) % 10),
	    (int)(g_batt_temp_dc / 10), (int)((g_batt_temp_dc < 0 ? -g_batt_temp_dc : g_batt_temp_dc) % 10),
	    g_batt_therm_lvl,
	    g_stat_perf_khz, g_stat_perf_cap_khz,
	    g_stat_prime_khz, g_stat_prime_cap_khz,
	    g_stat_gpu_mhz, g_stat_gpu_cap_mhz,
	    (unsigned long long)__atomic_load_n(&g_stat_boot_therm_caps, __ATOMIC_RELAXED));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_kern_redwood, OID_AUTO, thermal, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_kern_redwood_thermal, "A",
    "SM8750 live thermal sensor & governor pressure summary (thermald show)");

void hakios_dada_cpu_init(void);

void
hakios_dada_cpu_init(void)
{
	uint32_t stage = 0;
	thread_t thread;

	{
		bool has_stage = PE_parse_boot_argn("dadacpu", &stage, sizeof(stage));
		stage = dada_cpu_stage_resolve(has_stage, stage, is_nx789j_board());
	}
	(void)PE_parse_boot_argn("dadamemlat", &memlat_on, sizeof(memlat_on));
	if (stage == 0 && memlat_on == 0) {
		return;
	}
	if (kernel_thread_start(cpu_thread, (void *)(uintptr_t)stage, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
