/*
 * hakios_soc.c -- multi-device SM8750 hardware facts (nx789j, dada, dodge)
 *
 * Addresses verified against H:\unixnu-refs\device-dump\nx789j-stock.dts
 * and device trees for dada / dodge.
 */

#include <mach/machine/vm_types.h>
#include <mach/machine.h>
#include <kern/startup.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <sys/types.h>

#include "hakios_soc.h"

const struct hakios_soc_facts hakios_soc_nx789j_facts = {
	.name = "sm8750",
	.device_names = (const char *const[]){ "nx789j", "dada", "dodge", "pakala", "sm8750", NULL },

	.soc_base = 0x00400000UL,
	.gic_dist = 0x16000000UL,
	.gic_redist = 0x16080000UL,
	.gic_redist_size = 0x200000UL,
	.gic_redist_stride = 0x40000UL,

	.cores = 8,
	.core_shift = 8,

	.smem_phys = 0x81d00000UL,
	.smem_size = 0x200000UL,
	.cmd_db_phys = 0x81c60000UL,
	.adsp_phys = 0x03000000UL,
	.adsp_memory = 0x9ee00000UL,
	.adsp_memory_size = 0x03a80000UL,   /* nx789j-stock.dts: adspslpi_region@9ee00000 */
	.ipcc_phys = 0x00406000UL,
	.rsc_phys = 0x16520000UL,          /* rsc@16500000 drv-2 */

	.ufs_hc_phys = 0x01d84000UL,
	.apps_smmu_phys = 0x15000000UL,
	.aoss_phys = 0x0c300000UL,
};

const struct hakios_soc_facts hakios_soc_dada_facts = {
	.name = "sm8750",
	.device_names = (const char *const[]){ "nx789j", "dada", "dodge", "pakala", "sm8750", NULL },

	.soc_base = 0x00400000UL,
	.gic_dist = 0x16000000UL,
	.gic_redist = 0x16080000UL,
	.gic_redist_size = 0x200000UL,
	.gic_redist_stride = 0x40000UL,

	.cores = 8,
	.core_shift = 8,

	.smem_phys = 0x81d00000UL,
	.smem_size = 0x200000UL,
	.cmd_db_phys = 0x81c60000UL,
	.adsp_phys = 0x03000000UL,
	.adsp_memory = 0x9ee00000UL,
	.adsp_memory_size = 0x04580000UL,
	.ipcc_phys = 0x00406000UL,
	.rsc_phys = 0x16520000UL,

	.ufs_hc_phys = 0x01d84000UL,
	.apps_smmu_phys = 0x15000000UL,
	.aoss_phys = 0x0c300000UL,
};

const struct hakios_soc_facts hakios_soc_dodge_facts = {
	.name = "sm8750",
	.device_names = (const char *const[]){ "nx789j", "dada", "dodge", "pakala", "sm8750", NULL },

	.soc_base = 0x00400000UL,
	.gic_dist = 0x16000000UL,
	.gic_redist = 0x16080000UL,
	.gic_redist_size = 0x200000UL,
	.gic_redist_stride = 0x40000UL,

	.cores = 8,
	.core_shift = 8,

	.smem_phys = 0x81d00000UL,
	.smem_size = 0x200000UL,
	.cmd_db_phys = 0x81c60000UL,
	.adsp_phys = 0x03000000UL,
	.adsp_memory = 0x9ee00000UL,
	.adsp_memory_size = 0x05080000UL,
	.ipcc_phys = 0x00406000UL,
	.rsc_phys = 0x16520000UL,

	.ufs_hc_phys = 0x01d84000UL,
	.apps_smmu_phys = 0x15000000UL,
	.aoss_phys = 0x0c300000UL,
};

static const struct hakios_soc_device hakios_devices[] = {
	{
		.name = "nx789j",
		.model = "nubia RedMagic 10 Pro (NX789J)",
		.facts = &hakios_soc_nx789j_facts,
		.panel_width = 1216, .panel_height = 2688,
		.touch_chip = "GT9916",
		.gpu_model = "Adreno830v2",
		.project = "NX789J",
	},
	{
		.name = "dodge",
		.model = "OnePlus 13 (PJZ110)",
		.facts = &hakios_soc_dodge_facts,
		.panel_width = 1440, .panel_height = 3168,
		.touch_chip = "S3910",
		.gpu_model = "Adreno830v2",
		.project = "23821",
	},
	{
		.name = "dada",
		.model = "Xiaomi 15",
		.facts = &hakios_soc_dada_facts,
		.panel_width = 1200, .panel_height = 2670,
		.touch_chip = NULL,
		.gpu_model = NULL,
		.project = NULL,
	},
};

static const char *hakios_soc_device_name;
static const struct hakios_soc_facts *hakios_soc_current;
static bool hakios_soc_read;

static const char *
hakios_soc_read_device_type(void)
{
	DTEntry entry;
	void const *value = NULL;
	unsigned int size = 0;

	if (kSuccess != SecureDTLookupEntry(0, "/arm-io", &entry))
		return NULL;
	if (kSuccess != SecureDTGetProperty(entry, "device_type", &value, &size))
		return NULL;
	if (value == NULL || size == 0 || size > 63)
		return NULL;

	static char buf[64];
	memcpy(buf, value, size);
	buf[size] = '\0';
	return buf;
}

/* ---- Pure v58-w7 NX789J SoC panel-geometry matcher (host-testable, FP_ARITH=0) --------------- */
static inline bool
hakios_soc_panel_geom_matches(uint32_t dev_w, uint32_t dev_h, uint64_t vid_w, uint64_t vid_h)
{
	return vid_w > 0ull && vid_h > 0ull &&
	    vid_w <= 65535ull && vid_h <= 65535ull &&
	    (uint32_t)vid_w == dev_w && (uint32_t)vid_h == dev_h;
}
/* ---- End pure v58-w7 NX789J SoC panel-geometry matcher --------------------------------------- */

__startup_func
static void
hakios_soc_init(void)
{
	if (hakios_soc_read)
		return;
	hakios_soc_read = true;

	const char *name = hakios_soc_read_device_type();
	if (name == NULL) {
		uint32_t fbw = 0, fbh = 0;
		if (PE_parse_boot_argn("nx789j", NULL, 0) != 0)
			name = "nx789j";
		else if (PE_parse_boot_argn("dada", NULL, 0) != 0)
			name = "dada";
		else if (PE_parse_boot_argn("dodge", NULL, 0) != 0)
			name = "dodge";
		else if (PE_parse_boot_argn("fbwidth", &fbw, sizeof(fbw)) &&
		    PE_parse_boot_argn("fbheight", &fbh, sizeof(fbh))) {
			for (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++) {
				if (hakios_devices[i].panel_width == fbw && hakios_devices[i].panel_height == fbh) {
					name = hakios_devices[i].name;
					break;
				}
			}
		} else if (PE_state.video.v_width > 0 && PE_state.video.v_height > 0) {
			for (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++) {
				if (hakios_soc_panel_geom_matches(hakios_devices[i].panel_width,
				    hakios_devices[i].panel_height,
				    (uint64_t)PE_state.video.v_width,
				    (uint64_t)PE_state.video.v_height)) {
					name = hakios_devices[i].name;
					break;
				}
			}
		}
	}

	if (name != NULL) {
		for (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++) {
			if (strcmp(hakios_devices[i].name, name) == 0) {
				hakios_soc_device_name = hakios_devices[i].name;
				hakios_soc_current = hakios_devices[i].facts;
				printf("hakios: this is the %s (%s)\n", hakios_soc_device_name,
				    hakios_devices[i].model);
				return;
			}
		}
		printf("hakios: unknown device \"%s\": no hardware facts for it\n", name);
		return;
	}

	printf("hakios: no device identity in the device tree\n");
}

const char *
hakios_soc_device(void)
{
	hakios_soc_init();
	return hakios_soc_device_name;
}

const struct hakios_soc_facts *
hakios_soc_facts(void)
{
	hakios_soc_init();
	return hakios_soc_current;
}

bool
hakios_soc_is_sm8750(void)
{
	hakios_soc_init();
	return hakios_soc_current != NULL && strcmp(hakios_soc_current->name, "sm8750") == 0;
}

const struct hakios_soc_device *
hakios_soc_device_info(void)
{
	hakios_soc_init();
	if (hakios_soc_device_name == NULL)
		return NULL;
	for (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++)
		if (strcmp(hakios_devices[i].name, hakios_soc_device_name) == 0)
			return &hakios_devices[i];
	return NULL;
}
