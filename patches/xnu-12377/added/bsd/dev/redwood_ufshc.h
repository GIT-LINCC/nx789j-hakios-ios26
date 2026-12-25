/*
 * The kernel's own UFS driver (redwood_ufshc.c), as redwood_ufs.c uses it.
 */
#ifndef _REDWOOD_UFSHC_H_
#define _REDWOOD_UFSHC_H_

#include <stdbool.h>
#include <stdint.h>

/*
 * NX789J (SM8750) LUN 0 "unixnu" [14 GiB, 32 GiB) compile-time hard-locked
 * native writable window for /dev/ufs_var (Milestone S4, 18.0 GiB HFSX):
 *   unixnu start LBA on LUN 0: 115,482,368 (4 KiB blocks, 32 GiB total)
 *   [14 GiB, 32 GiB) rel:      [3,670,016, 8,388,608) (4,718,592 blocks = 18.0 GiB)
 *   [14 GiB, 32 GiB) abs:      [119,152,384, 123,870,976)
 * Strictly past [0, 14 GiB) expanded read-only system-full.apfs and strictly
 * inside verified LUN 0 unixnu (sda13); never touches Android userdata, Slot B, or LUN 5.
 */
#define UFSHC_NX_UNIXNU_FIRST      115482368ULL
#define UFSHC_NX_VAR_REL_FIRST     3670016ULL
#define UFSHC_NX_VAR_REL_END       8388608ULL
#define UFSHC_NX_VAR_ABS_FIRST     (UFSHC_NX_UNIXNU_FIRST + UFSHC_NX_VAR_REL_FIRST)
#define UFSHC_NX_VAR_ABS_END       (UFSHC_NX_UNIXNU_FIRST + UFSHC_NX_VAR_REL_END)
#define UFSHC_NX_VAR_BLOCKS        (UFSHC_NX_VAR_ABS_END - UFSHC_NX_VAR_ABS_FIRST)
#define UFSHC_NX_VAR_BYTES         (UFSHC_NX_VAR_BLOCKS * 4096ULL)

/*
 * Dedicated LUN 0 "unixnu_var" compile-time envelope (strictly past system/persist/
 * super/metadata/rawdump LBA < 4,350,760 and strictly before RO unixnu [115,482,368..)):
 * keeps [115,482,368, 119,152,384) (system-full.apfs) permanently unwritable in all modes.
 */
#define UFSHC_NX_DEDVAR_MIN_FIRST  4350760ULL
#define UFSHC_NX_DEDVAR_MIN_BLOCKS 1048576ULL          /* 4.0 GiB minimum */
#define UFSHC_NX_DEDVAR_MAX_BLOCKS 134217728ULL        /* 512.0 GiB maximum */

/* what the loader's page says about it (struct loader_block's native sections) */
struct ufshc_loader {
	uint64_t hc_pa;                         /* the controller's registers; 0: not offered */
	uint64_t area_pa;                       /* the loader's memory for this kernel's list and command descriptors */
	uint32_t area_size, ucd_offset, ucd_size, slots;
	uint32_t uefi_lo, uefi_hi;              /* UEFI's list */
	volatile uint32_t *take_back;           /* the loader's: it takes the controller back, send nothing more */
	volatile uint32_t *list_in;             /* this kernel's: its list is in */
	uint32_t *switched_in, *switched_out;
	volatile uint32_t *cnr_at_switch;       /* this kernel's: UTRLCNR when its list went in */
};

bool ufshc_probe(const struct ufshc_loader *loader, bool only);
bool ufshc_available(void);
void ufshc_set_luns(uint32_t mask);
bool ufshc_set_write_window(uint8_t lun, uint64_t abs_first, uint64_t abs_end);
void ufshc_disarm_write_window(void);
bool ufshc_write_armed(void);
uint32_t ufshc_slot_buffer_bytes(void);
int ufshc_switch_in(bool prove);
int ufshc_switch_out(const char *why);
bool ufshc_list_in(void);
int ufshc_read(uint8_t lun, uint64_t offset, uint8_t *dst, uint64_t len);
int ufshc_write(uint8_t lun, uint64_t offset, const uint8_t *src, uint64_t len);
int ufshc_sync(uint8_t lun);
void ufshc_report(const char *when);
void ufshc_power_init(void);
void ufshc_power_io_begin(void);
void ufshc_power_io_end(void);
void ufshc_power_quiesce(void);
bool ufshc_v24_on_io_error(uint64_t status);
void redwood_ufs_quiesce(void);

#endif
