/*
 * SM8750 Qualcomm Spectra Titan 980 dual-ICP hardware bring-up & HFI driver for NX789J:
 *   - icp0@0x0ac06000 (CAMERA_ICP.mbn,   PAS 0x21, 0x9b300000 8 MiB) -> IPE680 (0x0ac42000)
 *   - icp1@0x0ac16000 (CAMERA_ICP_1.mbn, PAS 0x32, 0x9bb00000 8 MiB) -> OFE    (0x0ac2a000)
 *   - Pure integer kernel code (FP_ARITH=0), host ASan+UBSan testable.
 */
#include "nx789j_spectra_private.h"

#define SPECTRA_SCM_PAS_INIT_IMAGE      0x42000201ULL
#define SPECTRA_SCM_PAS_MEM_SETUP       0x42000202ULL
#define SPECTRA_SCM_PAS_AUTH_AND_RESET  0x42000205ULL
#define SPECTRA_SCM_PAS_SHUTDOWN        0x42000206ULL
#define SPECTRA_SCM_INTERRUPTED         1ULL

/* SMMU Stage-1 PTE flags (MAIR0 = 0xf404ff44: idx0=NC, idx1=WBWA, idx2=Device-nGnRE) */
#define SPECTRA_PTE_TABLE               3ULL
#define SPECTRA_PTE_ADDR_MASK           0x0000fffffffff000ULL
#define SPECTRA_PTE_NORMAL_NC           (3ULL | (1ULL << 6) | (0ULL << 2) | (3ULL << 8) | (1ULL << 10) | (1ULL << 11))
#define SPECTRA_PTE_NORMAL_WB           (3ULL | (1ULL << 6) | (1ULL << 2) | (3ULL << 8) | (1ULL << 10) | (1ULL << 11))
#define SPECTRA_PTE_DEVICE_XN           (3ULL | (1ULL << 6) | (2ULL << 2) | (1ULL << 10) | (1ULL << 11) | (3ULL << 53))

static uint16_t
sp_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t
sp_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t
sp_le64(const uint8_t *p)
{
	return (uint64_t)sp_le32(p) | ((uint64_t)sp_le32(p + 4) << 32);
}

/* ---- Pure host-testable MBN parser, overlap-safe loader & HFI ring logic -------------------- */

bool
spectra_mbn_parse(const uint8_t *data, size_t size, struct spectra_mbn_image *img)
{
	uint64_t phoff = 0, max_end = 0;
	uint16_t ehsize = 0, phentsize = 0, phnum = 0;
	bool is64 = false, hash_found = false;

	if (data == NULL || img == NULL || size < 64 ||
	    memcmp(data, "\177ELF", 4) != 0 || data[5] != 1) {
		return false;
	}
	memset(img, 0, sizeof(*img));
	img->min_paddr = ~0ULL;

	if (data[4] == 1) {
		is64 = false;
		phoff = sp_le32(data + 28);
		ehsize = sp_le16(data + 40);
		phentsize = sp_le16(data + 42);
		phnum = sp_le16(data + 44);
		if (ehsize != 52 || phentsize != 32) {
			return false;
		}
	} else if (data[4] == 2) {
		is64 = true;
		phoff = sp_le64(data + 32);
		ehsize = sp_le16(data + 52);
		phentsize = sp_le16(data + 54);
		phnum = sp_le16(data + 56);
		if (ehsize != 64 || phentsize != 56) {
			return false;
		}
	} else {
		return false;
	}

	if (phnum < 2 || phnum > 64 || phoff < ehsize || phoff + (uint64_t)phnum * phentsize > size) {
		return false;
	}
	const uint8_t *ph0 = data + phoff;
	img->header_size = is64 ? (uint32_t)sp_le64(ph0 + 32) : sp_le32(ph0 + 16);
	if (img->header_size < phoff + (uint32_t)phnum * phentsize || img->header_size > size) {
		return false;
	}

	for (uint16_t i = 1; i < phnum; i++) {
		const uint8_t *ph = data + phoff + (size_t)i * phentsize;
		uint32_t type = sp_le32(ph);
		uint32_t flags = is64 ? sp_le32(ph + 4) : sp_le32(ph + 24);
		uint64_t off = is64 ? sp_le64(ph + 8) : sp_le32(ph + 4);
		uint64_t paddr = is64 ? sp_le64(ph + 24) : sp_le32(ph + 12);
		uint64_t filesz = is64 ? sp_le64(ph + 32) : sp_le32(ph + 16);
		uint64_t memsz = is64 ? sp_le64(ph + 40) : sp_le32(ph + 20);

		if ((flags & 0x07000000u) == 0x02000000u) {
			if (hash_found || filesz == 0 || off + filesz > size) {
				return false;
			}
			img->hash_off = (uint32_t)off;
			img->hash_size = (uint32_t)filesz;
			hash_found = true;
			continue;
		}
		if (type != 1u || memsz == 0) {
			continue;
		}
		if (img->seg_count >= SPECTRA_MBN_MAX_SEGS || filesz > memsz ||
		    off + filesz > size || memsz > SPECTRA_ICP_MEM_SIZE) {
			return false;
		}
		struct spectra_mbn_seg *s = &img->segs[img->seg_count++];
		s->file_off = (uint32_t)off;
		s->file_sz = (uint32_t)filesz;
		s->paddr = paddr;
		s->mem_sz = (uint32_t)memsz;
		if (paddr < img->min_paddr) {
			img->min_paddr = paddr;
		}
		if (paddr + memsz > max_end) {
			max_end = paddr + memsz;
		}
	}

	if (!hash_found || img->seg_count == 0 || (img->min_paddr & 0xfffULL) != 0 ||
	    img->header_size + img->hash_size > SPECTRA_MBN_META_MAX || max_end <= img->min_paddr) {
		return false;
	}
	uint64_t span = ((max_end + 0xfffULL) & ~0xfffULL) - img->min_paddr;
	if (span == 0 || span > SPECTRA_ICP_MEM_SIZE) {
		return false;
	}
	img->total_mem_size = (uint32_t)span;
	return true;
}

void
spectra_mbn_load_buffer(uint8_t *dst_carveout, size_t carveout_sz,
    const uint8_t *fw_data, const struct spectra_mbn_image *img)
{
	if (dst_carveout == NULL || fw_data == NULL || img == NULL ||
	    img->total_mem_size > carveout_sz) {
		return;
	}
	/*
	 * Zero the entire image span FIRST, then copy only file-backed segments.
	 * CAMERA_ICP*.mbn places ph[17]/ph[18] (code/data at 0x33003c+) inside
	 * ph[12]'s zero-filled BSS span (0x330000, memsz=0xe3d4), so per-segment
	 * BSS zeroing in arbitrary order would corrupt overlapping payloads.
	 */
	memset(dst_carveout, 0, img->total_mem_size);
	for (uint32_t i = 0; i < img->seg_count; i++) {
		const struct spectra_mbn_seg *s = &img->segs[i];
		if (s->file_sz == 0) {
			continue;
		}
		uint64_t at = s->paddr - img->min_paddr;
		if (at + s->file_sz <= carveout_sz) {
			memcpy(dst_carveout + at, fw_data + s->file_off, s->file_sz);
		}
	}
}

void
spectra_hfi_qtbl_setup(uint8_t *hfi_base_va, uint32_t hfi_base_iova)
{
	struct spectra_hfi_qtbl *qtbl = (struct spectra_hfi_qtbl *)(hfi_base_va + SPECTRA_HFI_OFF_QTBL);
	struct spectra_sfr_buf *sfr = (struct spectra_sfr_buf *)(hfi_base_va + SPECTRA_HFI_OFF_SFR);

	memset(hfi_base_va + SPECTRA_HFI_OFF_QTBL, 0, SPECTRA_HFI_TOTAL_BYTES - SPECTRA_HFI_OFF_QTBL);

	qtbl->q_tbl_hdr.qtbl_version = 0xffffffffu;
	qtbl->q_tbl_hdr.qtbl_size = (uint32_t)sizeof(struct spectra_hfi_qtbl);
	qtbl->q_tbl_hdr.qtbl_qhdr0_offset = (uint32_t)offsetof(struct spectra_hfi_qtbl, q_hdr);
	qtbl->q_tbl_hdr.qtbl_qhdr_size = (uint32_t)sizeof(struct spectra_hfi_q_hdr);
	qtbl->q_tbl_hdr.qtbl_num_q = SPECTRA_ACTIVE_HFI_QUEUES;
	qtbl->q_tbl_hdr.qtbl_num_active_q = SPECTRA_ACTIVE_HFI_QUEUES;

	/* Q_CMD (Host -> FW, INTR_MODE matching cam_hfi_init(event_driven_mode=0)) */
	struct spectra_hfi_q_hdr *cmd_q = &qtbl->q_hdr[SPECTRA_Q_CMD];
	cmd_q->qhdr_status = 1u;
	cmd_q->qhdr_start_addr = hfi_base_iova + SPECTRA_HFI_OFF_CMD_Q;
	cmd_q->qhdr_type = SPECTRA_Q_CMD;
	cmd_q->qhdr_q_size = SPECTRA_CMD_Q_BYTES >> 2;
	cmd_q->qhdr_pkt_size = 0u;
	cmd_q->qhdr_rx_wm = 1u;
	cmd_q->qhdr_tx_wm = 1u;
	cmd_q->qhdr_rx_req = 1u;

	/* Q_MSG (FW -> Host) */
	struct spectra_hfi_q_hdr *msg_q = &qtbl->q_hdr[SPECTRA_Q_MSG];
	msg_q->qhdr_status = 1u;
	msg_q->qhdr_start_addr = hfi_base_iova + SPECTRA_HFI_OFF_MSG_Q;
	msg_q->qhdr_type = SPECTRA_Q_MSG;
	msg_q->qhdr_q_size = SPECTRA_MSG_Q_BYTES >> 2;
	msg_q->qhdr_pkt_size = 0u;
	msg_q->qhdr_rx_wm = 1u;
	msg_q->qhdr_tx_wm = 1u;
	msg_q->qhdr_rx_req = 1u;

	/* Q_DBG (FW -> Host debug text stream) */
	struct spectra_hfi_q_hdr *dbg_q = &qtbl->q_hdr[SPECTRA_Q_DBG];
	dbg_q->qhdr_status = 1u;
	dbg_q->qhdr_start_addr = hfi_base_iova + SPECTRA_HFI_OFF_DBG_Q;
	dbg_q->qhdr_type = SPECTRA_Q_DBG;
	dbg_q->qhdr_q_size = SPECTRA_DBG_Q_BYTES >> 2;
	dbg_q->qhdr_pkt_size = 0u;
	dbg_q->qhdr_rx_wm = 1u;
	dbg_q->qhdr_tx_wm = 1024u;
	dbg_q->qhdr_rx_req = 0u;

	sfr->size = SPECTRA_SFR_BYTES;
}

int
spectra_hfi_ring_write(struct spectra_hfi_qtbl *qtbl, uint32_t *cmd_q,
    const void *pkt, uint32_t pkt_bytes)
{
	if (qtbl == NULL || cmd_q == NULL || pkt == NULL || pkt_bytes < 8u || (pkt_bytes & 3u) != 0) {
		return EINVAL;
	}
	struct spectra_hfi_q_hdr *q = &qtbl->q_hdr[SPECTRA_Q_CMD];
	uint32_t q_size = q->qhdr_q_size;
	uint32_t rd_idx = q->qhdr_read_idx;
	uint32_t wr_idx = q->qhdr_write_idx;
	uint32_t words = pkt_bytes >> 2;

	if (q_size == 0 || rd_idx >= q_size || wr_idx >= q_size) {
		return EIO;
	}
	uint32_t empty = (wr_idx >= rd_idx) ? (q_size - (wr_idx - rd_idx)) : (rd_idx - wr_idx);
	if (empty <= words) {
		return EAGAIN;
	}

	uint32_t next_wr = wr_idx + words;
	if (next_wr < q_size) {
		memcpy(cmd_q + wr_idx, pkt, pkt_bytes);
	} else {
		next_wr -= q_size;
		uint32_t first_bytes = (words - next_wr) << 2;
		memcpy(cmd_q + wr_idx, pkt, first_bytes);
		if (next_wr > 0) {
			memcpy(cmd_q, (const uint8_t *)pkt + first_bytes, next_wr << 2);
		}
	}
	q->qhdr_write_idx = next_wr;
	return 0;
}

int
spectra_hfi_ring_read(struct spectra_hfi_qtbl *qtbl, uint32_t q_id,
    const uint32_t *ring_q, uint32_t *out_words, uint32_t max_words, uint32_t *words_read)
{
	if (qtbl == NULL || ring_q == NULL || out_words == NULL || words_read == NULL ||
	    (q_id != SPECTRA_Q_MSG && q_id != SPECTRA_Q_DBG) || max_words < 2u) {
		return EINVAL;
	}
	*words_read = 0;
	struct spectra_hfi_q_hdr *q = &qtbl->q_hdr[q_id];
	uint32_t q_size = q->qhdr_q_size;
	uint32_t rd_idx = q->qhdr_read_idx;
	uint32_t wr_idx = q->qhdr_write_idx;

	if (q_size == 0 || rd_idx >= q_size || wr_idx >= q_size) {
		return EIO;
	}
	uint32_t avail = (wr_idx >= rd_idx) ? (wr_idx - rd_idx) : (q_size - (rd_idx - wr_idx));
	if (avail == 0) {
		return EAGAIN;
	}

	/* Peek packet byte size at ring_q[rd_idx] so we never tear a packet in half. */
	uint32_t pkt_bytes = ring_q[rd_idx];
	if (pkt_bytes < 8u || (pkt_bytes & 3u) != 0 || (pkt_bytes >> 2) > q_size) {
		q->qhdr_read_idx = wr_idx;
		return EIO;
	}
	uint32_t pkt_words = pkt_bytes >> 2;
	if (pkt_words > avail) {
		/* Partial write still in flight from firmware; retry shortly. */
		return EAGAIN;
	}

	uint32_t copy_words = pkt_words <= max_words ? pkt_words : max_words;
	uint32_t cur = rd_idx;
	for (uint32_t i = 0; i < copy_words; i++) {
		out_words[i] = ring_q[cur];
		cur++;
		if (cur == q_size) {
			cur = 0;
		}
	}

	uint32_t next_rd = rd_idx + pkt_words;
	if (next_rd >= q_size) {
		next_rd -= q_size;
	}
	q->qhdr_read_idx = next_rd;
	*words_read = copy_words;
	return 0;
}

void
spectra_hw_init_static(void)
{
	struct spectra_icp_core *c0 = &g_spectra.cores[SPECTRA_CORE_ICP0];
	struct spectra_icp_core *c1 = &g_spectra.cores[SPECTRA_CORE_ICP1];

	c0->core_id = SPECTRA_CORE_ICP0;
	c0->name = "icp0";
	c0->fw_filename = "CAMERA_ICP.mbn";
	c0->pas_id = SPECTRA_ICP0_PAS_ID;
	c0->carveout_phys = SPECTRA_ICP0_MEM_PHYS;
	c0->csr_phys = SPECTRA_ICP0_CSR_PHYS;
	c0->wd0_phys = SPECTRA_ICP0_WD0_PHYS;
	c0->iova_gsync = SPECTRA_ICP0_IOVA_GSYNC;
	c0->iova_fwuncached = SPECTRA_ICP0_IOVA_FWUNCACHED;
	c0->size_fwuncached = SPECTRA_ICP0_SIZE_FWUNCACHED;
	c0->iova_shared = SPECTRA_ICP0_IOVA_SHARED;
	c0->size_shared = SPECTRA_ICP0_SIZE_SHARED;

	c1->core_id = SPECTRA_CORE_ICP1;
	c1->name = "icp1";
	c1->fw_filename = "CAMERA_ICP_1.mbn";
	c1->pas_id = SPECTRA_ICP1_PAS_ID;
	c1->carveout_phys = SPECTRA_ICP1_MEM_PHYS;
	c1->csr_phys = SPECTRA_ICP1_CSR_PHYS;
	c1->wd0_phys = SPECTRA_ICP1_WD0_PHYS;
	c1->iova_gsync = SPECTRA_ICP1_IOVA_GSYNC;
	c1->iova_fwuncached = SPECTRA_ICP1_IOVA_FWUNCACHED;
	c1->size_fwuncached = SPECTRA_ICP1_SIZE_FWUNCACHED;
	c1->iova_shared = SPECTRA_ICP1_IOVA_SHARED;
	c1->size_shared = SPECTRA_ICP1_SIZE_SHARED;
}

bool
spectra_iova_region_bounds(uint32_t region, uint32_t *base_out, uint32_t *size_out)
{
	uint32_t base = 0, size = 0;

	if (region == SPECTRA_BUF_REGION_ICP0_SHARED) {
		base = SPECTRA_REGION0_BASE;
		size = SPECTRA_REGION0_SIZE;
	} else if (region == SPECTRA_BUF_REGION_ICP1_SHARED) {
		base = SPECTRA_REGION1_BASE;
		size = SPECTRA_REGION1_SIZE;
	} else if (region == SPECTRA_BUF_REGION_IO) {
		base = SPECTRA_REGION2_BASE;
		size = SPECTRA_REGION2_SIZE;
	} else {
		return false;
	}
	if (base_out != NULL) {
		*base_out = base;
	}
	if (size_out != NULL) {
		*size_out = size;
	}
	return true;
}

bool
spectra_iova_alloc_from_slots(const struct spectra_user_buf *bufs, uint32_t count,
    uint32_t region, uint32_t span, uint32_t *iova_out)
{
	uint32_t base = 0, total = 0;

	if (bufs == NULL || iova_out == NULL || span == 0 ||
	    (span & (SPECTRA_IOVA_ALIGN - 1u)) != 0 ||
	    !spectra_iova_region_bounds(region, &base, &total) || span > total) {
		return false;
	}

	uint64_t end_lim = (uint64_t)base + (uint64_t)total;
	uint64_t cand = (uint64_t)base;

	for (uint32_t iter = 0; iter <= count; iter++) {
		bool conflict = false;
		if (cand + (uint64_t)span > end_lim) {
			return false;
		}
		for (uint32_t i = 0; i < count; i++) {
			const struct spectra_user_buf *b = &bufs[i];
			if (!b->active || b->region != region || b->iova_span == 0) {
				continue;
			}
			uint64_t b0 = (uint64_t)b->iova;
			uint64_t b1 = b0 + (uint64_t)b->iova_span;
			if (cand < b1 && cand + (uint64_t)span > b0) {
				uint64_t next = (b1 + (SPECTRA_IOVA_ALIGN - 1ULL)) &
				    ~((uint64_t)SPECTRA_IOVA_ALIGN - 1ULL);
				if (next <= cand || next > end_lim) {
					return false;
				}
				cand = next;
				conflict = true;
				break;
			}
		}
		if (!conflict) {
			*iova_out = (uint32_t)cand;
			return true;
		}
	}
	return false;
}

void
spectra_hfi_build_mem_map(struct spectra_hfi_cmd_mem_map *cmd, bool is_map,
    uint32_t fw_handle, uint32_t iova, uint32_t size, uint64_t user_data1)
{
	_Static_assert(sizeof(struct spectra_hfi_cmd_mem_map) == 56u, "HFI MEM_MAP must be 56B");
	memset(cmd, 0, sizeof(*cmd));
	cmd->size = (uint32_t)sizeof(*cmd);
	cmd->pkt_type = SPECTRA_HFI_CMD_IPE_DIRECT;
	cmd->opcode = is_map ? SPECTRA_HFI_OP_IPE_MEM_MAP : SPECTRA_HFI_OP_IPE_MEM_UNMAP;
	cmd->user_data1 = user_data1;
	cmd->num_fw_handles = 1u;
	cmd->fw_handle = fw_handle;
	cmd->num_regions = 1u;
	cmd->region_iova = iova;
	cmd->region_size = size;
}

bool
spectra_hfi_build_indirect(struct spectra_hfi_cmd_indirect *cmd, uint32_t core_id,
    uint32_t opcode, uint32_t fw_handle, uint32_t indirect_iova,
    uint64_t user_data1, uint64_t user_data2)
{
	_Static_assert(sizeof(struct spectra_hfi_cmd_indirect) == 40u, "HFI INDIRECT must be 40B");
	if (cmd == NULL || core_id >= SPECTRA_CORE_COUNT || fw_handle == 0 || indirect_iova == 0) {
		return false;
	}
	memset(cmd, 0, sizeof(*cmd));
	cmd->size = (uint32_t)sizeof(*cmd);
	cmd->pkt_type = (core_id == SPECTRA_CORE_ICP0) ?
	    SPECTRA_HFI_CMD_IPE_INDIRECT : SPECTRA_HFI_CMD_OFE_INDIRECT;
	cmd->opcode = opcode;
	cmd->user_data1 = user_data1;
	cmd->user_data2 = user_data2;
	cmd->num_fw_handles = 1u;
	cmd->fw_handle = fw_handle;
	cmd->indirect_iova = indirect_iova;
	return true;
}

#ifndef NX789J_SPECTRA_HOST_TEST

/* ---- Kernel MMIO, cache, timer, SMC PAS helpers --------------------------------------------- */

static inline uint32_t
sp_r32(vm_offset_t base, uint32_t off)
{
	uint32_t v;

	__asm__ volatile ("ldr %w0, [%1]" : "=r" (v) : "r" (base + off) : "memory");
	__asm__ volatile ("dsb ld" ::: "memory");
	return v;
}

static inline void
sp_w32(vm_offset_t base, uint32_t off, uint32_t v)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	__asm__ volatile ("str %w0, [%1]" :: "r" (v), "r" (base + off) : "memory");
	__asm__ volatile ("dsb sy" ::: "memory");
}

static uint64_t
sp_now_us(void)
{
	uint64_t ns = 0;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000ULL;
}

static void
sp_sleep_us(uint32_t us)
{
	delay_for_interval(us, NSEC_PER_USEC);
}

static void
sp_spin_us(uint32_t us)
{
	uint64_t delta, deadline;

	nanoseconds_to_absolutetime((uint64_t)us * NSEC_PER_USEC, &delta);
	deadline = mach_absolute_time() + delta;
	while (mach_absolute_time() < deadline) {
	}
}

static void
sp_cache_civac(const void *addr, size_t len)
{
	uintptr_t cur = (uintptr_t)addr & ~63UL;
	uintptr_t end = ((uintptr_t)addr + len + 63UL) & ~63UL;

	__asm__ volatile ("dsb sy" ::: "memory");
	for (; cur < end; cur += 64UL) {
		__asm__ volatile ("dc civac, %0" :: "r" (cur) : "memory");
	}
	__asm__ volatile ("dsb sy\nisb" ::: "memory");
}

static void
sp_wcomb_zero(vm_offset_t dst, size_t len)
{
	size_t i = 0;

	while (i < len && ((dst + i) & 7UL) != 0) {
		*(volatile uint8_t *)(dst + i) = 0;
		i++;
	}
	while (i + 8 <= len) {
		*(volatile uint64_t *)(dst + i) = 0ULL;
		i += 8;
	}
	while (i < len) {
		*(volatile uint8_t *)(dst + i) = 0;
		i++;
	}
}

static void
sp_wcomb_copy(vm_offset_t dst, const uint8_t *src, size_t len)
{
	size_t i = 0;

	while (i < len && ((dst + i) & 7UL) != 0) {
		*(volatile uint8_t *)(dst + i) = src[i];
		i++;
	}
	while (i + 8 <= len) {
		uint64_t w;
		memcpy(&w, src + i, sizeof(w));
		*(volatile uint64_t *)(dst + i) = w;
		i += 8;
	}
	while (i < len) {
		*(volatile uint8_t *)(dst + i) = src[i];
		i++;
	}
}

static int32_t
sp_scm_call(uint64_t fn, uint64_t arginfo, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t *ans_out)
{
	uint64_t session = 0;

	for (int i = 0; i < 100; i++) {
		register uint64_t x0 __asm__("x0") = (i == 0) ? fn : SPECTRA_SCM_INTERRUPTED;
		register uint64_t x1 __asm__("x1") = arginfo;
		register uint64_t x2 __asm__("x2") = a0;
		register uint64_t x3 __asm__("x3") = a1;
		register uint64_t x4 __asm__("x4") = a2;
		register uint64_t x5 __asm__("x5") = a3;
		register uint64_t x6 __asm__("x6") = session;

		__asm__ volatile (
			"smc #0"
			: "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3), "+r" (x4), "+r" (x5), "+r" (x6)
			:
			: "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory"
		);
		int64_t st = (int64_t)x0;
		if (st == 1) {
			session = x6;
			continue;
		}
		if (ans_out != NULL) {
			*ans_out = x1;
		}
		return (int32_t)st;
	}
	if (ans_out != NULL) {
		*ans_out = ~0ULL;
	}
	return -110;
}

static bool
sp_pas_call(uint32_t pas_id, uint64_t cmd, uint64_t arginfo, uint64_t a1, uint64_t a2)
{
	uint64_t ans = ~0ULL;
	int32_t st = sp_scm_call(cmd, arginfo, pas_id, a1, a2, 0, &ans);

	if (st != 0 || ans != 0) {
		spectra_say("PAS %#x cmd %#llx failed: st=%d ans=%#llx\n",
		    pas_id, (unsigned long long)cmd, st, (unsigned long long)ans);
		return false;
	}
	return true;
}

/* ---- Firmware Discovery (image file or /redwood/fw VFS fallback) ---------------------------- */

bool
spectra_hw_probe_firmware(uint32_t core_id)
{
	if (core_id >= SPECTRA_CORE_COUNT) {
		return false;
	}
	struct spectra_icp_core *c = &g_spectra.cores[core_id];
	if (c->fw_present && c->fw_data != NULL && c->fw_size > 0) {
		return true;
	}

	uint64_t sz = 0;
	int disk = -1;
	const uint8_t *img = redwood_image_file("fw", c->fw_filename, &sz, &disk);
	if (img != NULL && sz >= 64 && sz <= SPECTRA_ICP_MEM_SIZE) {
		struct spectra_mbn_image parsed;
		if (spectra_mbn_parse(img, (size_t)sz, &parsed)) {
			c->fw_data = img;
			c->fw_size = (uint32_t)sz;
			c->fw_present = true;
			c->fw_owned = false;
			spectra_say("[%s] loaded %s via image (%u B, %u segs, span=%#x)\n",
			    c->name, c->fw_filename, c->fw_size, parsed.seg_count, parsed.total_mem_size);
			return true;
		}
	}

	char path[96];
	snprintf(path, sizeof(path), "/redwood/fw/%s", c->fw_filename);
	vnode_t vp = NULLVP;
	vfs_context_t ctx = vfs_context_current();
	if (vnode_open(path, FREAD, 0, 0, &vp, ctx) != 0 || vp == NULLVP) {
		return false;
	}
	struct vnode_attr va;
	VATTR_INIT(&va);
	VATTR_WANTED(&va, va_data_size);
	bool ok = false;
	if (vnode_getattr(vp, &va, ctx) == 0 && va.va_data_size >= 64 &&
	    va.va_data_size <= SPECTRA_ICP_MEM_SIZE) {
		uint32_t fsz = (uint32_t)va.va_data_size;
		uint8_t *buf = kalloc_data(fsz, Z_WAITOK);
		if (buf != NULL) {
			int resid = 0;
			if (vn_rdwr(UIO_READ, vp, (caddr_t)buf, (int)fsz, 0, UIO_SYSSPACE,
			    0, vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx)) == 0 && resid == 0) {
				struct spectra_mbn_image parsed;
				if (spectra_mbn_parse(buf, fsz, &parsed)) {
					c->fw_data = buf;
					c->fw_size = fsz;
					c->fw_present = true;
					c->fw_owned = true;
					ok = true;
					spectra_say("[%s] loaded %s via VFS (%u B, %u segs, span=%#x)\n",
					    c->name, path, fsz, parsed.seg_count, parsed.total_mem_size);
				}
			}
			if (!ok) {
				kfree_data(buf, fsz);
			}
		}
	}
	(void)vnode_close(vp, FREAD, ctx);
	return ok;
}

/* ---- Apps SMMU Stage-1 CB for msm_cam_smmu_icp (SIDs 0x1820, 0x1800/0xc0, 0x1980) ----------- */

static bool
sp_smmu_tlb_sync(void)
{
	if (!g_spectra.smmu_ready || g_spectra.smmu == 0) {
		return false;
	}
	uint32_t cb_off = (g_spectra.smmu_pages + g_spectra.smmu_cb) * g_spectra.smmu_page;
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TLBIASID, g_spectra.smmu_cb);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TLBSYNC, 0u);
	for (uint32_t i = 0; i < 2000u; i++) {
		if ((sp_r32(g_spectra.smmu, cb_off + SPECTRA_CB_TLBSTATUS) & 1u) == 0) {
			return true;
		}
		sp_sleep_us(2);
	}
	return false;
}

static vm_offset_t
sp_smmu_get_table(uint32_t level, uint32_t key, uint64_t *pa_out)
{
	for (uint32_t i = 0; i < g_spectra.table_count; i++) {
		if (g_spectra.tables[i].level == level && g_spectra.tables[i].key == key) {
			if (pa_out != NULL) {
				*pa_out = g_spectra.tables[i].pa;
			}
			return g_spectra.tables[i].kva;
		}
	}
	if (g_spectra.table_count >= SPECTRA_MAX_PT_TABLES) {
		spectra_say("SMMU page table pool exhausted (%u)\n", g_spectra.table_count);
		return 0;
	}
	vm_offset_t kva = 0;
	if (kmem_alloc(kernel_map, &kva, PAGE_SIZE, KMA_KOBJECT | KMA_ZERO | KMA_DATA,
	    VM_KERN_MEMORY_BSD) != KERN_SUCCESS) {
		return 0;
	}
	sp_cache_civac((const void *)kva, 4096u);
	uint64_t pa = kvtophys(kva);
	if (pa == 0 || (pa & 0xfffULL) != 0) {
		kmem_free(kernel_map, kva, PAGE_SIZE);
		return 0;
	}
	struct spectra_pt_entry *e = &g_spectra.tables[g_spectra.table_count++];
	e->level = level;
	e->key = key;
	e->kva = kva;
	e->pa = pa;
	if (pa_out != NULL) {
		*pa_out = pa;
	}
	return kva;
}

static bool
sp_smmu_map_page(uint32_t iova, uint64_t pa, uint64_t attrs)
{
	uint32_t idx1 = (iova >> 30) & 0x1ffu;
	uint32_t idx2 = (iova >> 21) & 0x1ffu;
	uint32_t idx3 = (iova >> 12) & 0x1ffu;
	uint32_t key2 = (idx1 << 9) | idx2;
	uint64_t l2_pa = 0, l3_pa = 0;
	vm_offset_t l1 = sp_smmu_get_table(0, 0, NULL);
	vm_offset_t l2 = sp_smmu_get_table(1, idx1, &l2_pa);
	vm_offset_t l3 = sp_smmu_get_table(2, key2, &l3_pa);

	if (l1 == 0 || l2 == 0 || l3 == 0 || pa == 0 || (pa & 0xfffULL) != 0) {
		return false;
	}
	uint64_t *p1 = (uint64_t *)l1;
	uint64_t *p2 = (uint64_t *)l2;
	uint64_t *p3 = (uint64_t *)l3;
	if (p1[idx1] == 0) {
		p1[idx1] = (l2_pa & SPECTRA_PTE_ADDR_MASK) | SPECTRA_PTE_TABLE;
		sp_cache_civac(&p1[idx1], sizeof(uint64_t));
	}
	if (p2[idx2] == 0) {
		p2[idx2] = (l3_pa & SPECTRA_PTE_ADDR_MASK) | SPECTRA_PTE_TABLE;
		sp_cache_civac(&p2[idx2], sizeof(uint64_t));
	}
	p3[idx3] = (pa & SPECTRA_PTE_ADDR_MASK) | attrs;
	sp_cache_civac(&p3[idx3], sizeof(uint64_t));
	return true;
}

static void
sp_smmu_unmap_page(uint32_t iova)
{
	uint32_t idx1 = (iova >> 30) & 0x1ffu;
	uint32_t idx2 = (iova >> 21) & 0x1ffu;
	uint32_t idx3 = (iova >> 12) & 0x1ffu;
	uint32_t key2 = (idx1 << 9) | idx2;

	for (uint32_t i = 0; i < g_spectra.table_count; i++) {
		if (g_spectra.tables[i].level == 2u && g_spectra.tables[i].key == key2) {
			uint64_t *p3 = (uint64_t *)g_spectra.tables[i].kva;
			if (p3[idx3] != 0) {
				p3[idx3] = 0ULL;
				sp_cache_civac(&p3[idx3], sizeof(uint64_t));
			}
			return;
		}
	}
}

static void
sp_smmu_unmap_range(uint32_t iova, uint32_t size)
{
	for (uint32_t off = 0; off < size; off += 4096u) {
		sp_smmu_unmap_page(iova + off);
	}
	if (g_spectra.smmu_ready) {
		(void)sp_smmu_tlb_sync();
	}
}

static bool
sp_smmu_map_phys_range(uint32_t iova, uint64_t phys, uint32_t size, uint64_t attrs)
{
	for (uint32_t off = 0; off < size; off += 4096u) {
		if (!sp_smmu_map_page(iova + off, phys + off, attrs)) {
			return false;
		}
	}
	return true;
}

static bool
sp_dma_alloc_map(struct spectra_dma_buf *buf, uint32_t iova, uint32_t size, bool cached)
{
	uint32_t aligned = (size + (uint32_t)PAGE_MASK) & ~(uint32_t)PAGE_MASK;
	vm_offset_t kva = 0;

	if (buf->kva != 0 && buf->iova == iova && buf->size == aligned) {
		return true;
	}
	memset(buf, 0, sizeof(*buf));
	if (aligned == 0 || kmem_alloc(kernel_map, &kva, aligned, KMA_KOBJECT | KMA_ZERO | KMA_DATA,
	    VM_KERN_MEMORY_BSD) != KERN_SUCCESS) {
		return false;
	}
	sp_cache_civac((const void *)kva, aligned);
	uint64_t attrs = cached ? SPECTRA_PTE_NORMAL_WB : SPECTRA_PTE_NORMAL_NC;
	for (uint32_t off = 0; off < aligned; off += 4096u) {
		uint64_t pa = kvtophys(kva + off);
		if (!sp_smmu_map_page(iova + off, pa, attrs)) {
			kmem_free(kernel_map, kva, aligned);
			return false;
		}
	}
	buf->kva = kva;
	buf->iova = iova;
	buf->size = aligned;
	return g_spectra.smmu_ready ? sp_smmu_tlb_sync() : true;
}

static bool
sp_smmu_setup(void)
{
	static const uint32_t smr_targets[SPECTRA_SMMU_NUM_SMRS] = {
		(1u << 31) | (SPECTRA_SID_0_MASK << 16) | SPECTRA_SID_0_ID,
		(1u << 31) | (SPECTRA_SID_1_MASK << 16) | SPECTRA_SID_1_ID,
		(1u << 31) | (SPECTRA_SID_2_MASK << 16) | SPECTRA_SID_2_ID,
	};

	if (g_spectra.smmu_ready) {
		return true;
	}
	if (g_spectra.smmu == 0) {
		g_spectra.smmu = ml_io_map(SPECTRA_APPS_SMMU_PHYS, SPECTRA_APPS_SMMU_SIZE);
		if (g_spectra.smmu == 0) {
			return false;
		}
	}

	/* Pre-map static DTS device & global_sync regions before taking redwood_smmu_lock. */
	uint64_t root_pa = 0;
	if (sp_smmu_get_table(0, 0, &root_pa) == 0 ||
	    !sp_smmu_map_phys_range(SPECTRA_IOVA_QDSS, SPECTRA_PHYS_QDSS, SPECTRA_SIZE_QDSS, SPECTRA_PTE_DEVICE_XN) ||
	    !sp_smmu_map_page(SPECTRA_IOVA_SYNX_HWMUTEX, SPECTRA_PHYS_SYNX_HWMUTEX, SPECTRA_PTE_DEVICE_XN) ||
	    !sp_smmu_map_page(SPECTRA_IOVA_IPC_HWMUTEX, SPECTRA_PHYS_IPC_HWMUTEX, SPECTRA_PTE_DEVICE_XN) ||
	    !sp_smmu_map_page(SPECTRA_IOVA_GLOBAL_CNTR, SPECTRA_PHYS_GLOBAL_CNTR, SPECTRA_PTE_DEVICE_XN) ||
	    !sp_smmu_map_phys_range(SPECTRA_IOVA_LLCC_REG, SPECTRA_PHYS_LLCC_REG, SPECTRA_SIZE_LLCC_REG, SPECTRA_PTE_DEVICE_XN) ||
	    !sp_smmu_map_phys_range(SPECTRA_ICP0_IOVA_GSYNC, SPECTRA_PHYS_GLOBAL_SYNC, SPECTRA_SIZE_GLOBAL_SYNC, SPECTRA_PTE_NORMAL_NC) ||
	    !sp_smmu_map_phys_range(SPECTRA_ICP1_IOVA_GSYNC, SPECTRA_PHYS_GLOBAL_SYNC, SPECTRA_SIZE_GLOBAL_SYNC, SPECTRA_PTE_NORMAL_NC)) {
		spectra_say("SMMU static DTS IOVA pre-mapping failed\n");
		return false;
	}

	bool ok = false;
	lck_mtx_lock(&redwood_smmu_lock);

	uint32_t idr0 = sp_r32(g_spectra.smmu, SPECTRA_SMMU_IDR0);
	uint32_t idr1 = sp_r32(g_spectra.smmu, SPECTRA_SMMU_IDR1);
	if (idr0 == UINT32_MAX || idr1 == UINT32_MAX) {
		goto out_unlock;
	}
	uint32_t page = (idr1 >> 31) ? 0x10000u : 0x1000u;
	uint32_t pages = 2u << ((idr1 >> 28) & 7u);
	uint32_t streams = idr0 & 0xffu;
	uint32_t banks = idr1 & 0xffu;
	if (banks < 4 || streams < 8 || (pages + 1u) * page > SPECTRA_APPS_SMMU_SIZE) {
		goto out_unlock;
	}
	g_spectra.smmu_page = page;
	g_spectra.smmu_pages = pages;

	int slots[SPECTRA_SMMU_NUM_SMRS] = { -1, -1, -1 };
	uint64_t used_cbs[2] = { 0, 0 };
	for (uint32_t i = 0; i < streams; i++) {
		uint32_t smr = sp_r32(g_spectra.smmu, SPECTRA_SMMU_SMR(i));
		uint32_t s2cr = sp_r32(g_spectra.smmu, SPECTRA_SMMU_S2CR(i));
		if ((smr & (1u << 31)) != 0) {
			bool matched = false;
			for (uint32_t k = 0; k < SPECTRA_SMMU_NUM_SMRS; k++) {
				if (smr == smr_targets[k]) {
					slots[k] = (int)i;
					matched = true;
				}
			}
			if (!matched) {
				uint32_t cb_idx = s2cr & 0x7fu;
				used_cbs[cb_idx >> 6] |= (1ULL << (cb_idx & 63u));
			}
		}
	}
	for (uint32_t k = 0; k < SPECTRA_SMMU_NUM_SMRS; k++) {
		if (slots[k] >= 0) {
			continue;
		}
		for (uint32_t i = 0; i < streams; i++) {
			uint32_t smr = sp_r32(g_spectra.smmu, SPECTRA_SMMU_SMR(i));
			if ((smr & (1u << 31)) != 0) {
				continue;
			}
			bool taken = false;
			for (uint32_t j = 0; j < k; j++) {
				if (slots[j] == (int)i) {
					taken = true;
				}
			}
			if (!taken) {
				slots[k] = (int)i;
				break;
			}
		}
		if (slots[k] < 0) {
			spectra_say("no free apps-smmu SMR slot for ICP SID #%u (%#x)\n", k, smr_targets[k]);
			goto out_unlock;
		}
	}

	uint32_t gr1_off = page;
	uint32_t cbar_s1 = (1u << 16) | (0xfu << 12) | (3u << 8);
	int chosen_cb = -1;
	for (uint32_t idx = banks - 1u; idx > 1u; idx--) {
		uint32_t cb = idx - 1u;
		if (cb >= 128u || (pages + cb + 1u) * page > SPECTRA_APPS_SMMU_SIZE ||
		    (used_cbs[cb >> 6] & (1ULL << (cb & 63u))) != 0) {
			continue;
		}
		uint32_t old_cbar = sp_r32(g_spectra.smmu, gr1_off + SPECTRA_SMMU_GR1_CBAR(cb));
		if ((old_cbar & 0x30000u) == 0x30000u) {
			continue;
		}
		sp_w32(g_spectra.smmu, gr1_off + SPECTRA_SMMU_GR1_CBAR(cb), cbar_s1);
		uint32_t cbar = sp_r32(g_spectra.smmu, gr1_off + SPECTRA_SMMU_GR1_CBAR(cb));
		if ((cbar & 0x30000u) != 0x10000u) {
			continue;
		}
		uint32_t cb_off = (pages + cb) * page;
		uint32_t sctlr = sp_r32(g_spectra.smmu, cb_off + SPECTRA_CB_SCTLR);
		if ((sctlr & 1u) == 0) {
			chosen_cb = (int)cb;
			break;
		}
	}
	if (chosen_cb < 0) {
		spectra_say("no free apps-smmu Stage-1 CB for Spectra ICP\n");
		goto out_unlock;
	}

	uint32_t cb = (uint32_t)chosen_cb;
	uint32_t cb_off = (pages + cb) * page;
	uint32_t s2cr_fault = (2u << 16) | (3u << 8);

	g_spectra.smmu_cb = cb;
	for (uint32_t k = 0; k < SPECTRA_SMMU_NUM_SMRS; k++) {
		g_spectra.smmu_smr[k] = (uint32_t)slots[k];
	}
	g_spectra.smmu_owned = true;
	__asm__ volatile ("dsb sy" ::: "memory");

	for (uint32_t k = 0; k < SPECTRA_SMMU_NUM_SMRS; k++) {
		sp_w32(g_spectra.smmu, SPECTRA_SMMU_S2CR((uint32_t)slots[k]), s2cr_fault);
		sp_w32(g_spectra.smmu, SPECTRA_SMMU_SMR((uint32_t)slots[k]), smr_targets[k]);
		uint32_t rb = sp_r32(g_spectra.smmu, SPECTRA_SMMU_SMR((uint32_t)slots[k]));
		if (rb != smr_targets[k]) {
			spectra_say("SMMU rejected SMR[%d]=%#x (rb=%#x)\n", slots[k], smr_targets[k], rb);
			goto out_unlock;
		}
	}

	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_SCTLR, 0u);
	sp_w32(g_spectra.smmu, gr1_off + SPECTRA_SMMU_GR1_CBA2R(cb), 1u);
	sp_w32(g_spectra.smmu, gr1_off + SPECTRA_SMMU_GR1_CBAR(cb), cbar_s1);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TCR2, 0x00038011u);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TCR, 0x00803519u);
	uint64_t ttbr0 = (root_pa & SPECTRA_PTE_ADDR_MASK) | ((uint64_t)cb << 48);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TTBR0, (uint32_t)ttbr0);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TTBR0 + 4u, (uint32_t)(ttbr0 >> 32));
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TTBR1, 0u);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TTBR1 + 4u, 0u);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_MAIR0, 0xf404ff44u);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_MAIR1, 0u);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_FSR, 0xc00001feu);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TLBIASID, cb);
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TLBSYNC, 0u);

	bool synced = false;
	for (uint32_t i = 0; i < 2000u; i++) {
		if ((sp_r32(g_spectra.smmu, cb_off + SPECTRA_CB_TLBSTATUS) & 1u) == 0) {
			synced = true;
			break;
		}
		sp_sleep_us(2);
	}
	if (!synced) {
		goto out_unlock;
	}
	sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_SCTLR, 0x27u);

	uint32_t s2cr_val = (3u << 8) | cb;
	for (uint32_t k = 0; k < SPECTRA_SMMU_NUM_SMRS; k++) {
		sp_w32(g_spectra.smmu, SPECTRA_SMMU_S2CR((uint32_t)slots[k]), s2cr_val);
	}

	g_spectra.smmu_ready = true;
	if (!sp_smmu_tlb_sync()) {
		g_spectra.smmu_ready = false;
		goto out_unlock;
	}
	spectra_say("apps-smmu CB %u armed for ICP SIDs 0x1820/0x1800(m0xc0)/0x1980 (SMRs %d/%d/%d)\n",
	    cb, slots[0], slots[1], slots[2]);
	ok = true;

out_unlock:
	lck_mtx_unlock(&redwood_smmu_lock);
	return ok;
}

uint32_t
spectra_hw_read_smmu_fsr(void)
{
	if (!g_spectra.smmu_ready || g_spectra.smmu == 0) {
		return g_spectra.smmu_last_fsr;
	}
	uint32_t cb_off = (g_spectra.smmu_pages + g_spectra.smmu_cb) * g_spectra.smmu_page;
	uint32_t fsr = sp_r32(g_spectra.smmu, cb_off + SPECTRA_CB_FSR);
	g_spectra.smmu_last_fsr = fsr;
	if ((fsr & 0x400001feu) != 0) {
		uint32_t far_lo = sp_r32(g_spectra.smmu, cb_off + SPECTRA_CB_FAR_LO);
		uint32_t far_hi = sp_r32(g_spectra.smmu, cb_off + SPECTRA_CB_FAR_HI);
		spectra_say("SMMU CB %u fault: FSR=%#x FAR=%#x_%08x\n",
		    g_spectra.smmu_cb, fsr, far_hi, far_lo);
	}
	return fsr;
}

/* ---- Clocks, PLLs (1/2), GDSCs (ipe_0, ofe), shared CAMCC coordinator & RPMh ---------------- */

/* ==== BEGIN SPECTRA_CORE_CLOCKS ==== */
static inline void
sp_wait_us(uint32_t us, bool lockless)
{
	if (lockless) {
		sp_spin_us(us);
	} else {
		sp_sleep_us(us);
	}
}

static bool
sp_enable_cbcr(vm_offset_t base, uint32_t off, bool halt_skip, bool clear_hwcg, const char *name)
{
	uint32_t before = sp_r32(base, off);
	if (before == UINT32_MAX) {
		spectra_say("CBCR %s (+%#x) invalid read\n", name, off);
		return false;
	}
	uint32_t target = before | 1u;
	if (clear_hwcg && halt_skip) {
		target &= ~2u;
	}
	sp_w32(base, off, target);
	if (halt_skip) {
		sp_sleep_us(20);
		return true;
	}
	for (uint32_t i = 0; i < 400u; i++) {
		uint32_t v = sp_r32(base, off);
		if ((v & (1u << 31)) == 0 || ((v >> 28) & 7u) == 2u) {
			return true;
		}
		sp_sleep_us(5);
	}
	if (clear_hwcg && (before & 2u) != 0) {
		sp_w32(base, off, (before | 1u) & ~2u);
		for (uint32_t i = 0; i < 400u; i++) {
			uint32_t v = sp_r32(base, off);
			if ((v & (1u << 31)) == 0 || ((v >> 28) & 7u) == 2u) {
				return true;
			}
			sp_sleep_us(5);
		}
	}
	spectra_say("CBCR %s (+%#x) timeout (%#x -> %#x)\n", name, off, before, sp_r32(base, off));
	return false;
}

static void
sp_disable_cbcr(vm_offset_t base, uint32_t off, bool lockless)
{
	if (base == 0) {
		return;
	}
	uint32_t v = sp_r32(base, off);
	if (v == UINT32_MAX) {
		return;
	}
	sp_w32(base, off, v & ~1u);
	for (uint32_t i = 0; i < 100u; i++) {
		if ((sp_r32(base, off) & (1u << 31)) != 0) {
			return;
		}
		sp_wait_us(5u, lockless);
	}
}

static bool
sp_enable_gdsc(vm_offset_t base, uint32_t off, const char *name, bool *we_started)
{
	uint32_t v = sp_r32(base, off);
	uint32_t cfg = sp_r32(base, off + 4u);
	if (v == UINT32_MAX || cfg == UINT32_MAX) {
		spectra_say("GDSC %s (+%#x) bad read (%#x/%#x)\n", name, off, v, cfg);
		return false;
	}
	if ((cfg & (1u << 16)) != 0 && (v & 1u) == 0) {
		if (we_started != NULL) {
			*we_started = false;
		}
		return true;
	}
	/* Clear SW_COLLAPSE (bit 0) and HW_CONTROL (bit 1) to bring up under SW control. */
	sp_w32(base, off, v & ~3u);
	for (uint32_t i = 0; i < 1000u; i++) {
		v = sp_r32(base, off);
		cfg = sp_r32(base, off + 4u);
		if (cfg != UINT32_MAX && (cfg & (1u << 16)) != 0 && (v & 1u) == 0) {
			if (we_started != NULL) {
				*we_started = true;
			}
			return true;
		}
		sp_sleep_us(10);
	}
	spectra_say("GDSC %s (+%#x) timeout (gdscr=%#x cfg=%#x)\n", name, off, v, cfg);
	return false;
}

static void
sp_gdsc_set_hw_ctrl(vm_offset_t base, uint32_t off, const char *name)
{
	if (base == 0) {
		return;
	}
	uint32_t v = sp_r32(base, off);
	if (v != UINT32_MAX) {
		/* Hand GDSC to CPAS HW control (REGULATOR_MODE_FAST: bit 1 = HW_CONTROL, bit 0 = 0). */
		sp_w32(base, off, (v & ~1u) | 2u);
		sp_sleep_us(5);
		spectra_say("GDSC %s (+%#x) -> HW_CONTROL (%#x -> %#x, cfg=%#x)\n",
		    name, off, v, sp_r32(base, off), sp_r32(base, off + 4u));
	}
}

static void
sp_gdsc_clear_hw_ctrl(vm_offset_t base, uint32_t off, bool lockless)
{
	if (base == 0) {
		return;
	}
	uint32_t v = sp_r32(base, off);
	if (v != UINT32_MAX && (v & 2u) != 0) {
		/* Return GDSC to SW control (REGULATOR_MODE_NORMAL: clear HW_CONTROL bit 1, keep ON). */
		sp_w32(base, off, v & ~3u);
		for (uint32_t i = 0; i < 300u; i++) {
			if ((sp_r32(base, off + 4u) & (1u << 16)) != 0) {
				break;
			}
			sp_wait_us(10u, lockless);
		}
	}
}

static void
sp_collapse_gdsc(vm_offset_t base, uint32_t off, bool lockless)
{
	if (base == 0) {
		return;
	}
	uint32_t v = sp_r32(base, off);
	if (v != UINT32_MAX) {
		sp_w32(base, off, (v & ~2u) | 1u);
		for (uint32_t i = 0; i < 300u; i++) {
			if ((sp_r32(base, off + 4u) & (1u << 16)) == 0) {
				break;
			}
			sp_wait_us(10u, lockless);
		}
	}
}

static bool
sp_taycan_pll_up(vm_offset_t cc, uint32_t base, uint32_t l_val, uint32_t alpha_val,
    uint32_t user_ctl, const char *name, bool *we_started)
{
	uint32_t mode = sp_r32(cc, base + SPECTRA_TPLL_MODE);
	uint32_t op = sp_r32(cc, base + SPECTRA_TPLL_OPMODE);

	if (we_started != NULL) {
		*we_started = false;
	}
	if ((op & 1u) != 0 && (mode & SPECTRA_TPLL_OUTCTRL) != 0 && (mode & SPECTRA_TPLL_LOCK_DET) != 0) {
		return true;
	}

	sp_w32(cc, base + SPECTRA_TPLL_L_VAL, 0x00440000u | (l_val & 0xffffu));
	sp_w32(cc, base + SPECTRA_TPLL_ALPHA_VAL, alpha_val);
	sp_w32(cc, base + SPECTRA_TPLL_CONFIG_CTL, 0x19660387u);
	sp_w32(cc, base + SPECTRA_TPLL_CONFIG_CTL_U, 0x098060a0u);
	sp_w32(cc, base + SPECTRA_TPLL_CONFIG_CTL_U1, 0xb416cb20u);
	sp_w32(cc, base + SPECTRA_TPLL_USER_CTL, user_ctl);
	sp_w32(cc, base + SPECTRA_TPLL_USER_CTL_U, 0x00000002u);
	sp_w32(cc, base + SPECTRA_TPLL_TEST_CTL, 0u);
	sp_w32(cc, base + SPECTRA_TPLL_TEST_CTL_U, 0u);

	sp_w32(cc, base + SPECTRA_TPLL_MODE, sp_r32(cc, base + SPECTRA_TPLL_MODE) & ~SPECTRA_TPLL_OUTCTRL);
	sp_w32(cc, base + SPECTRA_TPLL_OPMODE, 0u);
	sp_w32(cc, base + SPECTRA_TPLL_MODE, sp_r32(cc, base + SPECTRA_TPLL_MODE) | SPECTRA_TPLL_RESET_N);
	sp_w32(cc, base + SPECTRA_TPLL_OPMODE, 1u);

	for (uint32_t i = 0; i < 400u; i++) {
		if ((sp_r32(cc, base + SPECTRA_TPLL_MODE) & SPECTRA_TPLL_LOCK_DET) != 0) {
			sp_w32(cc, base + SPECTRA_TPLL_USER_CTL,
			    sp_r32(cc, base + SPECTRA_TPLL_USER_CTL) | SPECTRA_TPLL_OUT_MASK);
			sp_w32(cc, base + SPECTRA_TPLL_MODE,
			    sp_r32(cc, base + SPECTRA_TPLL_MODE) | SPECTRA_TPLL_OUTCTRL);
			if (we_started != NULL) {
				*we_started = true;
			}
			return true;
		}
		sp_sleep_us(10);
	}
	spectra_say("CAMCC %s lock timeout (mode=%#x st=%#x)\n",
	    name, sp_r32(cc, base + SPECTRA_TPLL_MODE), sp_r32(cc, base + SPECTRA_TPLL_STATUS));
	sp_w32(cc, base + SPECTRA_TPLL_OPMODE, 0u);
	sp_w32(cc, base + SPECTRA_TPLL_MODE, sp_r32(cc, base + SPECTRA_TPLL_MODE) & ~SPECTRA_TPLL_RESET_N);
	return false;
}

static void
sp_taycan_pll_down(vm_offset_t cc, uint32_t base)
{
	if (cc == 0) {
		return;
	}
	uint32_t mode = sp_r32(cc, base + SPECTRA_TPLL_MODE);
	if (mode == UINT32_MAX) {
		return;
	}
	/* Strict Taycan ELU reverse order: OUTCTRL=0 -> OUT_MASK=0 -> OPMODE=0 -> RESET_N=0 */
	sp_w32(cc, base + SPECTRA_TPLL_MODE, mode & ~SPECTRA_TPLL_OUTCTRL);
	sp_w32(cc, base + SPECTRA_TPLL_USER_CTL,
	    sp_r32(cc, base + SPECTRA_TPLL_USER_CTL) & ~SPECTRA_TPLL_OUT_MASK);
	sp_w32(cc, base + SPECTRA_TPLL_OPMODE, 0u);
	sp_w32(cc, base + SPECTRA_TPLL_MODE,
	    sp_r32(cc, base + SPECTRA_TPLL_MODE) & ~SPECTRA_TPLL_RESET_N);
}

static bool
sp_rcg_set(vm_offset_t cc, uint32_t cmd_off, uint32_t cfg_val, const char *name)
{
	uint32_t cmd = sp_r32(cc, cmd_off);
	uint32_t orig = sp_r32(cc, cmd_off + 4u);
	uint32_t next = (orig & ~0x371fu) | cfg_val;

	if ((orig & 0x371fu) == cfg_val && (cmd & 2u) != 0 && (cmd & (1u << 31)) == 0) {
		return true;
	}

	sp_w32(cc, cmd_off, cmd | 2u); /* ROOT_EN */
	sp_w32(cc, cmd_off + 4u, next);
	sp_w32(cc, cmd_off, sp_r32(cc, cmd_off) | 1u); /* UPDATE */
	for (uint32_t i = 0; i < 200u; i++) {
		if ((sp_r32(cc, cmd_off) & 1u) == 0) {
			return true;
		}
		sp_sleep_us(5);
	}
	spectra_say("RCG %s (+%#x) update timeout (cmd=%#x cfg=%#x)\n",
	    name, cmd_off, sp_r32(cc, cmd_off), sp_r32(cc, cmd_off + 4u));
	return false;
}

static void
sp_rcg_park(vm_offset_t cc, uint32_t cmd_off, bool lockless)
{
	if (cc == 0) {
		return;
	}
	uint32_t cmd = sp_r32(cc, cmd_off);
	uint32_t cfg = sp_r32(cc, cmd_off + 4u);
	if (cmd == UINT32_MAX || cfg == UINT32_MAX) {
		return;
	}
	if ((cfg & 0x371fu) != 0u) {
		if ((cmd & 2u) == 0) {
			sp_w32(cc, cmd_off, cmd | 2u);
		}
		sp_w32(cc, cmd_off + 4u, cfg & ~0x371fu); /* park to BI_TCXO (src=0, div=0) */
		sp_w32(cc, cmd_off, sp_r32(cc, cmd_off) | 1u); /* UPDATE */
		for (uint32_t i = 0; i < 200u; i++) {
			if ((sp_r32(cc, cmd_off) & 1u) == 0) {
				break;
			}
			sp_wait_us(5u, lockless);
		}
	}
	sp_w32(cc, cmd_off, sp_r32(cc, cmd_off) & ~2u); /* clear ROOT_EN */
}

static bool
sp_base_power_and_clocks_up(void)
{
	if (!g_spectra.rpmh_voted) {
		/*
		 * Upstream Linux drivers/interconnect/qcom/sm8750.c:
		 *  - bcm_mm0 (qns_mem_noc_hf): buswidth = 32, cap <= 0x1000 (S3_BCM_MM0_LIVE_IB),
		 *    keepalive = true so shared Display/Camera HF path can never be zeroed.
		 *  - bcm_mc0 (ebi): buswidth = 4 (matches redwood_ufshc.c), cap <= 0x1000,
		 *    voted per active ICP session and released when both ICP cores are off.
		 *  - bcm_mm1 (qnm_camnoc_* / qns_mem_noc_sf): enable_mask = BIT(0) -> vote (0, 1)
		 *    only; NEVER pass bandwidth-scaled 0x3fff to MM1 (wedges RPMh BCM VCD).
		 */
		bool mmcx_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_SPECTRA, "mmcx.lvl", HAKIOS_RPMPD_LEVEL_NOM);
		bool mxc_ok = hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_SPECTRA, "mxc.lvl", HAKIOS_RPMPD_LEVEL_NOM);
		uint32_t mm0_v = hakios_rpmh_bcm_kbps("MM0", 1600000ULL, 32u);
		if (mm0_v == 0u) {
			mm0_v = 0x0640u;
		}
		if (mm0_v > 0x1000u) {
			mm0_v = 0x1000u;
		}
		bool mm0_ok = hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM0", mm0_v, mm0_v, true);
		g_spectra.rpmh_voted = mmcx_ok || mxc_ok || mm0_ok;
		spectra_say("RPMh shared votes mmcx=%u mxc=%u mm0=%u(%u)\n",
		    (unsigned)mmcx_ok, (unsigned)mxc_ok, (unsigned)mm0_ok, mm0_v);
	}
	{
		uint32_t mc0_v = hakios_rpmh_bcm_kbps("MC0", 1600000ULL, 4u);
		if (mc0_v > 0x1000u) {
			mc0_v = 0x1000u;
		}
		if (mc0_v != 0u) {
			(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MC0", mc0_v, mc0_v, false);
		}
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM1", 0u, 1u, false);
	}

	if (g_spectra.cpas_top == 0) {
		g_spectra.cpas_top = ml_io_map(SPECTRA_CPAS_TOP_PHYS, SPECTRA_CPAS_TOP_SIZE);
	}
	if (g_spectra.cpas_top == 0) {
		spectra_say("MMIO map failed cpas=0\n");
		return false;
	}

	/* Acquire shared GCC/titan_top_gdsc/PLL0/top-CAMNOC + NRT/SF clocks via coordinator */
	if (!g_spectra.camcc_top_held) {
		if (!hakios_camcc_spectra_get(&g_spectra.gcc, &g_spectra.camcc)) {
			spectra_say("shared CAMCC spectra power-up failed\n");
			(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM1", 0, 0, false);
			return false;
		}
		g_spectra.camcc_top_held = true;
	}

	g_spectra.clocks_on = true;
	return true;
}

static void sp_core_clocks_down_impl(uint32_t core_id, bool lockless);

static bool
sp_core_clocks_up(uint32_t core_id)
{
	if (!sp_base_power_and_clocks_up()) {
		return false;
	}
	g_spectra.core_clocks_on[core_id] = true;

	if (core_id == SPECTRA_CORE_ICP0) {
		/* icp0 (300 MHz from PLL0_EVEN/2) + IPE680 (332.5 MHz from PLL1_EVEN) */
		if (!sp_rcg_set(g_spectra.camcc, SPECTRA_CAMCC_ICP0_RCGR, 0x203u, "icp0_src") ||
		    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_ICP0_AHB, false, true, "icp0_ahb") ||
		    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_ICP0, false, true, "icp0_clk")) {
			goto fail;
		}
		if (!sp_taycan_pll_up(g_spectra.camcc, SPECTRA_CAMCC_PLL1_BASE, 0x22u, 0xa2aau,
		    0x00000400u, "PLL1", &g_spectra.pll1_started) ||
		    !sp_rcg_set(g_spectra.camcc, SPECTRA_CAMCC_IPE_NPS_RCGR, 0x401u, "ipe_nps")) {
			goto fail;
		}
		bool started = false;
		if (!sp_enable_gdsc(g_spectra.camcc, SPECTRA_CAMCC_IPE0_GDSCR, "ipe0", &started)) {
			goto fail;
		}
		g_spectra.ipe_gdsc_on = true;
		sp_w32(g_spectra.cpas_top, SPECTRA_CPAS_IPE0_PWR_CTRL, 0u);
		if (!sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_NPS_AHB, false, true, "ipe_ahb") ||
		    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_NPS_FAST_AHB, false, true, "ipe_nfahb") ||
		    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_PPS_FAST_AHB, false, true, "ipe_pfahb") ||
		    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_NPS, false, true, "ipe_nps") ||
		    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_PPS, false, true, "ipe_pps") ||
		    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_CAMNOC_NRT_IPE, false, true, "camnoc_ipe")) {
			goto fail;
		}
		sp_gdsc_set_hw_ctrl(g_spectra.camcc, SPECTRA_CAMCC_IPE0_GDSCR, "ipe0");
		spectra_say("CPAS ipe0 pwr_ctrl=%#x pwr_status=%#x\n",
		    sp_r32(g_spectra.cpas_top, SPECTRA_CPAS_IPE0_PWR_CTRL),
		    sp_r32(g_spectra.cpas_top, SPECTRA_CPAS_IPE0_PWR_STATUS));
		return true;
	}

	/* icp1 (300 MHz from PLL0_EVEN/2) + OFE (338.8 MHz from PLL2_EVEN) */
	if (!sp_rcg_set(g_spectra.camcc, SPECTRA_CAMCC_ICP1_RCGR, 0x203u, "icp1_src") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_ICP1_AHB, false, true, "icp1_ahb") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_ICP1, false, true, "icp1_clk")) {
		goto fail;
	}
	if (!sp_taycan_pll_up(g_spectra.camcc, SPECTRA_CAMCC_PLL2_BASE, 0x23u, 0x4aaau,
	    0x00000400u, "PLL2", &g_spectra.pll2_started) ||
	    !sp_rcg_set(g_spectra.camcc, SPECTRA_CAMCC_OFE_RCGR, 0x501u, "ofe_src")) {
		goto fail;
	}
	bool started = false;
	if (!sp_enable_gdsc(g_spectra.camcc, SPECTRA_CAMCC_OFE_GDSCR, "ofe", &started)) {
		goto fail;
	}
	g_spectra.ofe_gdsc_on = true;
	sp_w32(g_spectra.cpas_top, SPECTRA_CPAS_OFE_PWR_CTRL, 0u);
	if (!sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_AHB, false, true, "ofe_ahb") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_MAIN_FAHB, false, true, "ofe_mfahb") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_ANCHOR_FAHB, false, true, "ofe_afahb") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_HDR_FAHB, false, true, "ofe_hfahb") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_MAIN, false, true, "ofe_main") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_ANCHOR, false, true, "ofe_anchor") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_HDR, false, true, "ofe_hdr") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_CAMNOC_NRT_OFE_M, false, true, "camnoc_ofe_m") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_CAMNOC_NRT_OFE_A, false, true, "camnoc_ofe_a") ||
	    !sp_enable_cbcr(g_spectra.camcc, SPECTRA_CBCR_CAMNOC_NRT_OFE_H, false, true, "camnoc_ofe_h")) {
		goto fail;
	}
	sp_gdsc_set_hw_ctrl(g_spectra.camcc, SPECTRA_CAMCC_OFE_GDSCR, "ofe");
	spectra_say("CPAS ofe pwr_ctrl=%#x pwr_status=%#x\n",
	    sp_r32(g_spectra.cpas_top, SPECTRA_CPAS_OFE_PWR_CTRL),
	    sp_r32(g_spectra.cpas_top, SPECTRA_CPAS_OFE_PWR_STATUS));
	return true;

fail:
	sp_core_clocks_down_impl(core_id, false);
	return false;
}

static void
sp_core_clocks_down_impl(uint32_t core_id, bool lockless)
{
	if (core_id >= SPECTRA_CORE_COUNT) {
		return;
	}
	bool camcc_hot = (g_spectra.camcc != 0 && g_spectra.gcc != 0 &&
	    (sp_r32(g_spectra.gcc, SPECTRA_GCC_CAM_AHB_CBCR) & (1u << 31)) == 0);

	if (camcc_hot && g_spectra.core_clocks_on[core_id]) {
		if (core_id == SPECTRA_CORE_ICP0) {
			if (g_spectra.ipe_gdsc_on) {
				sp_gdsc_clear_hw_ctrl(g_spectra.camcc, SPECTRA_CAMCC_IPE0_GDSCR, lockless);
			}
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_CAMNOC_NRT_IPE, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_PPS, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_NPS, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_PPS_FAST_AHB, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_NPS_FAST_AHB, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_IPE_NPS_AHB, lockless);
			if (g_spectra.ipe_gdsc_on) {
				sp_collapse_gdsc(g_spectra.camcc, SPECTRA_CAMCC_IPE0_GDSCR, lockless);
				g_spectra.ipe_gdsc_on = false;
			}
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_ICP0, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_ICP0_AHB, lockless);
			/* Park ICP0 + IPE_NPS RCGs back to XO with ROOT_EN=0 BEFORE stopping PLL1 */
			sp_rcg_park(g_spectra.camcc, SPECTRA_CAMCC_IPE_NPS_RCGR, lockless);
			sp_rcg_park(g_spectra.camcc, SPECTRA_CAMCC_ICP0_RCGR, lockless);
			sp_taycan_pll_down(g_spectra.camcc, SPECTRA_CAMCC_PLL1_BASE);
			g_spectra.pll1_started = false;
		} else {
			if (g_spectra.ofe_gdsc_on) {
				sp_gdsc_clear_hw_ctrl(g_spectra.camcc, SPECTRA_CAMCC_OFE_GDSCR, lockless);
			}
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_CAMNOC_NRT_OFE_H, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_CAMNOC_NRT_OFE_A, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_CAMNOC_NRT_OFE_M, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_HDR, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_ANCHOR, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_MAIN, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_HDR_FAHB, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_ANCHOR_FAHB, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_MAIN_FAHB, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_OFE_AHB, lockless);
			if (g_spectra.ofe_gdsc_on) {
				sp_collapse_gdsc(g_spectra.camcc, SPECTRA_CAMCC_OFE_GDSCR, lockless);
				g_spectra.ofe_gdsc_on = false;
			}
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_ICP1, lockless);
			sp_disable_cbcr(g_spectra.camcc, SPECTRA_CBCR_ICP1_AHB, lockless);
			/* Park ICP1 + OFE RCGs back to XO with ROOT_EN=0 BEFORE stopping PLL2 */
			sp_rcg_park(g_spectra.camcc, SPECTRA_CAMCC_OFE_RCGR, lockless);
			sp_rcg_park(g_spectra.camcc, SPECTRA_CAMCC_ICP1_RCGR, lockless);
			sp_taycan_pll_down(g_spectra.camcc, SPECTRA_CAMCC_PLL2_BASE);
			g_spectra.pll2_started = false;
		}
	}
	g_spectra.core_clocks_on[core_id] = false;

	/*
	 * Once BOTH ICP cores are off:
	 *  1. Release Spectra's NRT/SF + shared CAMCC top ref via coordinator (gates
	 *     CAMNOC_NRT_AXI / GCC_CAM_SF_AXI / GCC_QMIP_NRT_AHB, and collapses
	 *     shared top CBCRs / RCGs / PLL0 / titan_top_gdsc / GCC ONLY when top_refs==0).
	 *  2. Release only our private MM1 camera-NOC BCM vote (never zero shared
	 *     mmcx.lvl / mxc.lvl / MM0 / MC0 used by MDSS/DPU/DSI0).
	 */
	if (!g_spectra.core_clocks_on[0] && !g_spectra.core_clocks_on[1] &&
	    !g_spectra.cores[0].pas_booted && !g_spectra.cores[1].pas_booted) {
		if (g_spectra.camcc_top_held) {
			g_spectra.camcc_top_held = false;
			if (lockless) {
				hakios_camcc_quiesce_release_lockless(true);
			} else {
				hakios_camcc_spectra_put();
			}
		}
		if (!lockless) {
			(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MM1", 0, 0, false);
			(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_SPECTRA, "MC0", 0, 0, false);
		}
		g_spectra.clocks_on = false;
	}
}

static void
sp_core_clocks_down(uint32_t core_id)
{
	sp_core_clocks_down_impl(core_id, false);
}

static void
sp_core_clocks_quiesce_lockless(void)
{
	sp_core_clocks_down_impl(SPECTRA_CORE_ICP0, true);
	sp_core_clocks_down_impl(SPECTRA_CORE_ICP1, true);
	if (g_spectra.camcc_top_held) {
		g_spectra.camcc_top_held = false;
		hakios_camcc_quiesce_release_lockless(true);
	}
	g_spectra.clocks_on = false;
}
/* ==== END SPECTRA_CORE_CLOCKS ==== */

/* ---- TrustZone PAS Authentication & Reset --------------------------------------------------- */

static bool
sp_pas_init_image(struct spectra_icp_core *c, const struct spectra_mbn_image *img)
{
	uint64_t lowdma = 0;
	uint32_t lowdma_mb = 128u;
	uint64_t meta_pa = 0;
	vm_offset_t wcomb_va = 0;
	bool used_lowdma = false;

	if (PE_parse_boot_argn("lowdma", &lowdma, sizeof(lowdma)) && lowdma != 0 &&
	    lowdma < 0x100000000ULL) {
		(void)PE_parse_boot_argn("lowdma_mb", &lowdma_mb, sizeof(lowdma_mb));
		if (lowdma_mb == 0 || lowdma_mb > 1024u) {
			lowdma_mb = 128u;
		}
		uint64_t stage_pa = (lowdma + SPECTRA_LOWDMA_STAGE_OFF + (uint64_t)PAGE_MASK) & ~(uint64_t)PAGE_MASK;
		if (stage_pa + PAGE_SIZE <= lowdma + ((uint64_t)lowdma_mb << 20) &&
		    stage_pa + PAGE_SIZE <= 0x100000000ULL) {
			wcomb_va = ml_io_map_unmappable((vm_offset_t)stage_pa, PAGE_SIZE, VM_WIMG_WCOMB);
			if (wcomb_va != 0) {
				sp_wcomb_zero(wcomb_va, SPECTRA_MBN_META_MAX);
				sp_wcomb_copy(wcomb_va, c->fw_data, img->header_size);
				sp_wcomb_copy(wcomb_va + img->header_size,
				    c->fw_data + img->hash_off, img->hash_size);
				__asm__ volatile ("dsb sy" ::: "memory");
				meta_pa = stage_pa;
				used_lowdma = true;
			}
		}
	}

	if (!used_lowdma) {
		spectra_say("[%s] lowdma staging unavailable for PAS %#x INIT_IMAGE\n", c->name, c->pas_id);
		return false;
	}

	uint64_t ans = ~0ULL;
	int32_t st = sp_scm_call(SPECTRA_SCM_PAS_INIT_IMAGE, 0x82ULL, c->pas_id, meta_pa, 0, 0, &ans);
	if (st != 0 || ans != 0) {
		st = sp_scm_call(SPECTRA_SCM_PAS_INIT_IMAGE, 0x22ULL, c->pas_id, meta_pa, 0, 0, &ans);
	}
	ml_io_unmap(wcomb_va, PAGE_SIZE);
	if (st != 0 || ans != 0) {
		spectra_say("[%s] PAS %#x INIT_IMAGE (pa=%#llx) failed: st=%d ans=%#llx\n",
		    c->name, c->pas_id, (unsigned long long)meta_pa, st, (unsigned long long)ans);
		return false;
	}
	return true;
}

static bool
sp_pas_authenticate_core(struct spectra_icp_core *c)
{
	struct spectra_mbn_image img;

	if (c->pas_booted) {
		return true;
	}
	if (!spectra_hw_probe_firmware(c->core_id) ||
	    !spectra_mbn_parse(c->fw_data, c->fw_size, &img)) {
		spectra_say("[%s] firmware missing or invalid MBN\n", c->name);
		return false;
	}
	if (!sp_pas_init_image(c, &img)) {
		return false;
	}
	if (!sp_pas_call(c->pas_id, SPECTRA_SCM_PAS_MEM_SETUP, 3ULL,
	    c->carveout_phys, img.total_mem_size)) {
		return false;
	}

	uint32_t map_sz = (img.total_mem_size + (uint32_t)PAGE_MASK) & ~(uint32_t)PAGE_MASK;
	if (map_sz > SPECTRA_ICP_MEM_SIZE) {
		map_sz = SPECTRA_ICP_MEM_SIZE;
	}
	vm_offset_t carveout = ml_io_map_unmappable((vm_offset_t)c->carveout_phys, map_sz, VM_WIMG_WCOMB);
	if (carveout == 0) {
		spectra_say("[%s] carveout map %#llx (%#x) failed\n",
		    c->name, (unsigned long long)c->carveout_phys, map_sz);
		return false;
	}

	/* Zero entire span first, then copy file-backed segments (handles ph[17]/ph[18] in ph[12]). */
	sp_wcomb_zero(carveout, img.total_mem_size);
	for (uint32_t i = 0; i < img.seg_count; i++) {
		const struct spectra_mbn_seg *s = &img.segs[i];
		if (s->file_sz == 0) {
			continue;
		}
		uint32_t at = (uint32_t)(s->paddr - img.min_paddr);
		sp_wcomb_copy(carveout + at, c->fw_data + s->file_off, s->file_sz);
	}
	__asm__ volatile ("dsb sy" ::: "memory");
	ml_io_unmap(carveout, map_sz);

	if (!sp_pas_call(c->pas_id, SPECTRA_SCM_PAS_AUTH_AND_RESET, 1ULL, 0, 0)) {
		return false;
	}
	c->pas_booted = true;
	spectra_say("[%s] PAS %#x AUTH_AND_RESET OK (%u segs, %#x B @ %#llx)\n",
	    c->name, c->pas_id, img.seg_count, img.total_mem_size,
	    (unsigned long long)c->carveout_phys);
	return true;
}

/* ---- HFI Live Transport & Debug Queue Drain ------------------------------------------------- */

static void
sp_clear_ob_irq(struct spectra_icp_core *c)
{
	uint32_t st = sp_r32(c->csr_va, SPECTRA_ICP_OB_IRQ_STATUS);
	if (st != 0 && st != UINT32_MAX) {
		sp_w32(c->csr_va, SPECTRA_ICP_OB_IRQ_CLEAR, st);
		sp_w32(c->csr_va, SPECTRA_ICP_OB_IRQ_CMD, SPECTRA_ICP_IRQ_CLEAR_CMD);
		if ((st & SPECTRA_ICP_IRQ_WDT_BITE_WS0) != 0 && c->wd0_va != 0) {
			sp_w32(c->wd0_va, 0x08u, 0u);
			sp_w32(c->wd0_va, 0x0cu, 1u);
			spectra_say("[%s] WARNING: watchdog bite cleared (irq=%#x)\n", c->name, st);
		}
	}
}

static void
sp_drain_dbg_q(struct spectra_icp_core *c)
{
	if (c->hfi_mem.kva == 0) {
		return;
	}
	uint8_t *base = (uint8_t *)c->hfi_mem.kva;
	struct spectra_hfi_qtbl *qtbl = (struct spectra_hfi_qtbl *)(base + SPECTRA_HFI_OFF_QTBL);
	const uint32_t *dbg_q = (const uint32_t *)(base + SPECTRA_HFI_OFF_DBG_Q);
	uint32_t pkt[SPECTRA_MAX_MSG_WORDS];

	sp_cache_civac(&qtbl->q_hdr[SPECTRA_Q_DBG].qhdr_write_idx, sizeof(uint32_t));
	sp_cache_civac(dbg_q, SPECTRA_DBG_Q_BYTES);

	for (uint32_t n = 0; n < 32u; n++) {
		uint32_t words = 0;
		int rc = spectra_hfi_ring_read(qtbl, SPECTRA_Q_DBG, dbg_q, pkt, SPECTRA_MAX_MSG_WORDS, &words);
		if (rc != 0) {
			break;
		}
		sp_cache_civac(&qtbl->q_hdr[SPECTRA_Q_DBG].qhdr_read_idx, sizeof(uint32_t));
		if (words * 4u >= offsetof(struct spectra_hfi_msg_debug, msg_data) &&
		    pkt[1] == SPECTRA_HFI_MSG_SYS_DEBUG) {
			const struct spectra_hfi_msg_debug *dm = (const struct spectra_hfi_msg_debug *)pkt;
			uint32_t max_chars = words * 4u - (uint32_t)offsetof(struct spectra_hfi_msg_debug, msg_data);
			uint32_t mlen = dm->msg_size < max_chars ? dm->msg_size : max_chars;
			char text[160];
			uint32_t clen = mlen < (sizeof(text) - 1u) ? mlen : (uint32_t)(sizeof(text) - 1u);
			memcpy(text, dm->msg_data, clen);
			text[clen] = '\0';
			while (clen > 0 && (text[clen - 1u] == '\n' || text[clen - 1u] == '\r')) {
				text[--clen] = '\0';
			}
			c->dbg_msgs++;
			if (clen > 0) {
				if (strnstr(text, "CICP.FW", clen) != NULL || c->fw_banner[0] == '\0') {
					strlcpy(c->fw_banner, text, sizeof(c->fw_banner));
				}
				/* Log firmware errors, version banners, and HFI completion responses without
				 * flooding the serial console with hundreds of per-frame CICP_FW_L/M traces. */
				if (strnstr(text, "CICP_FW_E", clen) != NULL ||
				    strnstr(text, "CICP.FW", clen) != NULL ||
				    strnstr(text, "Responding opcode", clen) != NULL ||
				    strnstr(text, "ERROR", clen) != NULL ||
				    strnstr(text, "FAIL", clen) != NULL) {
					spectra_say("[%s] FW_DBG: %s\n", c->name, text);
				}
			}
		}
	}
}

static int
sp_send_cmd(struct spectra_icp_core *c, const void *pkt, uint32_t pkt_bytes)
{
	uint8_t *base = (uint8_t *)c->hfi_mem.kva;
	struct spectra_hfi_qtbl *qtbl = (struct spectra_hfi_qtbl *)(base + SPECTRA_HFI_OFF_QTBL);
	uint32_t *cmd_q = (uint32_t *)(base + SPECTRA_HFI_OFF_CMD_Q);

	sp_cache_civac(&qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_read_idx, sizeof(uint32_t));
	int rc = spectra_hfi_ring_write(qtbl, cmd_q, pkt, pkt_bytes);
	if (rc != 0) {
		return rc;
	}
	sp_cache_civac(cmd_q, SPECTRA_CMD_Q_BYTES);
	sp_cache_civac(&qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_write_idx, sizeof(uint32_t));
	__asm__ volatile ("dsb sy" ::: "memory");
	sp_w32(c->csr_va, SPECTRA_ICP_HOST2ICPINT, 1u);
	return 0;
}

static int
sp_wait_msg_op(struct spectra_icp_core *c, uint32_t want_pkt_type, uint32_t want_opcode,
    uint32_t *out_words, uint32_t max_words, uint32_t *words_out, uint32_t timeout_ms)
{
	uint8_t *base = (uint8_t *)c->hfi_mem.kva;
	struct spectra_hfi_qtbl *qtbl = (struct spectra_hfi_qtbl *)(base + SPECTRA_HFI_OFF_QTBL);
	const uint32_t *msg_q = (const uint32_t *)(base + SPECTRA_HFI_OFF_MSG_Q);
	uint64_t deadline = sp_now_us() + (uint64_t)timeout_ms * 1000ULL;

	while (sp_now_us() < deadline) {
		sp_clear_ob_irq(c);
		sp_drain_dbg_q(c);

		sp_cache_civac(&qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_write_idx, sizeof(uint32_t));
		sp_cache_civac(msg_q, SPECTRA_MSG_Q_BYTES);
		uint32_t words = 0;
		int rc = spectra_hfi_ring_read(qtbl, SPECTRA_Q_MSG, msg_q, out_words, max_words, &words);
		if (rc == 0) {
			sp_cache_civac(&qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_read_idx, sizeof(uint32_t));
			uint32_t ptype = words >= 2u ? out_words[1] : 0u;
			uint32_t op = words >= 3u ? out_words[2] : 0u;
			if (ptype == want_pkt_type && (want_opcode == 0 || op == want_opcode)) {
				if (words_out != NULL) {
					*words_out = words;
				}
				return 0;
			}
			if (ptype == SPECTRA_HFI_MSG_EVENT_NOTIFY && words >= 6u) {
				spectra_say("[%s] HFI EVENT_NOTIFY hdl=%#x ev=%#x d1=%#x d2=%#x\n",
				    c->name, out_words[2], out_words[3], out_words[4], out_words[5]);
			} else if (ptype != SPECTRA_HFI_MSG_SYS_IDLE) {
				spectra_say("[%s] HFI msg type=%#x op=%#x len=%u (waiting %#x/%#x)\n",
				    c->name, ptype, op, words * 4u, want_pkt_type, want_opcode);
			}
		}
		sp_sleep_us(200);
	}

	sp_drain_dbg_q(c);
	uint32_t pf = sp_r32(c->csr_va, SPECTRA_ICP_PFAULT_INFO);
	uint32_t fsr = spectra_hw_read_smmu_fsr();
	spectra_say("[%s] timeout waiting for HFI msg %#x/%#x (pfault=%#x smmu_fsr=%#x)\n",
	    c->name, want_pkt_type, want_opcode, pf, fsr);
	return ETIMEDOUT;
}

static int
sp_wait_msg(struct spectra_icp_core *c, uint32_t want_pkt_type,
    uint32_t *out_words, uint32_t max_words, uint32_t *words_out, uint32_t timeout_ms)
{
	return sp_wait_msg_op(c, want_pkt_type, 0u, out_words, max_words, words_out, timeout_ms);
}

static void
sp_send_post_init_props(struct spectra_icp_core *c)
{
	/* 1) HFI_PROP_SYS_MEM_REGIONS (4 synx regions matching cam_icp_mgr_send_memory_region_info) */
	struct {
		uint32_t size;
		uint32_t pkt_type;
		uint32_t num_prop;
		uint32_t prop_id;
		uint32_t num_valid_regions;
		struct spectra_hfi_mem_region_entry entries[4];
	} __attribute__((packed)) mem_prop;

	memset(&mem_prop, 0, sizeof(mem_prop));
	mem_prop.size = (uint32_t)sizeof(mem_prop);
	mem_prop.pkt_type = SPECTRA_HFI_CMD_SYS_SET_PROP;
	mem_prop.num_prop = 1u;
	mem_prop.prop_id = SPECTRA_HFI_PROP_MEM_REGIONS;
	mem_prop.num_valid_regions = 4u;
	mem_prop.entries[0].region_id = SPECTRA_MEM_REG_IPCLITE_SHMEM;
	mem_prop.entries[0].region_type = SPECTRA_MEM_TYPE_UNCACHED;
	mem_prop.entries[0].start_addr = c->iova_gsync;
	mem_prop.entries[0].size = SPECTRA_SIZE_GLOBAL_SYNC;
	mem_prop.entries[1].region_id = SPECTRA_MEM_REG_SYNX_HWMUTEX;
	mem_prop.entries[1].region_type = SPECTRA_MEM_TYPE_DEVICE;
	mem_prop.entries[1].start_addr = SPECTRA_IOVA_SYNX_HWMUTEX;
	mem_prop.entries[1].size = 4096u;
	mem_prop.entries[2].region_id = SPECTRA_MEM_REG_IPC_HWMUTEX;
	mem_prop.entries[2].region_type = SPECTRA_MEM_TYPE_DEVICE;
	mem_prop.entries[2].start_addr = SPECTRA_IOVA_IPC_HWMUTEX;
	mem_prop.entries[2].size = 4096u;
	mem_prop.entries[3].region_id = SPECTRA_MEM_REG_GLOBAL_CNTR;
	mem_prop.entries[3].region_type = SPECTRA_MEM_TYPE_DEVICE;
	mem_prop.entries[3].start_addr = SPECTRA_IOVA_GLOBAL_CNTR;
	mem_prop.entries[3].size = 4096u;
	(void)sp_send_cmd(c, &mem_prop, (uint32_t)sizeof(mem_prop));

	/* 2) HFI_PROP_SYS_UBWC_CONFIG_EX (stock NX789J DTS fetch=0x3f083, write=0x1620f) */
	uint32_t ubwc_prop[10];
	memset(ubwc_prop, 0, sizeof(ubwc_prop));
	ubwc_prop[0] = (uint32_t)sizeof(ubwc_prop);
	ubwc_prop[1] = SPECTRA_HFI_CMD_SYS_SET_PROP;
	ubwc_prop[2] = 1u;
	ubwc_prop[3] = SPECTRA_HFI_PROP_UBWC_CFG_EX;
	if (c->core_id == SPECTRA_CORE_ICP0) {
		ubwc_prop[6] = SPECTRA_UBWC_FETCH_CFG; /* IPE fetch */
		ubwc_prop[7] = SPECTRA_UBWC_WRITE_CFG; /* IPE write */
	} else {
		ubwc_prop[8] = SPECTRA_UBWC_FETCH_CFG; /* OFE fetch */
		ubwc_prop[9] = SPECTRA_UBWC_WRITE_CFG; /* OFE write */
	}
	(void)sp_send_cmd(c, ubwc_prop, (uint32_t)sizeof(ubwc_prop));

	/* 3) Enable FW debug queue output (ERROR|FATAL|HIGH|MEDIUM|LOW -> QUEUE) */
	uint32_t dbg_prop[6];
	dbg_prop[0] = (uint32_t)sizeof(dbg_prop);
	dbg_prop[1] = SPECTRA_HFI_CMD_SYS_SET_PROP;
	dbg_prop[2] = 1u;
	dbg_prop[3] = SPECTRA_HFI_PROP_DEBUG_CFG;
	dbg_prop[4] = 0x1fu; /* LOW|MED|HIGH|ERR|FATAL */
	dbg_prop[5] = 0x1u;  /* HFI_DEBUG_MODE_QUEUE */
	(void)sp_send_cmd(c, dbg_prop, (uint32_t)sizeof(dbg_prop));
}

int
spectra_hw_boot_core(uint32_t core_id)
{
	if (core_id >= SPECTRA_CORE_COUNT) {
		return EINVAL;
	}
	struct spectra_icp_core *c = &g_spectra.cores[core_id];
	if (c->hfi_ready) {
		return 0;
	}

	if (!spectra_hw_probe_firmware(core_id)) {
		return ENOENT;
	}
	if (!sp_core_clocks_up(core_id)) {
		return EIO;
	}
	if (!sp_smmu_setup()) {
		sp_core_clocks_down(core_id);
		return EIO;
	}

	if (c->csr_va == 0) {
		c->csr_va = ml_io_map(c->csr_phys, SPECTRA_ICP_REG_SIZE);
	}
	if (c->wd0_va == 0) {
		c->wd0_va = ml_io_map(c->wd0_phys, SPECTRA_ICP_REG_SIZE);
	}
	if (c->csr_va == 0 || c->wd0_va == 0) {
		sp_core_clocks_down(core_id);
		return ENOMEM;
	}

	if (!sp_dma_alloc_map(&c->hfi_mem, c->iova_fwuncached, SPECTRA_HFI_TOTAL_BYTES, false)) {
		spectra_say("[%s] HFI uncached DMA alloc/map failed\n", c->name);
		sp_core_clocks_down(core_id);
		return ENOMEM;
	}
	spectra_hfi_qtbl_setup((uint8_t *)c->hfi_mem.kva, c->hfi_mem.iova);
	sp_cache_civac((const void *)c->hfi_mem.kva, SPECTRA_HFI_TOTAL_BYTES);

	if (!sp_pas_authenticate_core(c)) {
		sp_core_clocks_down(core_id);
		return EIO;
	}

	/* Program the 16 HFI GP registers exactly like cam_hfi_init() in hfi.c */
	uint32_t qtbl_iova = c->hfi_mem.iova + SPECTRA_HFI_OFF_QTBL;
	uint32_t sfr_iova = c->hfi_mem.iova + SPECTRA_HFI_OFF_SFR;
	uint32_t heap_iova = c->hfi_mem.iova + SPECTRA_HFI_OFF_SEC_HEAP;

	sp_w32(c->csr_va, SPECTRA_HFI_REG_QTBL_PTR, qtbl_iova);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_SFR_PTR, sfr_iova);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_SHARED_PTR, c->iova_shared);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_SHARED_SIZE, c->size_shared);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_SEC_HEAP_PTR, heap_iova);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_SEC_HEAP_SIZE, SPECTRA_HFI_LEN_SEC_HEAP);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_QDSS_IOVA, SPECTRA_IOVA_QDSS);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_QDSS_SIZE, SPECTRA_SIZE_QDSS);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_IO_IOVA, SPECTRA_IOVA_IO_BASE);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_IO_SIZE, SPECTRA_IOVA_IO_SIZE);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_IO2_IOVA, 0u);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_IO2_SIZE, 0u);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_FWUNCACHED_IOVA, c->iova_fwuncached);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_FWUNCACHED_SIZE, c->size_fwuncached);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_DEVICE_IOVA, SPECTRA_IOVA_DEVICE);
	sp_w32(c->csr_va, SPECTRA_HFI_REG_DEVICE_SIZE, SPECTRA_SIZE_DEVICE);

	sp_w32(c->csr_va, SPECTRA_HFI_REG_HOST_INIT_REQ, 1u);

	uint32_t resp = 0;
	bool handshook = false;
	for (uint32_t i = 0; i < 3000u; i++) {
		resp = sp_r32(c->csr_va, SPECTRA_HFI_REG_ICP_INIT_RESP);
		if (resp == 1u) {
			handshook = true;
			break;
		}
		sp_sleep_us(500);
	}
	if (!handshook) {
		uint32_t pf = sp_r32(c->csr_va, SPECTRA_ICP_PFAULT_INFO);
		uint32_t fsr = spectra_hw_read_smmu_fsr();
		spectra_say("[%s] HFI INIT_RESP timeout (resp=%#x fw_ver=%#x pf=%#x smmu_fsr=%#x)\n",
		    c->name, resp, sp_r32(c->csr_va, SPECTRA_HFI_REG_FW_VERSION), pf, fsr);
		(void)spectra_hw_shutdown_core(core_id);
		return ETIMEDOUT;
	}

	c->fw_version = sp_r32(c->csr_va, SPECTRA_HFI_REG_FW_VERSION);
	sp_w32(c->csr_va, SPECTRA_ICP_OB_IRQ_MASK, SPECTRA_ICP_IRQ_WDT_BITE_WS0 | SPECTRA_ICP_IRQ_ICP2HOST);

	/* Send HFI_CMD_SYS_INIT and await HFI_MSG_SYS_INIT_DONE */
	struct spectra_hfi_cmd_sys_init init_cmd;
	init_cmd.size = (uint32_t)sizeof(init_cmd);
	init_cmd.pkt_type = SPECTRA_HFI_CMD_SYS_INIT;
	int rc = sp_send_cmd(c, &init_cmd, (uint32_t)sizeof(init_cmd));
	if (rc != 0) {
		(void)spectra_hw_shutdown_core(core_id);
		return rc;
	}

	uint32_t msg[SPECTRA_MAX_MSG_WORDS];
	uint32_t words = 0;
	rc = sp_wait_msg(c, SPECTRA_HFI_MSG_SYS_INIT_DONE, msg, SPECTRA_MAX_MSG_WORDS, &words, 3000u);
	if (rc != 0) {
		(void)spectra_hw_shutdown_core(core_id);
		return rc;
	}

	uint32_t err_type = words >= 3u ? msg[2] : 1u;
	uint32_t num_prop = words >= 4u ? msg[3] : 0u;
	if (err_type != 0) {
		spectra_say("[%s] HFI_MSG_SYS_INIT_DONE err_type=%#x\n", c->name, err_type);
		(void)spectra_hw_shutdown_core(core_id);
		return EIO;
	}
	if (num_prop >= 1u && words >= 8u && msg[4] == SPECTRA_HFI_PROP_SYS_SUPPORTED) {
		c->api_version = msg[5];
		c->dev_version = msg[6];
		c->num_icp_hw = msg[7];
	}

	sp_send_post_init_props(c);
	for (uint32_t i = 0; i < 40u; i++) {
		sp_clear_ob_irq(c);
		sp_drain_dbg_q(c);
		sp_sleep_us(1000);
	}

	c->hfi_ready = true;
	spectra_say("[%s] READY fw_ver=%#x api=%#x dev=%#x num_hw=%u dbg=%u smmu_fsr=%#x\n",
	    c->name, c->fw_version, c->api_version, c->dev_version, c->num_icp_hw,
	    c->dbg_msgs, spectra_hw_read_smmu_fsr());
	return 0;
}

int
spectra_hw_ping_core(uint32_t core_id, uint64_t cookie, uint64_t *echo_out, uint32_t *rtt_us_out)
{
	if (core_id >= SPECTRA_CORE_COUNT) {
		return EINVAL;
	}
	struct spectra_icp_core *c = &g_spectra.cores[core_id];
	if (!c->hfi_ready) {
		return ENODEV;
	}

	struct spectra_hfi_cmd_ping cmd;
	cmd.size = (uint32_t)sizeof(cmd);
	cmd.pkt_type = SPECTRA_HFI_CMD_SYS_PING;
	cmd.user_data = cookie;

	uint64_t t0 = sp_now_us();
	int rc = sp_send_cmd(c, &cmd, (uint32_t)sizeof(cmd));
	if (rc != 0) {
		return rc;
	}

	uint32_t msg[SPECTRA_MAX_MSG_WORDS];
	uint32_t words = 0;
	rc = sp_wait_msg(c, SPECTRA_HFI_MSG_SYS_PING_ACK, msg, SPECTRA_MAX_MSG_WORDS, &words, 2000u);
	uint64_t dt = sp_now_us() - t0;
	if (rc != 0) {
		return rc;
	}
	if (words * 4u < sizeof(struct spectra_hfi_msg_ping_ack)) {
		return EIO;
	}
	const struct spectra_hfi_msg_ping_ack *ack = (const struct spectra_hfi_msg_ping_ack *)msg;
	if (echo_out != NULL) {
		*echo_out = ack->user_data;
	}
	if (rtt_us_out != NULL) {
		*rtt_us_out = (uint32_t)(dt > UINT32_MAX ? UINT32_MAX : dt);
	}
	if (ack->user_data != cookie) {
		return EIO;
	}
	c->ping_ok++;
	return 0;
}

int
spectra_hw_create_handle(uint32_t core_id, uint32_t handle_type,
    uint32_t *fw_handle_out, uint32_t *err_type_out)
{
	if (core_id >= SPECTRA_CORE_COUNT || fw_handle_out == NULL) {
		return EINVAL;
	}
	struct spectra_icp_core *c = &g_spectra.cores[core_id];
	if (!c->hfi_ready) {
		return ENODEV;
	}

	struct spectra_hfi_cmd_create_handle cmd;
	memset(&cmd, 0, sizeof(cmd));
	cmd.size = (uint32_t)sizeof(cmd);
	uint32_t want_ack = 0;
	if (core_id == SPECTRA_CORE_ICP0) {
		if (handle_type < SPECTRA_HANDLE_IPE_RT || handle_type > SPECTRA_HANDLE_IPE_SEMI_RT) {
			return EINVAL;
		}
		cmd.pkt_type = SPECTRA_HFI_CMD_IPE_CREATE;
		cmd.handle_type = handle_type;
		want_ack = SPECTRA_HFI_MSG_IPE_CREATE_ACK;
	} else {
		if (handle_type < SPECTRA_HANDLE_OFE_RT || handle_type > SPECTRA_HANDLE_OFE_SEMI_RT) {
			return EINVAL;
		}
		cmd.pkt_type = SPECTRA_HFI_CMD_OFE_CREATE;
		cmd.handle_type = handle_type & 0xffu; /* 1=RT, 2=NON_RT, 3=SEMI_RT */
		want_ack = SPECTRA_HFI_MSG_OFE_CREATE_ACK;
	}
	cmd.user_data1 = 0x5350435400000000ULL | ((uint64_t)core_id << 16) | handle_type;

	int rc = sp_send_cmd(c, &cmd, (uint32_t)sizeof(cmd));
	if (rc != 0) {
		return rc;
	}

	uint32_t msg[SPECTRA_MAX_MSG_WORDS];
	uint32_t words = 0;
	rc = sp_wait_msg(c, want_ack, msg, SPECTRA_MAX_MSG_WORDS, &words, 3000u);
	if (rc != 0) {
		return rc;
	}
	if (words * 4u < sizeof(struct spectra_hfi_msg_create_ack)) {
		return EIO;
	}
	const struct spectra_hfi_msg_create_ack *ack = (const struct spectra_hfi_msg_create_ack *)msg;
	if (err_type_out != NULL) {
		*err_type_out = ack->err_type;
	}
	*fw_handle_out = ack->fw_handle;
	spectra_say("[%s] CREATE_HANDLE type=%#x -> fw_handle=%#x err=%u\n",
	    c->name, handle_type, ack->fw_handle, ack->err_type);
	if (ack->err_type != 0 || ack->fw_handle == 0) {
		return EIO;
	}
	return 0;
}

int
spectra_hw_destroy_handle(uint32_t core_id, uint32_t handle_type, uint32_t fw_handle, uint32_t *err_type_out)
{
	if (core_id >= SPECTRA_CORE_COUNT || fw_handle == 0) {
		return EINVAL;
	}
	struct spectra_icp_core *c = &g_spectra.cores[core_id];
	if (!c->hfi_ready) {
		return ENODEV;
	}
	(void)handle_type;

	struct spectra_hfi_cmd_destroy_direct cmd;
	memset(&cmd, 0, sizeof(cmd));
	cmd.size = (uint32_t)sizeof(cmd);
	uint32_t want_ack = 0;
	if (core_id == SPECTRA_CORE_ICP0) {
		cmd.pkt_type = SPECTRA_HFI_CMD_IPE_DIRECT;
		cmd.opcode = SPECTRA_HFI_OP_IPE_DESTROY;
		want_ack = SPECTRA_HFI_MSG_IPE_DIRECT_ACK;
	} else {
		cmd.pkt_type = SPECTRA_HFI_CMD_OFE_DIRECT;
		cmd.opcode = SPECTRA_HFI_OP_OFE_DESTROY;
		want_ack = SPECTRA_HFI_MSG_OFE_DIRECT_ACK;
	}
	cmd.user_data1 = 0x4453545200000000ULL | fw_handle;
	cmd.num_fw_handles = 1u;
	cmd.fw_handle = fw_handle;

	int rc = sp_send_cmd(c, &cmd, (uint32_t)sizeof(cmd));
	if (rc != 0) {
		return rc;
	}

	uint32_t msg[SPECTRA_MAX_MSG_WORDS];
	uint32_t words = 0;
	rc = sp_wait_msg(c, want_ack, msg, SPECTRA_MAX_MSG_WORDS, &words, 2000u);
	if (rc != 0) {
		return rc;
	}
	if (words * 4u < offsetof(struct spectra_hfi_msg_async_ack, msg_data)) {
		return EIO;
	}
	const struct spectra_hfi_msg_async_ack *ack = (const struct spectra_hfi_msg_async_ack *)msg;
	if (err_type_out != NULL) {
		*err_type_out = ack->err_type;
	}
	spectra_say("[%s] DESTROY_HANDLE fw_handle=%#x -> op=%u err=%u\n",
	    c->name, fw_handle, ack->opcode, ack->err_type);
	return ack->err_type == 0 ? 0 : EIO;
}

int
spectra_hw_alloc_user_buf(struct spectra_user_buf *slot, uint32_t region,
    uint32_t size, uint32_t flags)
{
	if (slot == NULL || size == 0 || size > SPECTRA_USER_BUF_MAX_SIZE ||
	    region >= SPECTRA_BUF_REGION_COUNT || (flags & ~SPECTRA_BUF_FLAG_CACHED) != 0) {
		return EINVAL;
	}
	if (!sp_smmu_setup()) {
		return EIO;
	}

	uint32_t aligned = (size + (uint32_t)PAGE_MASK) & ~(uint32_t)PAGE_MASK;
	uint32_t span = (aligned + (SPECTRA_IOVA_ALIGN - 1u)) & ~(SPECTRA_IOVA_ALIGN - 1u);
	if (aligned == 0 || span < aligned ||
	    g_spectra.user_buf_bytes > SPECTRA_USER_BUF_TOTAL_LIMIT ||
	    aligned > SPECTRA_USER_BUF_TOTAL_LIMIT - g_spectra.user_buf_bytes) {
		return ENOMEM;
	}

	uint32_t iova = 0;
	if (!spectra_iova_alloc_from_slots(g_spectra.user_bufs, SPECTRA_MAX_USER_BUFS,
	    region, span, &iova)) {
		spectra_say("IOVA alloc failed region=%u span=%#x\n", region, span);
		return ENOMEM;
	}

	vm_offset_t kva = 0;
	if (kmem_alloc(kernel_map, &kva, aligned, KMA_KOBJECT | KMA_ZERO | KMA_DATA,
	    VM_KERN_MEMORY_BSD) != KERN_SUCCESS || kva == 0) {
		spectra_say("kmem_alloc failed region=%u size=%#x\n", region, aligned);
		return ENOMEM;
	}
	sp_cache_civac((const void *)kva, aligned);

	uint64_t attrs = (flags & SPECTRA_BUF_FLAG_CACHED) != 0 ?
	    SPECTRA_PTE_NORMAL_WB : SPECTRA_PTE_NORMAL_NC;
	for (uint32_t off = 0; off < aligned; off += 4096u) {
		uint64_t pa = kvtophys(kva + off);
		if (!sp_smmu_map_page(iova + off, pa, attrs)) {
			if (off > 0) {
				sp_smmu_unmap_range(iova, off);
			}
			kmem_free(kernel_map, kva, aligned);
			spectra_say("SMMU map failed region=%u iova=%#x off=%#x\n", region, iova, off);
			return ENOMEM;
		}
	}
	if (!sp_smmu_tlb_sync()) {
		sp_smmu_unmap_range(iova, aligned);
		kmem_free(kernel_map, kva, aligned);
		return EIO;
	}

	slot->region = region;
	slot->flags = flags;
	slot->iova = iova;
	slot->size = aligned;
	slot->iova_span = span;
	slot->kva = kva;
	return 0;
}

void
spectra_hw_free_user_buf(struct spectra_user_buf *slot)
{
	if (slot == NULL || slot->kva == 0 || slot->size == 0) {
		return;
	}
	sp_smmu_unmap_range(slot->iova, slot->size);
	kmem_free(kernel_map, slot->kva, slot->size);
	slot->kva = 0;
	slot->iova = 0;
	slot->size = 0;
	slot->iova_span = 0;
}

int
spectra_hw_buf_write(const struct spectra_user_buf *slot, uint32_t offset,
    uint32_t length, uint64_t user_ptr)
{
	if (slot == NULL || !slot->active || slot->kva == 0 || user_ptr == 0 ||
	    length == 0 || offset > slot->size || length > slot->size - offset) {
		return EINVAL;
	}
	int rc = copyin((user_addr_t)user_ptr, (void *)(slot->kva + offset), (size_t)length);
	if (rc != 0) {
		return rc;
	}
	sp_cache_civac((const void *)(slot->kva + offset), (size_t)length);
	return 0;
}

int
spectra_hw_buf_read(const struct spectra_user_buf *slot, uint32_t offset,
    uint32_t length, uint64_t user_ptr)
{
	if (slot == NULL || !slot->active || slot->kva == 0 || user_ptr == 0 ||
	    length == 0 || offset > slot->size || length > slot->size - offset) {
		return EINVAL;
	}
	sp_cache_civac((const void *)(slot->kva + offset), (size_t)length);
	return copyout((const void *)(slot->kva + offset), (user_addr_t)user_ptr, (size_t)length);
}

static int
sp_send_ipe_mem_map(struct spectra_icp_core *c, bool is_map, uint32_t fw_handle,
    uint32_t iova, uint32_t size, uint32_t timeout_ms, uint32_t *err_out)
{
	struct spectra_hfi_cmd_mem_map cmd;
	uint64_t tag = (is_map ? 0x4d41500000000000ULL : 0x554e4d0000000000ULL) | fw_handle;

	spectra_hfi_build_mem_map(&cmd, is_map, fw_handle, iova, size, tag);
	int rc = sp_send_cmd(c, &cmd, (uint32_t)sizeof(cmd));
	if (rc != 0) {
		return rc;
	}
	uint32_t msg[SPECTRA_MAX_MSG_WORDS];
	uint32_t words = 0;
	rc = sp_wait_msg_op(c, SPECTRA_HFI_MSG_IPE_DIRECT_ACK, cmd.opcode,
	    msg, SPECTRA_MAX_MSG_WORDS, &words, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	if (words * 4u < offsetof(struct spectra_hfi_msg_async_ack, msg_data)) {
		return EIO;
	}
	const struct spectra_hfi_msg_async_ack *ack = (const struct spectra_hfi_msg_async_ack *)msg;
	if (err_out != NULL) {
		*err_out = ack->err_type;
	}
	spectra_say("[%s] MEM_%s hdl=%#x iova=%#x sz=%#x -> err=%u\n",
	    c->name, is_map ? "MAP" : "UNMAP", fw_handle, iova, size, ack->err_type);
	return ack->err_type == 0 ? 0 : EIO;
}

int
spectra_hw_config_io(uint32_t core_id, uint32_t fw_handle, uint32_t config_iova,
    uint32_t config_size, uint32_t flags, uint32_t timeout_ms,
    uint32_t *err_type_out, uint32_t *scratch_out, uint32_t *rtt_us_out, uint32_t *fsr_out)
{
	if (core_id >= SPECTRA_CORE_COUNT || fw_handle == 0 || config_iova == 0) {
		return EINVAL;
	}
	struct spectra_icp_core *c = &g_spectra.cores[core_id];
	if (!c->hfi_ready) {
		return ENODEV;
	}
	uint32_t tmo = timeout_ms > 0 ? timeout_ms : 3000u;
	if (tmo > 15000u) {
		tmo = 15000u;
	}

	uint64_t t0 = sp_now_us();
	bool mapped = false;
	if (core_id == SPECTRA_CORE_ICP0 && (flags & SPECTRA_CFGIO_FLAG_WRAP_MEM_MAP) != 0 && config_size > 0) {
		uint32_t map_err = 0;
		int mrc = sp_send_ipe_mem_map(c, true, fw_handle, config_iova, config_size, tmo, &map_err);
		if (mrc != 0) {
			if (err_type_out != NULL) {
				*err_type_out = map_err;
			}
			if (fsr_out != NULL) {
				*fsr_out = spectra_hw_read_smmu_fsr();
			}
			return mrc;
		}
		mapped = true;
	}

	uint32_t op = (core_id == SPECTRA_CORE_ICP0) ?
	    SPECTRA_HFI_OP_IPE_CONFIG_IO : SPECTRA_HFI_OP_OFE_CONFIG_IO;
	uint32_t want_ack = (core_id == SPECTRA_CORE_ICP0) ?
	    SPECTRA_HFI_MSG_IPE_INDIR_ACK : SPECTRA_HFI_MSG_OFE_INDIR_ACK;

	struct spectra_hfi_cmd_indirect cmd;
	if (!spectra_hfi_build_indirect(&cmd, core_id, op, fw_handle, config_iova,
	    0x4346470000000000ULL | fw_handle, 0ULL)) {
		if (mapped) {
			(void)sp_send_ipe_mem_map(c, false, fw_handle, config_iova, config_size, tmo, NULL);
		}
		return EINVAL;
	}

	int rc = sp_send_cmd(c, &cmd, (uint32_t)sizeof(cmd));
	uint32_t fw_err = 0;
	uint32_t scratch_sz = 0;
	if (rc == 0) {
		uint32_t msg[SPECTRA_MAX_MSG_WORDS];
		uint32_t words = 0;
		rc = sp_wait_msg_op(c, want_ack, op, msg, SPECTRA_MAX_MSG_WORDS, &words, tmo);
		if (rc == 0) {
			const uint32_t payload_w =
			    (uint32_t)(offsetof(struct spectra_hfi_msg_async_ack, msg_data) / sizeof(uint32_t));
			if (words < payload_w) {
				rc = EIO;
			} else {
				const struct spectra_hfi_msg_async_ack *ack =
				    (const struct spectra_hfi_msg_async_ack *)msg;
				fw_err = ack->err_type;
				if (core_id == SPECTRA_CORE_ICP0) {
					/*
					 * Per stock SM8750 camera.ko cam_icp_mgr_process_cb:
					 * HFI_IPEBPS_CMD_OPCODE_IPE_CONFIG_IO async ack payload is
					 * struct hfi_msg_ipe_config { uint32_t rc; uint32_t scratch_mem_size; }
					 * at +0x20 / +0x24 (msg[payload_w + 0] / msg[payload_w + 1]).
					 */
					if (words >= payload_w + 2u && payload_w + 2u <= SPECTRA_MAX_MSG_WORDS) {
						uint32_t ipe_cfg_rc = msg[payload_w + 0u];
						scratch_sz = msg[payload_w + 1u];
						if (fw_err == 0 && ipe_cfg_rc != 0) {
							fw_err = ipe_cfg_rc;
						}
					}
				} else if (words >= payload_w + 1u && payload_w + 1u <= SPECTRA_MAX_MSG_WORDS) {
					scratch_sz = msg[payload_w + 0u];
				}
				if (fw_err != 0) {
					rc = EIO;
				}
			}
		}
	}

	if (mapped) {
		(void)sp_send_ipe_mem_map(c, false, fw_handle, config_iova, config_size, tmo, NULL);
	}
	sp_drain_dbg_q(c);
	uint64_t dt = sp_now_us() - t0;
	uint32_t fsr = spectra_hw_read_smmu_fsr();
	if (err_type_out != NULL) {
		*err_type_out = fw_err;
	}
	if (scratch_out != NULL) {
		*scratch_out = scratch_sz;
	}
	if (rtt_us_out != NULL) {
		*rtt_us_out = (uint32_t)(dt > UINT32_MAX ? UINT32_MAX : dt);
	}
	if (fsr_out != NULL) {
		*fsr_out = fsr;
	}
	spectra_say("[%s] CONFIG_IO hdl=%#x iova=%#x -> rc=%d err=%#x scratch=%#x rtt=%u us fsr=%#x\n",
	    c->name, fw_handle, config_iova, rc, fw_err, scratch_sz,
	    (uint32_t)(dt > UINT32_MAX ? UINT32_MAX : dt), fsr);
	return rc;
}

int
spectra_hw_frame_process(uint32_t core_id, uint32_t fw_handle, uint32_t indirect_iova,
    uint64_t request_id, uint32_t timeout_ms,
    uint32_t *err_type_out, uint32_t *rtt_us_out, uint32_t *fsr_out, uint32_t *pfault_out)
{
	if (core_id >= SPECTRA_CORE_COUNT || fw_handle == 0 || indirect_iova == 0) {
		return EINVAL;
	}
	struct spectra_icp_core *c = &g_spectra.cores[core_id];
	if (!c->hfi_ready) {
		return ENODEV;
	}
	uint32_t tmo = timeout_ms > 0 ? timeout_ms : 5000u;
	if (tmo > 20000u) {
		tmo = 20000u;
	}

	uint32_t op = (core_id == SPECTRA_CORE_ICP0) ?
	    SPECTRA_HFI_OP_IPE_FRAME_PROC : SPECTRA_HFI_OP_OFE_FRAME_PROC;
	uint32_t want_ack = (core_id == SPECTRA_CORE_ICP0) ?
	    SPECTRA_HFI_MSG_IPE_INDIR_ACK : SPECTRA_HFI_MSG_OFE_INDIR_ACK;

	struct spectra_hfi_cmd_indirect cmd;
	if (!spectra_hfi_build_indirect(&cmd, core_id, op, fw_handle, indirect_iova,
	    0x46524d0000000000ULL | fw_handle, request_id)) {
		return EINVAL;
	}

	uint64_t t0 = sp_now_us();
	int rc = sp_send_cmd(c, &cmd, (uint32_t)sizeof(cmd));
	uint32_t fw_err = 0;
	if (rc == 0) {
		uint32_t msg[SPECTRA_MAX_MSG_WORDS];
		uint32_t words = 0;
		rc = sp_wait_msg_op(c, want_ack, op, msg, SPECTRA_MAX_MSG_WORDS, &words, tmo);
		if (rc == 0) {
			if (words * 4u < offsetof(struct spectra_hfi_msg_async_ack, msg_data)) {
				rc = EIO;
			} else {
				const struct spectra_hfi_msg_async_ack *ack =
				    (const struct spectra_hfi_msg_async_ack *)msg;
				fw_err = ack->err_type;
				if (fw_err != 0) {
					rc = EIO;
				}
			}
		}
	}
	sp_drain_dbg_q(c);
	uint64_t dt = sp_now_us() - t0;
	uint32_t fsr = spectra_hw_read_smmu_fsr();
	uint32_t pf = c->csr_va != 0 ? sp_r32(c->csr_va, SPECTRA_ICP_PFAULT_INFO) : 0u;
	if (err_type_out != NULL) {
		*err_type_out = fw_err;
	}
	if (rtt_us_out != NULL) {
		*rtt_us_out = (uint32_t)(dt > UINT32_MAX ? UINT32_MAX : dt);
	}
	if (fsr_out != NULL) {
		*fsr_out = fsr;
	}
	if (pfault_out != NULL) {
		*pfault_out = pf;
	}
	if (rc == 0 && fw_err == 0) {
		g_spectra.frames_ok[core_id]++;
	}
	spectra_say("[%s] FRAME_PROCESS hdl=%#x req=%llu iova=%#x -> rc=%d err=%#x rtt=%u us fsr=%#x pf=%#x\n",
	    c->name, fw_handle, (unsigned long long)request_id, indirect_iova, rc, fw_err,
	    (uint32_t)(dt > UINT32_MAX ? UINT32_MAX : dt), fsr, pf);
	return rc;
}

int
spectra_hw_shutdown_core(uint32_t core_id)
{
	if (core_id >= SPECTRA_CORE_COUNT) {
		return EINVAL;
	}
	struct spectra_icp_core *c = &g_spectra.cores[core_id];

	if (c->hfi_ready) {
		struct spectra_hfi_cmd_sys_init pc_cmd;
		pc_cmd.size = (uint32_t)sizeof(pc_cmd);
		pc_cmd.pkt_type = SPECTRA_HFI_CMD_SYS_PC_PREP;
		if (sp_send_cmd(c, &pc_cmd, (uint32_t)sizeof(pc_cmd)) == 0) {
			uint32_t msg[SPECTRA_MAX_MSG_WORDS];
			uint32_t words = 0;
			(void)sp_wait_msg(c, SPECTRA_HFI_MSG_SYS_PC_PREP_DN, msg, SPECTRA_MAX_MSG_WORDS, &words, 250u);
		}
		sp_drain_dbg_q(c);
		c->hfi_ready = false;
	}

	if (c->pas_booted) {
		bool ok = sp_pas_call(c->pas_id, SPECTRA_SCM_PAS_SHUTDOWN, 1ULL, 0, 0);
		c->pas_booted = false;
		spectra_say("[%s] PAS %#x SHUTDOWN %s\n", c->name, c->pas_id, ok ? "OK" : "WARN");
	}

	sp_core_clocks_down(core_id);
	return 0;
}

void
nx789j_spectra_quiesce(void)
{
	/* Lockless: invoked from loader_return.c during return/reboot/panic. */
	if (!g_spectra.cores[0].pas_booted && !g_spectra.cores[1].pas_booted &&
	    !g_spectra.smmu_owned && !g_spectra.core_clocks_on[0] &&
	    !g_spectra.core_clocks_on[1] && !g_spectra.camcc_top_held) {
		return;
	}
	for (uint32_t i = 0; i < SPECTRA_CORE_COUNT; i++) {
		if (g_spectra.cores[i].pas_booted) {
			(void)sp_pas_call(g_spectra.cores[i].pas_id, SPECTRA_SCM_PAS_SHUTDOWN, 1ULL, 0, 0);
			g_spectra.cores[i].pas_booted = false;
			g_spectra.cores[i].hfi_ready = false;
		}
	}
	if (g_spectra.smmu_owned && g_spectra.smmu != 0) {
		uint32_t page = g_spectra.smmu_page;
		uint32_t cb = g_spectra.smmu_cb;
		if ((page == 0x1000u || page == 0x10000u) && cb < 128u &&
		    ((uint64_t)g_spectra.smmu_pages + cb + 1u) * page <= SPECTRA_APPS_SMMU_SIZE) {
			/* Clear SMR VALID=0 ONLY (zero S2CR writes on quiesce). */
			for (uint32_t k = 0; k < SPECTRA_SMMU_NUM_SMRS; k++) {
				if (g_spectra.smmu_smr[k] < 256u) {
					sp_w32(g_spectra.smmu, SPECTRA_SMMU_SMR(g_spectra.smmu_smr[k]), 0u);
				}
			}
			uint32_t cb_off = (g_spectra.smmu_pages + cb) * page;
			uint32_t sctlr = sp_r32(g_spectra.smmu, cb_off + SPECTRA_CB_SCTLR);
			if (sctlr != UINT32_MAX) {
				sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_SCTLR, sctlr & ~1u);
				sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TLBIASID, cb);
				sp_w32(g_spectra.smmu, cb_off + SPECTRA_CB_TLBSYNC, 0u);
			}
		}
		g_spectra.smmu_ready = false;
		g_spectra.smmu_owned = false;
	}
	/* Gate ICP0/1 + IPE/OFE CBCRs, collapse ipe0/ofe GDSCs, park RCGs, stop PLL1/2, release shared CAMCC top */
	sp_core_clocks_quiesce_lockless();
	spectra_say("quiesce complete (dual PAS + SMMU + clocks/PLLs/GDSCs disarmed)\n");
}

#endif /* !NX789J_SPECTRA_HOST_TEST */
