/*
 * HFI Gen2 protocol & session engine for SM8750 Iris VPU v3.5 on NX789J.
 * Handles both hardware encoding (H.265/H.264) and decoding over /dev/redwood-iris.
 */
#include "nx789j_iris_private.h"

static inline uint32_t
iris_align(uint32_t v, uint32_t a)
{
	return (v + a - 1u) & ~(a - 1u);
}

#ifndef NX789J_IRIS_HOST_TEST
static inline uint32_t
mmio_r32(vm_offset_t base, uint32_t off)
{
	uint32_t v;

	__asm__ volatile ("ldr %w0, [%1]" : "=r" (v) : "r" (base + off) : "memory");
	__asm__ volatile ("dsb ld" ::: "memory");
	return v;
}

static inline void
mmio_w32(vm_offset_t base, uint32_t off, uint32_t v)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	__asm__ volatile ("str %w0, [%1]" :: "r" (v), "r" (base + off) : "memory");
	__asm__ volatile ("dsb sy" ::: "memory");
}
#else
extern uint32_t iris_host_mmio_r32(vm_offset_t base, uint32_t off);
extern void iris_host_mmio_w32(vm_offset_t base, uint32_t off, uint32_t v);
#define mmio_r32 iris_host_mmio_r32
#define mmio_w32 iris_host_mmio_w32
#endif

static uint32_t
iris_qhdr_off(uint32_t idx)
{
	return 0x120u + idx * (uint32_t)sizeof(struct hfi_queue_header);
}

#ifdef NX789J_IRIS_HOST_TEST
/* Host VPU simulator helpers only; real kernel accesses uc_region strictly via WCOMB iris_uc_*() */
static struct hfi_queue_header *
iris_qhdr(uint32_t idx)
{
	return (struct hfi_queue_header *)(g_iris.uc_region.kva + iris_qhdr_off(idx));
}

static uint32_t *
iris_qring(uint32_t off)
{
	return (uint32_t *)(g_iris.uc_region.kva + off);
}
#endif

static void
iris_record_sfr_text(const char *text, uint32_t len)
{
	uint32_t out = 0u;
	uint32_t max_out = (uint32_t)sizeof(g_iris.last_sfr) - 1u;
	for (uint32_t i = 0; i < len && out < max_out; i++) {
		unsigned char c = (unsigned char)text[i];
		if (c == '\0') {
			break;
		}
		if (c >= 0x20u && c <= 0x7eu && c != ' ') {
			g_iris.last_sfr[out++] = (char)c;
		} else if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
			if (out > 0u && g_iris.last_sfr[out - 1u] != '_') {
				g_iris.last_sfr[out++] = '_';
			}
		}
	}
	g_iris.last_sfr[out] = '\0';
}

static void
iris_diag_text(const char *kind, const char *text, uint32_t capacity)
{
	uint32_t length = (uint32_t)strnlen(text, capacity);
	for (uint32_t off = 0; off < length; ) {
		uint32_t count = length - off;
		if (count > 160u) {
			count = 160u;
		}
		iris_say("VPU %s +%u: %.*s\n", kind, off, (int)count, text + off);
		off += count;
	}
}

static void
iris_dump_sfr(void)
{
	static char sfr_buf[256];

	if (g_iris.sfr_region.kva == 0 || g_iris.sfr_region.size < 4u) {
		return;
	}
	uint32_t capacity = g_iris.sfr_region.size;
	if (capacity > IRIS_IOVA_SFR_SIZE) {
		capacity = IRIS_IOVA_SFR_SIZE;
	}
	uint32_t size = iris_sfr_read32(0u);
	if (size <= 4u || size > capacity) {
		return;
	}
	uint32_t text_len = size - 4u;
	if (text_len > (uint32_t)sizeof(sfr_buf) - 1u) {
		text_len = (uint32_t)sizeof(sfr_buf) - 1u;
	}
	iris_sfr_read_bytes(sfr_buf, 4u, text_len);
	sfr_buf[text_len] = '\0';
	iris_record_sfr_text(sfr_buf, text_len);
	iris_diag_text("SFR", sfr_buf, text_len);
}

static void
iris_drain_dbgq(void)
{
	static uint32_t packet[1024];

	iris_dump_sfr();
	if (g_iris.uc_region.kva == 0 ||
	    g_iris.uc_region.size < IRIS_HFI_DBGQ_OFF + IRIS_HFI_Q_BYTES) {
		return;
	}
	uint32_t qoff = iris_qhdr_off(2u);
	uint32_t rd = iris_uc_read32(qoff + (uint32_t)offsetof(struct hfi_queue_header, read_idx));
	uint32_t wr = iris_uc_read32(qoff + (uint32_t)offsetof(struct hfi_queue_header, write_idx));
	if (rd >= IRIS_HFI_Q_DWORDS || wr >= IRIS_HFI_Q_DWORDS) {
		return;
	}
	uint32_t avail = wr >= rd ? wr - rd : IRIS_HFI_Q_DWORDS - rd + wr;
	for (uint32_t records = 0; avail != 0 && records < 16u; records++) {
		uint32_t bytes = iris_uc_read32(IRIS_HFI_DBGQ_OFF + rd * 4u);
		if (bytes < 16u || bytes >= sizeof(packet) || (bytes & 3u) != 0) {
			return;
		}
		uint32_t words = bytes / 4u;
		if (words > avail) {
			return;
		}
		uint32_t first = IRIS_HFI_Q_DWORDS - rd;
		if (first > words) {
			first = words;
		}
		iris_uc_read_bytes(packet, IRIS_HFI_DBGQ_OFF + rd * 4u, first * 4u);
		if (words > first) {
			iris_uc_read_bytes((uint8_t *)packet + first * 4u, IRIS_HFI_DBGQ_OFF, (words - first) * 4u);
		}
		rd = (rd + words) % IRIS_HFI_Q_DWORDS;
		avail -= words;
		iris_uc_write32(qoff + (uint32_t)offsetof(struct hfi_queue_header, read_idx), rd);
		if (bytes > 17u) {
			iris_diag_text("dbg", (const char *)packet + 17u, bytes - 17u);
		}
	}
}

/* ---- Packet Builder & Queue Ring I/O --------------------------------------------------------- */

struct iris_pkt_buf {
	uint8_t  bytes[1024];
	uint32_t used;
};

static void
pkt_begin(struct iris_pkt_buf *b, uint32_t session_id)
{
	memset(b, 0, sizeof(*b));
	struct hfi_header *hdr = (struct hfi_header *)b->bytes;
	hdr->size = sizeof(struct hfi_header);
	hdr->session_id = session_id;
	hdr->header_id = ++g_iris.next_header_id;
	hdr->num_packets = 0;
	b->used = sizeof(struct hfi_header);
}

static bool
pkt_add(struct iris_pkt_buf *b, uint32_t type, uint32_t flags, uint32_t info,
    uint32_t port, const void *payload, uint32_t payload_bytes)
{
	uint32_t aligned_payload = iris_align(payload_bytes, 4u);
	uint32_t pkt_sz = (uint32_t)sizeof(struct hfi_packet) + aligned_payload;
	if (b->used + pkt_sz > sizeof(b->bytes)) {
		return false;
	}
	struct hfi_packet *p = (struct hfi_packet *)(b->bytes + b->used);
	p->size = pkt_sz;
	p->type = type;
	p->flags = flags;
	p->payload_info = info;
	p->port = port;
	p->packet_id = ++g_iris.next_packet_id;
	if (payload != NULL && payload_bytes > 0) {
		memcpy(b->bytes + b->used + sizeof(struct hfi_packet), payload, payload_bytes);
	}
	b->used += pkt_sz;
	struct hfi_header *hdr = (struct hfi_header *)b->bytes;
	hdr->size = b->used;
	hdr->num_packets++;
	return true;
}

static bool
pkt_add_u32(struct iris_pkt_buf *b, uint32_t type, uint32_t flags, uint32_t info,
    uint32_t port, uint32_t val)
{
	return pkt_add(b, type, flags, info, port, &val, sizeof(val));
}

static bool
iris_cmdq_write(const struct iris_pkt_buf *b)
{
	if (b == NULL || b->used < sizeof(struct hfi_header) || (b->used & 3u) != 0u ||
	    b->used > sizeof(b->bytes)) {
		return false;
	}
	uint32_t qoff = iris_qhdr_off(0u);
	uint32_t dwords = b->used / 4u;
	const uint8_t *src = b->bytes;
	uint32_t rd = 0u, wr = 0u;
	bool bp_counted = false;

	for (uint32_t attempt = 0u; attempt <= IRIS_CMDQ_BP_MAX_RETRIES; attempt++) {
		rd = iris_uc_read32(qoff + (uint32_t)offsetof(struct hfi_queue_header, read_idx));
		wr = iris_uc_read32(qoff + (uint32_t)offsetof(struct hfi_queue_header, write_idx));
		uint32_t free_dw = iris_cmdq_free_dwords(rd, wr, IRIS_HFI_Q_DWORDS);
		if (dwords <= free_dw) {
			break;
		}
		if (rd >= IRIS_HFI_Q_DWORDS || wr >= IRIS_HFI_Q_DWORDS ||
		    attempt == IRIS_CMDQ_BP_MAX_RETRIES) {
			return false;
		}
		if (!bp_counted) {
			g_iris.cmdq_backpressure++;
			bp_counted = true;
		}
		mmio_w32(g_iris.mmio, VPU_HOST2XTENSA_INTR, 1u);
		iris_sleep_us(50u);
	}

	uint32_t first = IRIS_HFI_Q_DWORDS - wr;
	if (first > dwords) {
		first = dwords;
	}
	iris_uc_write_bytes(IRIS_HFI_CMDQ_OFF + wr * 4u, src, first * 4u);
	if (dwords > first) {
		iris_uc_write_bytes(IRIS_HFI_CMDQ_OFF, src + first * 4u, (dwords - first) * 4u);
	}

	iris_uc_write32(qoff + (uint32_t)offsetof(struct hfi_queue_header, write_idx),
	    (wr + dwords) % IRIS_HFI_Q_DWORDS);
	mmio_w32(g_iris.mmio, VPU_HOST2XTENSA_INTR, 1u);
	return true;
}

static uint32_t
iris_msgq_read_one(uint8_t *dst, uint32_t dst_cap)
{
	uint32_t qoff = iris_qhdr_off(1u);

	uint32_t intr = mmio_r32(g_iris.mmio, VPU_WRAPPER_INTR_STATUS);
	if (intr != 0) {
		mmio_w32(g_iris.mmio, VPU_WRAPPER_INTR_CLEAR, 1u);
	}

	uint32_t rd = iris_uc_read32(qoff + (uint32_t)offsetof(struct hfi_queue_header, read_idx));
	uint32_t wr = iris_uc_read32(qoff + (uint32_t)offsetof(struct hfi_queue_header, write_idx));
	uint32_t avail = iris_msgq_avail_dwords(rd, wr, IRIS_HFI_Q_DWORDS);
	if (avail == 0u) {
		return 0;
	}

	uint32_t byte_len = iris_uc_read32(IRIS_HFI_MSGQ_OFF + rd * 4u);
	uint32_t dwords = iris_align(byte_len, 4u) / 4u;
	if (byte_len < sizeof(struct hfi_header) || dwords > avail || dwords * 4u > dst_cap) {
		g_iris.msgq_drops++;
		if (g_iris.msgq_drops <= 4u) {
			iris_say("msgq drop #%u len=%u dw=%u avail=%u cap=%u\n",
			    g_iris.msgq_drops, byte_len, dwords, avail, dst_cap);
		}
		iris_uc_write32(qoff + (uint32_t)offsetof(struct hfi_queue_header, read_idx), wr);
		return 0;
	}

	uint32_t first = IRIS_HFI_Q_DWORDS - rd;
	if (first > dwords) {
		first = dwords;
	}
	iris_uc_read_bytes(dst, IRIS_HFI_MSGQ_OFF + rd * 4u, first * 4u);
	if (dwords > first) {
		iris_uc_read_bytes(dst + first * 4u, IRIS_HFI_MSGQ_OFF, (dwords - first) * 4u);
	}
	iris_uc_write32(qoff + (uint32_t)offsetof(struct hfi_queue_header, read_idx),
	    (rd + dwords) % IRIS_HFI_Q_DWORDS);
	return dwords * 4u;
}

static bool
iris_validate_message(const uint8_t *msg, uint32_t len)
{
	if (len < sizeof(struct hfi_header) + sizeof(struct hfi_packet) || (len & 3u) != 0) {
		return false;
	}
	const struct hfi_header *hdr = (const struct hfi_header *)msg;
	if (hdr->size != len || hdr->num_packets == 0) {
		return false;
	}
	uint32_t off = sizeof(*hdr);
	for (uint32_t i = 0; i < hdr->num_packets; i++) {
		if (off > len || len - off < sizeof(struct hfi_packet)) {
			return false;
		}
		const struct hfi_packet *pkt = (const struct hfi_packet *)(msg + off);
		if (pkt->size < sizeof(*pkt) || pkt->size > len - off || (pkt->size & 3u) != 0) {
			return false;
		}
		uint32_t need = 0;
		switch (pkt->payload_info) {
		case HFI_PAYLOAD_U32:
		case HFI_PAYLOAD_S32:
		case HFI_PAYLOAD_Q16:
		case HFI_PAYLOAD_U32_ENUM:
		case HFI_PAYLOAD_32_PACKED:
		case HFI_PAYLOAD_U32_ARRAY: need = 4u; break;
		case HFI_PAYLOAD_U64:
		case HFI_PAYLOAD_64_PACKED: need = 8u; break;
		case HFI_PAYLOAD_STRUCTURE:
			if (pkt->type == HFI_CMD_BUFFER) {
				need = sizeof(struct hfi_buffer);
			}
			break;
		default: break;
		}
		if (need > pkt->size - sizeof(*pkt)) {
			return false;
		}
		off += pkt->size;
	}
	return off == len;
}

bool
iris_hfi_sys_init(void)
{
	struct iris_pkt_buf b;
	const uint32_t cmd_flags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED |
	    HFI_HOST_FLAGS_NON_DISCARDABLE;

	pkt_begin(&b, 0u);
	pkt_add_u32(&b, HFI_CMD_INIT, cmd_flags, HFI_PAYLOAD_U32, HFI_PORT_NONE, 1u);
	uint32_t init_packet_id = g_iris.next_packet_id;
	pkt_add_u32(&b, HFI_PROP_UBWC_MAX_CHANNELS, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_NONE, 8u);
	pkt_add_u32(&b, HFI_PROP_UBWC_MAL_LENGTH, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_NONE, 32u);
	pkt_add_u32(&b, HFI_PROP_UBWC_HBB, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_NONE, 16u);
	pkt_add_u32(&b, HFI_PROP_UBWC_BANK_SWZL_LEVEL1, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_NONE, 0u);
	pkt_add_u32(&b, HFI_PROP_UBWC_BANK_SWZL_LEVEL2, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_NONE, 1u);
	pkt_add_u32(&b, HFI_PROP_UBWC_BANK_SWZL_LEVEL3, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_NONE, 1u);
	pkt_add_u32(&b, HFI_PROP_UBWC_BANK_SPREADING, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_NONE, 1u);

	if (!iris_cmdq_write(&b)) {
		return false;
	}

	uint8_t *msg = g_iris.hfi_rx_buf;
	for (uint32_t i = 0; i < 1000u; i++) {
		uint32_t len = iris_msgq_read_one(msg, sizeof(g_iris.hfi_rx_buf));
		if (len >= sizeof(struct hfi_header)) {
			const struct hfi_header *hdr = (const struct hfi_header *)msg;
			if (!iris_validate_message(msg, len)) {
				return false;
			}
			bool init_done = false;
			uint32_t off = sizeof(struct hfi_header);
			for (uint32_t p = 0; p < hdr->num_packets; p++) {
				const struct hfi_packet *pkt = (const struct hfi_packet *)(msg + off);
				if ((pkt->flags & (HFI_FW_FLAGS_SYSTEM_ERROR | HFI_FW_FLAGS_SESSION_ERROR)) != 0 ||
				    (pkt->type > HFI_SYSTEM_ERROR_BEGIN && pkt->type < HFI_SYSTEM_ERROR_END) ||
				    (pkt->type > HFI_SESSION_ERROR_BEGIN && pkt->type < HFI_SESSION_ERROR_END)) {
					g_iris.fault_count++;
					iris_say("HFI INIT error type=0x%08x flags=0x%08x\n", pkt->type, pkt->flags);
					iris_drain_dbgq();
					return false;
				}
				if (hdr->session_id == 0u && pkt->type == HFI_CMD_INIT &&
				    pkt->packet_id == init_packet_id && (pkt->flags & HFI_FW_FLAGS_SUCCESS) != 0) {
					init_done = true;
				}
				off += pkt->size;
			}
			if (init_done) {
				iris_say("HFI INIT ok id=%u\n", init_packet_id);
				return true;
			}
		}
		iris_sleep_us(iris_poll_sleep_us(i, 250u));
	}
	g_iris.timeout_count++;
	g_iris.hang_count++;
	iris_drain_dbgq();
	iris_say("HFI INIT timeout id=%u\n", init_packet_id);
	return false;
}

static bool
iris_queue_buffer_ts(uint32_t session_id, uint32_t port, uint32_t buf_type, uint32_t idx,
    uint64_t iova, uint32_t buf_size, uint32_t data_size, uint64_t timestamp, uint32_t buf_flags)
{
	struct iris_pkt_buf pkt;
	struct hfi_buffer hb;

	memset(&hb, 0, sizeof(hb));
	hb.type = buf_type;
	hb.index = idx;
	hb.base_address = iova;
	hb.buffer_size = buf_size;
	hb.data_size = data_size;
	hb.timestamp = timestamp;
	hb.flags = buf_flags | HFI_BUF_HOST_FLAGS_CB_NON_SECURE;

	pkt_begin(&pkt, session_id);
	return pkt_add(&pkt, HFI_CMD_BUFFER, HFI_HOST_FLAGS_INTR_REQUIRED, HFI_PAYLOAD_STRUCTURE,
	    port, &hb, sizeof(hb)) && iris_cmdq_write(&pkt);
}

static bool
iris_queue_buffer(uint32_t session_id, uint32_t port, uint32_t buf_type, uint32_t idx,
    uint64_t iova, uint32_t buf_size, uint32_t data_size, uint32_t buf_flags)
{
	return iris_queue_buffer_ts(session_id, port, buf_type, idx, iova, buf_size, data_size, 0, buf_flags);
}

static bool
iris_send_command(struct iris_session *s, uint32_t type, uint32_t port,
    uint32_t flags, uint32_t reason, uint32_t *id)
{
	struct iris_pkt_buf b;
	pkt_begin(&b, s->wire_session_id);
	bool added = (type == HFI_CMD_RESUME) ?
	    pkt_add_u32(&b, type, flags, HFI_PAYLOAD_U32, port, reason) :
	    pkt_add(&b, type, flags, HFI_PAYLOAD_NONE, port, NULL, 0);
	if (id != NULL) {
		*id = g_iris.next_packet_id;
	}
	return added && iris_cmdq_write(&b);
}

static bool
iris_free_session_buffers(struct iris_session *s)
{
	struct iris_dma_buf *bufs[] = { &s->bitstream, &s->intern_slab, &s->intern_bin,
		&s->intern_comv, &s->intern_non_comv, &s->intern_line, &s->intern_persist,
		&s->intern_dpb };
	bool freed = true;

	iris_dma_batch_begin();
	for (uint32_t i = 0; i < sizeof(bufs) / sizeof(bufs[0]); i++) {
		if (!iris_dma_free_unmap(bufs[i])) {
			freed = false;
		}
	}
	/* Clear slab sub-slice descriptors (whose kva==0) once slab backing is released. */
	if (s->intern_slab.kva == 0) {
		if (s->intern_bin.kva == 0) memset(&s->intern_bin, 0, sizeof(s->intern_bin));
		if (s->intern_comv.kva == 0) memset(&s->intern_comv, 0, sizeof(s->intern_comv));
		if (s->intern_non_comv.kva == 0) memset(&s->intern_non_comv, 0, sizeof(s->intern_non_comv));
		if (s->intern_line.kva == 0) memset(&s->intern_line, 0, sizeof(s->intern_line));
		if (s->intern_persist.kva == 0) memset(&s->intern_persist, 0, sizeof(s->intern_persist));
	}
	for (uint32_t i = 0; i < IRIS_ENC_BS_POOL_COUNT; i++) {
		if (iris_dma_free_unmap(&s->enc_bs[i])) {
			s->enc_bs_state[i] = IRIS_BUF_HOST;
		} else {
			freed = false;
		}
	}
	for (uint32_t i = 0; i < IRIS_RAW_POOL_MAX; i++) {
		if (iris_dma_free_unmap(&s->raw[i])) {
			s->raw_state[i] = IRIS_BUF_HOST;
		} else {
			freed = false;
		}
	}
	if (!iris_dma_batch_end()) {
		freed = false;
	}
	return freed;
}

/* ---- Forward declarations for response dispatcher -------------------------------------------- */

struct iris_reply_wait {
	uint32_t session_id, type, packet_id, port;
	bool done;
};

static int iris_receive(struct iris_session *s, struct iris_reply_wait *wait);
static int iris_wait_reply(struct iris_session *s, uint32_t type, uint32_t id, uint32_t port, uint32_t timeout_ms);

/* ---- Decoder Helpers & PSC ------------------------------------------------------------------- */

enum {
	PSC_RES, PSC_CROP_LT, PSC_CROP_RB, PSC_DEPTH, PSC_CODED, PSC_MIN_COUNT,
	PSC_POC, PSC_PROFILE, PSC_LEVEL, PSC_TIER, PSC_COLOR
};

static const uint32_t iris_avc_change[] = {
	HFI_PROP_BITSTREAM_RESOLUTION, HFI_PROP_CROP_OFFSETS, HFI_PROP_LUMA_CHROMA_BIT_DEPTH,
	HFI_PROP_CODED_FRAMES, HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT, HFI_PROP_PIC_ORDER_CNT_TYPE,
	HFI_PROP_PROFILE, HFI_PROP_LEVEL, HFI_PROP_SIGNAL_COLOR_INFO
};
static const uint32_t iris_hevc_change[] = {
	HFI_PROP_BITSTREAM_RESOLUTION, HFI_PROP_CROP_OFFSETS, HFI_PROP_LUMA_CHROMA_BIT_DEPTH,
	HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT, HFI_PROP_PROFILE, HFI_PROP_LEVEL,
	HFI_PROP_TIER, HFI_PROP_SIGNAL_COLOR_INFO
};

static int
iris_psc_index(uint32_t type)
{
	switch (type) {
	case HFI_PROP_BITSTREAM_RESOLUTION: return PSC_RES;
	case HFI_PROP_CROP_OFFSETS: return PSC_CROP_LT;
	case HFI_PROP_LUMA_CHROMA_BIT_DEPTH: return PSC_DEPTH;
	case HFI_PROP_CODED_FRAMES: return PSC_CODED;
	case HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT: return PSC_MIN_COUNT;
	case HFI_PROP_PIC_ORDER_CNT_TYPE: return PSC_POC;
	case HFI_PROP_PROFILE: return PSC_PROFILE;
	case HFI_PROP_LEVEL: return PSC_LEVEL;
	case HFI_PROP_TIER: return PSC_TIER;
	case HFI_PROP_SIGNAL_COLOR_INFO: return PSC_COLOR;
	default: return -1;
	}
}

static uint32_t
iris_qc08c_size_wh(uint32_t w, uint32_t h)
{
	uint32_t y = iris_align(w * h, 4096u);
	uint32_t uv = iris_align(w * iris_align(h / 2u, 32u), 4096u);
	uint32_t ym = iris_align(iris_align((w + 31u) / 32u, 64u) *
	    iris_align((h + 7u) / 8u, 16u), 4096u);
	uint32_t uvm = iris_align(iris_align((w / 2u + 15u) / 16u, 64u) *
	    iris_align((h / 2u + 7u) / 8u, 16u), 4096u);
	return iris_align(y + uv + ym + uvm, 4096u);
}

static uint32_t
iris_qc08c_size(const struct iris_session *s)
{
	return iris_qc08c_size_wh(s->y_stride, s->y_scanlines);
}

/*
 * Upstream Linux drivers/media/platform/qcom/iris/iris_buffer.c: iris_yuv_buffer_size_qc10c().
 * Split-mode 10-bit HEVC Main10 internal DPB uses TP10_UBWC (QC10C), ~34% smaller than
 * P010-width QC08C so 4K Main10 fits cleanly inside IRIS_IOVA_SESSION_STRIDE.
 */
static uint32_t
iris_qc10c_size_wh(uint32_t coded_w, uint32_t coded_h)
{
	uint32_t w = ((iris_align(coded_w, 128u) + 191u) / 192u) * 192u;
	uint32_t h = iris_align(coded_h, 32u);
	uint32_t ym_stride = iris_align((w + 47u) / 48u, 64u);
	uint32_t ym = iris_align(ym_stride * iris_align((h + 3u) / 4u, 16u), 4096u);
	uint32_t y_stride = iris_align((w * 4u) / 3u, 256u);
	uint32_t y = iris_align(y_stride * iris_align(h, 16u), 4096u);
	uint32_t uvm_stride = iris_align((((w + 1u) >> 1) + 23u) / 24u, 64u);
	uint32_t uvm = iris_align(uvm_stride * iris_align((((h + 1u) >> 1) + 3u) / 4u, 16u), 4096u);
	uint32_t uv = iris_align(y_stride * iris_align((h + 1u) >> 1, 16u), 4096u);
	return iris_align(ym + y + uvm + uv, 4096u);
}

/*
 * Upstream Linux qcom/iris defaults HFI_PROP_DECODE_ORDER_OUTPUT to 0 (display/POC order)
 * so VPU35 firmware reorders B-frame pyramids in DPB before emitting linear RAW frames.
 * Synchronous VideoToolbox callers that require 1-in-1-out emission opt in via
 * IRIS_DEC_FLAG_DECODE_ORDER -> s->dec_decode_order = true -> 1u.
 */
static inline uint32_t
iris_dec_decode_order_output(const struct iris_session *s)
{
	return (s != NULL && s->dec_decode_order) ? 1u : 0u;
}

/* ---- Pure v58-w34 COMV buffer count helper (host-testable, FP_ARITH=0) ----------------------- */
static inline uint32_t
iris_dec_comv_count(uint32_t w, uint32_t h)
{
	/*
	 * SM8750 Iris VPU35 HFI_BUFFER_COMV & HFI_PROP_COMV_BUFFER_COUNT sizing:
	 *   - <=2560x1600 (720p/720x1280/1080p/QHD): 16 slots (matches IRIS_RAW_POOL_MAX so
	 *     high-ref streams like 720x1280 HEVC PSC min=11 never hit HFI_SESSION_ERROR 0x4000003).
	 *   - 2.8K..3K (<3840x2160): 12 slots (<310 MiB total inside IRIS_IOVA_SESSION_STRIDE).
	 *   - >=4K (>=3840x2160): 8 slots so 12x 4K 10-bit QC10C DPB (~192.5 MiB) + internal slab
	 *     (~120 MiB) stays strictly inside IRIS_IOVA_SESSION_STRIDE (320 MiB).
	 */
	uint64_t pixels = (uint64_t)w * (uint64_t)h;
	if (pixels >= 3840ULL * 2160ULL) {
		return 8u;
	}
	if (pixels > 2560ULL * 1600ULL) {
		return 12u;
	}
	return IRIS_RAW_POOL_MAX;
}
/* ---- End pure v58-w34 COMV buffer count helper ----------------------------------------------- */

static void
iris_dec_internal_sizes(const struct iris_session *s, uint32_t w, uint32_t h, uint32_t sizes[6])
{
	uint32_t comv_w = s->width != 0u ? s->width : w;
	uint32_t comv_h = s->height != 0u ? s->height : h;
	uint32_t comv_cnt = iris_dec_comv_count(comv_w, comv_h);
	uint32_t mw = (w + 15u) / 16u, mh = (h + 15u) / 16u;
	uint32_t pixels = iris_align(w, 16u) * iris_align(h, 16u);
	uint32_t yuv = (pixels < 1280u * 736u ? 1280u * 736u : pixels) * 3u / 2u;
	uint32_t hdr_ratio = s->codec_type == IRIS_CODEC_H264 ? 1u : 2u;
	sizes[0] = (iris_align(yuv * hdr_ratio / 4u, 256u) +
	    iris_align(yuv * (4u - hdr_ratio) / 4u, 256u)) * 4u;
	uint32_t comv, non_comv, line, persist;
	uint32_t qp = iris_align(((w + 63u) / 64u) * ((h + 63u) / 64u) * 128u, 256u);
	uint32_t meta = iris_align(iris_align(h, 16u) * 32u, 256u);
	uint32_t top = iris_align(iris_align(w, 32u) / 32u * 256u, 256u) + 31u * 256u;
	if (top < 32u * iris_align(h, 8u)) top = 32u * iris_align(h, 8u);
	uint32_t vpss = 2u * top + 2u * iris_align(iris_align(h, 8u) / 2u * 64u, 32u);
	if (s->codec_type == IRIS_CODEC_H264) {
		uint32_t rows = (mh + 1u) / 2u;
		uint32_t zero = iris_align(2u * iris_align(iris_align(mw * 4u, 16u) * rows, 64u), 512u);
		uint32_t mv = iris_align(2u * iris_align(iris_align(mw * 128u, 16u) * rows, 64u), 512u);
		comv = (zero + mv + 512u) * comv_cnt + 512u;
		uint32_t slices = iris_align(h, 32u) / 16u * 48u;
		if (slices > 1800u) slices = 1800u;
		non_comv = iris_align(slices * 128u, 256u) + iris_align(slices * 512u, 256u) + 32u * 2048u;
		line = iris_align(640u * iris_align(w, 16u) * 3u, 256u) +
		    iris_align(64u * mw, 256u) + iris_align(64u * mh, 256u) * 4u +
		    iris_align(16u * mw, 256u) + iris_align(16u * mh, 256u) * 4u +
		    iris_align(384u * mw, 256u) + iris_align(128u * mw, 256u) + 2u * meta + qp;
		persist = (256u + 32u) * 512u + 3328u * 66u + 32u * 4096u;
	} else {
		comv = iris_align(mw * mh * 256u, 512u) * comv_cnt + 512u;
		uint32_t lcw = iris_align(w, 64u) / 16u, lch = iris_align(h, 64u) / 16u;
		uint32_t slices = iris_align(lcw * lch * 32u, 256u);
		if (slices > 3601u) slices = 3601u;
		uint32_t vpp = 2u * iris_align(slices, 4u) * 256u;
		if (vpp > 0x100000u) vpp = 0x100000u;
		non_comv = iris_align(2u * slices * 64u, 256u) + iris_align(vpp, 256u) +
		    iris_align(32u * 20u * 22u * 4u, 256u) + iris_align(4u * lcw * lch, 256u) +
		    32u * 2048u + 4096u;
		line = iris_align(640u * (iris_align(w, 64u) + 8u) * 2u, 256u) +
		    iris_align(64u * lcw, 256u) + iris_align(64u * lch, 256u) * 4u +
		    iris_align(((h + 63u) / 8u) * 16u, 256u) * 4u + iris_align(128u * mw, 256u) +
		    iris_align(384u * mw, 256u) + iris_align(((w + 63u) / 64u) * 128u, 256u) +
		    iris_align(((h + 63u) / 64u) * 128u, 256u) * 4u + 4u * meta + qp;
		persist = 100u * 1024u + 48u * 3072u + (128u * 32u + 1u) * 4u + 32u * 4096u;
	}
	sizes[0] = iris_align(sizes[0], 65536u);
	sizes[1] = iris_align(comv, 65536u);
	sizes[2] = iris_align(non_comv, 65536u);
	sizes[3] = iris_align(line + vpss, 65536u);
	sizes[4] = iris_align(persist, 65536u);
	sizes[5] = iris_align(s->dpb_frame_size * IRIS_DPB_POOL_COUNT, 65536u);
}

static bool
iris_dec_subscribe_port(struct iris_pkt_buf *b, const struct iris_session *s, uint32_t port)
{
	const uint32_t *props = s->codec_type == IRIS_CODEC_H264 ? iris_avc_change : iris_hevc_change;
	uint32_t count = s->codec_type == IRIS_CODEC_H264 ? 9u : 8u;
	uint32_t payload[10] = { HFI_MODE_PORT_SETTINGS_CHANGE };
	memcpy(payload + 1, props, count * sizeof(uint32_t));
	uint32_t flags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED;
	if (!pkt_add(b, HFI_CMD_SUBSCRIBE_MODE, flags, HFI_PAYLOAD_U32_ARRAY,
	    port, payload, (count + 1u) * sizeof(uint32_t))) {
		return false;
	}
	if (port == HFI_PORT_BITSTREAM &&
	    !pkt_add_u32(b, HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT, HFI_HOST_FLAGS_NONE,
	    HFI_PAYLOAD_U32, port, 4u)) {
		return false;
	}
	if (port == HFI_PORT_RAW) {
		for (uint32_t i = 0; i < count; i++) {
			int index = iris_psc_index(props[i]);
			uint32_t info = index == PSC_CROP_LT ? HFI_PAYLOAD_64_PACKED : HFI_PAYLOAD_U32;
			uint32_t bytes = index == PSC_CROP_LT ? 8u : 4u;
			if (!pkt_add(b, props[i], HFI_HOST_FLAGS_NONE, info, port,
			    &s->psc_values[index], bytes)) {
				return false;
			}
		}
	}
	payload[0] = HFI_MODE_PROPERTY;
	payload[1] = port == HFI_PORT_BITSTREAM ? HFI_PROP_NO_OUTPUT : HFI_PROP_PICTURE_TYPE;
	count = 2u;
	if (port == HFI_PORT_RAW && s->codec_type == IRIS_CODEC_H264) {
		payload[count++] = HFI_PROP_CABAC_SESSION;
	}
	return pkt_add(b, HFI_CMD_SUBSCRIBE_MODE, flags, HFI_PAYLOAD_U32_ARRAY,
	    port, payload, count * sizeof(uint32_t));
}

static bool
iris_dec_start_port(struct iris_session *s, uint32_t port)
{
	struct iris_pkt_buf b;
	pkt_begin(&b, s->wire_session_id);
	if (!iris_dec_subscribe_port(&b, s, port) || !iris_cmdq_write(&b) ||
	    !iris_send_command(s, HFI_CMD_START, port,
	    HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED, 0u, NULL)) {
		return false;
	}
	s->started_ports |= 1u << port;
	return true;
}

static bool
iris_dec_psc_geometry_ok(const struct iris_session *s, int *reason_out)
{
	uint32_t coded_w = s->psc_values[PSC_RES] >> 16;
	uint32_t coded_h = s->psc_values[PSC_RES] & 0xffffu;
	uint32_t right = s->psc_values[PSC_CROP_RB] >> 16;
	uint32_t bottom = s->psc_values[PSC_CROP_RB] & 0xffffu;
	uint32_t ctu = s->codec_type == IRIS_CODEC_HEVC ? 64u : 16u;

	if (s->psc_values[PSC_CROP_LT] != 0) {
		if (reason_out != NULL) *reason_out = 1;
		return false;
	}
	if (coded_w < s->width || coded_h < s->height ||
	    (coded_w & 1u) != 0 || (coded_h & 1u) != 0 ||
	    coded_w > IRIS_MAX_WIDTH + 64u || coded_h > IRIS_MAX_HEIGHT + 64u) {
		if (reason_out != NULL) *reason_out = 2;
		return false;
	}
	bool exact_crop = (right <= coded_w && bottom <= coded_h &&
	    coded_w - right == s->width && coded_h - bottom == s->height);
	bool uncropped_ctu_pad = (right == 0 && bottom == 0 &&
	    coded_w <= iris_align(s->width, ctu) && coded_h <= iris_align(s->height, ctu));
	if (!exact_crop && !uncropped_ctu_pad) {
		if (reason_out != NULL) *reason_out = 3;
		return false;
	}
	uint32_t sizes[6];
	iris_dec_internal_sizes(s, coded_w, coded_h, sizes);
	const struct iris_dma_buf *bufs[5] = {
		&s->intern_bin, &s->intern_comv, &s->intern_non_comv, &s->intern_line, &s->intern_persist
	};
	for (uint32_t i = 0; i < 5u; i++) {
		if (sizes[i] > bufs[i]->size) {
			if (reason_out != NULL) *reason_out = 10 + (int)i;
			return false;
		}
	}
	if (reason_out != NULL) *reason_out = 0;
	return true;
}

static int
iris_dec_start_output_inner(struct iris_session *s)
{
	/*
	 * Match upstream Linux drivers/media/platform/qcom/iris: require geometry/depth/count
	 * (and progressive coded_frames for H.264); optional metadata (tier/color/profile/level/poc)
	 * default to 0 if omitted by the bitstream SPS/VUI.
	 */
	uint32_t required = (1u << PSC_RES) | (1u << PSC_CROP_LT) | (1u << PSC_DEPTH) |
	    (1u << PSC_MIN_COUNT);
	if (s->codec_type == IRIS_CODEC_H264) {
		required |= (1u << PSC_CODED);
	}
	uint32_t count = s->psc_values[PSC_MIN_COUNT];
	bool is_10bit = s->codec_type == IRIS_CODEC_HEVC && s->psc_values[PSC_DEPTH] == 0x000a000au;
	bool depth_ok = s->psc_values[PSC_DEPTH] == 0x00080008u || is_10bit;
	uint32_t coded_w = s->psc_values[PSC_RES] >> 16;
	uint32_t coded_h = s->psc_values[PSC_RES] & 0xffffu;
	int geom_reason = 0;
	bool geom_ok = ((s->psc_seen & required) == required) && iris_dec_psc_geometry_ok(s, &geom_reason);

	if ((s->psc_seen & required) != required || !geom_ok ||
	    !depth_ok || count == 0 || count > IRIS_RAW_POOL_MAX ||
	    (s->codec_type == IRIS_CODEC_H264 && (s->psc_values[PSC_CODED] & 1u) == 0)) {
		iris_say("dec psc reject sid=%u codec=%u seen=0x%x req=0x%x coded=%ux%u disp=%ux%u crop=0x%x/0x%x depth=0x%x min=%u geom=%d\n",
		    s->wire_session_id, s->codec_type, s->psc_seen, required,
		    coded_w, coded_h, s->width, s->height,
		    s->psc_values[PSC_CROP_LT], s->psc_values[PSC_CROP_RB],
		    s->psc_values[PSC_DEPTH], count, geom_reason);
		s->psc_rejected = true;
		return EOPNOTSUPP;
	}

	uint32_t raw_target = count < IRIS_RAW_POOL_COUNT ? IRIS_RAW_POOL_COUNT : count;
	uint32_t intern_base = IRIS_IOVA_INTERNAL_BASE + (s->session_id - 1u) * IRIS_IOVA_SESSION_STRIDE;
	uint32_t min_y_stride = is_10bit ? iris_align(coded_w * 2u, 256u) : iris_align(coded_w, 128u);
	uint32_t new_y_stride = iris_dec_choose_aligned_stride(min_y_stride, s->pref_out_stride,
	    is_10bit ? 256u : 128u);
	uint32_t new_y_scanlines = iris_align(coded_h, 32u);
	uint32_t new_uv_stride = new_y_stride;
	uint32_t new_uv_scanlines = iris_align(coded_h / 2u, 16u);
	uint32_t new_raw_size = iris_align(new_y_stride * new_y_scanlines +
	    new_uv_stride * new_uv_scanlines, (uint32_t)PAGE_SIZE);
	uint32_t new_dpb_frame = is_10bit ?
	    iris_qc10c_size_wh(coded_w, coded_h) :
	    iris_qc08c_size_wh(new_y_stride, new_y_scanlines);

	if (new_y_stride != min_y_stride &&
	    (new_raw_size == 0 || new_dpb_frame == 0 ||
	     (uint64_t)new_raw_size * raw_target > IRIS_IOVA_RAW_SESSION_STRIDE)) {
		new_y_stride = min_y_stride;
		new_uv_stride = min_y_stride;
		new_raw_size = iris_align(new_y_stride * new_y_scanlines +
		    new_uv_stride * new_uv_scanlines, (uint32_t)PAGE_SIZE);
		new_dpb_frame = is_10bit ?
		    iris_qc10c_size_wh(coded_w, coded_h) :
		    iris_qc08c_size_wh(new_y_stride, new_y_scanlines);
	}

	if (new_raw_size == 0 || new_dpb_frame == 0 ||
	    (uint64_t)new_raw_size * raw_target > IRIS_IOVA_RAW_SESSION_STRIDE) {
		iris_say("dec psc raw bounds sid=%u coded=%ux%u 10bit=%u raw_sz=%u cnt=%u\n",
		    s->wire_session_id, coded_w, coded_h, is_10bit ? 1u : 0u, new_raw_size, raw_target);
		s->psc_rejected = true;
		return EOPNOTSUPP;
	}

	uint32_t dpb_iova = s->intern_dpb.iova ? s->intern_dpb.iova : s->dpb_iova_base;
	bool need_dpb_alloc = (s->intern_dpb.kva == 0);
	bool raw_geom_changed = (is_10bit != s->is_10bit) ||
	    new_y_stride != s->y_stride || new_y_scanlines != s->y_scanlines ||
	    new_uv_stride != s->uv_stride || new_uv_scanlines != s->uv_scanlines ||
	    new_raw_size != s->raw_frame_size;
	bool dpb_geom_changed = need_dpb_alloc || raw_geom_changed ||
	    new_dpb_frame != s->dpb_frame_size;

	iris_dma_batch_begin();
	if (dpb_geom_changed) {
		uint32_t dpb_cnt = count;
		uint64_t dpb_bytes = (uint64_t)new_dpb_frame * dpb_cnt;
		if (dpb_bytes > IRIS_IOVA_SESSION_STRIDE || dpb_iova < intern_base) {
			(void)iris_dma_batch_end();
			iris_say("dec psc dpb bounds sid=%u dpb_bytes=%llu iova=0x%x\n",
			    s->wire_session_id, (unsigned long long)dpb_bytes, dpb_iova);
			s->psc_rejected = true;
			return EOPNOTSUPP;
		}
		uint32_t dpb_sz = iris_align((uint32_t)dpb_bytes, 65536u);
		if ((uint64_t)(dpb_iova - intern_base) + dpb_sz > IRIS_IOVA_SESSION_STRIDE) {
			(void)iris_dma_batch_end();
			iris_say("dec psc dpb iova overflow sid=%u off=0x%x sz=0x%x\n",
			    s->wire_session_id, dpb_iova - intern_base, dpb_sz);
			s->psc_rejected = true;
			return EOPNOTSUPP;
		}
		if (!iris_dma_free_unmap(&s->intern_dpb)) {
			(void)iris_dma_batch_end();
			return EIO;
		}
		if (raw_geom_changed) {
			for (uint32_t i = 0; i < s->raw_count; i++) {
				if (!iris_dma_free_unmap(&s->raw[i])) {
					(void)iris_dma_batch_end();
					return EIO;
				}
				s->raw_state[i] = IRIS_BUF_HOST;
			}
			s->raw_count = 0;
			s->y_stride = new_y_stride;
			s->uv_stride = new_uv_stride;
			s->y_scanlines = new_y_scanlines;
			s->uv_scanlines = new_uv_scanlines;
			s->raw_frame_size = new_raw_size;
		}
		s->dpb_frame_size = new_dpb_frame;
		s->is_10bit = is_10bit;
		if (!iris_dma_alloc_map(&s->intern_dpb, dpb_iova, dpb_sz, false)) {
			(void)iris_dma_batch_end();
			return ENOMEM;
		}
	} else if (count > s->intern_dpb.size / s->dpb_frame_size) {
		uint64_t dpb_bytes = (uint64_t)s->dpb_frame_size * count;
		if (dpb_bytes > IRIS_IOVA_SESSION_STRIDE || dpb_iova < intern_base) {
			(void)iris_dma_batch_end();
			s->psc_rejected = true;
			return EOPNOTSUPP;
		}
		uint32_t dpb_sz = iris_align((uint32_t)dpb_bytes, 65536u);
		if ((uint64_t)(dpb_iova - intern_base) + dpb_sz > IRIS_IOVA_SESSION_STRIDE) {
			(void)iris_dma_batch_end();
			s->psc_rejected = true;
			return EOPNOTSUPP;
		}
		if (!iris_dma_free_unmap(&s->intern_dpb)) {
			(void)iris_dma_batch_end();
			return EIO;
		}
		if (!iris_dma_alloc_map(&s->intern_dpb, dpb_iova, dpb_sz, false)) {
			(void)iris_dma_batch_end();
			return ENOMEM;
		}
	}
	if (s->dpb_frame_size == 0 || count > s->intern_dpb.size / s->dpb_frame_size) {
		(void)iris_dma_batch_end();
		s->psc_rejected = true;
		return EOPNOTSUPP;
	}
	while (s->raw_count < raw_target) {
		uint32_t i = s->raw_count;
		uint32_t addr = IRIS_IOVA_RAW_BASE + (s->session_id - 1u) * IRIS_IOVA_RAW_SESSION_STRIDE +
		    i * s->raw_frame_size;
		if (!iris_dma_alloc_map(&s->raw[i], addr, s->raw_frame_size, true)) {
			(void)iris_dma_batch_end();
			return ENOMEM;
		}
		s->raw_count++;
	}
	if (!iris_dma_batch_end()) {
		return EIO;
	}
	s->dec_out_head = 0;
	s->dec_out_tail = 0;
	uint32_t ci = (s->psc_seen & (1u << PSC_COLOR)) != 0u ? s->psc_values[PSC_COLOR] : 0u;
	iris_say("dec psc ok sid=%u codec=%u coded=%ux%u disp=%ux%u 10bit=%u min=%u y=%ux%u vui=%u/%u/%u/%u dec_order=%u\n",
	    s->wire_session_id, s->codec_type, coded_w, coded_h, s->width, s->height,
	    s->is_10bit ? 1u : 0u, count, s->y_stride, s->y_scanlines,
	    (ci >> 16) & 0xffu, (ci >> 8) & 0xffu, ci & 0xffu, (ci >> 25) & 1u,
	    iris_dec_decode_order_output(s));
	if ((iris_is_4k_p010(s->width, s->height, s->is_10bit) ||
	     iris_dec_post_psc_needs_high_bw(s->width, s->height, s->is_10bit)) &&
	    g_iris.target_mc0_bw_kbps < (uint32_t)IRIS_BCM_MC0_BW_HIGH_KBPS) {
		g_iris.target_mc0_bw_kbps = (uint32_t)IRIS_BCM_MC0_BW_HIGH_KBPS;
		iris_hw_set_rpmh_active(true);
	}
	struct iris_pkt_buf b;
	pkt_begin(&b, s->wire_session_id);
	uint32_t hfi_y = s->is_10bit ? (s->y_stride / 2u) : s->y_stride;
	uint32_t hfi_uv = s->is_10bit ? (s->uv_stride / 2u) : s->uv_stride;
	uint32_t ss[2] = { (hfi_y << 16) | s->y_scanlines, (hfi_uv << 16) | s->uv_scanlines };
	if (!pkt_add_u32(&b, HFI_PROP_OPB_ENABLE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_RAW, 1u) ||
	    !pkt_add_u32(&b, HFI_PROP_COLOR_FORMAT, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32_ENUM,
	    HFI_PORT_RAW, s->is_10bit ? HFI_COLOR_FMT_P010 : HFI_COLOR_FMT_NV12) ||
	    !pkt_add(&b, HFI_PROP_LINEAR_STRIDE_SCANLINE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_64_PACKED,
	    HFI_PORT_RAW, ss, sizeof(ss)) || !iris_cmdq_write(&b)) return EIO;
	if (!iris_send_command(s, HFI_CMD_RESUME, HFI_PORT_BITSTREAM,
	    HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED, HFI_CMD_SETTINGS_CHANGE, NULL) ||
	    !iris_dec_start_port(s, HFI_PORT_RAW)) return EIO;
	s->dpb_count = count;
	for (uint32_t i = 0; i < count; i++) {
		if (!iris_queue_buffer(s->wire_session_id, HFI_PORT_RAW, HFI_BUFFER_DPB, i,
		    s->intern_dpb.iova + i * s->dpb_frame_size, s->dpb_frame_size, 0u, 0u)) return EIO;
	}
	for (uint32_t i = 0; i < s->raw_count; i++) {
		if (!iris_queue_buffer(s->wire_session_id, HFI_PORT_RAW, HFI_BUFFER_RAW, i,
		    s->raw[i].iova, s->raw[i].size, 0u, 0u)) return EIO;
		s->raw_state[i] = IRIS_BUF_QUEUED;
	}
	if (s->is_10bit) {
		g_iris.p010_sessions_opened++;
	}
	return 0;
}

/*
 * Always execute decoder PSC DMA allocation/reconfiguration under the target session's
 * own owner_pid (and restore caller's dma_owner_pid on exit) so draining shared MSGQ
 * from another concurrent session/PID never causes cross-PID DMA pool aliasing.
 */
static int
iris_dec_start_output(struct iris_session *s)
{
	int saved_owner = iris_dma_get_owner_pid();
	iris_dma_set_owner_pid(s->owner_pid);
	int err = iris_dec_start_output_inner(s);
	iris_dma_set_owner_pid(saved_owner);
	return err;
}

/* ---- Unified Message Dispatcher (Encoder + Decoder) ------------------------------------------ */

static struct iris_session *
iris_wire_session(uint32_t session_id)
{
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		struct iris_session *s = &g_iris.sessions[i];
		if (s->active && s->wire_session_id == session_id) {
			return s;
		}
	}
	return NULL;
}

static void
iris_protocol_fault(uint32_t fault_code)
{
	g_iris.fault_count++;
	g_iris.hang_count++;
	g_iris.last_fault_code = fault_code;
	g_iris.hw_ready = false;
	g_iris.target_mc0_bw_kbps = 0u;
	iris_hw_set_rpmh_active(false);
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		if (g_iris.sessions[i].active) {
			g_iris.sessions[i].error = EIO;
		}
	}
	iris_drain_dbgq();
}

void
iris_hfi_force_reclaim_all_sessions(void)
{
	/*
	 * Called ONLY after PAS 9 shutdown confirms the VPU is halted and DMA is quiescent.
	 * Releases all fault-retained sessions and pooled DMA mappings so active=0 & dma_live=0.
	 */
	int saved_owner = iris_dma_get_owner_pid();
	iris_dma_set_owner_pid(0);
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		struct iris_session *s = &g_iris.sessions[i];
		if (!s->active) {
			continue;
		}
		s->opened = false;
		s->closing = true;
		(void)iris_free_session_buffers(s);
		memset(s, 0, sizeof(*s));
		g_iris.reap_count++;
	}
	iris_dma_pool_purge_all();
	iris_dma_set_owner_pid(saved_owner);
}

static int
iris_return_buffer(struct iris_session *s, const struct hfi_packet *pkt, bool data_corrupt, uint32_t pic_type)
{
	if (pkt->payload_info == HFI_PAYLOAD_NONE) {
		return 0;
	}
	if (pkt->payload_info != HFI_PAYLOAD_STRUCTURE ||
	    pkt->size - sizeof(*pkt) < sizeof(struct hfi_buffer)) {
		g_iris.oob_drop_count++;
		return EIO;
	}
	const struct hfi_buffer *hb = (const struct hfi_buffer *)((const uint8_t *)pkt + sizeof(*pkt));
	if (hb->addr_offset != 0 || hb->data_offset > hb->buffer_size ||
	    hb->data_size > hb->buffer_size - hb->data_offset) {
		g_iris.oob_drop_count++;
		return EIO;
	}

	if (s->domain == IRIS_DOMAIN_ENCODER) {
		if (hb->type == HFI_BUFFER_RAW) {
			if (pkt->port != HFI_PORT_RAW || hb->index >= s->raw_count ||
			    s->raw_state[hb->index] != IRIS_BUF_QUEUED ||
			    hb->base_address != s->raw[hb->index].iova) {
				g_iris.oob_drop_count++;
				return EIO;
			}
			s->raw_state[hb->index] = IRIS_BUF_HOST;
			return 0;
		}
		if (hb->type == HFI_BUFFER_BITSTREAM) {
			if (pkt->port != HFI_PORT_BITSTREAM || hb->index >= s->bs_count ||
			    s->enc_bs_state[hb->index] != IRIS_BUF_QUEUED ||
			    hb->base_address != s->enc_bs[hb->index].iova ||
			    hb->data_offset > s->enc_bs[hb->index].size ||
			    hb->data_size > s->enc_bs[hb->index].size - hb->data_offset) {
				g_iris.oob_drop_count++;
				return EIO;
			}
			struct hfi_buffer ret_hb = *hb;
			if ((ret_hb.flags & HFI_BUF_FW_FLAG_LAST) != 0) {
				if (s->draining) {
					s->drain_last = true;
				}
			}
			s->enc_bs_done[hb->index] = ret_hb;
			uint32_t eff_pic_type = (pic_type != 0u) ? pic_type : s->last_picture_type;
			s->last_picture_type = 0u;
			s->enc_bs_pic_type[hb->index] = eff_pic_type;
			s->enc_bs_state[hb->index] = data_corrupt ? IRIS_BUF_RETURNED_CORRUPT : IRIS_BUF_RETURNED;
			if (data_corrupt) {
				g_iris.corrupt_frame_count++;
			}
			if (s->enc_out_tail - s->enc_out_head < IRIS_ENC_BS_POOL_COUNT) {
				s->enc_out_fifo[s->enc_out_tail % IRIS_ENC_BS_POOL_COUNT] = (uint8_t)hb->index;
				s->enc_out_tail++;
			}
			return 0;
		}
		/* Encoder internal buffer returns on STOP/CLOSE */
		const struct iris_dma_buf *buf = NULL;
		uint32_t port = HFI_PORT_BITSTREAM;
		switch (hb->type) {
		case HFI_BUFFER_BIN: buf = &s->intern_bin; break;
		case HFI_BUFFER_COMV: buf = &s->intern_comv; break;
		case HFI_BUFFER_NON_COMV: buf = &s->intern_non_comv; break;
		case HFI_BUFFER_LINE: buf = &s->intern_line; break;
		case HFI_BUFFER_DPB: buf = &s->intern_dpb; break;
		case HFI_BUFFER_ARP: buf = &s->intern_persist; port = HFI_PORT_NONE; break;
		default: g_iris.oob_drop_count++; return EIO;
		}
		if (pkt->port == port && hb->index == 0 && hb->base_address == buf->iova) {
			return 0;
		}
		g_iris.oob_drop_count++;
		return EIO;
	}

	/* Decoder buffer returns */
	if (hb->type == HFI_BUFFER_BITSTREAM) {
		if (pkt->port != HFI_PORT_BITSTREAM || !s->input_queued ||
		    hb->index != s->next_input_idx - 1u || hb->base_address != s->bitstream.iova ||
		    hb->data_offset != 0 || hb->buffer_size != s->bitstream.size) {
			g_iris.oob_drop_count++;
			return EIO;
		}
		s->input_queued = false;
		return 0;
	}
	if (hb->type == HFI_BUFFER_RAW) {
		if (pkt->port != HFI_PORT_RAW || hb->index >= s->raw_count ||
		    s->raw_state[hb->index] != IRIS_BUF_QUEUED || hb->data_offset != 0 ||
		    hb->base_address != s->raw[hb->index].iova || hb->buffer_size != s->raw[hb->index].size) {
			g_iris.oob_drop_count++;
			return EIO;
		}
		struct hfi_buffer returned = *hb;
		if ((returned.flags & (HFI_BUF_FW_FLAG_LAST | HFI_BUF_FW_FLAG_PSC_LAST)) != 0) {
			returned.data_size = 0;
			returned.flags &= ~HFI_BUF_FW_FLAG_READONLY;
		}
		if ((returned.flags & HFI_BUF_FW_FLAG_READONLY) != 0) {
			g_iris.oob_drop_count++;
			return EIO;
		}
		uint32_t row_bytes = s->width * (s->is_10bit ? 2u : 1u);
		uint32_t needed = s->y_stride * s->y_scanlines +
		    s->uv_stride * (s->height / 2u - 1u) + row_bytes;
		if (!data_corrupt && returned.data_size != 0 &&
		    (returned.data_size < needed || returned.data_size > s->raw[hb->index].size)) {
			g_iris.oob_drop_count++;
			return EIO;
		}
		if ((returned.flags & HFI_BUF_FW_FLAG_PSC_LAST) != 0) return EOPNOTSUPP;
		s->raw_done[hb->index] = returned;
		s->raw_state[hb->index] = data_corrupt ? IRIS_BUF_RETURNED_CORRUPT : IRIS_BUF_RETURNED;
		if (data_corrupt) {
			g_iris.corrupt_frame_count++;
		}
		if (s->dec_out_tail - s->dec_out_head < IRIS_RAW_POOL_MAX) {
			s->dec_out_fifo[s->dec_out_tail % IRIS_RAW_POOL_MAX] = (uint8_t)hb->index;
			s->dec_out_tail++;
		}
		if ((returned.flags & HFI_BUF_FW_FLAG_LAST) != 0 && s->draining) s->drain_last = true;
		return 0;
	}
	const struct iris_dma_buf *buf = NULL;
	uint32_t port = HFI_PORT_BITSTREAM;
	switch (hb->type) {
	case HFI_BUFFER_BIN: buf = &s->intern_bin; break;
	case HFI_BUFFER_COMV: buf = &s->intern_comv; break;
	case HFI_BUFFER_NON_COMV: buf = &s->intern_non_comv; break;
	case HFI_BUFFER_LINE: buf = &s->intern_line; break;
	case HFI_BUFFER_PERSIST: buf = &s->intern_persist; port = HFI_PORT_NONE; break;
	case HFI_BUFFER_DPB:
		if (pkt->port == HFI_PORT_RAW && hb->index < s->dpb_count &&
		    hb->base_address == (uint64_t)s->intern_dpb.iova + (uint64_t)hb->index * s->dpb_frame_size &&
		    hb->buffer_size == s->dpb_frame_size) {
			return 0;
		}
		g_iris.oob_drop_count++;
		return EIO;
	default: g_iris.oob_drop_count++; return EIO;
	}
	if (pkt->port == port && hb->index == 0 && hb->base_address == buf->iova &&
	    hb->buffer_size == buf->size) {
		return 0;
	}
	g_iris.oob_drop_count++;
	return EIO;
}

static int
iris_dispatch_message(const uint8_t *msg, uint32_t len, struct iris_session *target,
    struct iris_reply_wait *wait)
{
	if (!iris_validate_message(msg, len)) {
		iris_say("invalid HFI reply len=%u\n", len);
		iris_protocol_fault(0xdead0001u);
		return EIO;
	}
	const struct hfi_header *hdr = (const struct hfi_header *)msg;
	struct iris_session *s = iris_wire_session(hdr->session_id);

	for (uint32_t off = sizeof(*hdr); off < len; ) {
		const struct hfi_packet *pkt = (const struct hfi_packet *)(msg + off);
		if ((pkt->flags & HFI_FW_FLAGS_SYSTEM_ERROR) != 0 ||
		    (pkt->type > HFI_SYSTEM_ERROR_BEGIN && pkt->type < HFI_SYSTEM_ERROR_END)) {
			iris_say("system error sid=%u type=0x%x flags=0x%x\n", hdr->session_id, pkt->type, pkt->flags);
			iris_protocol_fault(pkt->type != 0u ? pkt->type : 0xdead0002u);
			return EIO;
		}
		if ((pkt->flags & HFI_FW_FLAGS_SESSION_ERROR) != 0 ||
		    (pkt->type > HFI_SESSION_ERROR_BEGIN && pkt->type < HFI_SESSION_ERROR_END)) {
			g_iris.fault_count++;
			iris_say("session error sid=%u type=0x%x flags=0x%x\n", hdr->session_id, pkt->type, pkt->flags);
			iris_drain_dbgq();
			if (s != NULL) s->error = EIO;
		}
		off += pkt->size;
	}
	if (s == NULL) return 0;
	if (s->error != 0) return s == target ? s->error : 0;

	bool psc = false, data_corrupt = false;
	uint32_t msg_pic_type = 0;
	for (uint32_t off = sizeof(*hdr); off < len; ) {
		const struct hfi_packet *pkt = (const struct hfi_packet *)(msg + off);
		if (s->domain == IRIS_DOMAIN_DECODER && pkt->type == HFI_CMD_SETTINGS_CHANGE &&
		    pkt->port == HFI_PORT_BITSTREAM) {
			psc = true;
		}
		if (pkt->type == HFI_INFO_DATA_CORRUPT) {
			data_corrupt = true;
		}
		if (pkt->type == HFI_PROP_PICTURE_TYPE && (pkt->flags & HFI_FW_FLAGS_INFORMATION) == 0 &&
		    pkt->size >= sizeof(*pkt) + 4u) {
			memcpy(&msg_pic_type, (const uint8_t *)pkt + sizeof(*pkt), 4u);
			s->last_picture_type = msg_pic_type;
		}
		off += pkt->size;
	}

	if (psc) {
		if (s->closing || (s->started_ports & (1u << HFI_PORT_RAW)) != 0) {
			s->error = EOPNOTSUPP;
			return s == target ? s->error : 0;
		}
		s->psc_seen = 0;
		memset(s->psc_values, 0, sizeof(s->psc_values));
	}

	for (uint32_t off = sizeof(*hdr); off < len; ) {
		const struct hfi_packet *pkt = (const struct hfi_packet *)(msg + off);
		if (s->domain == IRIS_DOMAIN_DECODER && pkt->port == HFI_PORT_BITSTREAM &&
		    (pkt->flags & HFI_FW_FLAGS_INFORMATION) == 0) {
			int idx = iris_psc_index(pkt->type);
			if (idx >= 0) {
				uint32_t sz = (idx == PSC_CROP_LT) ? 8u : 4u;
				bool info_ok = idx == PSC_RES ?
				    (pkt->payload_info == HFI_PAYLOAD_32_PACKED || pkt->payload_info == HFI_PAYLOAD_U32) :
				    idx == PSC_CROP_LT ?
				    (pkt->payload_info == HFI_PAYLOAD_U64 || pkt->payload_info == HFI_PAYLOAD_64_PACKED) :
				    (pkt->payload_info == HFI_PAYLOAD_U32 || pkt->payload_info == HFI_PAYLOAD_U32_ENUM ||
				     ((idx == PSC_DEPTH || idx == PSC_CODED || idx == PSC_COLOR) &&
				      pkt->payload_info == HFI_PAYLOAD_32_PACKED));
				if (!info_ok || pkt->size - sizeof(*pkt) < sz) {
					s->error = EIO;
				} else {
					memcpy(&s->psc_values[idx], (const uint8_t *)pkt + sizeof(*pkt), sz);
					s->psc_seen |= 1u << idx;
				}
			}
		}
		if (pkt->type == HFI_INFO_BUFFER_OVERFLOW) {
			g_iris.fault_count++;
			s->error = EIO;
		}
		if (pkt->type == HFI_INFO_HFI_FLAG_DRAIN_LAST && s->draining) {
			s->drain_last = true;
		}
		if (pkt->type == HFI_INFO_HFI_FLAG_PSC_LAST) {
			s->error = EOPNOTSUPP;
		}
		off += pkt->size;
	}
	if (s->error != 0) return s == target ? s->error : 0;

	for (uint32_t off = sizeof(*hdr); off < len; ) {
		const struct hfi_packet *pkt = (const struct hfi_packet *)(msg + off);
		if (pkt->type != HFI_CMD_BUFFER && pkt->type >= 0x01000000u && pkt->type < 0x02000000u &&
		    (pkt->flags & HFI_FW_FLAGS_SUCCESS) == 0u) {
			iris_say("cmd rx sid=%u type=0x%x id=%u port=%u flags=0x%x\n",
			    hdr->session_id, pkt->type, pkt->packet_id, pkt->port, pkt->flags);
		}
		if (pkt->type == HFI_CMD_BUFFER) {
			s->error = iris_return_buffer(s, pkt, data_corrupt, msg_pic_type);
		}
		if (wait != NULL && hdr->session_id == wait->session_id && pkt->type == wait->type &&
		    (wait->type == HFI_CMD_STOP || wait->packet_id == 0u || pkt->packet_id == 0u ||
		     pkt->packet_id == wait->packet_id) &&
		    (wait->type == HFI_CMD_CLOSE || wait->type == HFI_CMD_RESUME ||
		     pkt->port == wait->port || pkt->port == HFI_PORT_NONE)) {
			if ((pkt->flags & HFI_FW_FLAGS_SUCCESS) != 0 || pkt->type == HFI_CMD_STOP) {
				wait->done = true;
			} else {
				s->error = EIO;
			}
		}
		uint32_t drain_port = s->domain == IRIS_DOMAIN_ENCODER ? HFI_PORT_RAW : HFI_PORT_BITSTREAM;
		if (s->draining && pkt->type == HFI_CMD_DRAIN && pkt->port == drain_port &&
		    pkt->packet_id == s->drain_packet_id) {
			if ((pkt->flags & HFI_FW_FLAGS_SUCCESS) != 0) {
				s->drain_ack = true;
			} else {
				s->error = EIO;
			}
		}
		if (s->error != 0) {
			iris_say("reply err sid=%u dom=%u type=0x%x port=%u flags=0x%x err=%d\n",
			    hdr->session_id, s->domain, pkt->type, pkt->port, pkt->flags, s->error);
			break;
		}
		off += pkt->size;
	}
	if (s->error == 0 && psc) {
		s->error = iris_dec_start_output(s);
	}
	return s == target ? s->error : 0;
}

static int
iris_receive(struct iris_session *s, struct iris_reply_wait *wait)
{
	uint8_t *msg = g_iris.hfi_rx_buf;
	uint32_t len = iris_msgq_read_one(msg, sizeof(g_iris.hfi_rx_buf));
	if (len == 0) {
		return 0;
	}
	int error = iris_dispatch_message(msg, len, s, wait);
	return error != 0 ? -error : 1;
}

static int
iris_wait_reply(struct iris_session *s, uint32_t type, uint32_t id, uint32_t port, uint32_t timeout_ms)
{
	struct iris_reply_wait wait = { s->wire_session_id, type, id, port, false };
	for (uint32_t i = 0; i < timeout_ms * 4u; i++) {
		if (s->error != 0) return s->error;
		for (uint32_t burst = 0; burst < 32u; burst++) {
			int received = iris_receive(s, &wait);
			if (received < 0) return -received;
			if (wait.done) return 0;
			if (received == 0) break;
		}
		iris_sleep_us(iris_poll_sleep_us(i, 250u));
	}
	g_iris.timeout_count++;
	iris_say("wait timeout sid=%u type=0x%x id=%u port=%u\n", s->wire_session_id, type, id, port);
	return ETIMEDOUT;
}

/* ---- Include Encoder Engine ------------------------------------------------------------------ */

#include "nx789j_iris_enc.inc"

/* ---- Decoder Open / Decode / Flush + Shared Open / Flush / Close ----------------------------- */

static int
iris_hfi_dec_session_open(struct iris_session *s)
{
	uint32_t codec = s->codec_type == IRIS_CODEC_H264 ? HFI_CODEC_DECODE_AVC :
	    s->codec_type == IRIS_CODEC_HEVC ? HFI_CODEC_DECODE_HEVC : 0;
	if (codec == 0 || (s->width & 1u) != 0 || (s->height & 1u) != 0) return EOPNOTSUPP;
	if (g_iris.next_wire_session_id == UINT32_MAX) return EBUSY;
	s->wire_session_id = ++g_iris.next_wire_session_id;

	s->y_stride = s->is_10bit ? iris_align(s->width * 2u, 256u) : iris_align(s->width, 128u);
	s->y_scanlines = iris_align(s->height, 32u);
	s->uv_stride = s->y_stride;
	s->uv_scanlines = iris_align(s->height / 2u, 16u);
	s->raw_frame_size = iris_align(s->y_stride * s->y_scanlines + s->uv_stride * s->uv_scanlines, (uint32_t)PAGE_SIZE);
	s->dpb_frame_size = s->is_10bit ?
	    iris_qc10c_size_wh(s->width, s->height) : iris_qc08c_size(s);
	/*
	 * Allocate input-port internal buffers (BIN/COMV/NON_COMV/LINE/PERSIST) using the codec's
	 * max CTU alignment (64 for HEVC, 16 for H.264) so SPS coded sizes like 1280x736 (32-CTU)
	 * or 1280x768 (64-CTU) for 720p HEVC never fail PSC against undersized OPEN allocations.
	 */
	uint32_t ctu = s->codec_type == IRIS_CODEC_HEVC ? 64u : 16u;
	uint32_t alloc_w = iris_align(s->width, ctu);
	uint32_t alloc_h = iris_align(s->height, ctu);
	uint32_t sizes[6];
	iris_dec_internal_sizes(s, alloc_w, alloc_h, sizes);
	uint64_t slab_bytes = 0;
	for (uint32_t i = 0; i < 5u; i++) slab_bytes += sizes[i];
	uint64_t total = slab_bytes + sizes[5];
	if (slab_bytes == 0 || total > IRIS_IOVA_SESSION_STRIDE ||
	    (uint64_t)s->raw_frame_size * IRIS_RAW_POOL_COUNT > IRIS_IOVA_RAW_SESSION_STRIDE) {
		return EOPNOTSUPP;
	}

	/*
	 * Wave 22/23: pack BIN/COMV/NON_COMV/LINE/PERSIST into 1 contiguous SMMU-mapped slab.
	 * When bit depth is known at OPEN (VT hvcC/avcC hint, 10-bit hint, or always-8-bit H.264),
	 * pre-allocate exact-geometry DPB (8 slots) + RAW[0..3] inside the SAME single OPEN SMMU
	 * batch (1 TLB sync total) so Frame 0 PSC incurs zero allocation/zeroing/dc-civac spike
	 * (eliminates the +54.5ms 4K HEVC dec_max_us spike while preserving -92%+ TLB sync cut).
	 * Legacy unhinted HEVC callers keep lazy PSC allocation to avoid wasted 8b->10b churn.
	 */
	struct iris_dma_buf *slices[5] = { &s->intern_bin, &s->intern_comv, &s->intern_non_comv,
		&s->intern_line, &s->intern_persist };
	uint32_t slot = s->session_id - 1u;
	uint32_t cur = IRIS_IOVA_INTERNAL_BASE + slot * IRIS_IOVA_SESSION_STRIDE;
	uint32_t bs_sz = iris_bitstream_buf_size(s->width, s->height, s->is_10bit);
	uint32_t bs = IRIS_IOVA_BITSTREAM_BASE + slot * IRIS_IOVA_BITSTREAM_STRIDE;

	iris_dma_batch_begin();
	if (!iris_dma_alloc_map(&s->intern_slab, cur, (uint32_t)slab_bytes, false)) {
		(void)iris_dma_batch_end();
		return ENOMEM;
	}
	for (uint32_t i = 0; i < 5u; i++) {
		slices[i]->kva = 0;
		slices[i]->iova = cur;
		slices[i]->size = sizes[i];
		slices[i]->cached = false;
		cur += sizes[i];
	}
	s->dpb_iova_base = cur;
	if (!iris_dma_alloc_map(&s->bitstream, bs, bs_sz, true)) {
		(void)iris_dma_batch_end();
		return ENOMEM;
	}
	if (s->dec_prealloc_hint) {
		if (!iris_dma_alloc_map(&s->intern_dpb, s->dpb_iova_base, sizes[5], false)) {
			(void)iris_dma_batch_end();
			return ENOMEM;
		}
		uint32_t raw_base = IRIS_IOVA_RAW_BASE + slot * IRIS_IOVA_RAW_SESSION_STRIDE;
		for (uint32_t i = 0; i < IRIS_RAW_POOL_COUNT; i++) {
			if (!iris_dma_alloc_map(&s->raw[i], raw_base + i * s->raw_frame_size,
			    s->raw_frame_size, true)) {
				(void)iris_dma_batch_end();
				return ENOMEM;
			}
			s->raw_count = i + 1u;
		}
	}
	if (!iris_dma_batch_end()) {
		return EIO;
	}

	struct iris_pkt_buf b;
	uint32_t flags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED;
	pkt_begin(&b, 0u);
	if (!pkt_add_u32(&b, HFI_CMD_OPEN, flags, HFI_PAYLOAD_U32, HFI_PORT_NONE, s->wire_session_id) ||
	    !iris_cmdq_write(&b)) return EIO;
	s->opened = true;

	pkt_begin(&b, s->wire_session_id);
	if (!pkt_add_u32(&b, HFI_PROP_CODEC, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32_ENUM, HFI_PORT_NONE, codec) ||
	    !pkt_add_u32(&b, HFI_PROP_DEC_DEFAULT_HEADER, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 0u) ||
	    !pkt_add_u32(&b, HFI_PROP_BITSTREAM_RESOLUTION, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, (s->width << 16) | s->height) ||
	    !pkt_add_u32(&b, HFI_PROP_DECODE_ORDER_OUTPUT, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, iris_dec_decode_order_output(s)) ||
	    !pkt_add_u32(&b, HFI_PROP_STAGE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_NONE, 1u) ||
	    !pkt_add_u32(&b, HFI_PROP_COMV_BUFFER_COUNT, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, iris_dec_comv_count(s->width, s->height)) ||
	    !iris_cmdq_write(&b)) return EIO;

	const struct iris_dma_buf *qbufs[5] = { &s->intern_persist, &s->intern_bin, &s->intern_comv, &s->intern_non_comv, &s->intern_line };
	const uint32_t qtypes[5] = { HFI_BUFFER_PERSIST, HFI_BUFFER_BIN, HFI_BUFFER_COMV, HFI_BUFFER_NON_COMV, HFI_BUFFER_LINE };
	for (uint32_t i = 0; i < 5u; i++) {
		uint32_t port = qtypes[i] == HFI_BUFFER_PERSIST ? HFI_PORT_NONE : HFI_PORT_BITSTREAM;
		if (!iris_queue_buffer(s->wire_session_id, port, qtypes[i], 0u, qbufs[i]->iova, qbufs[i]->size, 0u, 0u)) return EIO;
	}
	return iris_dec_start_port(s, HFI_PORT_BITSTREAM) ? 0 : EIO;
}

int
iris_hfi_session_open(struct iris_session *s)
{
	if (s->domain == IRIS_DOMAIN_ENCODER) {
		return iris_hfi_enc_session_open(s);
	}
	return iris_hfi_dec_session_open(s);
}

static int
iris_copy_decoded_nv12(struct iris_session *s, uint32_t raw_idx, struct iris_decode_frame *req)
{
	const struct iris_dma_buf *rb = &s->raw[raw_idx];
	uint32_t copy_w = s->width * (s->is_10bit ? 2u : 1u);
	uint32_t dst_stride = req->out_stride ? req->out_stride : s->y_stride;
	if (!iris_stride_valid(dst_stride, s->width, s->is_10bit)) return EINVAL;
	uint32_t uv_rows = (s->height + 1u) / 2u;
	const uint8_t *src_y = (const uint8_t *)rb->kva;
	size_t uv_off = (size_t)s->y_stride * s->y_scanlines;
	const uint8_t *src_uv = src_y + uv_off;
	if (req->out_user_y != 0 && s->height > 0) {
		size_t y_span = (size_t)(s->height - 1u) * s->y_stride + copy_w;
		if (y_span > rb->size) {
			y_span = rb->size;
		}
		iris_cache_clean_inval(src_y, y_span);
		if (dst_stride == s->y_stride) {
			int err = copyout(src_y, (user_addr_t)req->out_user_y, y_span);
			if (err != 0) return err;
		} else {
			for (uint32_t row = 0; row < s->height; row++) {
				int err = copyout(src_y + (size_t)row * s->y_stride,
				    (user_addr_t)(req->out_user_y + (uint64_t)row * dst_stride), copy_w);
				if (err != 0) return err;
			}
		}
	}
	if (req->out_user_uv != 0 && uv_rows > 0) {
		size_t uv_span = (size_t)(uv_rows - 1u) * s->uv_stride + copy_w;
		if (uv_off < rb->size) {
			if (uv_span > rb->size - uv_off) {
				uv_span = rb->size - uv_off;
			}
			iris_cache_clean_inval(src_uv, uv_span);
		}
		if (dst_stride == s->uv_stride) {
			int err = copyout(src_uv, (user_addr_t)req->out_user_uv, uv_span);
			if (err != 0) return err;
		} else {
			for (uint32_t row = 0; row < uv_rows; row++) {
				int err = copyout(src_uv + (size_t)row * s->uv_stride,
				    (user_addr_t)(req->out_user_uv + (uint64_t)row * dst_stride), copy_w);
				if (err != 0) return err;
			}
		}
	}
	req->out_stride = dst_stride;
	req->flags = IRIS_FRAME_DECODED;
	g_iris.dec_frames_total++;
	if (s->is_10bit) {
		g_iris.p010_dec_frames_total++;
	}
	return 0;
}

static bool
iris_dec_has_ready_output(const struct iris_session *s)
{
	for (uint32_t pos = s->dec_out_head; pos != s->dec_out_tail; pos++) {
		uint32_t idx = s->dec_out_fifo[pos % IRIS_RAW_POOL_MAX];
		if (idx < s->raw_count) {
			uint8_t st = s->raw_state[idx];
			if (st == IRIS_BUF_RETURNED_CORRUPT ||
			    (st == IRIS_BUF_RETURNED && s->raw_done[idx].data_size != 0)) {
				return true;
			}
		}
	}
	return false;
}

static int
iris_dec_take_output(struct iris_session *s, struct iris_decode_frame *req)
{
	while (s->dec_out_head != s->dec_out_tail) {
		uint32_t i = s->dec_out_fifo[s->dec_out_head % IRIS_RAW_POOL_MAX];
		if (i >= s->raw_count) {
			s->dec_out_head++;
			continue;
		}
		bool corrupt = s->raw_state[i] == IRIS_BUF_RETURNED_CORRUPT;
		if (s->raw_state[i] != IRIS_BUF_RETURNED && !corrupt) {
			s->dec_out_head++;
			continue;
		}
		struct hfi_buffer *hb = &s->raw_done[i];
		bool decoded = !corrupt && hb->data_size != 0;
		if (corrupt && req != NULL) {
			req->flags = IRIS_FRAME_CORRUPT;
			req->out_tag = hb->timestamp;
		}
		if (decoded && req != NULL) {
			int error = iris_copy_decoded_nv12(s, i, req);
			if (error != 0) return -error;
			req->out_tag = hb->timestamp;
		}
		s->dec_out_head++;
		s->raw_state[i] = IRIS_BUF_HOST;
		if (!s->closing && !s->drain_last) {
			if (!iris_queue_buffer(s->wire_session_id, HFI_PORT_RAW, HFI_BUFFER_RAW, i,
			    s->raw[i].iova, s->raw[i].size, 0u, 0u)) return -EIO;
			s->raw_state[i] = IRIS_BUF_QUEUED;
		}
		if ((decoded || corrupt) && req != NULL) {
			if (iris_dec_has_ready_output(s)) {
				req->flags |= IRIS_FRAME_MORE_READY;
			}
			return 1;
		}
	}
	return 0;
}

static int
iris_dec_begin_drain(struct iris_session *s)
{
	if (s->draining) return 0;
	if (!iris_send_command(s, HFI_CMD_DRAIN, HFI_PORT_BITSTREAM,
	    HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED |
	    HFI_HOST_FLAGS_NON_DISCARDABLE, 0u, &s->drain_packet_id)) {
		return EIO;
	}
	s->draining = true;
	s->drain_ack = false;
	s->drain_last = false;
	return 0;
}

static int
iris_dec_finish_drain(struct iris_session *s)
{
	if (!s->draining || !s->drain_ack || !s->drain_last || s->input_queued) return EBUSY;
	uint32_t flags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED;
	for (uint32_t i = 0; i < s->raw_count; i++) {
		if (s->raw_state[i] != IRIS_BUF_HOST || (s->started_ports & (1u << HFI_PORT_RAW)) == 0) continue;
		if (!iris_queue_buffer(s->wire_session_id, HFI_PORT_RAW, HFI_BUFFER_RAW, i,
		    s->raw[i].iova, s->raw[i].size, 0u, 0u)) return EIO;
		s->raw_state[i] = IRIS_BUF_QUEUED;
	}
	uint32_t bs_id = 0, raw_id = 0;
	if (!iris_send_command(s, HFI_CMD_RESUME, HFI_PORT_BITSTREAM, flags, HFI_CMD_DRAIN, &bs_id)) return EIO;
	int err = iris_wait_reply(s, HFI_CMD_RESUME, bs_id, HFI_PORT_BITSTREAM, 500u);
	if (err != 0) return err;
	if ((s->started_ports & (1u << HFI_PORT_RAW)) != 0) {
		if (!iris_send_command(s, HFI_CMD_RESUME, HFI_PORT_RAW, flags, HFI_CMD_DRAIN, &raw_id)) return EIO;
		err = iris_wait_reply(s, HFI_CMD_RESUME, raw_id, HFI_PORT_RAW, 500u);
		if (err != 0) return err;
	}
	s->draining = false;
	s->drain_ack = false;
	s->drain_last = false;
	return 0;
}

static int
iris_dec_collect_output(struct iris_session *s, struct iris_decode_frame *req, bool drain, bool poll, bool sync_wait)
{
	uint32_t loops = poll ? 4u : iris_4k_p010_timeout_loops(3000u, s->width, s->height, s->is_10bit);
	bool had_raw = (s->started_ports & (1u << HFI_PORT_RAW)) != 0u;
	bool psc_started_raw = false;
	uint64_t t0 = iris_now_us();
	for (uint32_t i = 0; i < loops; i++) {
		bool drained_empty = false;
		for (uint32_t burst = 0; burst < 32u; burst++) {
			if (drain && s->drain_ack && s->drain_last && !s->input_queued) {
				break;
			}
			int received = iris_receive(s, NULL);
			if (received < 0) return -received;
			if (!had_raw && (s->started_ports & (1u << HFI_PORT_RAW)) != 0u) {
				/* Reset decode wait window after PSC allocates/starts RAW output port. */
				had_raw = true;
				psc_started_raw = true;
				t0 = iris_now_us();
			}
			if (received == 0) {
				drained_empty = true;
				break;
			}
			if ((drain || poll || !s->input_queued) && iris_dec_has_ready_output(s)) {
				break;
			}
		}
		int out = (drain || poll || !s->input_queued) ? iris_dec_take_output(s, req) : 0;
		if (out < 0) return -out;
		if (out > 0 && req != NULL) return 0;
		if (drain && !iris_dec_has_ready_output(s) &&
		    s->drain_ack && s->drain_last && !s->input_queued) {
			int err = iris_dec_finish_drain(s);
			if (err != 0) s->error = err;
			return err;
		}
		uint64_t now = iris_now_us();
		uint64_t elapsed_us = (now >= t0) ? (now - t0) : 0ULL;
		uint64_t need_more_us = (psc_started_raw || s->next_input_idx <= 1u) ? 60000ULL :
		    (sync_wait ? 120000ULL : 20000ULL);
		if (!drain && !poll && !s->input_queued && elapsed_us >= need_more_us && drained_empty) {
			if (req != NULL) req->flags = IRIS_FRAME_NEED_MORE;
			return 0;
		}
		if (poll && drained_empty) return 0;
		if (drained_empty) {
			iris_sleep_us(iris_poll_sleep_us(i, 100u));
		}
	}
	if (poll && !drain) return 0;
	g_iris.timeout_count++;
	iris_drain_dbgq();
	return ETIMEDOUT;
}

int
iris_hfi_decode_frame(struct iris_session *s, struct iris_decode_frame *req)
{
	uint32_t flags = req->flags;
	bool drain = (flags & IRIS_FRAME_DRAIN) != 0, poll = (flags & IRIS_FRAME_POLL) != 0;
	bool sync_wait = (flags & IRIS_FRAME_SYNC) != 0;
	req->flags = 0;
	req->out_tag = 0;
	if (s->error != 0) return s->error;
	if (s->closing || s->domain != IRIS_DOMAIN_DECODER ||
	    (s->started_ports & (1u << HFI_PORT_BITSTREAM)) == 0) return EINVAL;
	if (req->out_stride != 0u) {
		if (req->out_stride > IRIS_MAX_USER_STRIDE ||
		    ((s->started_ports & (1u << HFI_PORT_RAW)) != 0 &&
		     !iris_stride_valid(req->out_stride, s->width, s->is_10bit))) {
			return EINVAL;
		}
		if ((s->started_ports & (1u << HFI_PORT_RAW)) == 0u) {
			s->pref_out_stride = req->out_stride;
		}
	}
	uint64_t t0 = iris_now_us();
	if (drain) {
		int err = iris_dec_begin_drain(s);
		if (err != 0) return err;
	} else if (!poll) {
		if (s->input_queued || s->draining) return EBUSY;
		if (req->input_len == 0 || req->input_len > IRIS_MAX_BITSTREAM_BYTES - 512u ||
		    req->input_user_addr == 0) return EINVAL;
		if (s->bitstream.size < 512u || req->input_len > s->bitstream.size - 512u) {
			uint32_t bs_iova = s->bitstream.iova ? s->bitstream.iova :
			    (IRIS_IOVA_BITSTREAM_BASE + (s->session_id - 1u) * IRIS_IOVA_BITSTREAM_STRIDE);
			iris_dma_batch_begin();
			if (!iris_dma_free_unmap(&s->bitstream)) {
				(void)iris_dma_batch_end();
				return EIO;
			}
			if (!iris_dma_alloc_map(&s->bitstream, bs_iova, IRIS_MAX_BITSTREAM_BYTES, true)) {
				(void)iris_dma_batch_end();
				return ENOMEM;
			}
			if (!iris_dma_batch_end()) {
				return EIO;
			}
		}
		int err = copyin((user_addr_t)req->input_user_addr, (void *)s->bitstream.kva, req->input_len);
		if (err != 0) return err;
		uint32_t bytes = iris_align(req->input_len, 256u);
		memset((void *)(s->bitstream.kva + req->input_len), 0, bytes - req->input_len);
		iris_cache_clean_inval((const void *)s->bitstream.kva, bytes);
		uint32_t index = s->next_input_idx;
		if (!iris_queue_buffer_ts(s->wire_session_id, HFI_PORT_BITSTREAM, HFI_BUFFER_BITSTREAM,
		    index, s->bitstream.iova, s->bitstream.size, req->input_len, req->in_tag, 0u)) return EIO;
		s->next_input_idx++;
		s->input_queued = true;
	}
	int err = iris_dec_collect_output(s, req, drain, poll, sync_wait);
	if (err == 0 && (req->flags & IRIS_FRAME_DECODED) != 0) {
		uint64_t t1 = iris_now_us();
		uint64_t dt = t1 >= t0 ? (t1 - t0) : 0ULL;
		g_iris.dec_us_total += dt;
		if (dt > g_iris.dec_us_max) {
			g_iris.dec_us_max = (uint32_t)(dt > UINT32_MAX ? UINT32_MAX : dt);
		}
	}
	return err;
}

int
iris_hfi_session_flush(struct iris_session *s)
{
	if (s->error != 0) return s->error;
	if (s->closing) return EBUSY;
	if (s->domain == IRIS_DOMAIN_ENCODER) {
		if (s->enc_submitted == 0) return 0;
		if (!s->draining) {
			if (!iris_send_command(s, HFI_CMD_DRAIN, HFI_PORT_RAW,
			    HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED |
			    HFI_HOST_FLAGS_NON_DISCARDABLE, 0u, &s->drain_packet_id)) return EIO;
			s->draining = true;
			s->drain_ack = false;
			s->drain_last = false;
		}
		for (uint32_t i = 0; i < 2000u; i++) {
			bool drained_empty = false;
			for (uint32_t burst = 0; burst < 32u; burst++) {
				if (s->drain_ack && s->drain_last && iris_enc_queued_raw_count(s) == 0) {
					break;
				}
				int r = iris_receive(s, NULL);
				if (r < 0) return -r;
				if (r == 0) {
					drained_empty = true;
					break;
				}
			}
			(void)iris_enc_take_output(s, NULL);
			if (s->drain_ack && s->drain_last && iris_enc_queued_raw_count(s) == 0) {
				return iris_enc_finish_drain(s);
			}
			if (drained_empty) {
				iris_sleep_us(iris_poll_sleep_us(i, 250u));
			}
		}
		g_iris.timeout_count++;
		return ETIMEDOUT;
	}
	if ((s->started_ports & (1u << HFI_PORT_BITSTREAM)) == 0 || s->next_input_idx == 0) return 0;
	int err = iris_dec_begin_drain(s);
	if (err != 0) return err;
	/* Pass req=NULL so all pending RAW frames are discarded until DRAIN_LAST + RESUME completes. */
	return iris_dec_collect_output(s, NULL, true, false, false);
}

int
iris_hfi_session_close(struct iris_session *s)
{
	s->closing = true;
	if (s->opened) {
		if (!g_iris.hw_ready) {
			return s->error != 0 ? s->error : EIO;
		}
		/*
		 * Wave 18: even after a session-level error (HFI_SESSION_ERROR, buffer overflow,
		 * short RAW EIO, or PSC ENOMEM/EOPNOTSUPP), as long as the VPU controller itself
		 * is healthy (hw_ready==true), execute best-effort STOP + mandatory HFI_CMD_CLOSE
		 * so the VPU relinquishes all DMA buffers and we safely unmap/free them (dma_live=0).
		 */
		int prior_err = s->error;
		if (prior_err != 0) {
			s->error = 0;
		}
		uint32_t flags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESPONSE_REQUIRED |
		    HFI_HOST_FLAGS_NON_DISCARDABLE;
		uint32_t stop_ports[2] = {
			s->domain == IRIS_DOMAIN_ENCODER ? HFI_PORT_RAW : HFI_PORT_BITSTREAM,
			s->domain == IRIS_DOMAIN_ENCODER ? HFI_PORT_BITSTREAM : HFI_PORT_RAW,
		};
		for (uint32_t k = 0; k < 2u; k++) {
			uint32_t port = stop_ports[k];
			if ((s->started_ports & (1u << port)) == 0) continue;
			uint32_t id = 0;
			if (!iris_send_command(s, HFI_CMD_STOP, port, flags, 0u, &id)) {
				s->error = prior_err != 0 ? prior_err : EIO;
				return EIO;
			}
			int err = iris_wait_reply(s, HFI_CMD_STOP, id, port, 1000u);
			if (err != 0) {
				iris_say("close stop warn sid=%u port=%u err=%d (continuing to CLOSE)\n",
				    s->wire_session_id, port, err);
				if (!g_iris.hw_ready) {
					s->error = err;
					return err;
				}
				/* Clear transient session error on STOP so HFI_CMD_CLOSE can still run. */
				s->error = 0;
			}
			s->started_ports &= ~(1u << port);
		}
		if (!g_iris.hw_ready) {
			s->error = prior_err != 0 ? prior_err : EIO;
			return s->error;
		}
		uint32_t id = 0;
		if (!iris_send_command(s, HFI_CMD_CLOSE, HFI_PORT_NONE, flags, 0u, &id)) {
			s->error = prior_err != 0 ? prior_err : EIO;
			return EIO;
		}
		int err = iris_wait_reply(s, HFI_CMD_CLOSE, id, HFI_PORT_NONE, 1000u);
		if (err != 0) {
			s->error = err;
			return err;
		}
		s->opened = false;
		s->input_queued = false;
	}
	if (!iris_free_session_buffers(s)) {
		iris_say("close retained slot=%u wire=%u: TLB sync failed\n", s->session_id, s->wire_session_id);
		return EIO;
	}
	iris_say("close ok slot=%u wire=%u dom=%u\n", s->session_id, s->wire_session_id, s->domain);
	return 0;
}
