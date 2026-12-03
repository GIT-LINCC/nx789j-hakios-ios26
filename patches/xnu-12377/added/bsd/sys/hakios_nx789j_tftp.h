/*
 * hakios_nx789j_tftp.h -- QRTR TFTP file server (svc 4096) & read-only FAT16 path reader
 *
 * Implements RFC 1350 + RFC 2347/2348/2349/7440 option negotiation plus Qualcomm
 * rsize/seek/wsize/timeoutms extensions for SM8750 MPSS over QRTR service 4096.
 *
 * Security & safety invariants:
 *   - /readwrite/... maps exclusively to bounded ephemeral RAM files (never touches UFS/LUN5).
 *   - /readonly/firmware/... maps strictly read-only to LUN 4 modem_b/modem_a FAT16.
 *   - All other paths return TFTP ERROR(1, "file not found") and log the sanitized filename.
 *   - Block size is clamped to <= 7168 B so 4B TFTP + 7168B payload + 32B QRTR <= 8192 B.
 *   - Outbound OACK / DATA / ACK / ERROR packets retry via hakios_tftp_poll() on EAGAIN
 *     when GLINK remote RX intents are temporarily exhausted.
 */

#ifndef _SYS_HAKIOS_NX789J_TFTP_H_
#define _SYS_HAKIOS_NX789J_TFTP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* QRTR service registration constants (NX789J stock qrtr_lookup.txt: 4096 v1..16 inst0) */
#define HAKIOS_TFTP_QRTR_SVC            4096U
#define HAKIOS_TFTP_INST_COUNT          16U

/* TFTP opcodes (RFC 1350 / RFC 2347) */
#define HAKIOS_TFTP_OP_RRQ              1U
#define HAKIOS_TFTP_OP_WRQ              2U
#define HAKIOS_TFTP_OP_DATA             3U
#define HAKIOS_TFTP_OP_ACK              4U
#define HAKIOS_TFTP_OP_ERROR            5U
#define HAKIOS_TFTP_OP_OACK             6U

/* TFTP error codes (RFC 1350 / RFC 2347) */
#define HAKIOS_TFTP_ERR_UNDEF           0U
#define HAKIOS_TFTP_ERR_NOT_FOUND       1U
#define HAKIOS_TFTP_ERR_ACCESS          2U
#define HAKIOS_TFTP_ERR_DISK_FULL       3U
#define HAKIOS_TFTP_ERR_ILLEGAL_OP      4U
#define HAKIOS_TFTP_ERR_UNKNOWN_TID     5U
#define HAKIOS_TFTP_ERR_BAD_OPT         8U

/* Hard protocol & memory caps */
#define HAKIOS_TFTP_DEFAULT_BLKSIZE     512U
#define HAKIOS_TFTP_MIN_BLKSIZE         8U
#define HAKIOS_TFTP_MAX_BLKSIZE         7168U
#define HAKIOS_TFTP_MAX_WSIZE           64U
#define HAKIOS_TFTP_NAME_MAX            192U
#define HAKIOS_TFTP_RAM_FILES_MAX       16U
#define HAKIOS_TFTP_RAM_FILE_MAX        (1024U * 1024U)
#define HAKIOS_TFTP_RAM_TOTAL_MAX       (4U * 1024U * 1024U)
#define HAKIOS_TFTP_RO_CACHE_SLOTS      4U
#define HAKIOS_TFTP_RO_FILE_MAX         (16U * 1024U * 1024U)
#define HAKIOS_TFTP_MAX_SESSIONS        16U
#define HAKIOS_TFTP_PENDING_ERRS        8U
#define HAKIOS_TFTP_SESSION_TIMEOUT_MS  15000U
#define HAKIOS_TFTP_LOG_LIMIT           256U

/* ---- Self-contained read-only FAT16 path reader (subdirectories + VFAT LFN) ---- */

typedef int (*hakios_fat16_block_read_fn)(void *ctx, uint64_t offset, void *buf, size_t len);

struct hakios_fat16_vol {
	bool                        ready;
	hakios_fat16_block_read_fn  read_fn;
	void                       *read_ctx;
	uint32_t                    bps;
	uint32_t                    spc;
	uint32_t                    csz;
	uint32_t                    fat_bytes;
	uint32_t                    fat_entries;
	uint32_t                    root_bytes;
	uint64_t                    data_off;
	uint16_t                   *fat_table;
	uint8_t                    *root_dir;
};

int  hakios_fat16_init(struct hakios_fat16_vol *vol, hakios_fat16_block_read_fn read_fn, void *read_ctx);
void hakios_fat16_fini(struct hakios_fat16_vol *vol);

/*
 * Resolve a relative slash-separated path (e.g. "image/modem_pr/mcfg/.../mcfg_sw.mbn")
 * from the FAT16 root directory and read the entire file into a newly allocated buffer.
 * Caller releases *buf_out with hakios_tftp_free_ro_buf(*buf_out, *alloc_sz_out).
 */
int  hakios_fat16_read_path(const struct hakios_fat16_vol *vol, const char *rel_path,
    uint32_t max_bytes, uint8_t **buf_out, uint32_t *size_out, uint32_t *alloc_sz_out);
void hakios_tftp_free_ro_buf(uint8_t *buf, uint32_t alloc_sz);

/* ---- TFTP server transport & storage callbacks ---- */

struct hakios_tftp_ops {
	void *ctx;
	/*
	 * Send one QRTR DATA payload from local_port to (dst_node, dst_port).
	 * Return 0 on success, EAGAIN when GLINK RX intents or TX FIFO are busy,
	 * or another positive errno on permanent transport error.
	 */
	int      (*send)(void *ctx, uint32_t local_port, uint32_t dst_node, uint32_t dst_port,
	             const uint8_t *pkt, uint32_t len);
	/*
	 * Read a /readonly/firmware/<rel_path> file into a heap buffer owned by the TFTP cache.
	 * Return 0 on success (with *buf_out, *size_out, *alloc_sz_out filled), or errno (e.g. ENOENT).
	 */
	int      (*ro_read)(void *ctx, const char *rel_path, uint32_t max_bytes,
	             uint8_t **buf_out, uint32_t *size_out, uint32_t *alloc_sz_out);
	uint64_t (*now_ms)(void *ctx);
	void     (*log)(void *ctx, const char *line);
};

struct hakios_tftp_file {
	bool     used;
	bool     readonly;
	char     name[HAKIOS_TFTP_NAME_MAX];
	uint8_t *data;
	uint32_t size;
	uint32_t cap;
	uint32_t refcnt;
	uint64_t last_used_seq;
};

struct hakios_tftp_session {
	bool                     active;
	bool                     writing;
	bool                     awaiting_oack_ack;
	bool                     sent_last;
	bool                     wrq_finishing;
	bool                     ctrl_pending;
	uint32_t                 local_port;
	uint32_t                 node;
	uint32_t                 port;
	struct hakios_tftp_file *file;
	uint32_t                 blksize;
	uint32_t                 wsize;
	uint32_t                 start;
	uint32_t                 limit;
	uint32_t                 window_start;
	uint32_t                 window_end;
	uint32_t                 next_block;
	uint32_t                 rx_block;
	uint32_t                 wr_offset;
	uint64_t                 last_activity_ms;
	uint32_t                 pending_ctrl_len;
	uint8_t                  pending_ctrl[224];
};

struct hakios_tftp_pending_err {
	bool     used;
	uint32_t local_port;
	uint32_t node;
	uint32_t port;
	uint32_t len;
	uint8_t  pkt[80];
};

struct hakios_tftp_stats {
	uint32_t rrq_cnt;
	uint32_t wrq_cnt;
	uint32_t rrq_done;
	uint32_t wrq_done;
	uint32_t err_tx_cnt;
	uint32_t err_rx_cnt;
	uint32_t rejected_path_cnt;
	uint32_t ro_cache_hits;
	uint32_t ro_cache_misses;
	uint32_t requeue_cnt;
	uint32_t data_tx_blocks;
	uint64_t data_tx_bytes;
	uint32_t data_rx_blocks;
	uint64_t data_rx_bytes;
	uint32_t timeout_reaps;
};

struct hakios_tftp_server {
	bool                           initialized;
	struct hakios_tftp_ops         ops;
	struct hakios_tftp_file        ram_files[HAKIOS_TFTP_RAM_FILES_MAX];
	uint32_t                       ram_total_cap;
	struct hakios_tftp_file        ro_cache[HAKIOS_TFTP_RO_CACHE_SLOTS];
	uint64_t                       ro_lru_seq;
	struct hakios_tftp_session     sessions[HAKIOS_TFTP_MAX_SESSIONS];
	struct hakios_tftp_pending_err pending_errs[HAKIOS_TFTP_PENDING_ERRS];
	struct hakios_tftp_stats       stats;
	uint32_t                       logged_cnt;
	uint8_t                        tx_buf[4U + HAKIOS_TFTP_MAX_BLKSIZE];
};

/* Lifecycle & packet handling API */
void hakios_tftp_init(struct hakios_tftp_server *srv, const struct hakios_tftp_ops *ops);
void hakios_tftp_reset_sessions(struct hakios_tftp_server *srv);
void hakios_tftp_fini(struct hakios_tftp_server *srv);
void hakios_tftp_rx(struct hakios_tftp_server *srv, uint32_t local_port,
    uint32_t from_node, uint32_t from_port, const uint8_t *data, uint32_t len);
/* Returns true if any session or pending error still has outbound packets queued (waiting on GLINK intents). */
bool hakios_tftp_poll(struct hakios_tftp_server *srv);
bool hakios_tftp_has_pending(const struct hakios_tftp_server *srv);

/* Kernel-mode default LUN 4 modem_b/modem_a read-only FAT16 adapter */
#ifndef HAKIOS_TFTP_HOST_TEST
int  hakios_tftp_modem_fat_init(struct hakios_fat16_vol *vol, char *part_out, size_t part_cap);
int  hakios_tftp_modem_fat_ro_read(void *ctx, const char *rel_path, uint32_t max_bytes,
    uint8_t **buf_out, uint32_t *size_out, uint32_t *alloc_sz_out);
#endif

#endif /* _SYS_HAKIOS_NX789J_TFTP_H_ */
