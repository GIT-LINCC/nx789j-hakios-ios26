#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define BUNDLE_OFF (20ULL << 30) /* 20 GiB inside /dev/rufs_unixnu */
#define CHUNK_SZ   (4u << 20)    /* 4 MiB aligned reads matching UFS buffer */

struct __attribute__((packed)) hkfont_entry {
	char name[64];
	uint64_t offset;
	uint64_t size;
	uint32_t crc32;
	uint32_t reserved;
};

struct __attribute__((packed)) hkfont_hdr {
	char magic[8];
	uint32_t version;
	uint32_t count;
	struct hkfont_entry entries[8];
};

static uint32_t crc_tab[256];

static void crc_init(void) {
	for (uint32_t i = 0; i < 256; i++) {
		uint32_t c = i;
		for (int b = 0; b < 8; b++)
			c = (c & 1) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
		crc_tab[i] = c;
	}
}

static uint32_t crc_update(uint32_t c, const uint8_t *p, size_t n) {
	c = ~c;
	for (size_t i = 0; i < n; i++)
		c = crc_tab[(c ^ p[i]) & 0xffu] ^ (c >> 8);
	return ~c;
}

static long long now_ms(void) {
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (long long)tv.tv_sec * 1000LL + tv.tv_usec / 1000LL;
}

int main(void) {
	int fd = open("/dev/rufs_unixnu", O_RDONLY);
	if (fd < 0) fd = open("/dev/ufs_unixnu", O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "font_load: no /dev/rufs_unixnu (%s)\n", strerror(errno));
		return 0;
	}

	uint8_t hbuf[4096];
	ssize_t n = pread(fd, hbuf, sizeof(hbuf), (off_t)BUNDLE_OFF);
	if (n != (ssize_t)sizeof(hbuf)) {
		fprintf(stderr, "font_load: header read failed (%zd, %s)\n", n, strerror(errno));
		close(fd);
		return 0;
	}

	const struct hkfont_hdr *hdr = (const struct hkfont_hdr *)hbuf;
	if (memcmp(hdr->magic, "HKFONT01", 8) != 0 || hdr->version != 1 || hdr->count == 0 || hdr->count > 8) {
		fprintf(stderr, "font_load: no HKFONT01 bundle at 20GiB\n");
		close(fd);
		return 0;
	}

	mkdir("/private/var/hakios_fonts", 0755);
	chmod("/private/var/hakios_fonts", 0755);
	crc_init();

	uint8_t *buf = malloc(CHUNK_SZ);
	if (!buf) {
		close(fd);
		return 0;
	}

	long long t0 = now_ms();
	for (uint32_t i = 0; i < hdr->count; i++) {
		const struct hkfont_entry *e = &hdr->entries[i];
		if (!e->name[0] || strchr(e->name, '/') || e->size == 0 || e->size > (256ULL << 20) || (e->offset & 4095ULL))
			continue;

		char dst[256];
		snprintf(dst, sizeof(dst), "/private/var/hakios_fonts/%.63s", e->name);
		int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (out < 0) {
			fprintf(stderr, "font_load: open %s failed: %s\n", dst, strerror(errno));
			continue;
		}

		uint64_t done = 0;
		uint32_t crc = 0;
		int ok = 1;
		while (done < e->size) {
			uint64_t rem = e->size - done;
			size_t take = rem > CHUNK_SZ ? CHUNK_SZ : (size_t)rem;
			size_t rsz = (take + 4095u) & ~4095u;
			ssize_t got = pread(fd, buf, rsz, (off_t)(BUNDLE_OFF + e->offset + done));
			if (got < (ssize_t)take) {
				fprintf(stderr, "font_load: pread %s failed at %llu (%zd, %s)\n",
				        e->name, (unsigned long long)done, got, strerror(errno));
				ok = 0;
				break;
			}
			crc = crc_update(crc, buf, take);
			size_t woff = 0;
			while (woff < take) {
				ssize_t w = write(out, buf + woff, take - woff);
				if (w <= 0) {
					ok = 0;
					break;
				}
				woff += (size_t)w;
			}
			if (!ok) break;
			done += take;
		}
		close(out);
		if (!ok || crc != e->crc32) {
			fprintf(stderr, "font_load: %s CORRUPT (crc=%08x want=%08x), removing\n", e->name, crc, e->crc32);
			unlink(dst);
		} else {
			chmod(dst, 0644);
			printf("font_load: installed %s (%llu B, crc=%08x)\n", dst, (unsigned long long)e->size, crc);
		}
	}
	printf("font_load: done in %lld ms\n", now_ms() - t0);
	free(buf);
	close(fd);
	return 0;
}
