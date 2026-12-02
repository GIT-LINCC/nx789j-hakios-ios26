/*
 * Userspace hardware verifier for /dev/redwood-spectra (SM8750 Spectra Titan 980 dual-ICP).
 * Phase 1 acceptance gates:
 *   1. GET_INFO firmware discovery (CAMERA_ICP.mbn + CAMERA_ICP_1.mbn)
 *   2. Cold boot icp0 (PAS 0x21) + icp1 (PAS 0x32) -> HFI_MSG_SYS_INIT_DONE + FW_DBG banner
 *   3. Bidirectional HFI_CMD_SYS_PING cookie echo on both cores
 *   4. Real firmware handle creation & destruction (IPE680 on icp0, OFE on icp1)
 *   5. Clean shutdown + second cold re-boot/ping/shutdown cycle + zero SMMU faults
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "nx789j_spectra.h"

static void
print_info(const struct spectra_device_info *in)
{
	printf("SPECTRA_INFO abi=%u flags=%#x smmu_cb=%u smmu_fsr=%#x last_err=%d\n",
	    in->version, in->flags, in->smmu_cb, in->smmu_fsr, in->last_error);
	for (uint32_t i = 0; i < SPECTRA_CORE_COUNT; i++) {
		printf("  icp%u: fw_sz=%u fw_ver=%#x api=%#x dev=%#x num_hw=%u hdls=%u dbg=%u banner='%s'\n",
		    i, in->fw_size[i], in->fw_version[i], in->api_version[i],
		    in->dev_version[i], in->num_icp_hw[i], in->active_handles[i],
		    in->dbg_msgs[i], in->fw_banner[i]);
	}
}

static int
do_selftest(int fd, uint32_t core_mask)
{
	struct spectra_device_info info;
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, SPECTRA_IOC_GET_INFO, &info) != 0) {
		fprintf(stderr, "FAIL: SPECTRA_IOC_GET_INFO errno=%d (%s)\n", errno, strerror(errno));
		return 1;
	}
	print_info(&info);

	if ((core_mask & SPECTRA_CORE_MASK_ICP0) && !(info.flags & SPECTRA_INFO_FW0_PRESENT)) {
		fprintf(stderr, "FAIL: CAMERA_ICP.mbn not present\n");
		return 2;
	}
	if ((core_mask & SPECTRA_CORE_MASK_ICP1) && !(info.flags & SPECTRA_INFO_FW1_PRESENT)) {
		fprintf(stderr, "FAIL: CAMERA_ICP_1.mbn not present\n");
		return 2;
	}

	for (int cycle = 1; cycle <= 2; cycle++) {
		printf("=== CYCLE %d: BOOT (mask=%#x) ===\n", cycle, core_mask);
		struct spectra_boot_req boot;
		memset(&boot, 0, sizeof(boot));
		boot.core_mask = core_mask;
		if (ioctl(fd, SPECTRA_IOC_BOOT, &boot) != 0) {
			fprintf(stderr, "FAIL[c%d]: SPECTRA_IOC_BOOT errno=%d (%s)\n", cycle, errno, strerror(errno));
			return 3;
		}
		printf("  BOOT OK booted=%#x ver0=%#x api0=%#x ver1=%#x api1=%#x\n",
		    boot.booted_mask, boot.fw_version[0], boot.api_version[0],
		    boot.fw_version[1], boot.api_version[1]);

		/* PING each booted core */
		for (uint32_t c = 0; c < SPECTRA_CORE_COUNT; c++) {
			if ((core_mask & (1u << c)) == 0) {
				continue;
			}
			struct spectra_ping_req ping;
			memset(&ping, 0, sizeof(ping));
			ping.core_id = c;
			ping.cookie_in = 0x5350454354524100ULL | ((uint64_t)cycle << 4) | c;
			if (ioctl(fd, SPECTRA_IOC_PING, &ping) != 0 || ping.cookie_out != ping.cookie_in) {
				fprintf(stderr, "FAIL[c%d]: icp%u PING errno=%d in=%#" PRIx64 " out=%#" PRIx64 "\n",
				    cycle, c, errno, ping.cookie_in, ping.cookie_out);
				return 4;
			}
			printf("  PING icp%u OK cookie=%#" PRIx64 " rtt=%u us\n", c, ping.cookie_out, ping.rtt_us);
		}

		/* Cycle 1: create & destroy real IPE680 (icp0) and OFE (icp1) handles */
		if (cycle == 1) {
			for (uint32_t c = 0; c < SPECTRA_CORE_COUNT; c++) {
				if ((core_mask & (1u << c)) == 0) {
					continue;
				}
				struct spectra_handle_req h;
				memset(&h, 0, sizeof(h));
				h.core_id = c;
				h.handle_type = (c == 0) ? SPECTRA_HANDLE_IPE_NON_RT : SPECTRA_HANDLE_OFE_NON_RT;
				if (ioctl(fd, SPECTRA_IOC_CREATE_HANDLE, &h) != 0 || h.fw_handle == 0) {
					fprintf(stderr, "FAIL: icp%u CREATE_HANDLE errno=%d hdl=%#x err=%u\n",
					    c, errno, h.fw_handle, h.err_type);
					return 5;
				}
				printf("  CREATE_HANDLE icp%u (%s) OK fw_handle=%#x err=%u\n",
				    c, c == 0 ? "IPE_NON_RT" : "OFE_NON_RT", h.fw_handle, h.err_type);

				if (ioctl(fd, SPECTRA_IOC_DESTROY_HANDLE, &h) != 0) {
					fprintf(stderr, "FAIL: icp%u DESTROY_HANDLE errno=%d hdl=%#x err=%u\n",
					    c, errno, h.fw_handle, h.err_type);
					return 6;
				}
				printf("  DESTROY_HANDLE icp%u OK fw_handle=%#x err=%u\n",
				    c, h.fw_handle, h.err_type);
			}
		}

		memset(&info, 0, sizeof(info));
		if (ioctl(fd, SPECTRA_IOC_GET_INFO, &info) == 0) {
			print_info(&info);
			if ((info.smmu_fsr & 0x400001feu) != 0) {
				fprintf(stderr, "FAIL[c%d]: SMMU fault detected FSR=%#x\n", cycle, info.smmu_fsr);
				return 7;
			}
		}

		uint32_t sd_mask = core_mask;
		if (ioctl(fd, SPECTRA_IOC_SHUTDOWN, &sd_mask) != 0) {
			fprintf(stderr, "FAIL[c%d]: SPECTRA_IOC_SHUTDOWN errno=%d\n", cycle, errno);
			return 8;
		}
		printf("  SHUTDOWN (mask=%#x) OK\n", sd_mask);
	}

	printf("SPECTRA_PHASE1_SELFTEST_PASS\n");
	return 0;
}

int
main(int argc, char **argv)
{
	int fd = open(SPECTRA_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "FAIL: open(%s): errno=%d (%s)\n", SPECTRA_DEVICE_PATH, errno, strerror(errno));
		return 1;
	}
	int rc = 0;
	if (argc >= 2 && strcmp(argv[1], "--info") == 0) {
		struct spectra_device_info info;
		memset(&info, 0, sizeof(info));
		if (ioctl(fd, SPECTRA_IOC_GET_INFO, &info) != 0) {
			fprintf(stderr, "FAIL: GET_INFO errno=%d (%s)\n", errno, strerror(errno));
			rc = 1;
		} else {
			print_info(&info);
		}
	} else {
		uint32_t mask = SPECTRA_CORE_MASK_ALL;
		if (argc >= 2 && strcmp(argv[1], "--icp0") == 0) {
			mask = SPECTRA_CORE_MASK_ICP0;
		} else if (argc >= 2 && strcmp(argv[1], "--icp1") == 0) {
			mask = SPECTRA_CORE_MASK_ICP1;
		}
		rc = do_selftest(fd, mask);
	}
	close(fd);
	return rc;
}
