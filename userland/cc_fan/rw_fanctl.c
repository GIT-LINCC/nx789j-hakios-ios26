/*
 * rw_fanctl.c -- Minimal strictly-scoped setuid-root fallback helper for NX789J cooling fan.
 *
 * Used ONLY if direct sysctlbyname("hw.nx789j_fan_*") from SpringBoard returns EPERM
 * (for example during zero-reboot hot testing on v26-all before v27 kernel CTLFLAG_ANYBODY).
 * On v27+ kernels where hw.nx789j_fan_{duty,auto} have CTLFLAG_ANYBODY + SpringBoard guard,
 * this helper is never spawned.
 *
 * Allowed commands ONLY:
 *   rw-fanctl off
 *   rw-fanctl auto
 *   rw-fanctl quiet
 *   rw-fanctl perf
 *   rw-fanctl low
 *   rw-fanctl mid
 *   rw-fanctl max
 *   rw-fanctl duty <0..100>
 *   rw-fanctl stats
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "rw_fan_core.h"

static int
write_int_sysctl(const char *name, int val)
{
	if (sysctlbyname(name, NULL, NULL, &val, sizeof(val)) != 0) {
		return errno != 0 ? errno : EIO;
	}
	return 0;
}

int
main(int argc, char **argv)
{
	int auto_val = 0;
	int duty_val = 0;
	bool duty_first = false;
	int err;

	if (argc == 2 && strcmp(argv[1], "stats") == 0) {
		char buf[512];
		size_t len = sizeof(buf) - 1;
		if (sysctlbyname("hw.nx789j_fan_stats", buf, &len, NULL, 0) != 0) {
			fprintf(stderr, "rw-fanctl: stats failed: %s\n", strerror(errno));
			return 1;
		}
		buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
		puts(buf);
		return 0;
	}

	if (!rw_fanctl_parse_args(argc, (const char *const *)argv, &auto_val, &duty_val, &duty_first)) {
		fprintf(stderr, "usage: rw-fanctl {off|auto|quiet|perf|low|mid|max|duty <0..100>|stats}\n");
		return 2;
	}

	if (geteuid() == 0 && getuid() != 0) {
		(void)setuid(0);
	}

	if (duty_first) {
		err = write_int_sysctl("hw.nx789j_fan_duty", duty_val);
		if (err == 0) {
			err = write_int_sysctl("hw.nx789j_fan_auto", auto_val);
		}
	} else {
		err = write_int_sysctl("hw.nx789j_fan_auto", auto_val);
		if (err == 0) {
			err = write_int_sysctl("hw.nx789j_fan_duty", duty_val);
		}
	}

	if (err != 0) {
		fprintf(stderr, "rw-fanctl: sysctl write failed (auto=%d duty=%d): %s\n",
		    auto_val, duty_val, strerror(err));
		return 1;
	}
	return 0;
}
