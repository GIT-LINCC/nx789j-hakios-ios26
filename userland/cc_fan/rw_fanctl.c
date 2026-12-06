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
 *   rw-fanctl health
 *   rw-fanctl diag
 *   rw-fanctl json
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
		char buf[640];
		size_t len = sizeof(buf) - 1;
		if (sysctlbyname("hw.nx789j_fan_stats", buf, &len, NULL, 0) != 0) {
			fprintf(stderr, "rw-fanctl: stats failed: %s\n", strerror(errno));
			return 1;
		}
		buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
		puts(buf);
		return 0;
	}

	if (argc == 2 && strcmp(argv[1], "health") == 0) {
		char buf[640];
		size_t len = sizeof(buf) - 1;
		rw_fan_telemetry_t t;
		if (sysctlbyname("hw.nx789j_fan_stats", buf, &len, NULL, 0) != 0) {
			fprintf(stderr, "rw-fanctl: health failed: %s\n", strerror(errno));
			return 1;
		}
		buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
		if (!rw_fan_parse_stats(buf, &t)) {
			fprintf(stderr, "rw-fanctl: health parse failed\n");
			return 1;
		}
		const char *st = rw_fan_health_label(&t);
		const char *mode_name = rw_fan_mode_cli_name(rw_fan_classify_mode(&t));
		if (mode_name == NULL) {
			mode_name = "manual";
		}
		printf("status=%s mode=%s duty=%d want=%d rpm=%u broken=%u stall=%u degraded=%u "
		    "spin_min=%u kicks=%u recov=%u thrash=%u err=%u\n",
		    st, mode_name, t.duty, t.want_duty, t.rpm,
		    t.broken ? 1u : 0u, t.stalled ? 1u : 0u, t.degraded ? 1u : 0u,
		    t.spin_minutes, t.stall_kicks, t.stall_recov, t.thrash_suppressed, t.spmi_errors);
		return strcmp(st, "OK") == 0 ? 0 : 1;
	}

	if (argc == 2 && strcmp(argv[1], "diag") == 0) {
		char buf[640];
		char report[768];
		size_t len = sizeof(buf) - 1;
		rw_fan_telemetry_t t;
		if (sysctlbyname("hw.nx789j_fan_stats", buf, &len, NULL, 0) != 0) {
			fprintf(stderr, "rw-fanctl: diag failed: %s\n", strerror(errno));
			return 1;
		}
		buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
		if (!rw_fan_parse_stats(buf, &t)) {
			fprintf(stderr, "rw-fanctl: diag parse failed\n");
			return 1;
		}
		rw_fan_format_diag_report(&t, report, sizeof(report));
		fputs(report, stdout);
		return strcmp(rw_fan_health_label(&t), "OK") == 0 ? 0 : 1;
	}

	if (argc == 2 && strcmp(argv[1], "json") == 0) {
		char buf[640];
		char report[1024];
		size_t len = sizeof(buf) - 1;
		rw_fan_telemetry_t t;
		if (sysctlbyname("hw.nx789j_fan_stats", buf, &len, NULL, 0) != 0) {
			rw_fan_format_json_report(NULL, report, sizeof(report));
			fputs(report, stdout);
			return 1;
		}
		buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
		if (!rw_fan_parse_stats(buf, &t)) {
			rw_fan_format_json_report(NULL, report, sizeof(report));
			fputs(report, stdout);
			return 1;
		}
		rw_fan_format_json_report(&t, report, sizeof(report));
		fputs(report, stdout);
		return strcmp(rw_fan_health_label(&t), "OK") == 0 ? 0 : 1;
	}

	if (!rw_fanctl_parse_args(argc, (const char *const *)argv, &auto_val, &duty_val, &duty_first)) {
		fprintf(stderr, "usage: rw-fanctl {off|auto|quiet|perf|low|mid|max|duty <0..100>|stats|health|diag|json}\n");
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
