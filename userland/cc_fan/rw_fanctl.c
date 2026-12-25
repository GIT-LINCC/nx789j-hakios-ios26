// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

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
 *   rw-fanctl efficiency
 *   rw-fanctl json
 *   rw-fanctl json-burst <2..30> [20..5000]
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

#include "rw_fan_core.h"

static void
sleep_remaining_ms(const struct timespec *t0, int interval_ms)
{
	struct timespec now;
	int64_t elapsed_ns;
	int64_t target_ns;
	int64_t rem_ns;

	if (t0 == NULL || interval_ms <= 0) {
		return;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return;
	}
	elapsed_ns = ((int64_t)now.tv_sec - (int64_t)t0->tv_sec) * 1000000000LL +
	    ((int64_t)now.tv_nsec - (int64_t)t0->tv_nsec);
	if (elapsed_ns < 0) {
		elapsed_ns = 0;
	}
	target_ns = (int64_t)interval_ms * 1000000LL;
	rem_ns = target_ns - elapsed_ns;
	if (rem_ns <= 0) {
		return;
	}
	{
		struct timespec req;
		struct timespec rem;
		req.tv_sec = (time_t)(rem_ns / 1000000000LL);
		req.tv_nsec = (long)(rem_ns % 1000000000LL);
		while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
			req = rem;
		}
	}
}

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

	if (argc == 2 && strcmp(argv[1], "efficiency") == 0) {
		char buf[640];
		char report[256];
		size_t len = sizeof(buf) - 1;
		rw_fan_telemetry_t t;
		const char *grade;
		if (sysctlbyname("hw.nx789j_fan_stats", buf, &len, NULL, 0) != 0) {
			rw_fan_format_efficiency_report(NULL, report, sizeof(report));
			fputs(report, stdout);
			return 1;
		}
		buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
		if (!rw_fan_parse_stats(buf, &t)) {
			rw_fan_format_efficiency_report(NULL, report, sizeof(report));
			fputs(report, stdout);
			return 1;
		}
		rw_fan_format_efficiency_report(&t, report, sizeof(report));
		fputs(report, stdout);
		grade = rw_fan_efficiency_grade(&t);
		return (strcmp(grade, "IDLE") == 0 || strcmp(grade, "NOMINAL") == 0 ||
		    strcmp(grade, "OPTIMAL") == 0) ? 0 : 1;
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

	if (argc >= 2 && argv[1] != NULL && strcmp(argv[1], "json-burst") == 0) {
		int burst_count = 0;
		int burst_ms = RW_FAN_BURST_DEFAULT_MS;
		int all_ok = 1;
		int i;

		if (!rw_fanctl_parse_burst_args(argc, (const char *const *)argv, &burst_count, &burst_ms)) {
			fprintf(stderr, "usage: rw-fanctl json-burst <%d..%d> [%d..%d]\n",
			    RW_FAN_BURST_MIN_COUNT, RW_FAN_BURST_MAX_COUNT,
			    RW_FAN_BURST_MIN_INTERVAL_MS, RW_FAN_BURST_MAX_INTERVAL_MS);
			return 2;
		}
		for (i = 0; i < burst_count; i++) {
			struct timespec t0;
			char buf[640];
			char report[1024];
			size_t len = sizeof(buf) - 1;
			rw_fan_telemetry_t t;
			bool ok = false;

			t0.tv_sec = 0;
			t0.tv_nsec = 0;
			(void)clock_gettime(CLOCK_MONOTONIC, &t0);
			if (sysctlbyname("hw.nx789j_fan_stats", buf, &len, NULL, 0) == 0) {
				buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
				ok = rw_fan_parse_stats(buf, &t);
			}
			if (ok) {
				rw_fan_format_json_report(&t, report, sizeof(report));
				if (strcmp(rw_fan_health_label(&t), "OK") != 0) {
					all_ok = 0;
				}
			} else {
				rw_fan_format_json_report(NULL, report, sizeof(report));
				all_ok = 0;
			}
			fputs(report, stdout);
			fflush(stdout);
			if (i + 1 < burst_count) {
				sleep_remaining_ms(&t0, burst_ms);
			}
		}
		return all_ok ? 0 : 1;
	}

	if (!rw_fanctl_parse_args(argc, (const char *const *)argv, &auto_val, &duty_val, &duty_first)) {
		fprintf(stderr, "usage: rw-fanctl {off|auto|quiet|perf|low|mid|max|duty <0..100>|stats|health|diag|efficiency|json|json-burst <2..30> [20..5000]}\n");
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
