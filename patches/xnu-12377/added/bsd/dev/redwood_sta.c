/*
 * Darwin-on-redwood: what stands between the two sides of the station boundary
 * (sys/redwood_sta.h).
 *
 * Whoever wants a network asks from wherever it happens to be: an ioctl of wifid's, the thread
 * that brings the radio up. The station side wants to be called by one thread, one call at a
 * time, and a scan or a join takes seconds. So what is asked for is noted here and done by a
 * thread of this file's; the asker returns at once and hears the outcome as an event. One
 * request of each kind can wait: a second scan asked for while the first has not begun
 * replaces it, as does a second join.
 *
 * What the last scan heard is kept here, so that it can be read without entering the station
 * side, and so is the list of channels.
 *
 * The network the kernel was given in a file is a standing request: joined at the start, and
 * again whenever the radio is turned back on (Settings' switch), until somebody asks for
 * another network -- as iOS itself rejoins the networks it knows. If that other network cannot
 * be joined (a wrong passphrase), the standing one is joined again.
 */
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <sys/errno.h>
#include <sys/redwood_input.h>
#include <sys/redwood_sta.h>
#include <sys/systm.h>

extern void thread_set_thread_name(thread_t thread, const char *name);

#define HEARD_MOST      128
#define CHANNELS_MOST   96
#define ASKED_SCANS_CAP 8

static LCK_GRP_DECLARE(sta_lock_group, "redwood-sta");
static LCK_MTX_DECLARE(sta_lock, &sta_lock_group);

static const struct redwood_sta_ops *sta_ops;   /* the station side, while there is one */
static bool sta_thread_made;
static bool sta_calls;                          /* the thread is in a call of the station side's */
static unsigned sta_reads;                      /* ... and so many others are in its state() */
static bool sta_on;                             /* the radio's power, as last asked for */
static bool sta_joined;                         /* true while associated on the current link */
static bool if_down_suspended;                  /* BSD ifconfig en0 down suspended link (radio POWER stays 1!) */
static bool if_down_rejoin;                     /* ifconfig en0 down ran while associated; rejoin last_joined on up */
static bool if_down_rejoin_retry;               /* allow one fresh scan+join retry if cached BSS aged out while down */
static bool if_down_wifid_powered_off;          /* wifid sent SET 19 POWER=0 while en0 was administratively down */

/* what has been asked for and not begun */
static bool asked_power, asked_power_on, asked_join, asked_leave;
static struct redwood_sta_scan asked_scans[ASKED_SCANS_CAP];
static unsigned asked_scans_head, asked_scans_count;
static struct redwood_sta_join asked_join_what;
static bool power_report_pending;               /* the "radio on" event, held until the standing join it asked for is done */
static struct redwood_sta_join standing;        /* the network joined whenever the radio comes on (ssid_length 0: none) */
static struct redwood_sta_join fallback;        /* ... as it was before a join that has not come through yet */
static struct redwood_sta_join last_joined;     /* last succeeded join, restored across BSD ifconfig en0 down/up only */

static struct redwood_sta_bss *heard;           /* by the last scan that came to an end */
static unsigned heard_count;
static uint64_t heard_at_ms;                    /* mach_continuous_time() in ms when heard[] was populated */
static struct redwood_sta_channel channels[CHANNELS_MOST];
static unsigned channel_count;

static uint64_t
sta_now_ms(void)
{
	uint64_t ns = 0;

	absolutetime_to_nanoseconds(mach_continuous_time(), &ns);
	return ns / NSEC_PER_MSEC;
}

static void
heard_one(const struct redwood_sta_bss *bss, __unused void *context)
{
	lck_mtx_lock(&sta_lock);
	if (heard != NULL && heard_count < HEARD_MOST) {
		heard[heard_count++] = *bss;
	}
	lck_mtx_unlock(&sta_lock);
}

static void
sta_pull_heard(const struct redwood_sta_ops *ops)
{
	uint64_t snap_ms = sta_now_ms();

	lck_mtx_lock(&sta_lock);
	heard_count = 0;
	heard_at_ms = snap_ms;
	lck_mtx_unlock(&sta_lock);
	ops->heard(heard_one, NULL);
}

static void
sta_runs(__unused void *parameter, __unused wait_result_t result)
{
	static struct redwood_sta_scan scan;
	static struct redwood_sta_join join;

	for (;;) {
		const struct redwood_sta_ops *ops;
		bool power = false, power_on = false, leave = false, do_join = false, do_scan = false;
		int error = 0;

		lck_mtx_lock(&sta_lock);
		while (sta_ops == NULL || !(asked_power || asked_leave || asked_join || asked_scans_count != 0)) {
			lck_mtx_sleep(&sta_lock, LCK_SLEEP_DEFAULT, (event_t)&sta_ops, THREAD_UNINT);
		}
		ops = sta_ops;
		/* one thing at a time, in the order that makes sense when several wait */
		if (asked_power) {
			power = true;
			power_on = asked_power_on;
			asked_power = false;
		} else if (asked_leave) {
			leave = true;
			asked_leave = false;
		} else if (asked_join) {
			do_join = true;
			join = asked_join_what;
			bzero(&asked_join_what, sizeof(asked_join_what));
			asked_join = false;
		} else {
			do_scan = true;
			scan = asked_scans[asked_scans_head];
			asked_scans_head = (asked_scans_head + 1) % ASKED_SCANS_CAP;
			asked_scans_count--;
		}
		sta_calls = true;
		lck_mtx_unlock(&sta_lock);

		if (power) {
			struct redwood_sta_state *state = kalloc_data(sizeof(*state), Z_WAITOK | Z_ZERO);
			bool was_joined = false;

			if (state != NULL) {
				ops->state(state);
				was_joined = state->phase == REDWOOD_STA_JOINED;
				kfree_data(state, sizeof(*state));
			}
			error = ops->power(power_on);
			if (!power_on) {
				lck_mtx_lock(&sta_lock);
				sta_joined = false;
				/* Wave-56: clear stale pre-power-off heard[] snapshot so next power-on never returns expired ghosts. */
				heard_count = 0;
				heard_at_ms = 0;
				lck_mtx_unlock(&sta_lock);
				if (was_joined) {
					redwood_apple80211_event(REDWOOD_STA_LINK, 0);
				}
			}
			lck_mtx_lock(&sta_lock);
			bool defer = error == 0 && power_on && !was_joined && standing.ssid_length != 0 && !asked_join;
			if (defer) {
				/* wifid enumerates the device the moment "power on" arrives: hold it until the
				 * standing join it triggers is done, so the enumeration finds the network. */
				asked_join_what = standing;
				asked_join = true;
				power_report_pending = true;
			}
			lck_mtx_unlock(&sta_lock);
			if (!defer) {
				redwood_apple80211_event(REDWOOD_STA_POWER, error == 0 ? power_on : !power_on);
			}
			if (error == 0 && power_on && was_joined) {
				redwood_apple80211_event(REDWOOD_STA_LINK, 1);
			}
		} else if (leave) {
			ops->leave();
			lck_mtx_lock(&sta_lock);
			sta_joined = false;
			lck_mtx_unlock(&sta_lock);
			redwood_apple80211_event(REDWOOD_STA_LINK, 0);
		} else if (do_join) {
			error = ops->join(&join);
			if (error == ENOENT || error == ETIMEDOUT) {
				bool retry = false;

				lck_mtx_lock(&sta_lock);
				if (if_down_rejoin_retry && sta_on && !if_down_suspended && !asked_leave && !asked_join) {
					if_down_rejoin_retry = false;
					retry = true;
				}
				lck_mtx_unlock(&sta_lock);
				if (retry) {
					struct redwood_sta_scan fresh;

					bzero(&fresh, sizeof(fresh));
					(void)ops->scan(&fresh);
					sta_pull_heard(ops);
					redwood_apple80211_event(REDWOOD_STA_SCAN_DONE, 0);
					error = ops->join(&join);
				}
			}
			/* Wave-56: sync heard[] after join so pre-join vdev-clean/ENOENT air scans populate Settings immediately. */
			if (ops->heard != NULL) {
				sta_pull_heard(ops);
			}
			lck_mtx_lock(&sta_lock);
			if_down_rejoin_retry = false;
			if (error == 0 && !asked_leave && sta_on && !if_down_suspended) {
				sta_joined = true;
				last_joined = join;
			} else if (error != 0) {
				sta_joined = false;
			}
			bool report_power = power_report_pending && sta_on;
			power_report_pending = false;
			lck_mtx_unlock(&sta_lock);
			memset_s(&join, sizeof(join), 0, sizeof(join));
			if (report_power) {
				redwood_apple80211_event(REDWOOD_STA_POWER, 1);
			}
			redwood_apple80211_event(REDWOOD_STA_JOIN_DONE, error);
			if (error == 0) {
				redwood_apple80211_event(REDWOOD_STA_LINK, 1);
			}
			/* a join that did not come through (a wrong passphrase) leaves things as they were: the standing network again */
			lck_mtx_lock(&sta_lock);
			if (error != 0 && fallback.ssid_length != 0 && !asked_join && !asked_leave && !asked_power) {
				standing = asked_join_what = fallback;
				asked_join = true;
			}
			bzero(&fallback, sizeof(fallback));
			lck_mtx_unlock(&sta_lock);
		} else if (do_scan) {
			bool pull = true;

			error = ops->scan(&scan);
			if (scan.skip_air) {
				lck_mtx_lock(&sta_lock);
				pull = (heard_count == 0);
				lck_mtx_unlock(&sta_lock);
			}
			if (pull) {
				sta_pull_heard(ops);
			}
			redwood_apple80211_event(REDWOOD_STA_SCAN_DONE, error);
		}

		lck_mtx_lock(&sta_lock);
		sta_calls = false;
		lck_mtx_unlock(&sta_lock);
		thread_wakeup((event_t)&sta_calls);
	}
}

/* ---- the station side ---------------------------------------------------------------------------------- */

void
redwood_sta_attach(const struct redwood_sta_ops *ops)
{
	thread_t thread;

	if (ops == NULL) {
		lck_mtx_lock(&sta_lock);
		sta_ops = NULL;
		asked_power = asked_join = asked_leave = false;
		power_report_pending = false;
		sta_joined = false;
		if_down_suspended = if_down_rejoin = if_down_rejoin_retry = if_down_wifid_powered_off = false;
		memset_s(&last_joined, sizeof(last_joined), 0, sizeof(last_joined));
		asked_scans_head = asked_scans_count = 0;
		while (sta_calls || sta_reads != 0) {
			lck_mtx_sleep(&sta_lock, LCK_SLEEP_DEFAULT, (event_t)&sta_calls, THREAD_UNINT);
		}
		heard_count = channel_count = 0;
		heard_at_ms = 0;
		lck_mtx_unlock(&sta_lock);
		return;
	}
	if (heard == NULL) {
		heard = kalloc_data(HEARD_MOST * sizeof(*heard), Z_WAITOK | Z_ZERO);
	}
	if (heard == NULL) {
		redwood_wifi_tell("wifi: no memory for what a scan hears: nobody can ask the radio for a network\n");
		return;
	}
	if (!sta_thread_made) {
		if (kernel_thread_start(sta_runs, NULL, &thread) != KERN_SUCCESS) {
			redwood_wifi_tell("wifi: no thread for the station: nobody can ask the radio for a network\n");
			return;
		}
		thread_set_thread_name(thread, "wifi-station");
		thread_deallocate(thread);
		sta_thread_made = true;
	}
	channel_count = ops->channels(channels, CHANNELS_MOST);
	lck_mtx_lock(&sta_lock);
	sta_ops = ops;
	sta_on = true;
	lck_mtx_unlock(&sta_lock);
	thread_wakeup((event_t)&sta_ops);
	redwood_apple80211_event(REDWOOD_STA_POWER, 1);
}

void
redwood_sta_lost(int error)
{
	lck_mtx_lock(&sta_lock);
	sta_joined = false;
	lck_mtx_unlock(&sta_lock);
	redwood_apple80211_event(REDWOOD_STA_LINK, error != 0 ? error : ECONNRESET);
}

void
redwood_sta_refresh_heard(void)
{
	const struct redwood_sta_ops *ops;

	lck_mtx_lock(&sta_lock);
	if ((ops = sta_ops) == NULL || heard == NULL || sta_calls) {
		lck_mtx_unlock(&sta_lock);
		return;
	}
	sta_reads++;
	heard_count = 0;
	heard_at_ms = sta_now_ms();
	lck_mtx_unlock(&sta_lock);

	ops->heard(heard_one, NULL);

	lck_mtx_lock(&sta_lock);
	sta_reads--;
	lck_mtx_unlock(&sta_lock);
	thread_wakeup((event_t)&sta_calls);
	redwood_apple80211_event(REDWOOD_STA_SCAN_DONE, 0);
}

/* ---- who wants a network ------------------------------------------------------------------------------- */

bool
redwood_sta_present(void)
{
	return sta_ops != NULL;
}

bool
redwood_sta_powered(void)
{
	return sta_ops != NULL && sta_on;
}

bool
redwood_sta_busy(void)
{
	bool busy;

	lck_mtx_lock(&sta_lock);
	busy = sta_ops != NULL && (sta_calls || asked_power || asked_leave || asked_join || asked_scans_count != 0);
	lck_mtx_unlock(&sta_lock);
	return busy;
}

bool
redwood_sta_has_urgent_work(void)
{
	bool urgent;

	lck_mtx_lock(&sta_lock);
	urgent = sta_ops == NULL || !sta_on || if_down_suspended || asked_power || asked_leave || asked_join;
	lck_mtx_unlock(&sta_lock);
	return urgent;
}

void
redwood_sta_clear_scan_cache(void)
{
	const struct redwood_sta_ops *ops;

	lck_mtx_lock(&sta_lock);
	ops = sta_ops;
	if (ops != NULL) {
		sta_reads++;
	}
	lck_mtx_unlock(&sta_lock);
	if (ops != NULL) {
		if (ops->clear_scan_cache != NULL) {
			ops->clear_scan_cache();
		}
		lck_mtx_lock(&sta_lock);
		sta_reads--;
		lck_mtx_unlock(&sta_lock);
		thread_wakeup((event_t)&sta_calls);
	}
}

int
redwood_sta_ask_power(bool on)
{
	unsigned dropped_scans = 0;

	lck_mtx_lock(&sta_lock);
	if (sta_ops == NULL) {
		lck_mtx_unlock(&sta_lock);
		return ENXIO;
	}
	sta_on = on;
	asked_power = true;
	asked_power_on = on;
	if (!on) {
		if (!if_down_suspended) {
			if_down_rejoin = false;
			if_down_rejoin_retry = false;
			if_down_wifid_powered_off = false;
		} else {
			/* wifid reacted to RTM_IFINFO(IFF_UP=0) with SET 19 POWER=0; restore on ifconfig up. */
			if_down_wifid_powered_off = true;
		}
		asked_join = asked_leave = false;
		dropped_scans = asked_scans_count;
		asked_scans_head = asked_scans_count = 0;
		heard_count = 0;
		heard_at_ms = 0;
		power_report_pending = false;           /* the join never runs; "power off" is said on its own */
	} else {
		if_down_wifid_powered_off = false;
	}
	lck_mtx_unlock(&sta_lock);
	if (dropped_scans > 0) {
		redwood_apple80211_event(REDWOOD_STA_SCAN_DONE, ECANCELED);
	}
	thread_wakeup((event_t)&sta_ops);
	return 0;
}

void
redwood_sta_if_flags(bool up)
{
	bool wake = false;
	bool was_on, was_joined, susp, rejoin = false, pwr_restore = false;
	unsigned dropped_scans = 0;

	lck_mtx_lock(&sta_lock);
	if (sta_ops == NULL) {
		lck_mtx_unlock(&sta_lock);
		return;
	}
	was_on = sta_on;
	was_joined = sta_joined;
	if (!up) {
		if (sta_on && !if_down_suspended) {
			/*
			 * BSD `ifconfig en0 down`: tear down the 802.11 association via asked_leave
			 * WITHOUT dropping radio power (sta_on stays true, no EVENT_POWER_CHANGED(0))
			 * so wifid never flips iOS's Wi-Fi power state to OFF and races SET 19 POWER=0.
			 */
			if_down_suspended = true;
			if_down_rejoin = sta_joined && last_joined.ssid_length != 0;
			if_down_rejoin_retry = false;
			if_down_wifid_powered_off = false;
			asked_join = false;
			bzero(&asked_join_what, sizeof(asked_join_what));
			dropped_scans = asked_scans_count;
			asked_scans_head = asked_scans_count = 0;
			if (sta_joined) {
				asked_leave = true;
				wake = true;
			}
		}
	} else if (if_down_suspended) {
		if_down_suspended = false;
		if (!sta_on && if_down_wifid_powered_off) {
			if_down_wifid_powered_off = false;
			sta_on = true;
			asked_power = true;
			asked_power_on = true;
			pwr_restore = true;
			wake = true;
		}
		if (sta_on) {
			if (if_down_rejoin && last_joined.ssid_length != 0 && !asked_join) {
				if_down_rejoin = false;
				if_down_rejoin_retry = true;
				asked_join_what = last_joined;
				asked_join = true;
				asked_leave = false;
				rejoin = true;
				wake = true;
			} else if (!sta_joined && !asked_join && asked_scans_count == 0) {
				if_down_rejoin = false;
				bzero(&asked_scans[asked_scans_head], sizeof(asked_scans[0]));
				asked_scans_count = 1;
				wake = true;
			}
		} else {
			if_down_rejoin = false;
		}
	}
	susp = if_down_suspended;
	if (!up) {
		rejoin = if_down_rejoin;
	}
	lck_mtx_unlock(&sta_lock);
	if (dropped_scans > 0) {
		redwood_apple80211_event(REDWOOD_STA_SCAN_DONE, ECANCELED);
	}
	printf("sta: if_flags up=%d (on=%d joined=%d susp=%d rejoin=%d pwr_restore=%d wake=%d)\n",
	    up ? 1 : 0, was_on ? 1 : 0, was_joined ? 1 : 0, susp ? 1 : 0, rejoin ? 1 : 0,
	    pwr_restore ? 1 : 0, wake ? 1 : 0);
	if (wake) {
		thread_wakeup((event_t)&sta_ops);
	}
}

int
redwood_sta_ask_scan(const struct redwood_sta_scan *what)
{
	lck_mtx_lock(&sta_lock);
	if (sta_ops == NULL || !sta_on || if_down_suspended) {
		lck_mtx_unlock(&sta_lock);
		return sta_ops == NULL ? ENXIO : ENETDOWN;
	}
	if (asked_scans_count == ASKED_SCANS_CAP) {
		asked_scans_head = (asked_scans_head + 1) % ASKED_SCANS_CAP;
		asked_scans_count--;
	}
	asked_scans[(asked_scans_head + asked_scans_count) % ASKED_SCANS_CAP] = *what;
	asked_scans_count++;
	lck_mtx_unlock(&sta_lock);
	thread_wakeup((event_t)&sta_ops);
	return 0;
}

int
redwood_sta_ask_join_standing(const struct redwood_sta_join *what)
{
	int error = redwood_sta_ask_join(what);

	lck_mtx_lock(&sta_lock);
	if (error == 0) {
		standing = *what;
	}
	lck_mtx_unlock(&sta_lock);
	return error;
}

int
redwood_sta_ask_join(const struct redwood_sta_join *what)
{
	lck_mtx_lock(&sta_lock);
	if (sta_ops == NULL || !sta_on || if_down_suspended) {
		lck_mtx_unlock(&sta_lock);
		return sta_ops == NULL ? ENXIO : ENETDOWN;
	}
	if (standing.ssid_length != 0) {
		fallback = standing;
	}
	bzero(&standing, sizeof(standing));     /* (whoever asks for a network now has the say) */
	asked_join_what = *what;
	asked_join = true;
	asked_leave = false;
	lck_mtx_unlock(&sta_lock);
	thread_wakeup((event_t)&sta_ops);
	return 0;
}

int
redwood_sta_ask_leave(void)
{
	lck_mtx_lock(&sta_lock);
	if (sta_ops == NULL) {
		lck_mtx_unlock(&sta_lock);
		return ENXIO;
	}
	asked_leave = true;
	asked_join = false;
	if (!if_down_suspended) {
		if_down_rejoin = false;
		if_down_rejoin_retry = false;
		memset_s(&last_joined, sizeof(last_joined), 0, sizeof(last_joined));
	}
	bzero(&asked_join_what, sizeof(asked_join_what));
	bzero(&fallback, sizeof(fallback));
	bool flush_power = power_report_pending;
	power_report_pending = false;
	lck_mtx_unlock(&sta_lock);
	if (flush_power) {
		redwood_apple80211_event(REDWOOD_STA_POWER, 1); /* the radio stays on; "power on" can no longer wait for a join */
	}
	thread_wakeup((event_t)&sta_ops);
	return 0;
}

unsigned
redwood_sta_heard_count(void)
{
	unsigned count;

	lck_mtx_lock(&sta_lock);
	count = heard_count;
	lck_mtx_unlock(&sta_lock);
	return count;
}

bool
redwood_sta_heard(unsigned index, struct redwood_sta_bss *bss)
{
	bool there;
	uint64_t snap_ms = 0;

	lck_mtx_lock(&sta_lock);
	if ((there = index < heard_count)) {
		*bss = heard[index];
		snap_ms = heard_at_ms;
	}
	lck_mtx_unlock(&sta_lock);
	if (there && snap_ms != 0ULL) {
		uint64_t now = sta_now_ms();
		if (now > snap_ms) {
			uint64_t age = (uint64_t)bss->age_ms + (now - snap_ms);
			bss->age_ms = age > 0xffffffffULL ? 0xffffffffu : (uint32_t)age;
		}
	}
	return there;
}

void
redwood_sta_state(struct redwood_sta_state *state)
{
	const struct redwood_sta_ops *ops;

	bzero(state, sizeof(*state));
	lck_mtx_lock(&sta_lock);
	if ((ops = sta_ops) != NULL) {
		sta_reads++;
	}
	lck_mtx_unlock(&sta_lock);
	if (ops != NULL) {
		ops->state(state);
		lck_mtx_lock(&sta_lock);
		sta_reads--;
		lck_mtx_unlock(&sta_lock);
		thread_wakeup((event_t)&sta_calls);
	}
}

unsigned
redwood_sta_channels(struct redwood_sta_channel *out, unsigned most)
{
	unsigned count;

	lck_mtx_lock(&sta_lock);
	count = channel_count < most ? channel_count : most;
	memcpy(out, channels, count * sizeof(*out));
	lck_mtx_unlock(&sta_lock);
	return count;
}

bool
redwood_sta_address(uint8_t *address)
{
	const struct redwood_sta_ops *ops = sta_ops;

	if (ops != NULL) {
		memcpy(address, ops->address, 6);
	}
	return ops != NULL;
}
