
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach-o/dyld_images.h>
#include <spawn.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

extern char **environ;
extern kern_return_t mach_vm_read_overwrite(
    vm_map_read_t target_task,
    uint64_t address,
    uint64_t size,
    uint64_t data,
    uint64_t *outsize);

static inline uint64_t strip_pac(uint64_t p) {
    return p & 0xFFFFFFFFFULL;
}

static inline uint64_t now_us_mono(void) {
    static mach_timebase_info_data_t tb;
    if (!tb.denom) mach_timebase_info(&tb);
    return (mach_absolute_time() * tb.numer) / (tb.denom * 1000ULL);
}

#define MAX_PC_BUCKETS 8192
struct bucket {
    uint64_t addr;
    uint32_t count;
};

static void add_bucket(struct bucket *tab, uint64_t addr) {
    if (!addr) return;
    uint32_t h = (uint32_t)((addr >> 2) * 2654435761ULL) & (MAX_PC_BUCKETS - 1);
    for (int probe = 0; probe < MAX_PC_BUCKETS; probe++) {
        uint32_t idx = (h + probe) & (MAX_PC_BUCKETS - 1);
        if (tab[idx].addr == addr) {
            tab[idx].count++;
            return;
        }
        if (tab[idx].addr == 0) {
            tab[idx].addr = addr;
            tab[idx].count = 1;
            return;
        }
    }
}

static int cmp_bucket(const void *a, const void *b) {
    const struct bucket *ba = (const struct bucket *)a;
    const struct bucket *bb = (const struct bucket *)b;
    if (bb->count != ba->count) return (bb->count > ba->count) ? 1 : -1;
    return 0;
}

#define MAX_STACKS 1024
struct stack_rec {
    uint64_t frames[14];
    int depth;
    uint32_t count;
    char tname[40];
};
static struct stack_rec g_stacks[MAX_STACKS];
static int g_n_stacks = 0;

static void add_stack(const uint64_t *fr, int depth, const char *tname) {
    for (int i = 0; i < g_n_stacks; i++) {
        if (g_stacks[i].depth == depth && memcmp(g_stacks[i].frames, fr, depth * sizeof(uint64_t)) == 0 &&
            strncmp(g_stacks[i].tname, tname ? tname : "", 39) == 0) {
            g_stacks[i].count++;
            return;
        }
    }
    if (g_n_stacks < MAX_STACKS) {
        g_stacks[g_n_stacks].depth = depth;
        memcpy(g_stacks[g_n_stacks].frames, fr, depth * sizeof(uint64_t));
        g_stacks[g_n_stacks].count = 1;
        strncpy(g_stacks[g_n_stacks].tname, tname ? tname : "", 39);
        g_n_stacks++;
    }
}

static int cmp_stack(const void *a, const void *b) {
    const struct stack_rec *sa = (const struct stack_rec *)a;
    const struct stack_rec *sb = (const struct stack_rec *)b;
    return (sb->count > sa->count) - (sb->count < sa->count);
}

struct th_stat {
    uint64_t tid;
    uint64_t first_us;
    uint64_t last_us;
    uint32_t samples;
    char name[64];
};

static int cmp_th(const void *a, const void *b) {
    const struct th_stat *ta = (const struct th_stat *)a;
    const struct th_stat *tb = (const struct th_stat *)b;
    uint64_t da = ta->last_us - ta->first_us;
    uint64_t db = tb->last_us - tb->first_us;
    return (db > da) - (db < da);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("usage: sample_proc <pid> <duration_ms> [cmd args...]\n");
        return 2;
    }
    int pid = atoi(argv[1]);
    int dur_ms = atoi(argv[2]);
    mach_port_t task = MACH_PORT_NULL;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        printf("task_for_pid(%d) failed: 0x%x\n", pid, kr);
        return 1;
    }

    struct task_dyld_info dyld_info;
    mach_msg_type_number_t cnt = TASK_DYLD_INFO_COUNT;
    if (task_info(task, TASK_DYLD_INFO, (task_info_t)&dyld_info, &cnt) == KERN_SUCCESS) {
        struct dyld_all_image_infos aii;
        uint64_t outsz = 0;
        if (mach_vm_read_overwrite(task, dyld_info.all_image_info_addr, sizeof(aii), (uint64_t)&aii, &outsz) == KERN_SUCCESS) {
            printf("SLIDE 0x%llx count=%u\n", (unsigned long long)aii.sharedCacheSlide, aii.infoArrayCount);
            uint32_t n = aii.infoArrayCount > 1024 ? 1024 : aii.infoArrayCount;
            struct dyld_image_info *arr = calloc(n, sizeof(*arr));
            if (arr && mach_vm_read_overwrite(task, (uint64_t)aii.infoArray, n * sizeof(*arr), (uint64_t)arr, &outsz) == KERN_SUCCESS) {
                for (uint32_t i = 0; i < n; i++) {
                    char path[256] = {0};
                    mach_vm_read_overwrite(task, (uint64_t)arr[i].imageFilePath, sizeof(path) - 1, (uint64_t)path, &outsz);
                    uint64_t base = (uint64_t)arr[i].imageLoadAddress;
                    // Print any image loaded below DSC (< 0x180000000) or matching redwood/Metal/vulkan
                    if (base < 0x180000000ULL || strstr(path, "Redwood") || strstr(path, "vulkan") || strstr(path, "redwood")) {
                        printf("IMG 0x%llx %s\n", (unsigned long long)base, path);
                    }
                }
            }
            free(arr);
        }
    }

    pid_t child = 0;
    if (argc > 3) {
        int rc = posix_spawn(&child, argv[3], NULL, NULL, &argv[3], environ);
        if (rc != 0) {
            printf("posix_spawn(%s) failed: %d\n", argv[3], rc);
        }
    }

    static struct bucket self_pc[MAX_PC_BUCKETS];
    static struct bucket incl_pc[MAX_PC_BUCKETS];
    struct th_stat tstats[128] = {0};
    int n_tstats = 0;
    uint32_t active_samples = 0;
    uint64_t t_start = now_us_mono();
    uint64_t t_end = t_start + (uint64_t)dur_ms * 1000ULL;
    int it = 0;

    while (now_us_mono() < t_end) {
        thread_act_array_t threads = NULL;
        mach_msg_type_number_t tcnt = 0;
        if (task_threads(task, &threads, &tcnt) == KERN_SUCCESS) {
            for (mach_msg_type_number_t ti = 0; ti < tcnt; ti++) {
                thread_identifier_info_data_t idinfo = {0};
                mach_msg_type_number_t idcnt = THREAD_IDENTIFIER_INFO_COUNT;
                thread_info(threads[ti], THREAD_IDENTIFIER_INFO, (thread_info_t)&idinfo, &idcnt);

                thread_basic_info_data_t bi;
                mach_msg_type_number_t bicnt = THREAD_BASIC_INFO_COUNT;
                if (thread_info(threads[ti], THREAD_BASIC_INFO, (thread_info_t)&bi, &bicnt) == KERN_SUCCESS) {
                    uint64_t total_us = (uint64_t)bi.user_time.seconds * 1000000ULL + bi.user_time.microseconds +
                                        (uint64_t)bi.system_time.seconds * 1000000ULL + bi.system_time.microseconds;
                    int found = -1;
                    for (int p = 0; p < n_tstats; p++) {
                        if (tstats[p].tid == idinfo.thread_id) { found = p; break; }
                    }
                    if (found < 0 && n_tstats < 128) {
                        thread_extended_info_data_t ext = {0};
                        mach_msg_type_number_t extcnt = THREAD_EXTENDED_INFO_COUNT;
                        thread_info(threads[ti], THREAD_EXTENDED_INFO, (thread_info_t)&ext, &extcnt);
                        found = n_tstats++;
                        tstats[found].tid = idinfo.thread_id;
                        tstats[found].first_us = total_us;
                        tstats[found].last_us = total_us;
                        strncpy(tstats[found].name, ext.pth_name, 63);
                    } else if (found >= 0) {
                        tstats[found].last_us = total_us;
                    }
                    // Strictly sample ONLY threads currently ON-CPU (TH_STATE_RUNNING)!
                    if (it > 0 && bi.run_state == TH_STATE_RUNNING && found >= 0) {
                        uint64_t regs[36] = {0};
                        mach_msg_type_number_t scnt = 68;
                        if (thread_get_state(threads[ti], 6, (thread_state_t)regs, &scnt) == KERN_SUCCESS) {
                            uint64_t fp = strip_pac(regs[29]);
                            uint64_t lr = strip_pac(regs[30]);
                            uint64_t pc = strip_pac(regs[32]);
                            tstats[found].samples++;
                            active_samples++;
                            add_bucket(self_pc, pc);
                            uint64_t st[14] = {0};
                            int d = 0;
                            st[d++] = pc;
                            if (lr && lr != pc) st[d++] = lr;
                            uint64_t cur_fp = fp;
                            for (int f = 0; f < 16 && d < 14 && cur_fp > 0x100000000ULL && (cur_fp & 7) == 0; f++) {
                                uint64_t pair[2] = {0};
                                uint64_t outsz = 0;
                                if (mach_vm_read_overwrite(task, cur_fp, 16, (uint64_t)pair, &outsz) != KERN_SUCCESS) break;
                                uint64_t next_fp = strip_pac(pair[0]);
                                uint64_t ret = strip_pac(pair[1]);
                                if (ret && ret != st[d - 1]) st[d++] = ret;
                                if (next_fp <= cur_fp || next_fp - cur_fp > 0x1000000ULL) break;
                                cur_fp = next_fp;
                            }
                            for (int k = 0; k < d; k++) {
                                int dup = 0;
                                for (int j = 0; j < k; j++) if (st[j] == st[k]) dup = 1;
                                if (!dup) add_bucket(incl_pc, st[k]);
                            }
                            add_stack(st, d, tstats[found].name);
                        }
                    }
                }
                mach_port_deallocate(mach_task_self(), threads[ti]);
            }
            vm_deallocate(mach_task_self(), (vm_address_t)threads, tcnt * sizeof(thread_t));
        }
        it++;
        usleep(1500);
    }

    if (child > 0) {
        int st = 0;
        waitpid(child, &st, 0);
    }

    uint64_t wall_us = now_us_mono() - t_start;
    printf("WALL_MS %.1f LOOPS %d ON_CPU_SAMPLES %u\n", wall_us / 1000.0, it, active_samples);
    qsort(tstats, n_tstats, sizeof(struct th_stat), cmp_th);
    printf("=== THREAD CPU ===\n");
    for (int i = 0; i < n_tstats; i++) {
        uint64_t delta = tstats[i].last_us - tstats[i].first_us;
        if (delta > 500 || tstats[i].samples > 0) {
            printf("THR tid=0x%llx cpu_ms=%6.1f (%5.1f%% wall) on_cpu=%4u name='%s'\n",
                   (unsigned long long)tstats[i].tid, delta / 1000.0,
                   wall_us ? (100.0 * delta / wall_us) : 0.0,
                   tstats[i].samples, tstats[i].name);
        }
    }
    qsort(self_pc, MAX_PC_BUCKETS, sizeof(struct bucket), cmp_bucket);
    printf("=== SELF PC ===\n");
    for (int i = 0; i < 30 && self_pc[i].count > 0; i++) {
        printf("SELF %4u (%5.1f%%) 0x%llx\n", self_pc[i].count,
               active_samples ? (100.0 * self_pc[i].count / active_samples) : 0.0,
               (unsigned long long)self_pc[i].addr);
    }
    qsort(incl_pc, MAX_PC_BUCKETS, sizeof(struct bucket), cmp_bucket);
    printf("=== INCLUSIVE ===\n");
    for (int i = 0; i < 35 && incl_pc[i].count > 0; i++) {
        printf("INCL %4u (%5.1f%%) 0x%llx\n", incl_pc[i].count,
               active_samples ? (100.0 * incl_pc[i].count / active_samples) : 0.0,
               (unsigned long long)incl_pc[i].addr);
    }
    qsort(g_stacks, g_n_stacks, sizeof(struct stack_rec), cmp_stack);
    printf("=== TOP STACKS ===\n");
    for (int i = 0; i < 25 && i < g_n_stacks; i++) {
        printf("STK %4u [%s]:", g_stacks[i].count, g_stacks[i].tname);
        for (int k = 0; k < g_stacks[i].depth; k++) {
            printf(" 0x%llx", (unsigned long long)g_stacks[i].frames[k]);
        }
        printf("\n");
    }
    return 0;
}
