// SPDX-License-Identifier: MIT
// Phase G5 (M5a) + G65 (Wave-72) + G66 (Wave-74): Unified bounded-LRU persistent disk shader/pipeline
// cache pruner, stale runtime/primer GC, and cross-process shared-cache budget policy helpers
// for /private/var/mobile/Library/Caches/RedwoodMetal/.
// Pure C++17 POSIX header — host-testable under ASan+UBSan+TSan and zero-overhead on iOS arm64e.
#pragma once

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <string>
#include <vector>

namespace redwood {

static constexpr const char kUnifiedCacheRoot[] = "/private/var/mobile/Library/Caches/RedwoodMetal";
static constexpr uint64_t kDefaultDiskCacheCapMB = 384;
static constexpr uint64_t kMinDiskCacheCapMB = 32;
static constexpr uint64_t kMaxDiskCacheCapMB = 4096;
static constexpr uint64_t kSharedShaderCacheFloorMB = 2048;
static constexpr uint64_t kSharedDiskLruFloorMB = 3072;
static constexpr uint64_t kDefaultPipelineCacheBoundMB = 128;
static constexpr uint64_t kHeavyGamePipelineCacheBoundMB = 1024;
static constexpr uint64_t kMinPipelineCacheBoundMB = 32;
static constexpr uint64_t kMaxPipelineCacheBoundMB = 2048;

inline bool isGlobalSharedRedwoodCachePath(const char *cacheDir) {
    if (!cacheDir) return false;
    static constexpr size_t kRootLen = sizeof(kUnifiedCacheRoot) - 1;
    if (strncmp(cacheDir, kUnifiedCacheRoot, kRootLen) != 0) return false;
    const char next = cacheDir[kRootLen];
    return next == '\0' || next == '/';
}

// Wave-74 + 74c: All processes sharing /private/var/mobile/Library/Caches/RedwoodMetal MUST open
// metal2vulkan's generation store with a consistent >=2048 MiB budget (1024 MiB/gen), otherwise:
//   (1) Daemon (64 MiB -> 32 MiB/gen) or AppMedium (96 MiB -> 48 MiB/gen) immediately rolls young+1;
//   (2) Even at 768 MiB (384 MiB/gen), WuWa v4.0.12's live-measured ~690 MiB SPIR-V working set
//       (19,799 Startup PSOs) spans 2 generations and self-thrashes on every launch as old->young
//       promotions cross 384 MiB, rolling twice (g22->g23->g24), deleting unread shaders, and
//       serializing all 4 async compiler threads behind flock(state). At 1024 MiB/gen, the entire
//       working set stays lock-free inside ONE young generation with zero rollovers & zero churn.
inline uint64_t effectiveSharedShaderCacheCapMB(const char *cacheDir, uint64_t tierCapMB, bool explicitBootArg) {
    if (explicitBootArg) return tierCapMB;
    if (isGlobalSharedRedwoodCachePath(cacheDir) && tierCapMB < kSharedShaderCacheFloorMB) {
        return kSharedShaderCacheFloorMB;
    }
    return tierCapMB;
}

// Wave-74 + 74c: Raise VkPipelineCache bound to 1024 MiB for HeavyGame (default pipelines-<64hex>)
// and any unisolated shared-root writer (WuWa v4.0.12 Startup PSOs alone reach 415 MiB before
// 5,470 OnLoad open-world PSOs), while isolated "daemon" and "app" scopes stay bounded at 128 MiB.
inline uint64_t effectivePipelineCacheBoundMB(const char *cacheDir, const char *scope,
                                              bool isHeavyGame, uint64_t explicitBoundMB) {
    if (explicitBoundMB >= kMinPipelineCacheBoundMB && explicitBoundMB <= kMaxPipelineCacheBoundMB) {
        return explicitBoundMB;
    }
    if (scope && scope[0] != '\0') {
        return kDefaultPipelineCacheBoundMB;
    }
    if (isHeavyGame || isGlobalSharedRedwoodCachePath(cacheDir)) {
        return kHeavyGamePipelineCacheBoundMB;
    }
    return kDefaultPipelineCacheBoundMB;
}

// Wave-74 + 74c: Global shared cache disk-LRU floor (3072 MiB) matching 2048M m2v + 1024M VkPipelineCache.
inline uint64_t effectiveSharedDiskLruCapMB(const char *cacheDir, uint64_t requestedCapMB, bool explicitBootArg) {
    if (explicitBootArg) return requestedCapMB;
    if (isGlobalSharedRedwoodCachePath(cacheDir) && requestedCapMB < kSharedDiskLruFloorMB) {
        return kSharedDiskLruFloorMB;
    }
    return requestedCapMB;
}

struct DiskCachePruneOptions {
    uint64_t maxBytes = kDefaultDiskCacheCapMB << 20;
    uint64_t targetBytes = ((kDefaultDiskCacheCapMB << 20) * 4ull) / 5ull; // 80% high-water mark
    uint64_t minAgeSeconds = 60;           // Never evict recently written/touched entries
    uint64_t orphanTmpMaxAgeSeconds = 3600; // Reap crashed *.tmp files older than 1 hour
    unsigned maxDepth = 5;
    int64_t nowEpochSeconds = 0;           // 0 => time(nullptr); overridable for deterministic unit tests
    bool allowTestRoot = false;            // Only enabled in host unit tests for /tmp paths
};

struct DiskCachePruneStats {
    bool skipped = false;
    bool triggered = false;
    uint64_t scannedFiles = 0;
    uint64_t protectedFiles = 0;
    uint64_t symlinksSkipped = 0;
    uint64_t orphanTmpsRemoved = 0;
    uint64_t evictedFiles = 0;
    uint64_t evictedBytes = 0;
    uint64_t bytesBefore = 0;
    uint64_t bytesAfter = 0;
};

inline uint64_t parseDiskCacheCapMB(const char *bootArgVal, const char *envVal,
                                    uint64_t defaultMB = kDefaultDiskCacheCapMB) {
    const char *raw = (bootArgVal && bootArgVal[0]) ? bootArgVal : (envVal && envVal[0]) ? envVal : nullptr;
    if (!raw) return defaultMB;
    char *end = nullptr;
    errno = 0;
    unsigned long long parsed = strtoull(raw, &end, 10);
    if (errno != 0 || end == raw || (end && *end != '\0')) return defaultMB;
    if (parsed < kMinDiskCacheCapMB) return kMinDiskCacheCapMB;
    if (parsed > kMaxDiskCacheCapMB) return kMaxDiskCacheCapMB;
    return static_cast<uint64_t>(parsed);
}

inline uint64_t computeLruTargetBytes(uint64_t maxBytes) {
    return (maxBytes / 5ull) * 4ull;
}

inline bool isSafeCacheRoot(const char *rootDir, bool allowTestRoot) {
    if (!rootDir || rootDir[0] != '/') return false;
    const std::string p(rootDir);
    if (p.find("..") != std::string::npos) return false;
    if (p.find("/Library/Caches/RedwoodMetal") != std::string::npos ||
        p.find("/Library/Caches/com.redwood.") != std::string::npos ||
        p.find("/RedwoodMetal/") != std::string::npos ||
        (p.size() >= 13 && p.compare(p.size() - 13, 13, "/RedwoodMetal") == 0)) {
        return true;
    }
    if (allowTestRoot &&
        (p.rfind("/tmp/", 0) == 0 || p.rfind("/private/tmp/", 0) == 0 ||
         p.rfind("/var/folders/", 0) == 0 || p.rfind("/private/var/folders/", 0) == 0)) {
        return true;
    }
    return false;
}

inline bool endsWithStr(const std::string &s, const char *suffix) {
    const size_t slen = strlen(suffix);
    return s.size() >= slen && s.compare(s.size() - slen, slen, suffix) == 0;
}

inline bool isTmpCacheFile(const std::string &leaf) {
    return endsWithStr(leaf, ".tmp") || leaf.find(".import.") != std::string::npos;
}

inline bool isM2vGenerationDir(const std::string &leaf) {
    if (leaf.size() < 2 || leaf[0] != 'g') return false;
    for (size_t i = 1; i < leaf.size(); ++i) {
        if (leaf[i] < '0' || leaf[i] > '9') return false;
    }
    return true;
}

inline bool isProtectedCacheFile(const std::string &leaf) {
    if (leaf.empty() || leaf[0] == '.') return true;
    if (leaf == "state" || leaf == "index" || leaf == "marker" || leaf == "imported") return true;
    if (leaf == "pipelines" || leaf.rfind("pipelines", 0) == 0) return true;
    if (leaf.rfind("prime-", 0) == 0 || leaf == "prime.log") return true;
    if (endsWithStr(leaf, ".lock") || endsWithStr(leaf, ".idx") || endsWithStr(leaf, ".foz")) return true;
    return false;
}

struct DiskCacheEntry {
    std::string fullPath;
    int64_t lastTouch = 0; // max(atime, mtime) — falls back cleanly to mtime on noatime APFS
    uint64_t bytes = 0;
};

inline void scanCacheDirRecursive(const std::string &dirPath, unsigned depth,
                                  const DiskCachePruneOptions &opt, int64_t nowSec,
                                  std::vector<DiskCacheEntry> &evictable,
                                  std::vector<std::string> &subDirsPostOrder,
                                  DiskCachePruneStats &stats) {
    if (depth > opt.maxDepth) return;
    DIR *dir = opendir(dirPath.c_str());
    if (!dir) return;

    while (dirent *ent = readdir(dir)) {
        const char *name = ent->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        const std::string leaf(name);
        const std::string full = dirPath + "/" + leaf;

        struct stat st = {};
        if (lstat(full.c_str(), &st) != 0) continue;

        if (S_ISLNK(st.st_mode)) {
            ++stats.symlinksSkipped;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            // Skip Mesa's self-managed shader cache subtrees to avoid racing with Mesa's
            // own FOZ / multi-file LRU index; Mesa enforces MESA_SHADER_CACHE_MAX_SIZE itself.
            if (leaf == "mesa" || leaf == "mesa_shader_cache" ||
                leaf == "mesa_shader_cache_db") {
                continue;
            }
            // G17/v35 (C1) + G66/w74: Skip active metal2vulkan-runtime generation dirs (g0/, g1/, ...);
            // cache.rs manages two-generation rotation and state.bytes accounting itself, while dead
            // historical runtime-* trees are reaped wholesale by reapStaleRuntimeCaches().
            if (isM2vGenerationDir(leaf)) {
                continue;
            }
            if (depth + 1 <= opt.maxDepth) {
                scanCacheDirRecursive(full, depth + 1, opt, nowSec, evictable, subDirsPostOrder, stats);
                if (leaf != "translations" && leaf != "renders" &&
                    leaf != "m2v" && leaf.rfind("runtime-", 0) != 0) {
                    subDirsPostOrder.push_back(full);
                }
            }
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;

        const uint64_t fbytes = st.st_size > 0 ? static_cast<uint64_t>(st.st_size) : 0ull;
        const int64_t mtime = static_cast<int64_t>(st.st_mtime);
        const int64_t atime = static_cast<int64_t>(st.st_atime);
        const int64_t lastTouch = (atime > mtime) ? atime : mtime;

        // Reap orphaned temporary files from crashed compiles/imports.
        if (isTmpCacheFile(leaf)) {
            if (opt.orphanTmpMaxAgeSeconds > 0 &&
                nowSec >= mtime &&
                static_cast<uint64_t>(nowSec - mtime) >= opt.orphanTmpMaxAgeSeconds) {
                if (unlink(full.c_str()) == 0) {
                    ++stats.orphanTmpsRemoved;
                    continue;
                }
            }
            ++stats.scannedFiles;
            ++stats.protectedFiles;
            stats.bytesBefore += fbytes;
            continue;
        }

        ++stats.scannedFiles;
        stats.bytesBefore += fbytes;

        if (isProtectedCacheFile(leaf)) {
            ++stats.protectedFiles;
            continue;
        }
        if (opt.minAgeSeconds > 0 &&
            (lastTouch > nowSec || static_cast<uint64_t>(nowSec - lastTouch) < opt.minAgeSeconds)) {
            ++stats.protectedFiles;
            continue;
        }

        evictable.push_back(DiskCacheEntry{full, lastTouch, fbytes});
    }
    closedir(dir);
}

inline DiskCachePruneStats pruneDiskCacheLRU(const char *rootDir, const DiskCachePruneOptions &opt) {
    DiskCachePruneStats stats = {};
    if (!isSafeCacheRoot(rootDir, opt.allowTestRoot)) {
        stats.skipped = true;
        return stats;
    }

    struct stat rootSt = {};
    if (lstat(rootDir, &rootSt) != 0 || !S_ISDIR(rootSt.st_mode) || S_ISLNK(rootSt.st_mode)) {
        stats.skipped = true;
        return stats;
    }

    const int64_t nowSec = opt.nowEpochSeconds > 0 ? opt.nowEpochSeconds : static_cast<int64_t>(time(nullptr));
    std::vector<DiskCacheEntry> evictable;
    std::vector<std::string> subDirsPostOrder;
    scanCacheDirRecursive(std::string(rootDir), 0, opt, nowSec, evictable, subDirsPostOrder, stats);

    stats.bytesAfter = stats.bytesBefore;
    if (stats.bytesBefore <= opt.maxBytes) {
        return stats;
    }

    stats.triggered = true;
    const uint64_t target = (opt.targetBytes <= opt.maxBytes)
                                ? opt.targetBytes
                                : computeLruTargetBytes(opt.maxBytes);

    std::sort(evictable.begin(), evictable.end(), [](const DiskCacheEntry &a, const DiskCacheEntry &b) {
        if (a.lastTouch != b.lastTouch) return a.lastTouch < b.lastTouch;
        if (a.bytes != b.bytes) return a.bytes > b.bytes;
        return a.fullPath < b.fullPath;
    });

    for (const DiskCacheEntry &e : evictable) {
        if (stats.bytesAfter <= target) break;
        if (unlink(e.fullPath.c_str()) == 0) {
            ++stats.evictedFiles;
            stats.evictedBytes += e.bytes;
            stats.bytesAfter = (stats.bytesAfter >= e.bytes) ? (stats.bytesAfter - e.bytes) : 0;
        }
    }

    // Best-effort removal of now-empty leaf subdirectories (rmdir fails harmlessly if non-empty).
    for (const std::string &d : subDirsPostOrder) {
        (void)rmdir(d.c_str());
    }
    return stats;
}

// ---- Wave-72 (P0): Stale runtime-* directory GC, debug log reap & prime-* compaction ----

struct StaleCacheGcOptions {
    const char *activeRuntimeId = nullptr; // e.g. "g63-b7f25b7df24e" (keeps "runtime-" + activeRuntimeId)
    const char *activeBuildId = nullptr;   // e.g. "g63-b7f25b7df24e-<turnip_uuid>" (compacts prime-*)
    uint64_t staleRuntimeMinAgeSeconds = 300;  // Only reap dead runtime-* older than 5 min
    uint64_t staleLogMaxAgeSeconds = 3600;     // Reap numeric pipelines-<pid>.log older than 1 h
    uint64_t primeLogMaxBytes = 512ull << 10;  // Rotate prime.log when > 512 KiB
    uint64_t primeLogKeepBytes = 128ull << 10; // Keep last 128 KiB on rotation
    unsigned maxDepth = 6;
    int64_t nowEpochSeconds = 0;               // 0 => time(nullptr)
    bool allowTestRoot = false;
};

struct StaleCacheGcStats {
    bool skipped = false;
    uint64_t staleRuntimeDirsRemoved = 0;
    uint64_t staleRuntimeFilesRemoved = 0;
    uint64_t staleRuntimeBytesReclaimed = 0;
    uint64_t staleLogsRemoved = 0;
    uint64_t staleLogBytesReclaimed = 0;
    uint64_t primeFilesCompacted = 0;
    uint64_t primeLinesDropped = 0;
    uint64_t primeBytesReclaimed = 0;
    bool primeLogRotated = false;
};

inline bool isSafeRuntimeOrBuildToken(const char *s, size_t minLen, size_t maxLen) {
    if (!s) return false;
    const size_t n = strlen(s);
    if (n < minLen || n > maxLen) return false;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
        if (c == '.' && i + 1 < n && s[i + 1] == '.') return false;
    }
    return true;
}

inline bool isNumericPipelineDebugLog(const std::string &leaf) {
    static constexpr const char kPrefix[] = "pipelines-";
    static constexpr const char kSuffix[] = ".log";
    if (leaf.size() <= sizeof(kPrefix) - 1 + sizeof(kSuffix) - 1) return false;
    if (leaf.rfind(kPrefix, 0) != 0 || !endsWithStr(leaf, kSuffix)) return false;
    const size_t start = sizeof(kPrefix) - 1;
    const size_t end = leaf.size() - (sizeof(kSuffix) - 1);
    for (size_t i = start; i < end; ++i) {
        if (leaf[i] < '0' || leaf[i] > '9') return false;
    }
    return true;
}

inline bool removeTreeSafeNoFollow(const std::string &dirPath, unsigned depth, unsigned maxDepth,
                                   uint64_t &filesRemoved, uint64_t &bytesReclaimed) {
    if (depth > maxDepth) return false;
    struct stat dst = {};
    if (lstat(dirPath.c_str(), &dst) != 0) return errno == ENOENT;
    if (S_ISLNK(dst.st_mode)) {
        return unlink(dirPath.c_str()) == 0 || errno == ENOENT;
    }
    if (!S_ISDIR(dst.st_mode)) {
        const uint64_t sz = dst.st_size > 0 ? static_cast<uint64_t>(dst.st_size) : 0ull;
        if (unlink(dirPath.c_str()) == 0) {
            ++filesRemoved;
            bytesReclaimed += sz;
            return true;
        }
        return errno == ENOENT;
    }

    DIR *dir = opendir(dirPath.c_str());
    if (!dir) return errno == ENOENT;
    bool allOk = true;
    while (dirent *ent = readdir(dir)) {
        const char *name = ent->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        const std::string child = dirPath + "/" + name;
        struct stat cst = {};
        if (lstat(child.c_str(), &cst) != 0) continue;
        if (S_ISLNK(cst.st_mode)) {
            if (unlink(child.c_str()) != 0 && errno != ENOENT) allOk = false;
        } else if (S_ISDIR(cst.st_mode)) {
            if (!removeTreeSafeNoFollow(child, depth + 1, maxDepth, filesRemoved, bytesReclaimed)) {
                allOk = false;
            }
        } else {
            const uint64_t sz = cst.st_size > 0 ? static_cast<uint64_t>(cst.st_size) : 0ull;
            if (unlink(child.c_str()) == 0) {
                ++filesRemoved;
                bytesReclaimed += sz;
            } else if (errno != ENOENT) {
                allOk = false;
            }
        }
    }
    closedir(dir);
    if (rmdir(dirPath.c_str()) != 0 && errno != ENOENT) {
        allOk = false;
    }
    return allOk;
}

inline bool primeLineMatchesActiveBuild(const std::string &line, const std::string &buildPrefix) {
    const size_t tab = line.rfind('\t');
    if (tab == std::string::npos || tab + 1 >= line.size()) return false;
    return line.compare(tab + 1, buildPrefix.size(), buildPrefix) == 0;
}

inline void compactPrimeStateFile(const std::string &path, const std::string &activeBuildId,
                                  StaleCacheGcStats &stats) {
    struct stat st = {};
    if (lstat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) return;

    const std::string buildPrefix = activeBuildId + "-prime";
    FILE *in = fopen(path.c_str(), "rb");
    if (!in) return;

    std::vector<std::string> kept;
    uint64_t dropped = 0;
    std::string cur;
    char buf[8192];
    auto finishLine = [&]() {
        while (!cur.empty() && (cur.back() == '\n' || cur.back() == '\r')) cur.pop_back();
        if (cur.empty()) return;
        if (primeLineMatchesActiveBuild(cur, buildPrefix)) {
            kept.push_back(cur);
        } else {
            ++dropped;
        }
        cur.clear();
    };
    while (size_t n = fread(buf, 1, sizeof(buf), in)) {
        for (size_t i = 0; i < n; ++i) {
            if (buf[i] == '\n') {
                finishLine();
            } else {
                cur.push_back(buf[i]);
            }
        }
    }
    finishLine();
    fclose(in);

    if (dropped == 0) return;

    static std::atomic<uint64_t> gSeq{0};
    const std::string tmpPath = path + ".gc." + std::to_string(static_cast<long long>(getpid())) +
                                "." + std::to_string(gSeq.fetch_add(1, std::memory_order_relaxed)) + ".tmp";
    const int fd = open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd < 0) return;
    FILE *out = fdopen(fd, "wb");
    if (!out) {
        close(fd);
        (void)unlink(tmpPath.c_str());
        return;
    }
    uint64_t newBytes = 0;
    bool writeOk = true;
    for (const std::string &line : kept) {
        if (fwrite(line.data(), 1, line.size(), out) != line.size() || fputc('\n', out) == EOF) {
            writeOk = false;
            break;
        }
        newBytes += line.size() + 1ull;
    }
    if (fclose(out) != 0) writeOk = false;
    if (!writeOk || rename(tmpPath.c_str(), path.c_str()) != 0) {
        (void)unlink(tmpPath.c_str());
        return;
    }

    const uint64_t oldBytes = static_cast<uint64_t>(st.st_size);
    ++stats.primeFilesCompacted;
    stats.primeLinesDropped += dropped;
    if (oldBytes > newBytes) {
        stats.primeBytesReclaimed += (oldBytes - newBytes);
    }
}

inline void rotatePrimeLogIfOversized(const std::string &logPath, uint64_t maxBytes, uint64_t keepBytes,
                                      StaleCacheGcStats &stats) {
    if (maxBytes == 0 || keepBytes == 0 || keepBytes >= maxBytes) return;
    struct stat st = {};
    if (lstat(logPath.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return;
    const uint64_t sz = st.st_size > 0 ? static_cast<uint64_t>(st.st_size) : 0ull;
    if (sz <= maxBytes) return;

    FILE *in = fopen(logPath.c_str(), "rb");
    if (!in) return;
    const uint64_t offset = sz - keepBytes;
    if (fseeko(in, static_cast<off_t>(offset), SEEK_SET) != 0) {
        fclose(in);
        return;
    }
    std::vector<char> tail(static_cast<size_t>(keepBytes));
    const size_t got = fread(tail.data(), 1, tail.size(), in);
    fclose(in);
    if (got == 0) return;

    // Advance past partial first line to keep clean line framing.
    size_t start = 0;
    while (start < got && tail[start] != '\n') ++start;
    if (start + 1 < got) ++start;
    else start = 0;

    static std::atomic<uint64_t> gLogSeq{0};
    const std::string tmpPath = logPath + ".gc." + std::to_string(static_cast<long long>(getpid())) +
                                "." + std::to_string(gLogSeq.fetch_add(1, std::memory_order_relaxed)) + ".tmp";
    const int fd = open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd < 0) return;
    FILE *out = fdopen(fd, "wb");
    if (!out) {
        close(fd);
        (void)unlink(tmpPath.c_str());
        return;
    }
    const size_t writeLen = got - start;
    bool ok = (fwrite(tail.data() + start, 1, writeLen, out) == writeLen);
    if (fclose(out) != 0) ok = false;
    if (!ok || rename(tmpPath.c_str(), logPath.c_str()) != 0) {
        (void)unlink(tmpPath.c_str());
        return;
    }
    stats.primeLogRotated = true;
    if (sz > writeLen) {
        stats.primeBytesReclaimed += (sz - writeLen);
    }
}

inline StaleCacheGcStats reapStaleRuntimeCaches(const char *m2vDir, const StaleCacheGcOptions &opt) {
    StaleCacheGcStats stats = {};
    if (!isSafeCacheRoot(m2vDir, opt.allowTestRoot) ||
        !isSafeRuntimeOrBuildToken(opt.activeRuntimeId, 4, 80)) {
        stats.skipped = true;
        return stats;
    }

    struct stat rootSt = {};
    if (lstat(m2vDir, &rootSt) != 0 || !S_ISDIR(rootSt.st_mode) || S_ISLNK(rootSt.st_mode)) {
        stats.skipped = true;
        return stats;
    }

    const int64_t nowSec = opt.nowEpochSeconds > 0 ? opt.nowEpochSeconds : static_cast<int64_t>(time(nullptr));
    const std::string root(m2vDir);
    const std::string activeDirName = std::string("runtime-") + opt.activeRuntimeId;

    DIR *dir = opendir(root.c_str());
    if (!dir) {
        stats.skipped = true;
        return stats;
    }

    std::vector<std::string> staleRuntimeDirs;
    std::vector<std::pair<std::string, uint64_t>> staleLogs;
    while (dirent *ent = readdir(dir)) {
        const char *name = ent->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        const std::string leaf(name);
        const std::string full = root + "/" + leaf;

        struct stat st = {};
        if (lstat(full.c_str(), &st) != 0 || S_ISLNK(st.st_mode)) continue;

        const int64_t mtime = static_cast<int64_t>(st.st_mtime);
        if (S_ISDIR(st.st_mode) && leaf.rfind("runtime-", 0) == 0 && leaf != activeDirName) {
            if (opt.staleRuntimeMinAgeSeconds == 0 ||
                (nowSec >= mtime && static_cast<uint64_t>(nowSec - mtime) >= opt.staleRuntimeMinAgeSeconds)) {
                staleRuntimeDirs.push_back(full);
            }
        } else if (S_ISREG(st.st_mode) && isNumericPipelineDebugLog(leaf)) {
            if (opt.staleLogMaxAgeSeconds == 0 ||
                (nowSec >= mtime && static_cast<uint64_t>(nowSec - mtime) >= opt.staleLogMaxAgeSeconds)) {
                const uint64_t sz = st.st_size > 0 ? static_cast<uint64_t>(st.st_size) : 0ull;
                staleLogs.emplace_back(full, sz);
            }
        }
    }
    closedir(dir);

    for (const std::string &d : staleRuntimeDirs) {
        if (removeTreeSafeNoFollow(d, 0, opt.maxDepth, stats.staleRuntimeFilesRemoved,
                                   stats.staleRuntimeBytesReclaimed)) {
            ++stats.staleRuntimeDirsRemoved;
        }
    }

    for (const auto &entry : staleLogs) {
        if (unlink(entry.first.c_str()) == 0) {
            ++stats.staleLogsRemoved;
            stats.staleLogBytesReclaimed += entry.second;
        }
    }

    // Compact append-only prime-* files ONLY when exact activeBuildId is known (never contains "-unknown").
    if (isSafeRuntimeOrBuildToken(opt.activeBuildId, 8, 128) &&
        !endsWithStr(std::string(opt.activeBuildId), "-unknown")) {
        const std::string buildStr(opt.activeBuildId);
        static const char *const kPrimeFiles[] = {
            "prime-done",
            "prime-fn2",
            "prime-refused2",
            "prime-bad",
        };
        for (const char *pf : kPrimeFiles) {
            compactPrimeStateFile(root + "/" + pf, buildStr, stats);
        }
    }

    rotatePrimeLogIfOversized(root + "/prime.log", opt.primeLogMaxBytes, opt.primeLogKeepBytes, stats);
    return stats;
}

} // namespace redwood
