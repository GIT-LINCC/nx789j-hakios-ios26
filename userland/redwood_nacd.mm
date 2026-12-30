// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Standalone on-device Absinthe / NAC signing daemon for NX789J iOS 26 (127.0.0.1:19836).
// Adapted from tiann/iauth src/idroid_nacd.mm (GPL-3.0-or-later), linking:
//   - WindySha/iOSStore (MIT; core/emu/assets/sap HTTP Range & Mach-O loader subset)
//   - Unicorn Engine 2.1.1 (GPL-2.0-or-later; pure arm64 non-PAC strict W^X mprotect)
//
// Zero Apple binaries are shipped in this repository or boot image: macOS 27.0.1 (26A434)
// AppleAccount is extracted on demand from Apple's official pinned restore archive via
// authenticated AEA/APFS/dyld-cache HTTP Range requests (~55 MB once), verified against
// its pinned SHA-256 digest, and cached under /private/var/hakios_sapd/nac/.
//
// NX789J enhancements:
//   - Dual-protocol loopback server on 127.0.0.1:19836:
//       1) Native inject_store26.m framed-JSON ("op":"nac-sign") with shared nonce auth;
//       2) HTTP GET /health, /absinthe-healthz, /v1/apns/status and
//          POST /absinthe-sign, /v1/apns/mint for diagnostics and zero-VM APNs minting.
//   - Zero-VM standalone APNs identity provisioning (Stage C):
//       Extracts macOS 27.0.1 (26A434) apsd on demand from Apple's official pinned CDN
//       restore archive (~17.6 MB once, SHA-256 verified), runs its statically linked
//       FairPlay activation signer inside an ephemeral Unicorn ARM64 W^X instance,
//       mints a genuine Apple iPhone Device CA Push certificate via albert.apple.com,
//       packs a SecPKCS12Import-verified legacy PKCS#12 (PBE-SHA1-3DES + SHA-1 MAC),
//       atomically installs it (0600 mobile:mobile), and restarts apsd cleanly.
//   - Auto-manages /private/var/hakios_sapd/nac_signer.conf (0600 root) when no manual
//     external relay config is present (respects user-edited manual configs).
//   - Lazy idle teardown: releases Unicorn's 32 MiB JIT buffer after 180s idle while
//     keeping cached binaries on disk (<10 MB idle RSS, 0% idle CPU).

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <compression.h>
#include <unicorn/unicorn.h>

#include "assets/apfs.h"
#include "assets/dyld_export.h"
#include "assets/sap_aea.h"
#include "assets/sap_archive.h"
#include "assets/sap_remote.h"
#include "assets/sap_system_os.h"
#include "core/bytes.h"
#include "core/crypto.h"
#include "core/error.h"
#include "core/http.h"
#include "core/operation.h"
#include "core/zip.h"
#include "emu/unicorn_engine.h"
#include "rw_apns_crypto.h"
#include "sap/machimage.h"
#include "sap/sap_machine.h"
#include "sap/sap_prelinked.h"
#include "sap/sap_shims.h"

#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <functional>
#include <map>
#include <memory>
#include <netinet/in.h>
#include <pthread.h>
#include <set>
#include <signal.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using namespace ipa;

#ifndef RW_NACD_VERSION
#define RW_NACD_VERSION "1.3.0"
#endif

constexpr uint16_t kDefaultPort = 19836;
constexpr const char* kDefaultStateDir = "/private/var/hakios_sapd/nac";
constexpr const char* kAdiStatePath = "/private/var/hakios_sapd/adi/state.json";
constexpr const char* kNacConfPath = "/private/var/hakios_sapd/nac_signer.conf";
constexpr const char* kManagedMarker = "# managed-by: redwood_nacd";
constexpr const char* kLogPath = "/tmp/redwood_nacd.log";
constexpr const char* kLogBackupPath = "/tmp/redwood_nacd.log.1";
constexpr long kLogMaxBytes = 512 * 1024;
constexpr int64_t kSessionTtlMs = 540LL * 1000LL;   // 9 minutes
constexpr int64_t kIdleTeardownMs = 180LL * 1000LL; // 3 minutes idle -> free Unicorn 32 MiB buffer

constexpr const char* kAppleAccountImagePath =
    "/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount";
constexpr const char* kAppleAccountSha256 =
    "3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145";

constexpr const char* kApsdImagePath =
    "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd";
constexpr const char* kApsdSha256 =
    "31f8c66c156050454a3545136098aa1eeddd864f19c59672618198cdef98834f";
constexpr uint64_t kApsdSignFnOffset = 0x1287ccULL;
constexpr uint64_t kApsdLoadBase = 0x0000'0004'0000'0000ULL;

// Pinned macOS 27.0.1 (26A434) Mac14,2 (J413AP) restore kernelcache for on-demand
// one-time computation of the 5x17B IOPower:/ hardware attestation proofs.
// Zero Apple binaries are shipped in the repo or boot image; temp files are deleted immediately.
constexpr const char* kKernelCacheZipName = "kernelcache.release.mac14g";
constexpr uint64_t kKernelCacheIm4pSize = 33368138ULL;
constexpr const char* kKernelCacheIm4pSha256 =
    "0afedb88484e667f55f59d54596d001e644cd0a09b23ac463f488ea976d4cf27";
constexpr uint64_t kKernelCacheEncryptFnVa = 0xfffffe000c545ac0ULL;
constexpr uint64_t kKernelCacheStackGuardVa = 0xfffffe000c9d8000ULL;

constexpr const char* kAlbertMacActivationUrl =
    "https://albert.apple.com/deviceservices/deviceActivation?device=MacOS";
constexpr const char* kApnsP12Primary = "/private/var/hakios_sapd/apns_identity.p12";
constexpr const char* kApnsP12FallbackDir = "/private/var/mobile/Library/ApplePushService";
constexpr const char* kApnsP12Fallback = "/private/var/mobile/Library/ApplePushService/apns_identity.p12";
constexpr const char* kApnsTokenPath = "/private/var/hakios_sapd/apns_token.txt";
constexpr int64_t kApnsRenewMarginDays = 30;
constexpr uid_t kMobileUid = 501;
constexpr gid_t kMobileGid = 501;

constexpr const char* kNacCertUrl = "https://setup.icloud.com/setup/qualify/cert?ver=P3.13.0";
constexpr const char* kNacSessionUrl = "https://setup.icloud.com/setup/qualify/session";
constexpr const char* kIdsCertUrlHttps = "https://static.ess.apple.com/identity/validation/cert-1.0.plist";
constexpr const char* kIdsCertUrlHttp = "http://static.ess.apple.com/identity/validation/cert-1.0.plist";
constexpr const char* kIdsInitValidationUrl =
    "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/initializeValidation";

pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
FILE* g_log_fp = nullptr;
bool g_log_stderr = false;
std::atomic<bool> g_stop{false};
std::string g_shared_nonce;

int64_t monotonic_ms() {
  struct timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return static_cast<int64_t>(time(nullptr)) * 1000LL;
  return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

void log_open() {
  pthread_mutex_lock(&g_log_mu);
  if (!g_log_fp) {
    g_log_fp = fopen(kLogPath, "a");
    if (g_log_fp) chmod(kLogPath, 0644);
  }
  pthread_mutex_unlock(&g_log_mu);
}

void logf(const char* fmt, ...) {
  struct timeval tv{};
  gettimeofday(&tv, nullptr);
  struct tm tm_buf{};
  localtime_r(&tv.tv_sec, &tm_buf);

  char msg[1536];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);

  char line[1664];
  snprintf(line, sizeof(line), "[%02d:%02d:%02d.%03d] %s\n",
           tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
           static_cast<int>(tv.tv_usec / 1000), msg);

  pthread_mutex_lock(&g_log_mu);
  if (g_log_fp) {
    if (ftell(g_log_fp) >= kLogMaxBytes) {
      fclose(g_log_fp);
      rename(kLogPath, kLogBackupPath);
      g_log_fp = fopen(kLogPath, "a");
      if (g_log_fp) chmod(kLogPath, 0644);
    }
    if (g_log_fp) {
      fputs(line, g_log_fp);
      fflush(g_log_fp);
    }
  }
  if (g_log_stderr || !g_log_fp) {
    fputs(line, stderr);
    fflush(stderr);
  }
  pthread_mutex_unlock(&g_log_mu);
}

bool ct_str_equal(const std::string& a, const std::string& b) {
  if (a.size() != b.size() || a.empty()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

bool read_file_bytes(const std::string& path, size_t max_bytes, Bytes& out) {
  out.clear();
  int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0 || st.st_size <= 0 || static_cast<size_t>(st.st_size) > max_bytes) {
    close(fd);
    return false;
  }
  out.resize(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < out.size()) {
    ssize_t r = read(fd, out.data() + off, out.size() - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) {
      close(fd);
      out.clear();
      return false;
    }
    off += static_cast<size_t>(r);
  }
  close(fd);
  return true;
}

bool write_file_atomic_owned(const std::string& path, const void* data, size_t len,
                             mode_t mode, uid_t uid, gid_t gid) {
  std::string tmp = path + ".tmp";
  int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
  if (fd < 0) return false;
  const uint8_t* p = static_cast<const uint8_t*>(data);
  size_t off = 0;
  while (off < len) {
    ssize_t w = write(fd, p + off, len - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) {
      close(fd);
      unlink(tmp.c_str());
      return false;
    }
    off += static_cast<size_t>(w);
  }
  if (uid != static_cast<uid_t>(-1) || gid != static_cast<gid_t>(-1)) {
    (void)fchown(fd, uid, gid);
  }
  fchmod(fd, mode);
  fsync(fd);
  close(fd);
  if (rename(tmp.c_str(), path.c_str()) != 0) {
    unlink(tmp.c_str());
    return false;
  }
  return true;
}

bool write_file_atomic(const std::string& path, const void* data, size_t len, mode_t mode = 0600) {
  return write_file_atomic_owned(path, data, len, mode,
                                 static_cast<uid_t>(-1), static_cast<gid_t>(-1));
}

int restart_apsd_process() {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
  size_t sz = 0;
  if (sysctl(mib, 3, nullptr, &sz, nullptr, 0) != 0 || sz == 0) return 0;
  sz += sz / 8 + sizeof(struct kinfo_proc) * 16;
  std::vector<uint8_t> buf(sz);
  if (sysctl(mib, 3, buf.data(), &sz, nullptr, 0) != 0) return 0;
  size_t count = sz / sizeof(struct kinfo_proc);
  const auto* kp = reinterpret_cast<const struct kinfo_proc*>(buf.data());
  int killed = 0;
  for (size_t i = 0; i < count; ++i) {
    if (strcmp(kp[i].kp_proc.p_comm, "apsd") == 0 && kp[i].kp_proc.p_pid > 1) {
      if (kill(kp[i].kp_proc.p_pid, SIGTERM) == 0) {
        ++killed;
      }
    }
  }
  return killed;
}

bool validate_p12_with_security(const Bytes& p12_bytes, std::string_view passphrase,
                                rw_apns::X509BasicInfo& info_out, std::string* err_out = nullptr) {
  info_out = {};
  if (p12_bytes.size() < 128 || p12_bytes.size() > 65536) {
    if (err_out) *err_out = "invalid p12 size";
    return false;
  }
  @autoreleasepool {
    NSData* p12Data = [NSData dataWithBytes:p12_bytes.data() length:p12_bytes.size()];
    NSString* passStr =
        [[NSString alloc] initWithBytes:passphrase.data()
                                 length:passphrase.size()
                               encoding:NSUTF8StringEncoding];
    NSDictionary* opts = @{
      (__bridge id)kSecImportExportPassphrase : (passStr ?: @""),
    };
    CFArrayRef items = nullptr;
    OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12Data,
                                  (__bridge CFDictionaryRef)opts, &items);
    if (st != errSecSuccess || !items) {
      if (err_out) *err_out = "SecPKCS12Import failed status=" + std::to_string(static_cast<int>(st));
      return false;
    }
    bool ok = false;
    CFIndex cnt = CFArrayGetCount(items);
    for (CFIndex i = 0; i < cnt; ++i) {
      CFTypeRef elem = CFArrayGetValueAtIndex(items, i);
      if (!elem || CFGetTypeID(elem) != CFDictionaryGetTypeID()) continue;
      CFTypeRef val = CFDictionaryGetValue(static_cast<CFDictionaryRef>(elem), kSecImportItemIdentity);
      if (!val || CFGetTypeID(val) != SecIdentityGetTypeID()) continue;
      SecIdentityRef ident = const_cast<SecIdentityRef>(static_cast<const __SecIdentity*>(val));
      SecCertificateRef cert = nullptr;
      SecKeyRef pkey = nullptr;
      OSStatus c_st = SecIdentityCopyCertificate(ident, &cert);
      OSStatus k_st = SecIdentityCopyPrivateKey(ident, &pkey);
      if (c_st == errSecSuccess && cert && k_st == errSecSuccess && pkey) {
        CFDataRef cdata = SecCertificateCopyData(cert);
        if (cdata) {
          const uint8_t* ptr = CFDataGetBytePtr(cdata);
          size_t clen = static_cast<size_t>(CFDataGetLength(cdata));
          ok = rw_apns::parse_x509_basic_info(ptr, clen, info_out);
          CFRelease(cdata);
        }
      }
      if (cert) CFRelease(cert);
      if (pkey) CFRelease(pkey);
      if (ok) break;
    }
    CFRelease(items);
    if (!ok && err_out && err_out->empty()) *err_out = "p12 missing valid identity or X.509 validity";
    return ok;
  }
}

// Ephemeral Unicorn ARM64 signer executing macOS 27.0.1 apsd's statically-linked
// FairPlay activation signer (0x1001287cc). Frees its Unicorn engine immediately on return.
bool sign_albert_digest_with_apsd(const Bytes& apsd_bytes,
                                  const std::array<uint8_t, 35>& digest_info,
                                  Bytes& sig_out, Bytes& chain_out, std::string* err_out) {
  sig_out.clear();
  chain_out.clear();
  try {
    sap::Image image = sap::Image::open("apsd", apsd_bytes);
    sap::GuestMachine machine;
    sap::SapShims shims;
    shims.install(machine.engine());

    constexpr uint64_t kDataBase = 0x0000'2101'0000'0000ULL;
    machine.engine().mem_map(kDataBase, 4096);
    {
      Bytes z(4096, 0);
      store_le64(z.data(), 0x1122334455667788ULL);
      machine.engine().mem_write(kDataBase, z);
    }

    constexpr uint64_t kTrapBase = 0x0000'2100'0000'0000ULL;
    machine.engine().mem_map(kTrapBase, 4096);
    {
      Bytes z(4096, 0);
      store_le32(z.data(), 0xd65f'03c0u);  // RET
      machine.engine().mem_write(kTrapBase, z);
    }

    uint64_t malloc_addr = shims.resolve("_malloc");
    uint64_t calloc_addr = shims.resolve("_calloc");
    sap::SymbolResolver resolve = [&](const std::string& name) -> uint64_t {
      if (name == "___stack_chk_guard") return kDataBase;
      if (name == "_malloc_type_malloc") return malloc_addr;
      if (name == "_malloc_type_calloc") return calloc_addr;
      try {
        uint64_t a = shims.resolve(name);
        if (a != 0) return a;
      } catch (...) {
      }
      return kTrapBase;
    };

    image.relocate(kApsdLoadBase, resolve);
    sap::EngineMemory memory(machine.engine());
    image.load(memory);

    machine.begin_call();
    uint64_t in_addr = machine.scratch(BytesView(digest_info.data(), digest_info.size()), 64);
    uint64_t sig_addr = machine.scratch({}, 0x100);
    uint8_t sl_init[4];
    store_le32(sl_init, 0x100);
    uint64_t sig_len_addr = machine.scratch(BytesView(sl_init, 4), 16);
    uint64_t chain_addr = machine.scratch({}, 0xfa0);
    uint8_t cl_init[4];
    store_le32(cl_init, 0xfa0);
    uint64_t chain_len_addr = machine.scratch(BytesView(cl_init, 4), 16);

    uint64_t fn_addr = kApsdLoadBase + kApsdSignFnOffset;
    uint64_t rc = machine.invoke(fn_addr,
                                 {in_addr, 0x23, sig_addr, sig_len_addr, chain_addr, chain_len_addr});
    if (auto fault = shims.take_fault()) {
      if (err_out) *err_out = "apsd shim fault: " + *fault;
      return false;
    }
    uint32_t sl = sap::read_u32(machine, sig_len_addr);
    uint32_t cl = sap::read_u32(machine, chain_len_addr);
    if (rc != 0 || sl == 0 || sl > 0x100 || cl == 0 || cl > 0xfa0) {
      if (err_out) {
        *err_out = "apsd FairPlay sign failed rc=" + std::to_string(static_cast<int32_t>(rc)) +
                   " sl=" + std::to_string(sl) + " cl=" + std::to_string(cl);
      }
      return false;
    }
    sig_out = machine.engine().mem_read(sig_addr, sl);
    chain_out = machine.engine().mem_read(chain_addr, cl);
    return true;
  } catch (const std::exception& e) {
    if (err_out) *err_out = std::string("apsd Unicorn exception: ") + e.what();
    return false;
  }
}

bool parse_uuid_16(const std::string& s, std::array<uint8_t, 16>& out) {
  auto hex_nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  size_t oi = 0;
  int hi = -1;
  for (char c : s) {
    if (c == '-') continue;
    int v = hex_nibble(c);
    if (v < 0) return false;
    if (hi < 0) {
      hi = v;
    } else {
      if (oi >= 16) return false;
      out[oi++] = static_cast<uint8_t>((hi << 4) | v);
      hi = -1;
    }
  }
  return oi == 16 && hi < 0;
}

bool pread_exact(int fd, uint64_t off, void* dst, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(dst);
  size_t done = 0;
  while (done < len) {
    ssize_t r = pread(fd, p + done, len - done, static_cast<off_t>(off + done));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    done += static_cast<size_t>(r);
  }
  return true;
}

bool write_exact_fd(int fd, const void* src, size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(src);
  size_t done = 0;
  while (done < len) {
    ssize_t w = write(fd, p + done, len - done);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return false;
    done += static_cast<size_t>(w);
  }
  return true;
}

struct ScopedTempFile {
  std::string path;
  explicit ScopedTempFile(std::string p) : path(std::move(p)) {}
  ~ScopedTempFile() {
    if (!path.empty()) (void)unlink(path.c_str());
  }
  void remove_now() {
    if (!path.empty()) {
      (void)unlink(path.c_str());
      path.clear();
    }
  }
};

bool verify_sha256(const uint8_t* data, size_t len, const char* expected_hex, char out_hex[65]) {
  uint8_t digest[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(data, static_cast<CC_LONG>(len), digest);
  static const char kHex[] = "0123456789abcdef";
  for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
    out_hex[i * 2] = kHex[(digest[i] >> 4) & 0xf];
    out_hex[i * 2 + 1] = kHex[digest[i] & 0xf];
  }
  out_hex[64] = '\0';
  return strcasecmp(out_hex, expected_hex) == 0;
}

// Auto-manage /private/var/hakios_sapd/nac_signer.conf unless user placed a manual config.
bool ensure_nac_signer_conf(uint16_t port, std::string& out_nonce) {
  Bytes existing;
  if (read_file_bytes(kNacConfPath, 2048, existing)) {
    std::string txt(existing.begin(), existing.end());
    if (txt.find(kManagedMarker) == std::string::npos) {
      // Respect manually configured external nac_signer.conf; extract nonce if it points to our port.
      logf("CONF   preserving user-managed %s", kNacConfPath);
      size_t pos = 0;
      while (pos < txt.size()) {
        size_t eol = txt.find('\n', pos);
        std::string line = (eol == std::string::npos) ? txt.substr(pos) : txt.substr(pos, eol - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("nonce=", 0) == 0 && line.size() > 6) {
          out_nonce = line.substr(6);
        }
        if (eol == std::string::npos) break;
        pos = eol + 1;
      }
      return true;
    }
  }

  uint8_t rnd[16];
  arc4random_buf(rnd, sizeof(rnd));
  static const char kHex[] = "0123456789abcdef";
  char nbuf[33];
  for (int i = 0; i < 16; ++i) {
    nbuf[i * 2] = kHex[(rnd[i] >> 4) & 0xf];
    nbuf[i * 2 + 1] = kHex[rnd[i] & 0xf];
  }
  nbuf[32] = '\0';
  out_nonce = nbuf;

  char conf[256];
  int n = snprintf(conf, sizeof(conf),
                   "%s\nenabled=1\nendpoint=127.0.0.1:%u\nnonce=%s\n",
                   kManagedMarker, static_cast<unsigned>(port), nbuf);
  if (n <= 0 || static_cast<size_t>(n) >= sizeof(conf)) return false;
  mkdir("/private/var/hakios_sapd", 0755);
  // Must be 0644 (root:wheel) so uid=501 (mobile) daemons (accountsd/Preferences/appleaccountd)
  // can read it while still satisfying rw_nac_conf_validate_stat (uid==0, no g+w/o+w).
  if (!write_file_atomic(kNacConfPath, conf, static_cast<size_t>(n), 0644)) {
    logf("WARN   failed to write %s (errno=%d)", kNacConfPath, errno);
    return false;
  }
  logf("CONF   auto-armed %s (0644) -> 127.0.0.1:%u", kNacConfPath, static_cast<unsigned>(port));
  return true;
}

// --- iOS NSURLSession HTTP backend for ipa::http (no curl dependency) ---

class MemoryStreamResponse final : public http::StreamResponse {
 public:
  explicit MemoryStreamResponse(http::Response resp) : body_(std::move(resp.body)) {
    status = resp.status;
    url = std::move(resp.url);
    headers = std::move(resp.headers);
    content_length = resp.content_length;
  }
  size_t read(uint8_t* buffer, size_t count) override {
    if (cancelled_.load()) op::throw_cancelled();
    if (offset_ >= body_.size() || count == 0) return 0;
    size_t n = std::min(count, body_.size() - offset_);
    memcpy(buffer, body_.data() + offset_, n);
    offset_ += n;
    return n;
  }
  void cancel() override { cancelled_.store(true); }
 private:
  Bytes body_;
  size_t offset_ = 0;
  std::atomic<bool> cancelled_{false};
};

class IosUrlSessionHttpClient final : public http::Client {
 public:
  IosUrlSessionHttpClient() {
    @autoreleasepool {
      NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      cfg.URLCache = nil;
      cfg.HTTPCookieStorage = nil;
      cfg.HTTPShouldSetCookies = NO;
      cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
      cfg.timeoutIntervalForRequest = 45.0;
      cfg.timeoutIntervalForResource = 180.0;
      session_ = [NSURLSession sessionWithConfiguration:cfg];
    }
  }
  ~IosUrlSessionHttpClient() override {
    @autoreleasepool {
      if (session_) {
        [session_ invalidateAndCancel];
        session_ = nil;
      }
    }
  }

  http::Response send(const http::Request& request, size_t max_body) override {
    op::check();
    @autoreleasepool {
      NSString* urlStr = [NSString stringWithUTF8String:request.url.c_str()];
      NSURL* url = urlStr ? [NSURL URLWithString:urlStr] : nil;
      if (!url) bail("invalid HTTP URL");

      NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url];
      req.HTTPMethod = [NSString stringWithUTF8String:request.method.c_str()];
      req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
      int timeout_sec = 60;
      if (request.timeout.count() > 0) {
        timeout_sec = static_cast<int>(std::max<int64_t>(5, (request.timeout.count() + 999) / 1000));
      } else if (request.read_timeout.count() > 0) {
        timeout_sec = static_cast<int>(std::max<int64_t>(5, (request.read_timeout.count() + 999) / 1000));
      }
      req.timeoutInterval = static_cast<NSTimeInterval>(timeout_sec);

      bool has_encoding = false;
      for (const auto& [name, value] : request.headers.items()) {
        if (strcasecmp(name.c_str(), "Accept-Encoding") == 0) {
          has_encoding = true;
          if (request.decompress) continue;
        }
        if (strcasecmp(name.c_str(), "Content-Length") == 0) continue;
        NSString* k = [NSString stringWithUTF8String:name.c_str()];
        NSString* v = [NSString stringWithUTF8String:value.c_str()];
        if (k && v) [req setValue:v forHTTPHeaderField:k];
      }
      if (!request.decompress && !has_encoding) {
        [req setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
      }
      if (request.body) {
        req.HTTPBody = [NSData dataWithBytes:request.body->data() length:request.body->size()];
      }

      __block NSData* respData = nil;
      __block NSHTTPURLResponse* httpResp = nil;
      __block NSError* reqErr = nil;
      dispatch_semaphore_t sem = dispatch_semaphore_create(0);
      NSURLSessionDataTask* task = [session_
          dataTaskWithRequest:req
            completionHandler:^(NSData* data, NSURLResponse* response, NSError* error) {
              if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                httpResp = static_cast<NSHTTPURLResponse*>(response);
              }
              respData = data;
              reqErr = error;
              dispatch_semaphore_signal(sem);
            }];
      [task resume];

      int64_t wait_ns = static_cast<int64_t>(timeout_sec + 10) * NSEC_PER_SEC;
      if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, wait_ns)) != 0) {
        [task cancel];
        throw http::network_error("NSURLSession request timed out", "timeout");
      }

      if (reqErr) {
        const char* desc = reqErr.localizedDescription.UTF8String ?: "NSURLSession error";
        std::string flavor = "other";
        if ([reqErr.domain isEqualToString:NSURLErrorDomain]) {
          if (reqErr.code == NSURLErrorTimedOut) flavor = "timeout";
          else if (reqErr.code == NSURLErrorNetworkConnectionLost ||
                   reqErr.code == NSURLErrorCannotConnectToHost)
            flavor = "eof";
        }
        throw http::network_error(desc, flavor);
      }

      http::Response out;
      if (httpResp) {
        out.status = static_cast<int>(httpResp.statusCode);
        if (httpResp.URL.absoluteString.UTF8String) out.url = httpResp.URL.absoluteString.UTF8String;
        NSDictionary* hdrs = httpResp.allHeaderFields;
        for (id key in hdrs) {
          if (![key isKindOfClass:[NSString class]]) continue;
          id val = hdrs[key];
          NSString* valStr = [val isKindOfClass:[NSString class]] ? val : [val description];
          const char* ks = [(NSString*)key UTF8String];
          const char* vs = valStr.UTF8String;
          if (ks && vs) out.headers.add(ks, vs);
        }
        if (auto cl = out.headers.get("Content-Length")) {
          char* endp = nullptr;
          unsigned long long v = strtoull(cl->c_str(), &endp, 10);
          if (endp != cl->c_str() && v <= static_cast<unsigned long long>(INT64_MAX)) {
            out.content_length = static_cast<int64_t>(v);
          }
        }
      }
      if (respData && respData.length > 0) {
        if (respData.length > max_body) bail("HTTP response body exceeds limit");
        const uint8_t* p = static_cast<const uint8_t*>(respData.bytes);
        out.body.assign(p, p + respData.length);
        http::add_bytes_received(out.body.size());
      }
      return out;
    }
  }

  std::unique_ptr<http::StreamResponse> open(const http::Request& request) override {
    http::Response resp = send(request, 64ULL << 20);
    return std::make_unique<MemoryStreamResponse>(std::move(resp));
  }

 private:
  NSURLSession* session_ = nil;
};

// --- Synthetic per-device hardware identity for macOS 27 AppleAccount NAC ---

struct SyntheticIdentity {
  std::string os_version = "26A434";
  uint32_t os_revision = 199506u;
  std::string hw_model = "Mac14,2";
  std::string platform_uuid = "A1B2C3D4-E5F6-4789-ABCD-EF0123456789";
  std::string boot_uuid = "B2C3D4E5-F6A7-4890-BCDE-F0123456789A";
  std::string serial_number = "C02ZJ123MD";
  std::string mlb = "C0212340000123456";
  // Real Mac14,2 (j413ap, ApChipID 0x8112) ApBoardID = 0x28 from 26A434 BuildManifest.plist
  std::array<uint8_t, 4> board_id = {0x28, 0x00, 0x00, 0x00};
  // Genuine Apple Inc. OUI (3C:06:30, unicast + globally unique)
  std::array<uint8_t, 6> wifi_mac = {0x3c, 0x06, 0x30, 0x33, 0x44, 0x55};
  std::array<uint8_t, 8> ecid_le = {0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00};
  std::string unique_device_id = "00008112-0011223344556677";

  // 5x17-byte IOPower:/ proofs populated on demand from pinned 26A434 kernelcache
  bool iopower_ready = false;
  std::array<uint8_t, 17> enc_serial{};         // Gq3489ugfi
  std::array<uint8_t, 17> enc_platform_uuid{};  // Fyp98tpgj
  std::array<uint8_t, 17> enc_boot_uuid{};      // kbjfrfpoJU
  std::array<uint8_t, 17> enc_rom{};            // oycqAZloTNDm
  std::array<uint8_t, 17> enc_mlb{};            // abKPld1EcMni

  std::string iopower_fingerprint() const {
    std::string raw;
    raw.reserve(160);
    raw += serial_number;
    raw.push_back('|');
    raw += platform_uuid;
    raw.push_back('|');
    raw += boot_uuid;
    raw.push_back('|');
    raw += mlb;
    raw.push_back('|');
    for (uint8_t b : ecid_le) {
      char hx[3];
      snprintf(hx, sizeof(hx), "%02x", b);
      raw += hx;
    }
    uint8_t dig[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(raw.data(), static_cast<CC_LONG>(raw.size()), dig);
    static const char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
      out[static_cast<size_t>(i * 2)] = kHex[(dig[i] >> 4) & 0xf];
      out[static_cast<size_t>(i * 2 + 1)] = kHex[dig[i] & 0xf];
    }
    return out;
  }

  static std::string format_uuid_v4(const uint8_t b[16]) {
    uint8_t u[16];
    memcpy(u, b, 16);
    u[6] = static_cast<uint8_t>((u[6] & 0x0Fu) | 0x40u);
    u[8] = static_cast<uint8_t>((u[8] & 0x3Fu) | 0x80u);
    char buf[40];
    snprintf(buf, sizeof(buf),
             "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
             u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
             u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return buf;
  }

  static SyntheticIdentity load_or_create(const std::string& state_dir) {
    SyntheticIdentity id;
    Bytes raw;
    // Prefer redwood_anisetted's persisted ADI state.json so device UUID / hw stay unified
    if (read_file_bytes(kAdiStatePath, 65536, raw) && parse_json(raw, id)) {
      return id;
    }
    std::string local_id_path = state_dir + "/identity.json";
    if (read_file_bytes(local_id_path, 65536, raw) && parse_json(raw, id)) {
      return id;
    }
    // Generate persistent local seed if ADI state hasn't been created yet
    @autoreleasepool {
      uint8_t hw_rnd[16];
      arc4random_buf(hw_rnd, sizeof(hw_rnd));
      static const char kHex[] = "0123456789abcdef";
      char hbuf[33];
      for (int i = 0; i < 16; ++i) {
        hbuf[i * 2] = kHex[(hw_rnd[i] >> 4) & 0xf];
        hbuf[i * 2 + 1] = kHex[hw_rnd[i] & 0xf];
      }
      hbuf[32] = '\0';
      NSString* devId = [[NSUUID UUID] UUIDString];
      NSDictionary* d = @{
        @"device_id": devId ?: @"A1B2C3D4-E5F6-4789-ABCD-EF0123456789",
        @"hw_hex": [NSString stringWithUTF8String:hbuf] ?: @"00112233445566778899aabbccddeeff",
      };
      NSData* j = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
      if (j.length > 0) {
        (void)write_file_atomic(local_id_path, j.bytes, j.length, 0600);
        Bytes b(static_cast<const uint8_t*>(j.bytes),
                static_cast<const uint8_t*>(j.bytes) + j.length);
        (void)parse_json(b, id);
      }
    }
    return id;
  }

 private:
  static bool parse_json(const Bytes& raw, SyntheticIdentity& out_id) {
    @autoreleasepool {
      NSData* data = [NSData dataWithBytes:raw.data() length:raw.size()];
      id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
      if (![obj isKindOfClass:[NSDictionary class]]) return false;
      NSDictionary* j = (NSDictionary*)obj;
      NSString* devId = [j[@"device_id"] isKindOfClass:[NSString class]] ? j[@"device_id"] : nil;
      NSString* hwHex = [j[@"hw_hex"] isKindOfClass:[NSString class]] ? j[@"hw_hex"] : nil;
      if (!hwHex) {
        hwHex = [j[@"hardware_hex"] isKindOfClass:[NSString class]] ? j[@"hardware_hex"] : nil;
      }
      if (devId.length == 36 && devId.UTF8String) {
        out_id.platform_uuid = devId.UTF8String;
      }
      std::string seed;
      if (hwHex.length > 0 && hwHex.UTF8String) seed += hwHex.UTF8String;
      seed += ":";
      if (devId.length > 0 && devId.UTF8String) seed += devId.UTF8String;
      if (seed.size() <= 1) return false;
      seed += ":nx789j-nac-arm64-v1";

      uint8_t d1[CC_SHA256_DIGEST_LENGTH];
      CC_SHA256(seed.data(), static_cast<CC_LONG>(seed.size()), d1);
      std::string seed2 = seed + ":2";
      uint8_t d2[CC_SHA256_DIGEST_LENGTH];
      CC_SHA256(seed2.data(), static_cast<CC_LONG>(seed2.size()), d2);

      out_id.boot_uuid = format_uuid_v4(d1);

      static const char kAlpha[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
      char ser[11];
      for (int i = 0; i < 10; ++i) ser[i] = kAlpha[d1[16 + i] & 31u];
      ser[10] = '\0';
      out_id.serial_number = ser;

      char mlb_buf[18];
      mlb_buf[0] = 'C';
      mlb_buf[1] = '0';
      mlb_buf[2] = '2';
      for (int i = 0; i < 14; ++i) mlb_buf[3 + i] = kAlpha[d2[i] & 31u];
      mlb_buf[17] = '\0';
      out_id.mlb = mlb_buf;

      out_id.wifi_mac = {0x3c, 0x06, 0x30, d2[16], d2[17], d2[18]};

      uint64_t ecid = 0;
      for (int i = 0; i < 7; ++i) {
        ecid = (ecid << 8) | static_cast<uint64_t>(d2[19 + i]);
      }
      if (ecid == 0) ecid = 0x0011223344556677ULL;
      for (int i = 0; i < 8; ++i) {
        out_id.ecid_le[i] = static_cast<uint8_t>((ecid >> (i * 8)) & 0xFFu);
      }
      char udid[32];
      snprintf(udid, sizeof(udid), "00008112-%016llX", static_cast<unsigned long long>(ecid));
      out_id.unique_device_id = udid;
      return true;
    }
  }
};

// On-demand zero-Apple-binary computation of the 5x17B IOPower:/ hardware proofs.
// Downloads pinned 26A434 Mac14,2 kernelcache via HTTP Range once, verifies SHA-256,
// stream-decompresses LZFSE using public libcompression, extracts ONLY __KLD,__text (45 KB)
// + rebased __KLDDATA (~64 KB), runs ephemeral Unicorn ARM64 5x, caches 85 bytes to JSON,
// and deletes all temp files immediately.
bool compute_iopower_from_pinned_kc(const std::string& state_dir, SyntheticIdentity& ident,
                                    std::string* err_out) {
  int64_t t0 = monotonic_ms();
  uint64_t b0 = assets::detail::fetched_bytes();
  uint64_t r0 = assets::detail::range_requests();
  ScopedTempFile tmp_im4p(state_dir + "/.kc_im4p.tmp");
  ScopedTempFile tmp_macho(state_dir + "/.kc_macho.tmp");

  try {
    // 1. Stream pinned kernelcache.release.mac14g IM4P to disk while computing SHA-256
    auto remote = assets::detail::RemoteFile::open_pinned();
    zip::Archive archive(remote);
    auto idx_opt = archive.find(kKernelCacheZipName);
    if (!idx_opt) {
      if (err_out) *err_out = "pinned restore missing kernelcache.release.mac14g";
      return false;
    }
    const auto& ent = archive.entry(*idx_opt);
    if (ent.size != kKernelCacheIm4pSize) {
      if (err_out) *err_out = "kernelcache size mismatch: " + std::to_string(ent.size);
      return false;
    }

    int im4p_fd = open(tmp_im4p.path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (im4p_fd < 0) {
      if (err_out) *err_out = "failed to create temp im4p (errno=" + std::to_string(errno) + ")";
      return false;
    }
    auto reader = archive.open(*idx_opt);
    std::vector<uint8_t> chunk(256 * 1024);
    CC_SHA256_CTX sha_ctx;
    CC_SHA256_Init(&sha_ctx);
    uint64_t total_read = 0;
    while (true) {
      size_t n = reader->read(chunk.data(), chunk.size());
      if (n == 0) break;
      CC_SHA256_Update(&sha_ctx, chunk.data(), static_cast<CC_LONG>(n));
      if (!write_exact_fd(im4p_fd, chunk.data(), n)) {
        close(im4p_fd);
        if (err_out) *err_out = "failed writing temp im4p";
        return false;
      }
      total_read += n;
    }
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &sha_ctx);
    static const char kHex[] = "0123456789abcdef";
    char sha_hex[65];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
      sha_hex[i * 2] = kHex[(digest[i] >> 4) & 0xf];
      sha_hex[i * 2 + 1] = kHex[digest[i] & 0xf];
    }
    sha_hex[64] = '\0';
    if (total_read != kKernelCacheIm4pSize || strcasecmp(sha_hex, kKernelCacheIm4pSha256) != 0) {
      close(im4p_fd);
      if (err_out) *err_out = std::string("kernelcache SHA-256 mismatch: ") + sha_hex;
      return false;
    }

    // 2. Locate bvx2 LZFSE payload inside IM4P header and stream-decompress to temp Mach-O
    uint8_t hdr_probe[256] = {};
    if (!pread_exact(im4p_fd, 0, hdr_probe, sizeof(hdr_probe))) {
      close(im4p_fd);
      if (err_out) *err_out = "failed reading IM4P header";
      return false;
    }
    size_t lzfse_off = 0;
    for (size_t i = 0; i + 4 <= sizeof(hdr_probe); ++i) {
      if (hdr_probe[i] == 'b' && hdr_probe[i + 1] == 'v' &&
          hdr_probe[i + 2] == 'x' && hdr_probe[i + 3] == '2') {
        lzfse_off = i;
        break;
      }
    }
    if (lzfse_off == 0) {
      close(im4p_fd);
      if (err_out) *err_out = "IM4P missing bvx2 LZFSE magic";
      return false;
    }

    int macho_fd = open(tmp_macho.path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (macho_fd < 0) {
      close(im4p_fd);
      if (err_out) *err_out = "failed to create temp macho (errno=" + std::to_string(errno) + ")";
      return false;
    }

    compression_stream cstream{};
    if (compression_stream_init(&cstream, COMPRESSION_STREAM_DECODE, COMPRESSION_LZFSE) != COMPRESSION_STATUS_OK) {
      close(macho_fd);
      close(im4p_fd);
      if (err_out) *err_out = "compression_stream_init(LZFSE) failed";
      return false;
    }
    std::vector<uint8_t> out_chunk(256 * 1024);
    uint64_t in_pos = lzfse_off;
    cstream.src_ptr = chunk.data();
    cstream.src_size = 0;
    bool decomp_ok = false;
    while (true) {
      if (cstream.src_size == 0 && in_pos < total_read) {
        size_t want = static_cast<size_t>(std::min<uint64_t>(chunk.size(), total_read - in_pos));
        if (!pread_exact(im4p_fd, in_pos, chunk.data(), want)) break;
        in_pos += want;
        cstream.src_ptr = chunk.data();
        cstream.src_size = want;
      }
      int flags = (in_pos >= total_read) ? COMPRESSION_STREAM_FINALIZE : 0;
      cstream.dst_ptr = out_chunk.data();
      cstream.dst_size = out_chunk.size();
      compression_status st = compression_stream_process(&cstream, flags);
      size_t produced = out_chunk.size() - cstream.dst_size;
      if (produced > 0 && !write_exact_fd(macho_fd, out_chunk.data(), produced)) {
        break;
      }
      if (st == COMPRESSION_STATUS_END) {
        decomp_ok = true;
        break;
      }
      if (st != COMPRESSION_STATUS_OK) break;
    }
    compression_stream_destroy(&cstream);
    close(im4p_fd);
    tmp_im4p.remove_now();
    if (!decomp_ok) {
      close(macho_fd);
      if (err_out) *err_out = "LZFSE decompression of kernelcache failed";
      return false;
    }

    // 3. Parse top-level MH_FILESET Mach-O via pread (zero 120 MB RAM load)
    uint8_t mh[32] = {};
    if (!pread_exact(macho_fd, 0, mh, sizeof(mh))) {
      close(macho_fd);
      if (err_out) *err_out = "failed reading kernelcache Mach-O header";
      return false;
    }
    uint32_t magic = le32(mh + 0);
    uint32_t ncmds = le32(mh + 16);
    uint32_t sizeofcmds = le32(mh + 20);
    if (magic != 0xfeedfacfu || sizeofcmds == 0 || sizeofcmds > 1024 * 1024) {
      close(macho_fd);
      if (err_out) *err_out = "invalid kernelcache Mach-O header";
      return false;
    }
    Bytes top_cmds(sizeofcmds);
    if (!pread_exact(macho_fd, 32, top_cmds.data(), top_cmds.size())) {
      close(macho_fd);
      if (err_out) *err_out = "failed reading kernelcache load commands";
      return false;
    }

    uint64_t base_vm = 0;
    uint32_t fixups_off = 0;
    uint32_t fixups_sz = 0;
    uint64_t kernel_foff = 0;
    bool found_kernel = false;
    size_t cmd_pos = 0;
    for (uint32_t i = 0; i < ncmds && cmd_pos + 8 <= top_cmds.size(); ++i) {
      uint32_t cmd = le32(top_cmds.data() + cmd_pos);
      uint32_t csz = le32(top_cmds.data() + cmd_pos + 4);
      if (csz < 8 || cmd_pos + csz > top_cmds.size()) break;
      if (cmd == 0x19u && csz >= 56) {  // LC_SEGMENT_64
        std::string sname(reinterpret_cast<const char*>(top_cmds.data() + cmd_pos + 8),
                          strnlen(reinterpret_cast<const char*>(top_cmds.data() + cmd_pos + 8), 16));
        if (sname == "__TEXT") base_vm = le64(top_cmds.data() + cmd_pos + 24);
      } else if (cmd == 0x80000034u && csz >= 16) {  // LC_DYLD_CHAINED_FIXUPS
        fixups_off = le32(top_cmds.data() + cmd_pos + 8);
        fixups_sz = le32(top_cmds.data() + cmd_pos + 12);
      } else if (cmd == 0x80000035u && csz >= 32) {  // LC_FILESET_ENTRY
        uint64_t foff = le64(top_cmds.data() + cmd_pos + 16);
        uint32_t str_off = le32(top_cmds.data() + cmd_pos + 24);
        if (str_off < csz) {
          std::string eid(reinterpret_cast<const char*>(top_cmds.data() + cmd_pos + str_off),
                          strnlen(reinterpret_cast<const char*>(top_cmds.data() + cmd_pos + str_off),
                                  csz - str_off));
          if (eid == "com.apple.kernel") {
            kernel_foff = foff;
            found_kernel = true;
          }
        }
      }
      cmd_pos += csz;
    }
    if (base_vm == 0 || fixups_off == 0 || fixups_sz == 0 || fixups_sz > 256 * 1024 || !found_kernel) {
      close(macho_fd);
      if (err_out) *err_out = "kernelcache missing __TEXT, fixups, or com.apple.kernel";
      return false;
    }

    // 4. Parse com.apple.kernel to locate __KLD,__text and __KLDDATA,__const
    uint8_t kmh[32] = {};
    if (!pread_exact(macho_fd, kernel_foff, kmh, sizeof(kmh))) {
      close(macho_fd);
      if (err_out) *err_out = "failed reading com.apple.kernel header";
      return false;
    }
    uint32_t k_ncmds = le32(kmh + 16);
    uint32_t k_sizeofcmds = le32(kmh + 20);
    if (le32(kmh) != 0xfeedfacfu || k_sizeofcmds == 0 || k_sizeofcmds > 1024 * 1024) {
      close(macho_fd);
      if (err_out) *err_out = "invalid com.apple.kernel header";
      return false;
    }
    Bytes k_cmds(k_sizeofcmds);
    if (!pread_exact(macho_fd, kernel_foff + 32, k_cmds.data(), k_cmds.size())) {
      close(macho_fd);
      if (err_out) *err_out = "failed reading com.apple.kernel commands";
      return false;
    }

    uint64_t kld_vm = 0, kld_sz = 0, kld_foff = 0;
    uint64_t kdata_vm = 0, kdata_sz = 0, kdata_foff = 0;
    size_t kpos = 0;
    for (uint32_t i = 0; i < k_ncmds && kpos + 8 <= k_cmds.size(); ++i) {
      uint32_t cmd = le32(k_cmds.data() + kpos);
      uint32_t csz = le32(k_cmds.data() + kpos + 4);
      if (csz < 8 || kpos + csz > k_cmds.size()) break;
      if (cmd == 0x19u && csz >= 72) {
        std::string segname(reinterpret_cast<const char*>(k_cmds.data() + kpos + 8),
                            strnlen(reinterpret_cast<const char*>(k_cmds.data() + kpos + 8), 16));
        uint32_t nsects = le32(k_cmds.data() + kpos + 64);
        size_t spos = kpos + 72;
        for (uint32_t s = 0; s < nsects && spos + 80 <= kpos + csz; ++s) {
          std::string sectname(reinterpret_cast<const char*>(k_cmds.data() + spos),
                               strnlen(reinterpret_cast<const char*>(k_cmds.data() + spos), 16));
          uint64_t svm = le64(k_cmds.data() + spos + 32);
          uint64_t ssz = le64(k_cmds.data() + spos + 40);
          uint32_t sfo = le32(k_cmds.data() + spos + 48);
          if (segname == "__KLD" && sectname == "__text") {
            kld_vm = svm;
            kld_sz = ssz;
            kld_foff = sfo;
          } else if (segname == "__KLDDATA" && sectname == "__const") {
            kdata_vm = svm;
            kdata_sz = ssz;
            kdata_foff = sfo;
          }
          spos += 80;
        }
      }
      kpos += csz;
    }
    if (kld_vm == 0 || kld_sz == 0 || kld_sz > 256 * 1024 ||
        kdata_vm == 0 || kdata_sz == 0 || kdata_sz > 256 * 1024 ||
        kKernelCacheEncryptFnVa < kld_vm || kKernelCacheEncryptFnVa >= kld_vm + kld_sz) {
      close(macho_fd);
      if (err_out) *err_out = "kernelcache __KLD/__KLDDATA bounds invalid";
      return false;
    }

    // Page-align __KLDDATA to 16 KiB so chained fixup page starts align cleanly
    uint64_t kdata_pg_vm = kdata_vm & ~0x3fffULL;
    uint64_t kdata_delta = kdata_vm - kdata_pg_vm;
    if (kdata_foff < kdata_delta) {
      close(macho_fd);
      if (err_out) *err_out = "invalid __KLDDATA file offset";
      return false;
    }
    uint64_t kdata_pg_foff = kdata_foff - kdata_delta;
    uint64_t kdata_pg_sz = ((kdata_delta + kdata_sz) + 0x3fffULL) & ~0x3fffULL;
    uint64_t kld_pg_sz = (kld_sz + 0x3fffULL) & ~0x3fffULL;

    Bytes kld_code(static_cast<size_t>(kld_sz));
    Bytes kdata_buf(static_cast<size_t>(kdata_pg_sz));
    Bytes fixups(fixups_sz);
    bool r1 = pread_exact(macho_fd, kld_foff, kld_code.data(), kld_code.size());
    bool r2 = pread_exact(macho_fd, kdata_pg_foff, kdata_buf.data(), kdata_buf.size());
    bool r3 = pread_exact(macho_fd, fixups_off, fixups.data(), fixups.size());
    close(macho_fd);
    tmp_macho.remove_now();
    if (!r1 || !r2 || !r3) {
      if (err_out) *err_out = "failed reading __KLD/__KLDDATA/fixups slices";
      return false;
    }

    // 5. Rebase DYLD_CHAINED_PTR_ARM64E_KERNEL (ptr_fmt=8) pointers inside __KLDDATA
    if (fixups.size() < 28) {
      if (err_out) *err_out = "chained fixups truncated";
      return false;
    }
    uint32_t starts_off = le32(fixups.data() + 4);
    if (starts_off + 4 > fixups.size()) {
      if (err_out) *err_out = "chained fixups starts_off OOB";
      return false;
    }
    uint32_t seg_count = le32(fixups.data() + starts_off);
    uint32_t rebased = 0;
    for (uint32_t si = 0; si < seg_count && starts_off + 4 + (si + 1) * 4 <= fixups.size(); ++si) {
      uint32_t sio = le32(fixups.data() + starts_off + 4 + si * 4);
      if (sio == 0) continue;
      size_t p = static_cast<size_t>(starts_off) + sio;
      if (p + 22 > fixups.size()) continue;
      uint16_t page_size = le16(fixups.data() + p + 4);
      uint16_t ptr_fmt = le16(fixups.data() + p + 6);
      uint64_t seg_off = le64(fixups.data() + p + 8);
      uint16_t page_count = le16(fixups.data() + p + 20);
      if (ptr_fmt != 8 || page_size == 0) continue;
      for (uint16_t pg = 0; pg < page_count && p + 22 + (pg + 1) * 2 <= fixups.size(); ++pg) {
        uint16_t ps = le16(fixups.data() + p + 22 + pg * 2);
        if (ps == 0xffffu) continue;
        uint64_t pg_base = seg_off + static_cast<uint64_t>(pg) * page_size;
        if (pg_base < kdata_pg_foff || pg_base >= kdata_pg_foff + kdata_pg_sz) continue;
        uint64_t cur = pg_base + ps;
        uint32_t guard = 0;
        while (cur >= kdata_pg_foff && cur + 8 <= kdata_pg_foff + kdata_pg_sz && guard++ < 4096) {
          size_t rel = static_cast<size_t>(cur - kdata_pg_foff);
          uint64_t val = le64(kdata_buf.data() + rel);
          store_le64(kdata_buf.data() + rel, base_vm + (val & 0x3fffffffULL));
          ++rebased;
          uint64_t nxt = (val >> 51) & 0xfffULL;
          if (nxt == 0) break;
          cur += nxt * 4ULL;
        }
      }
    }
    if (rebased == 0) {
      if (err_out) *err_out = "rebased 0 pointers in __KLDDATA";
      return false;
    }

    // 6. Strip ARM64e PAC/BTI instructions inside 45 KB __KLD,__text
    for (size_t i = 0; i + 4 <= kld_code.size(); i += 4) {
      uint32_t w = le32(kld_code.data() + i);
      if (w == 0xd503237fu || w == 0xd503233fu || w == 0xd503245fu ||
          w == 0xd503241fu || w == 0xd503249fu || w == 0xd50324dfu) {
        store_le32(kld_code.data() + i, 0xd503201fu);  // nop
      } else if (w == 0xd65f0bffu || w == 0xd65f0fffu) {
        store_le32(kld_code.data() + i, 0xd65f03c0u);  // ret
      } else if ((w & 0xfffffc00u) == 0xd73f0800u || (w & 0xfffffc00u) == 0xd73f0c00u ||
                 (w & 0xfffffc1fu) == 0xd63f081fu || (w & 0xfffffc1fu) == 0xd63f0c1fu) {
        uint32_t rn = (w >> 5) & 0x1fu;
        store_le32(kld_code.data() + i, 0xd63f0000u | (rn << 5));  // blr Xn
      } else if ((w & 0xfffffc00u) == 0xd71f0800u || (w & 0xfffffc00u) == 0xd71f0c00u ||
                 (w & 0xfffffc1fu) == 0xd61f081fu || (w & 0xfffffc1fu) == 0xd61f0c1fu) {
        uint32_t rn = (w >> 5) & 0x1fu;
        store_le32(kld_code.data() + i, 0xd61f0000u | (rn << 5));  // br Xn
      }
    }

    // 7. Run ephemeral Unicorn ARM64 W^X instance 5x at kKernelCacheEncryptFnVa
    auto eng = emu::Engine::arm64();
    eng->mem_map(kld_vm, static_cast<size_t>(kld_pg_sz));
    eng->mem_write(kld_vm, kld_code);
    eng->mem_map(kdata_pg_vm, static_cast<size_t>(kdata_pg_sz));
    eng->mem_write(kdata_pg_vm, kdata_buf);
    eng->mem_map(kKernelCacheStackGuardVa, 0x4000);
    {
      uint8_t guard_q[8];
      store_le64(guard_q, 0xdeadbeefcafebabeULL);
      eng->mem_write(kKernelCacheStackGuardVa, BytesView(guard_q, 8));
    }
    constexpr uint64_t kStack = 0xfffffe0020000000ULL;
    constexpr uint64_t kIoBuf = 0xfffffe0021000000ULL;
    constexpr uint64_t kRet = 0xfffffe001fff0000ULL;
    eng->mem_map(kStack, 0x40000);
    eng->mem_map(kIoBuf, 0x4000);
    eng->mem_map(kRet, 0x4000);
    eng->reg_write(UC_ARM64_REG_CPACR_EL1,
                   eng->reg_read(UC_ARM64_REG_CPACR_EL1) | (3ULL << 20));

    auto run_one = [&](const uint8_t* in_ptr, size_t in_len, std::array<uint8_t, 17>& out17) {
      if (in_len == 0 || in_len > 256) bail("invalid encrypt_io_data input length");
      Bytes pad_in(in_ptr, in_ptr + in_len);
      pad_in.resize(in_len + 16, 0);
      Bytes zout(32, 0);
      eng->mem_write(kIoBuf, pad_in);
      eng->mem_write(kIoBuf + 0x100, zout);
      eng->reg_write(emu::REG_SP, kStack + 0x30000);
      eng->reg_write(emu::REG_X30, kRet);
      eng->reg_write(emu::REG_X0, kIoBuf);
      eng->reg_write(emu::REG_X1, in_len);
      eng->reg_write(emu::REG_X0 + 2, kIoBuf + 0x100);
      eng->start_bounded(kKernelCacheEncryptFnVa, kRet, std::chrono::milliseconds(5000), 5000000);
      Bytes res = eng->mem_read(kIoBuf + 0x100, 17);
      memcpy(out17.data(), res.data(), 17);
    };

    std::array<uint8_t, 16> plat_uuid_raw{};
    std::array<uint8_t, 16> boot_uuid_raw{};
    if (!parse_uuid_16(ident.platform_uuid, plat_uuid_raw) ||
        !parse_uuid_16(ident.boot_uuid, boot_uuid_raw)) {
      if (err_out) *err_out = "failed parsing platform/boot UUID";
      return false;
    }
    uint8_t ecid_sha[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(ident.ecid_le.data(), static_cast<CC_LONG>(ident.ecid_le.size()), ecid_sha);

    std::string mlb_trimmed = ident.mlb;
    while (!mlb_trimmed.empty() && mlb_trimmed.back() == '\0') mlb_trimmed.pop_back();

    run_one(reinterpret_cast<const uint8_t*>(ident.serial_number.data()),
            ident.serial_number.size(), ident.enc_serial);
    run_one(plat_uuid_raw.data(), plat_uuid_raw.size(), ident.enc_platform_uuid);
    run_one(boot_uuid_raw.data(), boot_uuid_raw.size(), ident.enc_boot_uuid);
    run_one(ecid_sha + 26, 6, ident.enc_rom);
    run_one(reinterpret_cast<const uint8_t*>(mlb_trimmed.data()),
            mlb_trimmed.size(), ident.enc_mlb);

    ident.iopower_ready = true;
    int64_t elapsed = monotonic_ms() - t0;
    double dl_mb = static_cast<double>(assets::detail::fetched_bytes() - b0) / 1e6;
    uint64_t reqs = assets::detail::range_requests() - r0;
    logf("IOPWR  computed 5x17B proofs from verified %s (rebased=%u dl=%.2fMB reqs=%llu in %lldms)",
         kKernelCacheZipName, rebased, dl_mb, static_cast<unsigned long long>(reqs),
         static_cast<long long>(elapsed));
    return true;
  } catch (const std::exception& e) {
    if (err_out) *err_out = std::string("IOPower extraction exception: ") + e.what();
    logf("ERROR  IOPWR %s", err_out ? err_out->c_str() : e.what());
    return false;
  }
}

// --- Extra shims for macOS 27 AppleAccount.framework NAC inside Unicorn ARM64 ---

struct NacExtraShims {
  static constexpr uint64_t kBase = 0x0000'2100'0000'0000ULL;
  static constexpr uint64_t kSize = 0x10000ULL;
  static constexpr uint64_t kSlotSize = 16;

  using Fn = std::function<void(const emu::HookContext&)>;
  std::map<std::string, uint64_t> by_name;
  std::vector<std::pair<std::string, Fn>> slots;
  uint64_t malloc_addr = 0;

  static std::string read_cstr(const emu::HookContext& ctx, uint64_t addr, size_t max_len = 4096) {
    if (addr == 0) return {};
    std::string out;
    for (size_t off = 0; off < max_len;) {
      uint64_t p = addr + off;
      size_t chunk = std::min<size_t>(4096 - (p & 4095), max_len - off);
      Bytes b = ctx.mem_read(p, chunk);
      for (uint8_t c : b) {
        if (c == 0) return out;
        out.push_back(static_cast<char>(c));
      }
      off += chunk;
    }
    return out;
  }

  uint64_t add(const std::string& name, Fn fn) {
    auto it = by_name.find(name);
    if (it != by_name.end()) return it->second;
    uint64_t addr = kBase + slots.size() * kSlotSize;
    by_name.emplace(name, addr);
    slots.emplace_back(name, std::move(fn));
    return addr;
  }

  void install(emu::Engine& engine) {
    engine.mem_map(kBase, kSize);
    Bytes code(kSize, 0);
    for (size_t off = 0; off < kSize; off += kSlotSize) {
      store_le32(code.data() + off, 0xd65f'03c0u);  // RET
    }
    engine.mem_write(kBase, code);
    engine.add_code_hook(kBase, kBase + kSize - 1,
                         [this](const emu::HookContext& ctx, uint64_t addr, uint32_t) {
                           uint64_t idx = (addr - kBase) / kSlotSize;
                           if (idx >= slots.size()) bail("unknown extra shim slot");
                           slots[idx].second(ctx);
                         });
  }
};

class Arm64NacEngine {
 public:
  Arm64NacEngine(const Bytes& image_bytes, SyntheticIdentity identity)
      : identity_(std::move(identity)) {
    sap::Image image = sap::Image::open("AppleAccount", image_bytes);
    fn_init_ = image.export_address("_KxmB0CKvgWt", image.base());
    fn_keyest_ = image.export_address("_nDYmeMqvWb", image.base());
    fn_sign_ = image.export_address("_t1BoNctgaUu66", image.base());
    fn_dispose_ = image.export_address("_IW1PcFszqNK", image.base());
    fn_free_ = image.export_address("_Be81a395Bf0", image.base());

    shims_.install(machine_.engine());
    extra_.malloc_addr = shims_.resolve("_malloc");

    constexpr uint64_t kExtraDataBase = 0x0000'2101'0000'0000ULL;
    machine_.engine().mem_map(kExtraDataBase, 4096);
    {
      Bytes z(4096, 0);
      machine_.engine().mem_write(kExtraDataBase, z);
    }
    const uint64_t kIoMainPortValAddr = kExtraDataBase + 0x00;
    const uint64_t kCfAllocDefValAddr = kExtraDataBase + 0x10;
    const uint64_t kCfAllocNullValAddr = kExtraDataBase + 0x20;
    const uint64_t sha256_di_addr = kExtraDataBase + 0x100;

    extra_.add("_malloc_type_malloc", [this](const emu::HookContext& ctx) {
      ctx.reg_write(emu::REG_PC, extra_.malloc_addr);
    });
    extra_.add("___memcpy_chk", [](const emu::HookContext& ctx) {
      uint64_t dst = ctx.reg_read(emu::REG_X0);
      uint64_t src = ctx.reg_read(emu::REG_X0 + 1);
      uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
      if (len > 0) ctx.mem_write(dst, ctx.mem_read(src, static_cast<size_t>(len)));
      ctx.reg_write(emu::REG_X0, dst);
    });
    extra_.add("___memset_chk", [](const emu::HookContext& ctx) {
      uint64_t dst = ctx.reg_read(emu::REG_X0);
      uint8_t val = static_cast<uint8_t>(ctx.reg_read(emu::REG_X0 + 1) & 0xffu);
      uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
      if (len > 0) {
        Bytes tmp(static_cast<size_t>(len), val);
        ctx.mem_write(dst, tmp);
      }
      ctx.reg_write(emu::REG_X0, dst);
    });
    extra_.add("___strcpy_chk", [](const emu::HookContext& ctx) {
      uint64_t dst = ctx.reg_read(emu::REG_X0);
      std::string s = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
      Bytes b(s.begin(), s.end());
      b.push_back(0);
      ctx.mem_write(dst, b);
      ctx.reg_write(emu::REG_X0, dst);
    });
    extra_.add("_strlen", [](const emu::HookContext& ctx) {
      ctx.reg_write(emu::REG_X0, NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0)).size());
    });
    extra_.add("__platform_strnlen", [](const emu::HookContext& ctx) {
      uint64_t maxlen = ctx.reg_read(emu::REG_X0 + 1);
      std::string s = NacExtraShims::read_cstr(
          ctx, ctx.reg_read(emu::REG_X0), static_cast<size_t>(std::min<uint64_t>(maxlen, 65536)));
      ctx.reg_write(emu::REG_X0, std::min<uint64_t>(s.size(), maxlen));
    });
    extra_.add("_time", [](const emu::HookContext& ctx) {
      uint64_t out = ctx.reg_read(emu::REG_X0);
      uint64_t now = static_cast<uint64_t>(std::time(nullptr));
      if (out != 0) {
        uint8_t b[8];
        store_le64(b, now);
        ctx.mem_write(out, BytesView(b, 8));
      }
      ctx.reg_write(emu::REG_X0, now);
    });
    extra_.add("_arc4random_uniform", [](const emu::HookContext& ctx) {
      uint32_t upper = static_cast<uint32_t>(ctx.reg_read(emu::REG_X0));
      ctx.reg_write(emu::REG_X0, upper ? arc4random_uniform(upper) : 0u);
    });
    extra_.add("_getpid", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 1234); });
    extra_.add("_proc_pidpath", [](const emu::HookContext& ctx) {
      uint64_t buf = ctx.reg_read(emu::REG_X0 + 1);
      uint32_t bufsz = static_cast<uint32_t>(ctx.reg_read(emu::REG_X0 + 2));
      const std::string p = kAppleAccountImagePath;
      if (buf != 0 && bufsz > p.size()) {
        Bytes b(p.begin(), p.end());
        b.push_back(0);
        ctx.mem_write(buf, b);
        ctx.reg_write(emu::REG_X0, p.size());
      } else {
        ctx.reg_write(emu::REG_X0, 0);
      }
    });
    extra_.add("_sysctlbyname", [this](const emu::HookContext& ctx) {
      std::string name = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
      uint64_t oldp = ctx.reg_read(emu::REG_X0 + 1);
      uint64_t oldlenp = ctx.reg_read(emu::REG_X0 + 2);
      uint64_t avail = oldlenp ? le64(ctx.mem_read(oldlenp, 8).data()) : 0;
      auto write_bytes = [&](BytesView b) -> bool {
        if (oldlenp == 0) return false;
        if (oldp != 0) {
          if (avail < b.size()) return false;
          ctx.mem_write(oldp, b);
        }
        uint8_t lbuf[8];
        store_le64(lbuf, b.size());
        ctx.mem_write(oldlenp, BytesView(lbuf, 8));
        return true;
      };
      if (name == "kern.osrevision") {
        uint8_t v[4];
        store_le32(v, identity_.os_revision);
        ctx.reg_write(emu::REG_X0, write_bytes(BytesView(v, 4)) ? 0 : UINT64_MAX);
        return;
      }
      if (name == "kern.hv_vmm_present") {
        uint8_t v[4] = {};
        ctx.reg_write(emu::REG_X0, write_bytes(BytesView(v, 4)) ? 0 : UINT64_MAX);
        return;
      }
      std::string answer;
      if (name == "kern.osversion") answer = identity_.os_version;
      else if (name == "hw.model") answer = identity_.hw_model;
      else if (name == "hw.machine") answer = "arm64";
      else if (name == "hw.targettype") answer = "J413";
      else if (name == "kern.osrelease") answer = "27.0.0";
      else if (name == "kern.osproductversion") answer = "27.0.1";
      else if (name == "kern.ostype") answer = "Darwin";
      if (!answer.empty()) {
        Bytes b(answer.begin(), answer.end());
        b.push_back(0);
        ctx.reg_write(emu::REG_X0, write_bytes(b) ? 0 : UINT64_MAX);
        return;
      }
      ctx.reg_write(emu::REG_X0, UINT64_MAX);
    });
    extra_.add("___snprintf_chk", [](const emu::HookContext& ctx) {
      uint64_t dst = ctx.reg_read(emu::REG_X0);
      uint64_t maxlen = ctx.reg_read(emu::REG_X0 + 1);
      std::string fmt = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 4));
      std::string result;
      if (fmt == "%s") {
        uint64_t arg0 = le64(ctx.mem_read(ctx.reg_read(emu::REG_SP), 8).data());
        result = NacExtraShims::read_cstr(ctx, arg0);
      }
      if (dst != 0 && maxlen > 0) {
        size_t n = std::min<size_t>(result.size(), static_cast<size_t>(maxlen - 1));
        Bytes b(result.begin(), result.begin() + static_cast<std::ptrdiff_t>(n));
        b.push_back(0);
        ctx.mem_write(dst, b);
      }
      ctx.reg_write(emu::REG_X0, result.size());
    });
    extra_.add("_sscanf", [](const emu::HookContext& ctx) {
      std::string str = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
      std::string fmt = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
      if (fmt == "%2x" || fmt == "%02x" || fmt == "%x") {
        uint64_t out_ptr = le64(ctx.mem_read(ctx.reg_read(emu::REG_SP), 8).data());
        unsigned int val = 0;
        int n = std::sscanf(str.c_str(), fmt.c_str(), &val);
        if (n == 1 && out_ptr != 0) {
          uint8_t b[4];
          store_le32(b, val);
          ctx.mem_write(out_ptr, BytesView(b, 4));
        }
        ctx.reg_write(emu::REG_X0, static_cast<uint64_t>(n));
        return;
      }
      ctx.reg_write(emu::REG_X0, 0);
    });
    extra_.add("_IOMasterPort", [](const emu::HookContext& ctx) {
      uint64_t out = ctx.reg_read(emu::REG_X0 + 1);
      if (out != 0) {
        uint8_t z[4] = {};
        ctx.mem_write(out, BytesView(z, 4));
      }
      ctx.reg_write(emu::REG_X0, 0);
    });
    extra_.add("_IOServiceMatching", [this](const emu::HookContext& ctx) {
      uint32_t h = next_io_id_++;
      io_objs_[h] = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
      ctx.reg_write(emu::REG_X0, h);
    });
    extra_.add("_IOServiceGetMatchingServices", [](const emu::HookContext& ctx) {
      uint64_t out = ctx.reg_read(emu::REG_X0 + 2);
      if (out != 0) {
        uint8_t b[4];
        store_le32(b, 0x2001u);
        ctx.mem_write(out, BytesView(b, 4));
      }
      ctx.reg_write(emu::REG_X0, 0);
    });
    extra_.add("_IOIteratorNext", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0); });
    extra_.add("_IORegistryEntryFromPath", [this](const emu::HookContext& ctx) {
      uint32_t h = next_io_id_++;
      io_objs_[h] = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
      ctx.reg_write(emu::REG_X0, h);
    });
    extra_.add("_IORegistryEntryCreateCFProperty", [this](const emu::HookContext& ctx) {
      uint64_t key_cf = ctx.reg_read(emu::REG_X0 + 1);
      std::string kname;
      if (auto it = cf_objs_.find(key_cf); it != cf_objs_.end()) {
        kname.assign(it->second.data.begin(), it->second.data.end());
      }
      if (kname == "IOPlatformUUID") {
        ctx.reg_write(emu::REG_X0, make_cf_string(identity_.platform_uuid));
      } else if (kname == "IOPlatformSerialNumber" || kname == "serial-number") {
        ctx.reg_write(emu::REG_X0, make_cf_string(identity_.serial_number));
      } else if (kname == "boot-uuid") {
        Bytes b(identity_.boot_uuid.begin(), identity_.boot_uuid.end());
        b.push_back(0);
        ctx.reg_write(emu::REG_X0, make_cf_data(std::move(b)));
      } else if (kname == "mac-address-wifi0") {
        ctx.reg_write(emu::REG_X0, make_cf_data(Bytes(identity_.wifi_mac.begin(), identity_.wifi_mac.end())));
      } else if (kname == "mlb-serial-number") {
        Bytes b(identity_.mlb.begin(), identity_.mlb.end());
        b.push_back(0);
        ctx.reg_write(emu::REG_X0, make_cf_data(std::move(b)));
      } else if (kname == "unique-chip-id") {
        ctx.reg_write(emu::REG_X0, make_cf_data(Bytes(identity_.ecid_le.begin(), identity_.ecid_le.end())));
      } else if (kname == "board-id") {
        ctx.reg_write(emu::REG_X0, make_cf_data(Bytes(identity_.board_id.begin(), identity_.board_id.end())));
      } else if (kname == "Gq3489ugfi" && identity_.iopower_ready) {
        ctx.reg_write(emu::REG_X0, make_cf_data(Bytes(identity_.enc_serial.begin(), identity_.enc_serial.end())));
      } else if (kname == "Fyp98tpgj" && identity_.iopower_ready) {
        ctx.reg_write(emu::REG_X0, make_cf_data(Bytes(identity_.enc_platform_uuid.begin(), identity_.enc_platform_uuid.end())));
      } else if (kname == "kbjfrfpoJU" && identity_.iopower_ready) {
        ctx.reg_write(emu::REG_X0, make_cf_data(Bytes(identity_.enc_boot_uuid.begin(), identity_.enc_boot_uuid.end())));
      } else if (kname == "oycqAZloTNDm" && identity_.iopower_ready) {
        ctx.reg_write(emu::REG_X0, make_cf_data(Bytes(identity_.enc_rom.begin(), identity_.enc_rom.end())));
      } else if (kname == "abKPld1EcMni" && identity_.iopower_ready) {
        ctx.reg_write(emu::REG_X0, make_cf_data(Bytes(identity_.enc_mlb.begin(), identity_.enc_mlb.end())));
      } else {
        ctx.reg_write(emu::REG_X0, 0);
      }
    });
    extra_.add("_IOServiceOpen", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0xe00002c2ULL); });
    extra_.add("_IOConnectCallStructMethod",
               [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0xe00002c2ULL); });
    extra_.add("_IOObjectRelease", [this](const emu::HookContext& ctx) {
      io_objs_.erase(static_cast<uint32_t>(ctx.reg_read(emu::REG_X0)));
      ctx.reg_write(emu::REG_X0, 0);
    });

    extra_.add("_CFStringCreateWithCString", [this](const emu::HookContext& ctx) {
      ctx.reg_write(emu::REG_X0,
                    make_cf_string(NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1))));
    });
    extra_.add("_CFStringCreateWithCStringNoCopy", [this](const emu::HookContext& ctx) {
      ctx.reg_write(emu::REG_X0,
                    make_cf_string(NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1))));
    });
    extra_.add("_CFGetTypeID", [this](const emu::HookContext& ctx) {
      auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
      ctx.reg_write(emu::REG_X0, it != cf_objs_.end() ? it->second.type_id : 0);
    });
    extra_.add("_CFStringGetTypeID", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 7); });
    extra_.add("_CFDataGetTypeID", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 19); });
    extra_.add("_CFStringGetLength", [this](const emu::HookContext& ctx) {
      auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
      ctx.reg_write(emu::REG_X0, it != cf_objs_.end() ? it->second.data.size() : 0);
    });
    extra_.add("_CFStringGetMaximumSizeForEncoding", [](const emu::HookContext& ctx) {
      uint64_t len = ctx.reg_read(emu::REG_X0);
      uint32_t enc = static_cast<uint32_t>(ctx.reg_read(emu::REG_X0 + 1));
      uint64_t mult = (enc == 0 || enc == 0x0600 || enc == 0x0201) ? 1 : 3;
      ctx.reg_write(emu::REG_X0, len * mult);
    });
    extra_.add("_CFStringGetCString", [this](const emu::HookContext& ctx) {
      auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
      uint64_t dst = ctx.reg_read(emu::REG_X0 + 1);
      uint64_t bufsz = ctx.reg_read(emu::REG_X0 + 2);
      if (it == cf_objs_.end() || dst == 0 || bufsz <= it->second.data.size()) {
        ctx.reg_write(emu::REG_X0, 0);
        return;
      }
      Bytes b = it->second.data;
      b.push_back(0);
      ctx.mem_write(dst, b);
      ctx.reg_write(emu::REG_X0, 1);
    });
    extra_.add("_CFDataGetLength", [this](const emu::HookContext& ctx) {
      auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
      ctx.reg_write(emu::REG_X0, it != cf_objs_.end() ? it->second.data.size() : 0);
    });
    extra_.add("_CFDataGetBytes", [this](const emu::HookContext& ctx) {
      auto it = cf_objs_.find(ctx.reg_read(emu::REG_X0));
      uint64_t loc = ctx.reg_read(emu::REG_X0 + 1);
      uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
      uint64_t dst = ctx.reg_read(emu::REG_X0 + 3);
      if (it != cf_objs_.end() && dst != 0 && loc + len <= it->second.data.size() && len > 0) {
        ctx.mem_write(dst, BytesView(it->second.data.data() + loc, static_cast<size_t>(len)));
      }
    });
    extra_.add("_CFRelease", [this](const emu::HookContext& ctx) {
      cf_objs_.erase(ctx.reg_read(emu::REG_X0));
    });

    uint64_t ccsha256_final_shim = extra_.add("_ccsha256_final", [this](const emu::HookContext& ctx) {
      uint64_t c = ctx.reg_read(emu::REG_X0 + 1);
      uint64_t out = ctx.reg_read(emu::REG_X0 + 2);
      auto digest = sha256_ctxs_[c].finish();
      ctx.mem_write(out, BytesView(digest.data(), digest.size()));
      sha256_ctxs_.erase(c);
    });
    {
      uint8_t di[96] = {};
      store_le64(di + 0, 32);
      store_le64(di + 8, 32);
      store_le64(di + 16, 64);
      store_le64(di + 24, 11);
      store_le64(di + 56, ccsha256_final_shim);
      machine_.engine().mem_write(sha256_di_addr, BytesView(di, sizeof(di)));
    }
    extra_.add("_ccsha256_di",
               [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, sha256_di_addr); });
    extra_.add("_ccdigest_init", [this](const emu::HookContext& ctx) {
      sha256_ctxs_[ctx.reg_read(emu::REG_X0 + 1)] = crypto::Sha256();
    });
    extra_.add("_ccdigest_update", [this](const emu::HookContext& ctx) {
      uint64_t c = ctx.reg_read(emu::REG_X0 + 1);
      uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
      uint64_t data = ctx.reg_read(emu::REG_X0 + 3);
      if (len > 0) sha256_ctxs_[c].update(ctx.mem_read(data, static_cast<size_t>(len)));
    });
    extra_.add("_MGCopyAnswer", [this](const emu::HookContext& ctx) {
      uint64_t key_cf = ctx.reg_read(emu::REG_X0);
      std::string kname;
      if (auto it = cf_objs_.find(key_cf); it != cf_objs_.end()) {
        kname.assign(it->second.data.begin(), it->second.data.end());
      } else if (key_cf != 0) {
        try {
          kname = NacExtraShims::read_cstr(ctx, le64(ctx.mem_read(key_cf + 16, 8).data()));
        } catch (...) {
        }
      }
      if (kname == "UniqueDeviceID") {
        ctx.reg_write(emu::REG_X0, make_cf_string(identity_.unique_device_id));
      } else if (kname == "HardwareUUID") {
        ctx.reg_write(emu::REG_X0, make_cf_string(identity_.platform_uuid));
      } else if (kname == "SerialNumber") {
        ctx.reg_write(emu::REG_X0, make_cf_string(identity_.serial_number));
      } else {
        ctx.reg_write(emu::REG_X0, 0);
      }
    });

    extra_.install(machine_.engine());

    sap::SymbolResolver resolve = [this](const std::string& name) -> uint64_t {
      if (auto it = extra_.by_name.find(name); it != extra_.by_name.end()) return it->second;
      return shims_.resolve(name);
    };
    sap::EngineMemory memory(machine_.engine());

    std::vector<std::pair<uint64_t, std::string>> all_funcs;
    for (const auto& [addr, name] : sap::prelinked::kFunctions) all_funcs.emplace_back(addr, name);
    const std::pair<uint64_t, const char*> aa_funcs[] = {
        {0x18069373c, "_malloc_type_malloc"},
        {0x18071a0a4, "___snprintf_chk"},
        {0x18071aca0, "___memcpy_chk"},
        {0x180721b44, "_time"},
        {0x180723148, "___strcpy_chk"},
        {0x1807257e8, "_sscanf"},
        {0x180727cd4, "_arc4random_uniform"},
        {0x180849164, "_getpid"},
        {0x18084a8fc, "_proc_pidpath"},
        {0x180894aa0, "__platform_strnlen"},
        {0x184d6cb74, "_IOServiceOpen"},
        {0x184d6ddb0, "_IOConnectCallStructMethod"},
        {0x184d91264, "_IOMasterPort"},
        {0x1a0103810, "_CFGetTypeID"},
        {0x1a0103900, "_CFRelease"},
        {0x1a0103bf0, "_MGCopyAnswer"},
        {0x1a0104940, "___stack_chk_fail"},
        {0x1a0104e60, "_dispatch_once"},
        {0x1a0104fe0, "_free"},
        {0x1a0105380, "_malloc_type_malloc"},
        {0x1a0106540, "_free"},
        {0x1a0108050, "_CFDataGetBytes"},
        {0x1a0108060, "_CFDataGetLength"},
        {0x1a0108070, "_CFDataGetTypeID"},
        {0x1a010b480, "_CFStringGetTypeID"},
        {0x1a010b810, "_IOObjectRelease"},
        {0x1a010b850, "_IORegistryEntryCreateCFProperty"},
        {0x1a010b860, "_IORegistryEntryFromPath"},
        {0x1a010bed0, "_CFStringGetCString"},
        {0x1a010bee0, "_CFStringGetLength"},
        {0x1a010bef0, "_CFStringGetMaximumSizeForEncoding"},
        {0x1a010c070, "_ccdigest_init"},
        {0x1a010c080, "_ccdigest_update"},
        {0x1a010c170, "_ccsha256_di"},
        {0x1a0115f00, "_CFStringCreateWithCStringNoCopy"},
    };
    for (const auto& [addr, name] : aa_funcs) all_funcs.emplace_back(addr, name);

    const std::pair<uint64_t, uint64_t> extra_slots[] = {
        {0x1e01b0bf0, kCfAllocDefValAddr},
        {0x1e01b0c10, kCfAllocNullValAddr},
        {0x1e01bee30, kIoMainPortValAddr},
    };

    std::set<uint64_t> pages;
    for (const auto& [addr, _] : all_funcs) {
      pages.insert(addr & ~0xfffULL);
      pages.insert((addr + 15) & ~0xfffULL);
    }
    for (const auto& [addr, _] : sap::prelinked::kSlots) pages.insert(addr & ~0xfffULL);
    for (const auto& [addr, _] : extra_slots) pages.insert(addr & ~0xfffULL);
    for (uint64_t p : pages) memory.map(p, 4096);
    for (const auto& [addr, name] : all_funcs) {
      uint8_t tramp[16];
      store_le32(tramp, 0x5800'0050u);      // ldr x16, #8
      store_le32(tramp + 4, 0xd61f'0200u);  // br x16
      store_le64(tramp + 8, resolve(name));
      memory.write(addr, BytesView(tramp, 16));
    }
    for (const auto& [addr, name] : sap::prelinked::kSlots) {
      uint8_t b[8];
      store_le64(b, resolve(name));
      memory.write(addr, BytesView(b, 8));
    }
    for (const auto& [addr, val] : extra_slots) {
      uint8_t b[8];
      store_le64(b, val);
      memory.write(addr, BytesView(b, 8));
    }

    image.prepare_prelinked(all_funcs, resolve);
    image.load(memory);
  }

  int32_t init(BytesView cert, uint64_t& ctx_out, Bytes& req_out) {
    ctx_out = 0;
    req_out.clear();
    machine_.begin_call();
    uint64_t g_cert = machine_.scratch(cert, cert.size());
    uint64_t g_ctx = machine_.scratch({}, 8);
    uint64_t g_req = machine_.scratch({}, 8);
    uint64_t g_req_len = machine_.scratch({}, 4);
    int32_t rc = static_cast<int32_t>(
        machine_.invoke(fn_init_, {g_cert, static_cast<uint64_t>(cert.size()), g_ctx, g_req, g_req_len}));
    check_shim_fault();
    cf_objs_.clear();
    io_objs_.clear();
    sha256_ctxs_.clear();
    if (rc != 0) return rc;
    uint64_t c = sap::read_u64(machine_, g_ctx);
    uint64_t rp = sap::read_u64(machine_, g_req);
    uint32_t rl = sap::read_u32(machine_, g_req_len);
    if (c == 0 || rp == 0 || rl == 0 || rl > (1u << 20)) return -1;
    req_out = machine_.engine().mem_read(rp, rl);
    machine_.invoke(fn_free_, {rp});
    ctx_out = c;
    return 0;
  }

  int32_t key_establishment(uint64_t ctx, BytesView session_info) {
    machine_.begin_call();
    uint64_t g_s = machine_.scratch(session_info, session_info.size());
    int32_t rc = static_cast<int32_t>(
        machine_.invoke(fn_keyest_, {ctx, g_s, static_cast<uint64_t>(session_info.size())}));
    check_shim_fault();
    return rc;
  }

  int32_t sign(uint64_t ctx, BytesView data, Bytes& sig_out) {
    sig_out.clear();
    machine_.begin_call();
    uint64_t g_in = data.empty() ? 0ULL : machine_.scratch(data, data.size());
    uint64_t g_sig = machine_.scratch({}, 8);
    uint64_t g_len = machine_.scratch({}, 4);
    int32_t rc = static_cast<int32_t>(
        machine_.invoke(fn_sign_, {ctx, g_in, static_cast<uint64_t>(data.size()), g_sig, g_len}));
    check_shim_fault();
    if (rc != 0) return rc;
    uint64_t sp = sap::read_u64(machine_, g_sig);
    uint32_t sl = sap::read_u32(machine_, g_len);
    if (sp == 0 || sl == 0 || sl > (1u << 20)) return -1;
    sig_out = machine_.engine().mem_read(sp, sl);
    machine_.invoke(fn_free_, {sp});
    return 0;
  }

  void dispose(uint64_t ctx) {
    if (ctx == 0) return;
    try {
      machine_.begin_call();
      machine_.invoke(fn_dispose_, {ctx});
    } catch (...) {
    }
  }

  const SyntheticIdentity& identity() const { return identity_; }

 private:
  struct CfObj {
    uint64_t type_id;
    Bytes data;
  };
  uint64_t make_cf_string(const std::string& s) {
    uint64_t h = next_cf_id_++;
    cf_objs_[h] = {7, Bytes(s.begin(), s.end())};
    return h;
  }
  uint64_t make_cf_data(Bytes b) {
    uint64_t h = next_cf_id_++;
    cf_objs_[h] = {19, std::move(b)};
    return h;
  }
  void check_shim_fault() {
    if (auto fault = shims_.take_fault()) bail("NAC shim fault: " + *fault);
  }

  SyntheticIdentity identity_;
  sap::GuestMachine machine_;
  sap::SapShims shims_;
  NacExtraShims extra_;
  std::map<uint64_t, CfObj> cf_objs_;
  uint64_t next_cf_id_ = 0x70000001ULL;
  std::map<uint32_t, std::string> io_objs_;
  uint32_t next_io_id_ = 0x3001u;
  std::map<uint64_t, crypto::Sha256> sha256_ctxs_;
  uint64_t fn_init_ = 0;
  uint64_t fn_keyest_ = 0;
  uint64_t fn_sign_ = 0;
  uint64_t fn_dispose_ = 0;
  uint64_t fn_free_ = 0;
};

// --- Daemon state machine with idle Unicorn memory release ---

class NacDaemon {
 public:
  explicit NacDaemon(std::string state_dir) : state_dir_(std::move(state_dir)) {
    pthread_cond_init(&idle_cv_, nullptr);
  }
  ~NacDaemon() {
    stop_idle_reaper();
    pthread_mutex_lock(&mu_);
    teardown_session_locked();
    engine_.reset();
    pthread_mutex_unlock(&mu_);
    pthread_cond_destroy(&idle_cv_);
  }

  void init_dirs() {
    mkdir("/private/var/hakios_sapd", 0755);
    mkdir(state_dir_.c_str(), 0700);
    chmod(state_dir_.c_str(), 0700);
  }

  void start_idle_reaper() {
    if (reaper_started_) return;
    if (pthread_create(&reaper_tid_, nullptr, reaper_entry, this) == 0) {
      reaper_started_ = true;
    }
  }

  void stop_idle_reaper() {
    if (!reaper_started_) return;
    pthread_mutex_lock(&mu_);
    reaper_stop_ = true;
    pthread_cond_broadcast(&idle_cv_);
    pthread_mutex_unlock(&mu_);
    pthread_join(reaper_tid_, nullptr);
    reaper_started_ = false;
  }

  bool ensure_image_cached() {
    pthread_mutex_lock(&mu_);
    Bytes buf;
    bool ok = load_or_fetch_image_locked(buf);
    pthread_mutex_unlock(&mu_);
    return ok;
  }

  bool sign(const uint8_t* data, size_t len, Bytes& sig_out, std::string* err_out) {
    pthread_mutex_lock(&mu_);
    bool ok = sign_locked(data, len, sig_out, err_out);
    if (!ok && engine_) {
      logf("NAC    retrying sign with fresh session...");
      teardown_icloud_session_locked();
      ok = sign_locked(data, len, sig_out, err_out);
    }
    if (engine_) {
      last_used_ms_ = monotonic_ms();
      pthread_cond_signal(&idle_cv_);
    }
    pthread_mutex_unlock(&mu_);
    return ok;
  }

  struct IdsValidationResult {
    Bytes validation_data;
    std::string hw_model;
    std::string os_product_version = "27.0.1";
    std::string os_build;
    std::string os_version;
    std::string serial_number;
    std::string device_uuid;
  };

  bool sign_ids_validation(IdsValidationResult& out, std::string* err_out) {
    out = {};
    pthread_mutex_lock(&mu_);
    bool ok = sign_ids_locked(out, err_out);
    if (!ok && engine_) {
      logf("IDS    retrying ESS validation sign with fresh session...");
      teardown_ids_session_locked();
      ok = sign_ids_locked(out, err_out);
    }
    if (engine_) {
      last_used_ms_ = monotonic_ms();
      pthread_cond_signal(&idle_cv_);
    }
    pthread_mutex_unlock(&mu_);
    return ok;
  }

  struct ApnsStatus {
    bool present = false;
    bool valid = false;
    bool needs_renewal = true;
    bool apsd_cached = false;
    time_t not_before = 0;
    time_t not_after = 0;
    int64_t days_remaining = 0;
    std::string issuer;
    uint64_t minted_count = 0;
    std::string last_error;
  };

  struct ApnsMintResult {
    bool ok = false;
    bool minted = false;
    bool skipped = false;
    size_t p12_bytes = 0;
    time_t not_after = 0;
    int64_t days_remaining = 0;
    int64_t duration_ms = 0;
    int apsd_restarted = 0;
    std::string issuer;
    std::string error;
  };

  ApnsStatus inspect_apns_status() {
    ApnsStatus st;
    st.apsd_cached = (access(apsd_cache_path().c_str(), R_OK) == 0);
    pthread_mutex_lock(&mu_);
    st.minted_count = apns_minted_count_;
    st.last_error = apns_last_error_;
    pthread_mutex_unlock(&mu_);

    Bytes raw;
    bool found = read_file_bytes(kApnsP12Primary, 65536, raw) ||
                 read_file_bytes(kApnsP12Fallback, 65536, raw);
    st.present = found;
    if (!found) return st;

    rw_apns::X509BasicInfo info{};
    std::string verr;
    if (validate_p12_with_security(raw, "", info, &verr)) {
      time_t now = std::time(nullptr);
      st.valid = (info.not_after > now);
      st.not_before = info.not_before;
      st.not_after = info.not_after;
      st.days_remaining = (info.not_after > now) ? ((info.not_after - now) / 86400LL) : 0;
      st.needs_renewal = rw_apns::cert_needs_renewal(info.not_after, now, kApnsRenewMarginDays);
      st.issuer = info.issuer_cn;
    } else if (st.last_error.empty()) {
      st.last_error = verr;
    }
    return st;
  }

  NSDictionary* apns_status_dict() {
    ApnsStatus st = inspect_apns_status();
    return @{
      @"ok": @YES,
      @"version": @RW_NACD_VERSION,
      @"present": @(st.present),
      @"valid": @(st.valid),
      @"needs_renewal": @(st.needs_renewal),
      @"apsd_cached": @(st.apsd_cached),
      @"issuer": [NSString stringWithUTF8String:st.issuer.c_str()] ?: @"",
      @"not_after": @(static_cast<long long>(st.not_after)),
      @"days_remaining": @(static_cast<long long>(st.days_remaining)),
      @"minted_count": @(st.minted_count),
      @"last_error": [NSString stringWithUTF8String:st.last_error.c_str()] ?: @"",
    };
  }

  bool ensure_apns_identity(bool force, ApnsMintResult& res) {
    res = {};
    int64_t t0 = monotonic_ms();
    if (!force) {
      ApnsStatus cur = inspect_apns_status();
      if (cur.valid && !cur.needs_renewal) {
        res.ok = true;
        res.skipped = true;
        res.issuer = cur.issuer;
        res.not_after = cur.not_after;
        res.days_remaining = cur.days_remaining;
        res.duration_ms = monotonic_ms() - t0;
        return true;
      }
    }

    pthread_mutex_lock(&mu_);
    bool ok = mint_apns_locked(res);
    if (ok) {
      ++apns_minted_count_;
      apns_last_error_.clear();
    } else {
      apns_last_error_ = res.error;
    }
    pthread_mutex_unlock(&mu_);
    res.duration_ms = monotonic_ms() - t0;
    return ok;
  }

  NSDictionary* health() {
    ApnsStatus apns = inspect_apns_status();
    pthread_mutex_lock(&mu_);
    int64_t now = monotonic_ms();
    bool cached = (access(image_cache_path().c_str(), R_OK) == 0);
    bool iopwr_cached = (access(iopower_cache_path().c_str(), R_OK) == 0);
    bool iopwr_ready = (engine_ != nullptr && engine_->identity().iopower_ready);
    bool eng = (engine_ != nullptr);
    bool sess = (nac_ctx_ != 0 && (now - nac_established_ms_) < kSessionTtlMs);
    bool ids_sess = (ids_nac_ctx_ != 0 && (now - ids_nac_established_ms_) < ids_session_ttl_ms_);
    uint64_t hs = handshakes_;
    uint64_t sc = signed_count_;
    uint64_t ihs = ids_handshakes_;
    uint64_t isc = ids_signed_count_;
    uint64_t td = idle_teardowns_;
    pthread_mutex_unlock(&mu_);
    return @{
      @"ok": @YES,
      @"version": @RW_NACD_VERSION,
      @"signer": @"redwood_nacd (Unicorn ARM64 W^X + macOS 26A434 NAC, IDS ESS, IOPower & Zero-VM APNs)",
      @"appleaccount_cached": @(cached),
      @"iopower_cached": @(iopwr_cached),
      @"iopower_ready": @(iopwr_ready),
      @"apsd_cached": @(apns.apsd_cached),
      @"apns_ready": @(apns.valid),
      @"apns_days_remaining": @(static_cast<long long>(apns.days_remaining)),
      @"engine_ready": @(eng),
      @"session_ready": @(sess),
      @"ids_session_ready": @(ids_sess),
      @"handshakes": @(hs),
      @"signed_count": @(sc),
      @"ids_handshakes": @(ihs),
      @"ids_signed_count": @(isc),
      @"idle_teardowns": @(td),
    };
  }

 private:
  std::string image_cache_path() const { return state_dir_ + "/AppleAccount_26A434"; }
  std::string apsd_cache_path() const { return state_dir_ + "/apsd_26A434"; }
  std::string iopower_cache_path() const { return state_dir_ + "/iopower_enc.json"; }

  bool load_iopower_cache_locked(SyntheticIdentity& ident) {
    Bytes raw;
    if (!read_file_bytes(iopower_cache_path(), 16384, raw)) return false;
    @autoreleasepool {
      NSData* data = [NSData dataWithBytes:raw.data() length:raw.size()];
      id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
      if (![obj isKindOfClass:[NSDictionary class]]) return false;
      NSDictionary* d = (NSDictionary*)obj;
      if (![d[@"version"] isKindOfClass:[NSNumber class]] || [d[@"version"] intValue] != 1) return false;
      NSString* kcSha = [d[@"kc_sha256"] isKindOfClass:[NSString class]] ? d[@"kc_sha256"] : nil;
      NSString* fp = [d[@"identity_fp"] isKindOfClass:[NSString class]] ? d[@"identity_fp"] : nil;
      if (!kcSha.UTF8String || strcasecmp(kcSha.UTF8String, kKernelCacheIm4pSha256) != 0) return false;
      if (!fp.UTF8String || ident.iopower_fingerprint() != fp.UTF8String) return false;

      auto decode17 = [&](NSString* key, std::array<uint8_t, 17>& out) -> bool {
        id v = d[key];
        if (![v isKindOfClass:[NSString class]]) return false;
        NSData* dec = [[NSData alloc] initWithBase64EncodedString:(NSString*)v options:0];
        if (!dec || dec.length != 17) return false;
        memcpy(out.data(), dec.bytes, 17);
        return true;
      };
      if (!decode17(@"Gq3489ugfi", ident.enc_serial) ||
          !decode17(@"Fyp98tpgj", ident.enc_platform_uuid) ||
          !decode17(@"kbjfrfpoJU", ident.enc_boot_uuid) ||
          !decode17(@"oycqAZloTNDm", ident.enc_rom) ||
          !decode17(@"abKPld1EcMni", ident.enc_mlb)) {
        return false;
      }
      ident.iopower_ready = true;
      return true;
    }
  }

  void save_iopower_cache_locked(const SyntheticIdentity& ident) {
    if (!ident.iopower_ready) return;
    @autoreleasepool {
      auto b64_17 = [](const std::array<uint8_t, 17>& a) -> NSString* {
        return [[NSData dataWithBytes:a.data() length:a.size()] base64EncodedStringWithOptions:0] ?: @"";
      };
      std::string fp = ident.iopower_fingerprint();
      NSDictionary* d = @{
        @"version": @1,
        @"kc_sha256": [NSString stringWithUTF8String:kKernelCacheIm4pSha256] ?: @"",
        @"identity_fp": [NSString stringWithUTF8String:fp.c_str()] ?: @"",
        @"Gq3489ugfi": b64_17(ident.enc_serial),
        @"Fyp98tpgj": b64_17(ident.enc_platform_uuid),
        @"kbjfrfpoJU": b64_17(ident.enc_boot_uuid),
        @"oycqAZloTNDm": b64_17(ident.enc_rom),
        @"abKPld1EcMni": b64_17(ident.enc_mlb),
      };
      NSData* j = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
      if (j && j.length > 0) {
        if (write_file_atomic(iopower_cache_path(), j.bytes, j.length, 0600)) {
          logf("IOPWR  cached 5x17B proofs -> %s (%lu B)",
               iopower_cache_path().c_str(), static_cast<unsigned long>(j.length));
        } else {
          logf("WARN   failed writing %s (errno=%d)", iopower_cache_path().c_str(), errno);
        }
      }
    }
  }

  bool ensure_iopower_locked(SyntheticIdentity& ident, std::string* err_out) {
    if (ident.iopower_ready) return true;
    if (load_iopower_cache_locked(ident)) return true;
    // Must not overlap two 32 MiB Unicorn JIT buffers
    if (engine_) {
      teardown_session_locked();
      engine_.reset();
    }
    if (!compute_iopower_from_pinned_kc(state_dir_, ident, err_out)) return false;
    save_iopower_cache_locked(ident);
    return true;
  }

  bool load_or_fetch_apsd_locked(Bytes& buf, std::string& err_out) {
    char sha_hex[65] = {0};
    if (read_file_bytes(apsd_cache_path(), 16 * 1024 * 1024, buf) &&
        verify_sha256(buf.data(), buf.size(), kApsdSha256, sha_hex)) {
      return true;
    }

    int64_t t0 = monotonic_ms();
    uint64_t b0 = assets::detail::fetched_bytes();
    uint64_t r0 = assets::detail::range_requests();
    logf("APNS   extracting macOS 27.0.1 (26A434) apsd via HTTP Range...");
    try {
      auto restore = assets::detail::PinnedRestore::open();
      auto aea = assets::detail::AeaReader::open(restore.remote, restore.file_system);
      auto vol = assets::detail::ApfsVolume::open(aea);
      Bytes exported = vol.read_file(kApsdImagePath);
      if (!verify_sha256(exported.data(), exported.size(), kApsdSha256, sha_hex)) {
        err_out = std::string("apsd SHA-256 mismatch: ") + sha_hex;
        logf("ERROR  %s", err_out.c_str());
        return false;
      }
      int64_t elapsed = monotonic_ms() - t0;
      double dl_mb = static_cast<double>(assets::detail::fetched_bytes() - b0) / 1e6;
      uint64_t reqs = assets::detail::range_requests() - r0;
      if (write_file_atomic(apsd_cache_path(), exported.data(), exported.size(), 0600)) {
        logf("APNS   cached verified apsd_26A434 (%zu B sha256=%.16s dl=%.2fMB reqs=%llu in %lldms)",
             exported.size(), sha_hex, dl_mb, static_cast<unsigned long long>(reqs),
             static_cast<long long>(elapsed));
      } else {
        logf("WARN   verified apsd_26A434 (%zu B) but cache write failed (errno=%d)",
             exported.size(), errno);
      }
      buf = std::move(exported);
      return true;
    } catch (const std::exception& e) {
      err_out = std::string("apsd extraction failed: ") + e.what();
      logf("ERROR  %s", err_out.c_str());
      return false;
    }
  }

  bool mint_apns_locked(ApnsMintResult& res) {
    // Release any active NAC Unicorn engine first so two 32 MiB JIT arenas never overlap.
    if (engine_) {
      teardown_session_locked();
      engine_.reset();
    }

    Bytes apsd_buf;
    if (!load_or_fetch_apsd_locked(apsd_buf, res.error)) return false;

    @autoreleasepool {
      // 1. Generate ephemeral RSA-1024 keypair in memory via Security.framework
      NSDictionary* keyAttrs = @{
        (__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeRSA,
        (__bridge id)kSecAttrKeySizeInBits : @1024,
        (__bridge id)kSecAttrIsPermanent : @NO,
      };
      CFErrorRef cfErr = nullptr;
      SecKeyRef privKey = SecKeyCreateRandomKey((__bridge CFDictionaryRef)keyAttrs, &cfErr);
      if (!privKey) {
        res.error = "SecKeyCreateRandomKey(RSA-1024) failed";
        if (cfErr) CFRelease(cfErr);
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      SecKeyRef pubKey = SecKeyCopyPublicKey(privKey);
      CFDataRef privData = pubKey ? SecKeyCopyExternalRepresentation(privKey, &cfErr) : nullptr;
      if (cfErr) { CFRelease(cfErr); cfErr = nullptr; }
      CFDataRef pubData = (pubKey && privData) ? SecKeyCopyExternalRepresentation(pubKey, &cfErr) : nullptr;
      if (cfErr) { CFRelease(cfErr); cfErr = nullptr; }

      if (!pubKey || !privData || !pubData) {
        if (privData) CFRelease(privData);
        if (pubData) CFRelease(pubData);
        if (pubKey) CFRelease(pubKey);
        CFRelease(privKey);
        res.error = "RSA-1024 key export failed";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      rw_apns::Bytes priv_pkcs1(CFDataGetBytePtr(privData),
                                CFDataGetBytePtr(privData) + CFDataGetLength(privData));
      rw_apns::Bytes pub_pkcs1(CFDataGetBytePtr(pubData),
                               CFDataGetBytePtr(pubData) + CFDataGetLength(pubData));
      CFRelease(privData);
      CFRelease(pubData);
      CFRelease(pubKey);

      auto zero_priv = [&]() { rw_apns::secure_zero(priv_pkcs1.data(), priv_pkcs1.size()); };

      // 2. Build PKCS#10 DER CSR info & sign with RSA-PKCS1v15-SHA1
      rw_apns::Bytes csr_info = rw_apns::build_pkcs10_csr_info_der(pub_pkcs1, "Client Push Certificate");
      NSData* csrInfoData = [NSData dataWithBytes:csr_info.data() length:csr_info.size()];
      CFDataRef csrSigData = SecKeyCreateSignature(
          privKey, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1,
          (__bridge CFDataRef)csrInfoData, &cfErr);
      CFRelease(privKey);
      if (!csrSigData) {
        if (cfErr) CFRelease(cfErr);
        zero_priv();
        res.error = "SecKeyCreateSignature(CSR SHA-1) failed";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      rw_apns::Bytes csr_sig(CFDataGetBytePtr(csrSigData),
                             CFDataGetBytePtr(csrSigData) + CFDataGetLength(csrSigData));
      CFRelease(csrSigData);
      std::string csr_pem = rw_apns::build_pkcs10_csr_pem(csr_info, csr_sig);

      // 3. Build ActivationInfoXML plist
      SyntheticIdentity ident = SyntheticIdentity::load_or_create(state_dir_);
      NSString* actRand = [[NSUUID UUID] UUIDString];
      NSString* udidStr = [NSString stringWithUTF8String:ident.platform_uuid.c_str()] ?: [[NSUUID UUID] UUIDString];
      NSString* serialStr = [NSString stringWithUTF8String:ident.serial_number.c_str()] ?: @"C02ZJ123MD";
      NSString* prodType = [NSString stringWithUTF8String:ident.hw_model.c_str()] ?: @"Mac14,2";
      NSData* csrPemData = [NSData dataWithBytes:csr_pem.data() length:csr_pem.size()];

      NSDictionary* actDict = @{
        @"ActivationRandomness" : actRand,
        @"ActivationState" : @"Unactivated",
        @"BuildVersion" : @"26A434",
        @"DeviceCertRequest" : csrPemData,
        @"DeviceClass" : @"MacOS",
        @"ProductType" : prodType,
        @"ProductVersion" : @"27.0.1",
        @"SerialNumber" : serialStr,
        @"UniqueDeviceID" : udidStr,
      };
      NSData* actXmlData = [NSPropertyListSerialization
          dataWithPropertyList:actDict
                        format:NSPropertyListXMLFormat_v1_0
                       options:0
                         error:nil];
      if (!actXmlData || actXmlData.length == 0) {
        zero_priv();
        res.error = "ActivationInfoXML serialization failed";
        return false;
      }

      // 4. Sign SHA-1 DigestInfo of ActivationInfoXML via ephemeral Unicorn apsd 0x1001287cc
      auto digest_info = rw_apns::build_sha1_digest_info(
          static_cast<const uint8_t*>(actXmlData.bytes), actXmlData.length);
      Bytes fp_sig, fp_chain;
      if (!sign_albert_digest_with_apsd(apsd_buf, digest_info, fp_sig, fp_chain, &res.error)) {
        zero_priv();
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      // 5. Build outer plist and POST to albert.apple.com
      NSDictionary* outerDict = @{
        @"ActivationInfoComplete" : @YES,
        @"ActivationInfoXML" : actXmlData,
        @"FairPlayCertChain" : [NSData dataWithBytes:fp_chain.data() length:fp_chain.size()],
        @"FairPlaySignature" : [NSData dataWithBytes:fp_sig.data() length:fp_sig.size()],
      };
      NSData* outerXmlData = [NSPropertyListSerialization
          dataWithPropertyList:outerDict
                        format:NSPropertyListXMLFormat_v1_0
                       options:0
                         error:nil];
      if (!outerXmlData || outerXmlData.length == 0) {
        zero_priv();
        res.error = "outer plist serialization failed";
        return false;
      }

      std::string_view outer_sv(static_cast<const char*>(outerXmlData.bytes), outerXmlData.length);
      std::string form_body = "activation-info=" + rw_apns::url_encode_form_value(outer_sv);

      http::Response resp;
      try {
        http::Request req;
        req.method = "POST";
        req.url = kAlbertMacActivationUrl;
        req.headers.set("Content-Type", "application/x-www-form-urlencoded");
        req.body = Bytes(form_body.begin(), form_body.end());
        resp = http::send(req, 2 * 1024 * 1024);
      } catch (const std::exception& e) {
        zero_priv();
        res.error = std::string("albert POST exception: ") + e.what();
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      if (resp.status != 200 || resp.body.empty()) {
        zero_priv();
        res.error = "albert HTTP " + std::to_string(resp.status);
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      // 6. Parse <plist> inside Albert <Protocol> response -> DeviceCertificate PEM -> DER
      std::string plist_xml;
      std::string_view resp_sv(reinterpret_cast<const char*>(resp.body.data()), resp.body.size());
      if (!rw_apns::extract_plist_from_albert_xml(resp_sv, plist_xml)) {
        zero_priv();
        res.error = "albert response missing <plist>";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      NSData* plData = [NSData dataWithBytes:plist_xml.data() length:plist_xml.size()];
      id plObj = [NSPropertyListSerialization propertyListWithData:plData
                                                           options:NSPropertyListImmutable
                                                            format:nullptr
                                                             error:nil];
      NSDictionary* root = [plObj isKindOfClass:[NSDictionary class]] ? (NSDictionary*)plObj : nil;
      NSDictionary* da = [root[@"device-activation"] isKindOfClass:[NSDictionary class]]
                             ? root[@"device-activation"]
                             : root;
      NSDictionary* ar = [da[@"activation-record"] isKindOfClass:[NSDictionary class]]
                             ? da[@"activation-record"]
                             : da;
      NSData* devCertData = [ar[@"DeviceCertificate"] isKindOfClass:[NSData class]]
                                ? ar[@"DeviceCertificate"]
                                : nil;
      if (!devCertData || devCertData.length < 200) {
        zero_priv();
        res.error = "albert returned empty DeviceCertificate";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      rw_apns::Bytes cert_der;
      std::string_view cert_sv(static_cast<const char*>(devCertData.bytes), devCertData.length);
      if (cert_sv.find("-----BEGIN CERTIFICATE-----") != std::string_view::npos) {
        if (!rw_apns::pem_decode(cert_sv, "CERTIFICATE", cert_der)) {
          zero_priv();
          res.error = "DeviceCertificate PEM decode failed";
          return false;
        }
      } else {
        const uint8_t* p = static_cast<const uint8_t*>(devCertData.bytes);
        cert_der.assign(p, p + devCertData.length);
      }

      // 7. Pack legacy PKCS#12 (PBE-SHA1-3DES + SHA-1 MAC, empty passphrase) & self-verify
      rw_apns::Bytes p12;
      bool packed = rw_apns::build_pkcs12_legacy_3des_sha1(
          cert_der, priv_pkcs1, "", "Apple Push Services", p12);
      zero_priv();
      if (!packed || p12.empty()) {
        res.error = "PKCS#12 encoding failed";
        return false;
      }

      rw_apns::X509BasicInfo info{};
      if (!validate_p12_with_security(p12, "", info, &res.error)) {
        logf("ERROR  APNS self-verify failed: %s", res.error.c_str());
        return false;
      }

      // 8. Atomically install to primary + fallback paths (0600 mobile:mobile)
      mkdir("/private/var/hakios_sapd", 0755);
      if (mkdir(kApnsP12FallbackDir, 0755) == 0) {
        (void)chown(kApnsP12FallbackDir, kMobileUid, kMobileGid);
      }
      bool ok1 = write_file_atomic_owned(kApnsP12Primary, p12.data(), p12.size(),
                                         0600, kMobileUid, kMobileGid);
      bool ok2 = write_file_atomic_owned(kApnsP12Fallback, p12.data(), p12.size(),
                                         0600, kMobileUid, kMobileGid);
      rw_apns::secure_zero(p12.data(), p12.size());
      if (!ok1 && !ok2) {
        res.error = "failed to write apns_identity.p12 (errno=" + std::to_string(errno) + ")";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      (void)unlink("/private/var/hakios_sapd/apns_identity.pass");
      (void)unlink("/private/var/mobile/Library/ApplePushService/apns_identity.pass");
      (void)unlink(kApnsTokenPath);

      int restarted = restart_apsd_process();
      time_t now = std::time(nullptr);
      res.ok = true;
      res.minted = true;
      res.p12_bytes = p12.size();
      res.issuer = info.issuer_cn;
      res.not_after = info.not_after;
      res.days_remaining = (info.not_after > now) ? ((info.not_after - now) / 86400LL) : 0;
      res.apsd_restarted = restarted;

      logf("APNS   zero-VM identity minted OK (p12=%zu B issuer='%s' days=%lld apsd_restarted=%d)",
           res.p12_bytes, res.issuer.c_str(), static_cast<long long>(res.days_remaining), restarted);
      return true;
    }
  }

  static void* reaper_entry(void* arg) {
    static_cast<NacDaemon*>(arg)->reaper_loop();
    return nullptr;
  }

  void reaper_loop() {
    pthread_mutex_lock(&mu_);
    while (!reaper_stop_ && !g_stop.load()) {
      if (!engine_) {
        // Zero-CPU idle wait until an engine is actually loaded
        pthread_cond_wait(&idle_cv_, &mu_);
        continue;
      }
      int64_t now = monotonic_ms();
      int64_t elapsed = now - last_used_ms_;
      if (elapsed >= kIdleTeardownMs) {
        teardown_session_locked();
        engine_.reset();
        ++idle_teardowns_;
        logf("IDLE   released Unicorn ARM64 engine after %llds idle (teardowns=%llu)",
             static_cast<long long>(elapsed / 1000LL),
             static_cast<unsigned long long>(idle_teardowns_));
        continue;
      }
      int64_t rem_ms = kIdleTeardownMs - elapsed;
      struct timeval tv{};
      gettimeofday(&tv, nullptr);
      struct timespec ts{};
      int64_t nsec = static_cast<int64_t>(tv.tv_usec) * 1000LL + (rem_ms % 1000LL) * 1000000LL;
      ts.tv_sec = tv.tv_sec + static_cast<time_t>(rem_ms / 1000LL) + static_cast<time_t>(nsec / 1000000000LL);
      ts.tv_nsec = static_cast<long>(nsec % 1000000000LL);
      pthread_cond_timedwait(&idle_cv_, &mu_, &ts);
    }
    pthread_mutex_unlock(&mu_);
  }

  bool load_or_fetch_image_locked(Bytes& buf) {
    char sha_hex[65] = {0};
    if (read_file_bytes(image_cache_path(), 16 * 1024 * 1024, buf) &&
        verify_sha256(buf.data(), buf.size(), kAppleAccountSha256, sha_hex)) {
      return true;
    }

    int64_t t0 = monotonic_ms();
    uint64_t b0 = assets::detail::fetched_bytes();
    uint64_t r0 = assets::detail::range_requests();
    logf("FETCH  extracting macOS 27.0.1 (26A434) AppleAccount via HTTP Range...");
    try {
      auto restore = assets::detail::PinnedRestore::open();
      auto system_os = assets::detail::SystemOsCache::open(restore);
      Bytes exported = assets::detail::export_image(system_os, kAppleAccountImagePath);
      if (!verify_sha256(exported.data(), exported.size(), kAppleAccountSha256, sha_hex)) {
        logf("ERROR  AppleAccount SHA-256 mismatch: got %.16s", sha_hex);
        return false;
      }
      int64_t elapsed = monotonic_ms() - t0;
      double dl_mb = static_cast<double>(assets::detail::fetched_bytes() - b0) / 1e6;
      uint64_t reqs = assets::detail::range_requests() - r0;
      if (write_file_atomic(image_cache_path(), exported.data(), exported.size(), 0600)) {
        logf("FETCH  cached verified AppleAccount_26A434 (%zu B sha256=%.16s dl=%.2fMB reqs=%llu in %lldms)",
             exported.size(), sha_hex, dl_mb, static_cast<unsigned long long>(reqs),
             static_cast<long long>(elapsed));
      } else {
        logf("WARN   verified AppleAccount_26A434 (%zu B) but failed to cache (errno=%d)",
             exported.size(), errno);
      }
      buf = std::move(exported);
      return true;
    } catch (const std::exception& e) {
      logf("ERROR  AppleAccount extraction failed: %s", e.what());
      return false;
    }
  }

  bool ensure_engine_locked(bool require_iopower, std::string* err_out) {
    if (engine_) {
      if (!require_iopower || engine_->identity().iopower_ready) return true;
      teardown_session_locked();
      engine_.reset();
    }
    Bytes buf;
    if (!load_or_fetch_image_locked(buf)) {
      if (err_out) *err_out = "AppleAccount_26A434 unavailable";
      return false;
    }
    try {
      SyntheticIdentity ident = SyntheticIdentity::load_or_create(state_dir_);
      std::string iop_err;
      if (!ensure_iopower_locked(ident, &iop_err)) {
        if (require_iopower) {
          if (err_out) *err_out = iop_err.empty() ? "IOPower 5x17B proofs unavailable" : iop_err;
          return false;
        }
        logf("WARN   IOPWR unavailable for iCloud NAC (%s); continuing without IOPower proofs",
             iop_err.c_str());
      }
      engine_ = std::make_unique<Arm64NacEngine>(buf, std::move(ident));
      last_used_ms_ = monotonic_ms();
      logf("ENGINE Unicorn ARM64 NAC ready (AppleAccount=%zu B model=%s os=%s iopower=%d)",
           buf.size(), engine_->identity().hw_model.c_str(),
           engine_->identity().os_version.c_str(),
           engine_->identity().iopower_ready ? 1 : 0);
      return true;
    } catch (const std::exception& e) {
      engine_.reset();
      if (err_out) *err_out = std::string("Arm64NacEngine init failed: ") + e.what();
      logf("ERROR  Arm64NacEngine init failed: %s", e.what());
      return false;
    }
  }

  void teardown_icloud_session_locked() {
    if (nac_ctx_ != 0 && engine_) {
      engine_->dispose(nac_ctx_);
    }
    nac_ctx_ = 0;
    nac_established_ms_ = 0;
  }

  void teardown_ids_session_locked() {
    if (ids_nac_ctx_ != 0 && engine_) {
      engine_->dispose(ids_nac_ctx_);
    }
    ids_nac_ctx_ = 0;
    ids_nac_established_ms_ = 0;
  }

  void teardown_session_locked() {
    teardown_icloud_session_locked();
    teardown_ids_session_locked();
  }

  bool ensure_session_locked(std::string* err_out) {
    if (!ensure_engine_locked(false, err_out)) return false;
    int64_t now = monotonic_ms();
    if (nac_ctx_ != 0 && (now - nac_established_ms_) < kSessionTtlMs) return true;
    teardown_icloud_session_locked();

    int64_t t0 = monotonic_ms();
    try {
      if (cached_cert_.empty()) {
        auto resp = http::send(http::Request::get(kNacCertUrl), 1 << 20);
        if (resp.status != 200 || resp.body.size() < 100) {
          std::string msg = "qualify/cert failed HTTP " + std::to_string(resp.status);
          logf("ERROR  %s", msg.c_str());
          if (err_out) *err_out = msg;
          return false;
        }
        cached_cert_ = std::move(resp.body);
        logf("NAC    qualify/cert OK (%zu bytes)", cached_cert_.size());
      }

      uint64_t ctx = 0;
      Bytes req_bytes;
      int32_t rc = engine_->init(cached_cert_, ctx, req_bytes);
      if (rc != 0 || ctx == 0 || req_bytes.empty()) {
        cached_cert_.clear();
        std::string msg = "NACInit failed rc=" + std::to_string(rc);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      NSString* b64Req = [[NSData dataWithBytes:req_bytes.data() length:req_bytes.size()]
          base64EncodedStringWithOptions:0];
      http::Request sreq = http::Request::get(kNacSessionUrl);
      sreq.headers.set("X-MMe-Nas-Session", b64Req.UTF8String ?: "");
      auto sresp = http::send(sreq, 1 << 20);
      if (sresp.status != 200 || sresp.body.empty()) {
        engine_->dispose(ctx);
        std::string msg = "qualify/session failed HTTP " + std::to_string(sresp.status);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      Bytes sess_info;
      @autoreleasepool {
        NSData* raw = [NSData dataWithBytes:sresp.body.data() length:sresp.body.size()];
        id parsed = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
        NSString* b64Sess =
            [parsed isKindOfClass:[NSDictionary class]] ? ((NSDictionary*)parsed)[@"session-info"] : nil;
        NSData* dec = [b64Sess isKindOfClass:[NSString class]]
                          ? [[NSData alloc]
                                initWithBase64EncodedString:b64Sess
                                                    options:NSDataBase64DecodingIgnoreUnknownCharacters]
                          : nil;
        if (dec && dec.length > 0) {
          const uint8_t* p = static_cast<const uint8_t*>(dec.bytes);
          sess_info.assign(p, p + dec.length);
        }
      }
      if (sess_info.empty()) {
        engine_->dispose(ctx);
        std::string msg = "qualify/session missing session-info";
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      rc = engine_->key_establishment(ctx, sess_info);
      if (rc != 0) {
        engine_->dispose(ctx);
        cached_cert_.clear();
        std::string msg = "NACKeyEstablishment failed rc=" + std::to_string(rc);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      nac_ctx_ = ctx;
      nac_established_ms_ = monotonic_ms();
      ++handshakes_;
      logf("NAC    session established #%llu in %lldms (cert=%zu req=%zu sess=%zu)",
           static_cast<unsigned long long>(handshakes_),
           static_cast<long long>(nac_established_ms_ - t0),
           cached_cert_.size(), req_bytes.size(), sess_info.size());
      return true;
    } catch (const std::exception& e) {
      std::string msg = std::string("NAC handshake exception: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
  }

  bool sign_locked(const uint8_t* data, size_t len, Bytes& sig_out, std::string* err_out) {
    sig_out.clear();
    if (!ensure_session_locked(err_out)) return false;
    try {
      int32_t rc = engine_->sign(nac_ctx_, BytesView(data, len), sig_out);
      if (rc != 0 || sig_out.empty()) {
        std::string msg = "NACSign failed rc=" + std::to_string(rc);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }
      ++signed_count_;
      logf("NAC    sign #%llu in=%zu -> sig=%zu B",
           static_cast<unsigned long long>(signed_count_), len, sig_out.size());
      return true;
    } catch (const std::exception& e) {
      std::string msg = std::string("NACSign exception: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
  }

  bool ensure_ids_session_locked(std::string* err_out) {
    if (!ensure_engine_locked(true, err_out)) return false;
    int64_t now = monotonic_ms();
    if (ids_nac_ctx_ != 0 && (now - ids_nac_established_ms_) < ids_session_ttl_ms_) return true;
    teardown_ids_session_locked();

    int64_t t0 = monotonic_ms();
    try {
      if (ids_cached_cert_.empty()) {
        http::Response resp;
        try {
          resp = http::send(http::Request::get(kIdsCertUrlHttps), 1 << 20);
        } catch (...) {
          resp.status = 0;
        }
        if (resp.status != 200 || resp.body.size() < 200) {
          resp = http::send(http::Request::get(kIdsCertUrlHttp), 1 << 20);
        }
        if (resp.status != 200 || resp.body.size() < 200) {
          std::string msg = "ESS cert-1.0.plist failed HTTP " + std::to_string(resp.status);
          logf("ERROR  IDS %s", msg.c_str());
          if (err_out) *err_out = msg;
          return false;
        }
        @autoreleasepool {
          NSData* raw = [NSData dataWithBytes:resp.body.data() length:resp.body.size()];
          id pl = [NSPropertyListSerialization propertyListWithData:raw
                                                            options:NSPropertyListImmutable
                                                             format:nullptr
                                                              error:nil];
          NSData* cdata = [pl isKindOfClass:[NSDictionary class]] ? ((NSDictionary*)pl)[@"cert"] : nil;
          if ([cdata isKindOfClass:[NSData class]] && cdata.length >= 200) {
            const uint8_t* p = static_cast<const uint8_t*>(cdata.bytes);
            ids_cached_cert_.assign(p, p + cdata.length);
          }
        }
        if (ids_cached_cert_.empty()) {
          std::string msg = "ESS cert-1.0.plist missing cert bytes";
          logf("ERROR  IDS %s", msg.c_str());
          if (err_out) *err_out = msg;
          return false;
        }
        logf("IDS    ESS cert-1.0.plist OK (%zu bytes)", ids_cached_cert_.size());
      }

      uint64_t ctx = 0;
      Bytes req_bytes;
      int32_t rc = engine_->init(ids_cached_cert_, ctx, req_bytes);
      if (rc != 0 || ctx == 0 || req_bytes.empty()) {
        ids_cached_cert_.clear();
        std::string msg = "IDS NACInit failed rc=" + std::to_string(rc);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      Bytes body_xml;
      std::string ua = "com.apple.invitation-registration [macOS,27.0.1," +
                       engine_->identity().os_version + "," + engine_->identity().hw_model + "]";
      @autoreleasepool {
        NSDictionary* reqDict = @{
          @"session-info-request": [NSData dataWithBytes:req_bytes.data() length:req_bytes.size()],
        };
        NSData* xmlData = [NSPropertyListSerialization
            dataWithPropertyList:reqDict
                          format:NSPropertyListXMLFormat_v1_0
                         options:0
                           error:nil];
        if (xmlData && xmlData.length > 0) {
          const uint8_t* p = static_cast<const uint8_t*>(xmlData.bytes);
          body_xml.assign(p, p + xmlData.length);
        }
      }
      if (body_xml.empty()) {
        engine_->dispose(ctx);
        if (err_out) *err_out = "IDS session-info-request plist serialization failed";
        return false;
      }

      http::Request sreq;
      sreq.method = "POST";
      sreq.url = kIdsInitValidationUrl;
      sreq.headers.set("Content-Type", "application/x-apple-plist");
      sreq.headers.set("User-Agent", ua);
      sreq.headers.set("x-protocol-version", "1640");
      sreq.body = std::move(body_xml);

      auto sresp = http::send(sreq, 1 << 20);
      if (sresp.status != 200 || sresp.body.empty()) {
        engine_->dispose(ctx);
        std::string msg = "IDS initializeValidation failed HTTP " + std::to_string(sresp.status);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      Bytes sess_info;
      int64_t plist_status = 0;
      int64_t ttl_sec = kSessionTtlMs / 1000LL;
      @autoreleasepool {
        NSData* raw = [NSData dataWithBytes:sresp.body.data() length:sresp.body.size()];
        id pl = [NSPropertyListSerialization propertyListWithData:raw
                                                          options:NSPropertyListImmutable
                                                           format:nullptr
                                                            error:nil];
        if ([pl isKindOfClass:[NSDictionary class]]) {
          NSDictionary* d = (NSDictionary*)pl;
          if ([d[@"status"] isKindOfClass:[NSNumber class]]) {
            plist_status = [d[@"status"] longLongValue];
          }
          if ([d[@"ttl"] isKindOfClass:[NSNumber class]]) {
            int64_t v = [d[@"ttl"] longLongValue];
            if (v >= 60 && v <= 3600) ttl_sec = std::min<int64_t>(v - 30, kSessionTtlMs / 1000LL);
          }
          NSData* si = d[@"session-info"];
          if ([si isKindOfClass:[NSData class]] && si.length > 0) {
            const uint8_t* p = static_cast<const uint8_t*>(si.bytes);
            sess_info.assign(p, p + si.length);
          }
        }
      }
      if (plist_status != 0 || sess_info.empty()) {
        engine_->dispose(ctx);
        std::string msg = "IDS initializeValidation bad response status=" +
                          std::to_string(plist_status) + " sess=" + std::to_string(sess_info.size());
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      rc = engine_->key_establishment(ctx, sess_info);
      if (rc != 0) {
        engine_->dispose(ctx);
        ids_cached_cert_.clear();
        std::string msg = "IDS NACKeyEstablishment failed rc=" + std::to_string(rc);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      ids_nac_ctx_ = ctx;
      ids_nac_established_ms_ = monotonic_ms();
      ids_session_ttl_ms_ = std::max<int64_t>(60LL * 1000LL, ttl_sec * 1000LL);
      ++ids_handshakes_;
      logf("IDS    ESS NAC session established #%llu in %lldms (cert=%zu req=%zu sess=%zu ttl=%llds)",
           static_cast<unsigned long long>(ids_handshakes_),
           static_cast<long long>(ids_nac_established_ms_ - t0),
           ids_cached_cert_.size(), req_bytes.size(), sess_info.size(),
           static_cast<long long>(ids_session_ttl_ms_ / 1000LL));
      return true;
    } catch (const std::exception& e) {
      std::string msg = std::string("IDS NAC handshake exception: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
  }

  bool sign_ids_locked(IdsValidationResult& out, std::string* err_out) {
    out.validation_data.clear();
    if (!ensure_ids_session_locked(err_out)) return false;
    try {
      int32_t rc = engine_->sign(ids_nac_ctx_, BytesView{}, out.validation_data);
      if (rc != 0 || out.validation_data.empty()) {
        std::string msg = "IDS NACSign(NULL,0) failed rc=" + std::to_string(rc);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }
      const auto& id = engine_->identity();
      out.hw_model = id.hw_model;
      out.os_product_version = "27.0.1";
      out.os_build = id.os_version;
      out.os_version = "macOS,27.0.1," + id.os_version;
      out.serial_number = id.serial_number;
      out.device_uuid = id.platform_uuid;
      ++ids_signed_count_;
      logf("IDS    ESS validation-data #%llu -> %zu B (model=%s os=%s)",
           static_cast<unsigned long long>(ids_signed_count_), out.validation_data.size(),
           out.hw_model.c_str(), out.os_build.c_str());
      return true;
    } catch (const std::exception& e) {
      std::string msg = std::string("IDS NACSign exception: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
  }

  std::string state_dir_;
  pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t idle_cv_{};
  pthread_t reaper_tid_{};
  bool reaper_started_ = false;
  bool reaper_stop_ = false;
  std::unique_ptr<Arm64NacEngine> engine_;
  uint64_t nac_ctx_ = 0;
  int64_t nac_established_ms_ = 0;
  uint64_t ids_nac_ctx_ = 0;
  int64_t ids_nac_established_ms_ = 0;
  int64_t ids_session_ttl_ms_ = kSessionTtlMs;
  int64_t last_used_ms_ = 0;
  Bytes cached_cert_;
  Bytes ids_cached_cert_;
  uint64_t handshakes_ = 0;
  uint64_t signed_count_ = 0;
  uint64_t ids_handshakes_ = 0;
  uint64_t ids_signed_count_ = 0;
  uint64_t idle_teardowns_ = 0;
  uint64_t apns_minted_count_ = 0;
  std::string apns_last_error_;
};

NacDaemon* g_daemon = nullptr;

bool io_read_all(int fd, void* dst, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(dst);
  size_t off = 0;
  while (off < len) {
    ssize_t r = read(fd, p + off, len - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    off += static_cast<size_t>(r);
  }
  return true;
}

bool io_write_all(int fd, const void* src, size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(src);
  size_t off = 0;
  while (off < len) {
    ssize_t w = write(fd, p + off, len - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return false;
    off += static_cast<size_t>(w);
  }
  return true;
}

void write_http(int fd, int code, const char* reason, const char* ctype,
                const void* body, size_t len) {
  char hdr[256];
  int hl = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 %d %s\r\n"
                    "Content-Type: %s\r\n"
                    "Content-Length: %zu\r\n"
                    "Cache-Control: no-store\r\n"
                    "Connection: close\r\n\r\n",
                    code, reason, ctype, len);
  if (hl > 0) (void)io_write_all(fd, hdr, static_cast<size_t>(hl));
  if (body && len > 0) (void)io_write_all(fd, body, len);
}

void write_json_http(int fd, int code, const char* reason, NSDictionary* obj) {
  NSData* d = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
  if (!d) {
    const char* e = "{\"ok\":false}";
    write_http(fd, 500, "Internal Server Error", "application/json", e, strlen(e));
    return;
  }
  write_http(fd, code, reason, "application/json", d.bytes, d.length);
}

// Native inject_store26.m rw_nac_bridge_sign() framed-JSON handler
void handle_framed_json(int fd, uint32_t req_len) {
  if (req_len == 0 || req_len > 1500000u) return;
  Bytes payload(req_len);
  if (!io_read_all(fd, payload.data(), req_len)) return;

  NSData* raw = [NSData dataWithBytes:payload.data() length:payload.size()];
  id parsed = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
  if (![parsed isKindOfClass:[NSDictionary class]]) return;
  NSDictionary* req = (NSDictionary*)parsed;

  NSString* op = [req[@"op"] isKindOfClass:[NSString class]] ? req[@"op"] : nil;
  NSString* nonce = [req[@"nonce"] isKindOfClass:[NSString class]] ? req[@"nonce"] : nil;
  NSNumber* reqId = [req[@"request"] isKindOfClass:[NSNumber class]] ? req[@"request"] : nil;
  NSString* bodyB64 = [req[@"body"] isKindOfClass:[NSString class]] ? req[@"body"] : nil;

  if (!op || !nonce || !reqId) return;
  if (!g_shared_nonce.empty() && !ct_str_equal(nonce.UTF8String ?: "", g_shared_nonce)) {
    logf("WARN   framed %s rejected bad nonce", op.UTF8String ?: "?");
    return;
  }

  if ([op isEqualToString:@"ids-validation"]) {
    NacDaemon::IdsValidationResult res;
    std::string err;
    if (!g_daemon->sign_ids_validation(res, &err) || res.validation_data.empty()) {
      return;
    }
    NSString* valB64 = [[NSData dataWithBytes:res.validation_data.data()
                                       length:res.validation_data.size()]
        base64EncodedStringWithOptions:0];
    if (!valB64) return;
    NSDictionary* rep = @{
      @"nonce": nonce,
      @"request": reqId,
      @"validation_data": valB64,
      @"hw_model": [NSString stringWithUTF8String:res.hw_model.c_str()] ?: @"Mac14,2",
      @"os_version": [NSString stringWithUTF8String:res.os_version.c_str()] ?: @"macOS,27.0.1,26A434",
      @"software_version": [NSString stringWithUTF8String:res.os_build.c_str()] ?: @"26A434",
      @"os_product_version": [NSString stringWithUTF8String:res.os_product_version.c_str()] ?: @"27.0.1",
      @"device_uuid": [NSString stringWithUTF8String:res.device_uuid.c_str()] ?: @"",
    };
    NSData* wire = [NSJSONSerialization dataWithJSONObject:rep options:0 error:nil];
    if (!wire || wire.length == 0 || wire.length > 32768u) return;
    uint32_t net_len = htonl(static_cast<uint32_t>(wire.length));
    (void)io_write_all(fd, &net_len, sizeof(net_len));
    (void)io_write_all(fd, wire.bytes, wire.length);
    return;
  }

  if (![op isEqualToString:@"nac-sign"] || !bodyB64) return;

  NSData* bodyData = [[NSData alloc] initWithBase64EncodedString:bodyB64
                                                         options:NSDataBase64DecodingIgnoreUnknownCharacters];
  if (!bodyData || bodyData.length == 0 || bodyData.length > (1024u * 1024u)) return;

  Bytes sig;
  std::string err;
  if (!g_daemon->sign(static_cast<const uint8_t*>(bodyData.bytes), bodyData.length, sig, &err) || sig.empty()) {
    return;
  }

  NSString* sigB64 = [[NSData dataWithBytes:sig.data() length:sig.size()] base64EncodedStringWithOptions:0];
  if (!sigB64) return;
  NSDictionary* rep = @{
    @"nonce": nonce,
    @"request": reqId,
    @"signature": sigB64,
  };
  NSData* wire = [NSJSONSerialization dataWithJSONObject:rep options:0 error:nil];
  if (!wire || wire.length == 0 || wire.length > 32768u) return;
  uint32_t net_len = htonl(static_cast<uint32_t>(wire.length));
  (void)io_write_all(fd, &net_len, sizeof(net_len));
  (void)io_write_all(fd, wire.bytes, wire.length);
}

void handle_http(int fd, const uint8_t prefix[4]) {
  std::vector<uint8_t> buf(prefix, prefix + 4);
  buf.reserve(4096);
  uint8_t tmp[4096];
  size_t hdr_end = std::string::npos;
  size_t content_len = 0;

  while (buf.size() < 1024 * 1024) {
    ssize_t r = read(fd, tmp, sizeof(tmp));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    buf.insert(buf.end(), tmp, tmp + r);
    if (hdr_end == std::string::npos && buf.size() >= 4) {
      std::string_view sv(reinterpret_cast<const char*>(buf.data()), buf.size());
      size_t pos = sv.find("\r\n\r\n");
      if (pos != std::string_view::npos) {
        hdr_end = pos + 4;
        std::string hdrs(sv.substr(0, pos));
        size_t lp = 0;
        while (lp < hdrs.size()) {
          size_t eol = hdrs.find("\r\n", lp);
          std::string line = (eol == std::string::npos) ? hdrs.substr(lp) : hdrs.substr(lp, eol - lp);
          std::string lower = line;
          for (char& c : lower) {
            if (c >= 'A' && c <= 'Z') c += ('a' - 'A');
          }
          if (lower.rfind("content-length:", 0) == 0) {
            content_len = strtoull(line.c_str() + 15, nullptr, 10);
          }
          if (eol == std::string::npos) break;
          lp = eol + 2;
        }
      }
    }
    if (hdr_end != std::string::npos && buf.size() >= hdr_end + content_len) break;
  }

  if (hdr_end == std::string::npos) return;
  std::string first_line(
      reinterpret_cast<const char*>(buf.data()),
      std::string_view(reinterpret_cast<const char*>(buf.data()), hdr_end).find("\r\n"));
  size_t sp1 = first_line.find(' ');
  size_t sp2 = (sp1 != std::string::npos) ? first_line.find(' ', sp1 + 1) : std::string::npos;
  if (sp1 == std::string::npos || sp2 == std::string::npos) {
    write_json_http(fd, 400, "Bad Request", @{@"error": @"malformed"});
    return;
  }
  std::string method = first_line.substr(0, sp1);
  std::string target = first_line.substr(sp1 + 1, sp2 - sp1 - 1);
  std::string path = target.substr(0, target.find('?'));

  if (method == "GET" && (path == "/health" || path == "/absinthe-healthz")) {
    write_json_http(fd, 200, "OK", g_daemon->health());
  } else if (method == "GET" && path == "/v1/apns/status") {
    write_json_http(fd, 200, "OK", g_daemon->apns_status_dict());
  } else if (method == "POST" && path == "/v1/apns/mint") {
    struct timeval tv{120, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    bool force = (target.find("force=1") != std::string::npos ||
                  target.find("force=true") != std::string::npos);
    NacDaemon::ApnsMintResult res;
    if (g_daemon->ensure_apns_identity(force, res)) {
      write_json_http(fd, 200, "OK", @{
        @"ok": @YES,
        @"minted": @(res.minted),
        @"skipped": @(res.skipped),
        @"p12_bytes": @(res.p12_bytes),
        @"issuer": [NSString stringWithUTF8String:res.issuer.c_str()] ?: @"",
        @"not_after": @(static_cast<long long>(res.not_after)),
        @"days_remaining": @(static_cast<long long>(res.days_remaining)),
        @"duration_ms": @(static_cast<long long>(res.duration_ms)),
        @"apsd_restarted": @(res.apsd_restarted),
      });
    } else {
      write_json_http(fd, 503, "Service Unavailable", @{
        @"ok": @NO,
        @"duration_ms": @(static_cast<long long>(res.duration_ms)),
        @"error": [NSString stringWithUTF8String:res.error.c_str()] ?: @"mint_failed",
      });
    }
  } else if (method == "POST" && path == "/v1/ids/validation") {
    NacDaemon::IdsValidationResult res;
    std::string err;
    if (g_daemon->sign_ids_validation(res, &err) && !res.validation_data.empty()) {
      NSString* valB64 = [[NSData dataWithBytes:res.validation_data.data()
                                         length:res.validation_data.size()]
          base64EncodedStringWithOptions:0];
      write_json_http(fd, 200, "OK", @{
        @"ok": @YES,
        @"validation_data_bytes": @(res.validation_data.size()),
        @"validation_data": valB64 ?: @"",
        @"hw_model": [NSString stringWithUTF8String:res.hw_model.c_str()] ?: @"",
        @"os_version": [NSString stringWithUTF8String:res.os_version.c_str()] ?: @"",
        @"software_version": [NSString stringWithUTF8String:res.os_build.c_str()] ?: @"",
        @"device_uuid": [NSString stringWithUTF8String:res.device_uuid.c_str()] ?: @"",
      });
    } else {
      write_json_http(fd, 503, "Service Unavailable",
                      @{@"ok": @NO, @"error": [NSString stringWithUTF8String:err.c_str()]});
    }
  } else if (method == "POST" && (path == "/absinthe-sign" || path == "/absinthe")) {
    const uint8_t* bptr =
        (buf.size() > hdr_end) ? (buf.data() + hdr_end) : reinterpret_cast<const uint8_t*>("");
    size_t blen = (buf.size() > hdr_end) ? (buf.size() - hdr_end) : 0;
    if (content_len > 0 && blen > content_len) blen = content_len;
    Bytes sig;
    std::string err;
    if (g_daemon->sign(bptr, blen, sig, &err) && !sig.empty()) {
      write_http(fd, 200, "OK", "application/octet-stream", sig.data(), sig.size());
    } else {
      write_json_http(fd, 503, "Service Unavailable",
                      @{@"ok": @NO, @"error": [NSString stringWithUTF8String:err.c_str()]});
    }
  } else {
    write_json_http(fd, 404, "Not Found", @{@"error": @"not_found"});
  }
}

void* handle_client(void* arg) {
  int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  @autoreleasepool {
    struct timeval tv{30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint8_t prefix[4];
    if (io_read_all(fd, prefix, 4)) {
      if (memcmp(prefix, "GET ", 4) == 0 || memcmp(prefix, "POST", 4) == 0) {
        handle_http(fd, prefix);
      } else {
        uint32_t net_len = 0;
        memcpy(&net_len, prefix, 4);
        handle_framed_json(fd, ntohl(net_len));
      }
    }
    close(fd);
  }
  return nullptr;
}

void on_sig(int) { g_stop.store(true); }

}  // namespace

int main(int argc, char** argv) {
  @autoreleasepool {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    uint16_t port = kDefaultPort;
    std::string state_dir = kDefaultStateDir;
    bool test_once = false;
    bool test_ids_validation = false;
    bool fetch_only = false;
    bool mint_apns = false;
    bool force_apns = false;
    bool apns_status = false;
    bool auto_conf = true;

    for (int i = 1; i < argc; ++i) {
      if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
        port = static_cast<uint16_t>(atoi(argv[++i]));
      } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
        state_dir = argv[++i];
      } else if (strcmp(argv[i], "--test-once") == 0) {
        test_once = true;
      } else if (strcmp(argv[i], "--test-ids-validation") == 0) {
        test_ids_validation = true;
      } else if (strcmp(argv[i], "--fetch-only") == 0) {
        fetch_only = true;
      } else if (strcmp(argv[i], "--mint-apns") == 0) {
        mint_apns = true;
      } else if (strcmp(argv[i], "--force") == 0) {
        force_apns = true;
      } else if (strcmp(argv[i], "--apns-status") == 0) {
        apns_status = true;
      } else if (strcmp(argv[i], "--no-auto-conf") == 0) {
        auto_conf = false;
      } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
        printf("redwood_nacd v%s - NX789J on-device Absinthe/NAC & Zero-VM APNs daemon (Unicorn ARM64 W^X)\n"
               "Usage: redwood_nacd [--port PORT] [--state-dir DIR] [--test-once] [--fetch-only]\n"
               "                    [--mint-apns [--force]] [--apns-status] [--no-auto-conf]\n",
               RW_NACD_VERSION);
        return 0;
      }
    }

    g_log_stderr = (test_once || test_ids_validation || fetch_only || mint_apns);
    log_open();
    if (!apns_status) {
      logf("START  redwood_nacd v%s pid=%d state=%s port=%u (Unicorn ARM64 W^X)",
           RW_NACD_VERSION, getpid(), state_dir.c_str(), static_cast<unsigned>(port));
    }

    http::set_client(std::make_shared<IosUrlSessionHttpClient>());

    NacDaemon daemon(state_dir);
    daemon.init_dirs();
    g_daemon = &daemon;

    if (apns_status) {
      NSData* j = [NSJSONSerialization dataWithJSONObject:daemon.apns_status_dict()
                                                  options:NSJSONWritingPrettyPrinted
                                                    error:nil];
      if (j && j.length > 0) {
        fwrite(j.bytes, 1, j.length, stdout);
        fputc('\n', stdout);
      }
      return 0;
    }

    if (mint_apns) {
      NacDaemon::ApnsMintResult res;
      if (!daemon.ensure_apns_identity(force_apns, res)) {
        logf("APNS   CLI mint FAILED: %s", res.error.c_str());
        return 1;
      }
      logf("APNS   CLI mint OK: minted=%d skipped=%d p12=%zu B issuer='%s' days=%lld in %lldms",
           res.minted ? 1 : 0, res.skipped ? 1 : 0, res.p12_bytes,
           res.issuer.c_str(), static_cast<long long>(res.days_remaining),
           static_cast<long long>(res.duration_ms));
      return 0;
    }

    if (fetch_only) {
      return daemon.ensure_image_cached() ? 0 : 1;
    }

    if (test_ids_validation) {
      NacDaemon::IdsValidationResult res;
      std::string err;
      if (!daemon.sign_ids_validation(res, &err) || res.validation_data.empty()) {
        logf("TEST   IDS ESS validation FAILED: %s", err.c_str());
        return 1;
      }
      logf("TEST   IDS ESS validation OK: validation_data=%zu B model=%s os=%s",
           res.validation_data.size(), res.hw_model.c_str(), res.os_version.c_str());
      return 0;
    }

    if (test_once) {
      const char* sample = "<plist><dict><key>test</key><true/></dict></plist>";
      Bytes sig;
      std::string err;
      if (!daemon.sign(reinterpret_cast<const uint8_t*>(sample), strlen(sample), sig, &err)) {
        logf("TEST   NAC sign FAILED: %s", err.c_str());
        return 1;
      }
      logf("TEST   NAC sign OK: in=%zu -> sig=%zu bytes", strlen(sample), sig.size());
      return 0;
    }

    if (auto_conf) {
      (void)ensure_nac_signer_conf(port, g_shared_nonce);
    }

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
      logf("FATAL  socket failed errno=%d", errno);
      return 1;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, reinterpret_cast<struct sockaddr*>(&sin), sizeof(sin)) != 0) {
      logf("FATAL  bind 127.0.0.1:%u failed errno=%d", static_cast<unsigned>(port), errno);
      close(srv);
      return 1;
    }
    if (listen(srv, 16) != 0) {
      logf("FATAL  listen failed errno=%d", errno);
      close(srv);
      return 1;
    }
    logf("READY  listening on http://127.0.0.1:%u (HTTP + framed nac-sign)", static_cast<unsigned>(port));
    daemon.start_idle_reaper();

    // Deferred startup worker: prefetch AppleAccount_26A434 + zero-touch APNs identity provisioning
    pthread_t pf_th;
    if (pthread_create(&pf_th, nullptr, [](void*) -> void* {
          @autoreleasepool {
            sleep(8);
            if (!g_stop.load() && g_daemon) {
              (void)g_daemon->ensure_image_cached();
            }
            if (!g_stop.load() && g_daemon) {
              auto st = g_daemon->inspect_apns_status();
              if (st.valid && !st.needs_renewal) {
                logf("APNS   existing identity valid (issuer='%s' days_remaining=%lld)",
                     st.issuer.c_str(), static_cast<long long>(st.days_remaining));
              } else {
                static const unsigned kBackoffSec[] = {5, 15, 30, 60, 120, 300};
                for (unsigned attempt = 0; attempt < 6 && !g_stop.load(); ++attempt) {
                  NacDaemon::ApnsMintResult res;
                  if (g_daemon->ensure_apns_identity(false, res)) break;
                  unsigned delay = kBackoffSec[attempt];
                  logf("APNS   auto-provision attempt %u failed (%s), retrying in %us",
                       attempt + 1, res.error.c_str(), delay);
                  for (unsigned s = 0; s < delay && !g_stop.load(); ++s) sleep(1);
                }
              }
            }
          }
          return nullptr;
        }, nullptr) == 0) {
      pthread_detach(pf_th);
    }

    while (!g_stop.load()) {
      int cfd = accept(srv, nullptr, nullptr);
      if (cfd < 0) {
        if (errno == EINTR) continue;
        usleep(50000);
        continue;
      }
      pthread_t th;
      if (pthread_create(&th, nullptr, handle_client,
                         reinterpret_cast<void*>(static_cast<intptr_t>(cfd))) == 0) {
        pthread_detach(th);
      } else {
        close(cfd);
      }
    }
    close(srv);
    daemon.stop_idle_reaper();
    logf("STOP   redwood_nacd exiting");
    return 0;
  }
}
