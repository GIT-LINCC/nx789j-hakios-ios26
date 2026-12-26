// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
//
// Host unit tests (ASan+UBSan) for userland/rw_apns_crypto.h:
//   1. PKCS#10 RSA-1024 SHA-1 CSR generation verified with OpenSSL X509_REQ_verify
//   2. RFC 7292 legacy PKCS#12 (PBE-SHA1-3DES + SHA-1 MAC) verified with OpenSSL PKCS12_parse
//      for both empty passphrase ("") and non-empty passphrase, verifying key-cert modulus match,
//      friendlyName, localKeyID, and exact OpenSSL CLI interoperability
//   3. X.509 DER validity (UTCTime & GeneralizedTime) and Issuer CN parser + renewal threshold
//   4. Albert <Protocol> XML extractor & URL form percent-encoder
//   5. Malformed/truncated DER resilience (no crashes / UB / OOB reads)

#include "../../userland/rw_apns_crypto.h"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

using namespace rw_apns;

static EVP_PKEY* make_rsa1024() {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  assert(ctx != nullptr);
  assert(EVP_PKEY_keygen_init(ctx) == 1);
  assert(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024) == 1);
  EVP_PKEY* pkey = nullptr;
  assert(EVP_PKEY_keygen(ctx, &pkey) == 1);
  EVP_PKEY_CTX_free(ctx);
  return pkey;
}

static Bytes export_rsa_pub_pkcs1(EVP_PKEY* pkey) {
  const RSA* rsa = EVP_PKEY_get0_RSA(pkey);
  assert(rsa != nullptr);
  int n = i2d_RSAPublicKey(rsa, nullptr);
  assert(n > 0);
  Bytes out(static_cast<size_t>(n));
  uint8_t* p = out.data();
  assert(i2d_RSAPublicKey(rsa, &p) == n);
  return out;
}

static Bytes export_rsa_priv_pkcs1(EVP_PKEY* pkey) {
  const RSA* rsa = EVP_PKEY_get0_RSA(pkey);
  assert(rsa != nullptr);
  int n = i2d_RSAPrivateKey(rsa, nullptr);
  assert(n > 0);
  Bytes out(static_cast<size_t>(n));
  uint8_t* p = out.data();
  assert(i2d_RSAPrivateKey(rsa, &p) == n);
  return out;
}

static Bytes sign_sha1_pkcs1(EVP_PKEY* pkey, const Bytes& msg) {
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  assert(md != nullptr);
  assert(EVP_DigestSignInit(md, nullptr, EVP_sha1(), nullptr, pkey) == 1);
  assert(EVP_DigestSignUpdate(md, msg.data(), msg.size()) == 1);
  size_t sig_len = 0;
  assert(EVP_DigestSignFinal(md, nullptr, &sig_len) == 1);
  Bytes sig(sig_len);
  assert(EVP_DigestSignFinal(md, sig.data(), &sig_len) == 1);
  sig.resize(sig_len);
  EVP_MD_CTX_free(md);
  return sig;
}

static Bytes make_self_signed_cert_der(EVP_PKEY* pkey, const char* issuer_cn, long days) {
  X509* x = X509_new();
  assert(x != nullptr);
  X509_set_version(x, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(x), 0x123456);
  X509_gmtime_adj(X509_getm_notBefore(x), -60);
  X509_gmtime_adj(X509_getm_notAfter(x), days * 86400L);
  X509_set_pubkey(x, pkey);
  X509_NAME* name = X509_get_subject_name(x);
  X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("US"), -1, -1, 0);
  X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("Apple Inc."), -1, -1, 0);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(issuer_cn), -1, -1, 0);
  X509_set_issuer_name(x, name);
  assert(X509_sign(x, pkey, EVP_sha256()) > 0);
  int n = i2d_X509(x, nullptr);
  assert(n > 0);
  Bytes der(static_cast<size_t>(n));
  uint8_t* p = der.data();
  assert(i2d_X509(x, &p) == n);
  X509_free(x);
  return der;
}

static void test_csr_and_pkcs12() {
  EVP_PKEY* pkey = make_rsa1024();
  Bytes pub_pkcs1 = export_rsa_pub_pkcs1(pkey);
  Bytes priv_pkcs1 = export_rsa_priv_pkcs1(pkey);

  // 1. CSR build + OpenSSL verify
  Bytes csr_info = build_pkcs10_csr_info_der(pub_pkcs1, "Client Push Certificate");
  Bytes sig = sign_sha1_pkcs1(pkey, csr_info);
  std::string csr_pem = build_pkcs10_csr_pem(csr_info, sig);

  Bytes csr_der_roundtrip;
  assert(pem_decode(csr_pem, "CERTIFICATE REQUEST", csr_der_roundtrip));
  const unsigned char* rp = csr_der_roundtrip.data();
  X509_REQ* req = d2i_X509_REQ(nullptr, &rp, static_cast<long>(csr_der_roundtrip.size()));
  assert(req != nullptr);
  EVP_PKEY* req_pub = X509_REQ_get0_pubkey(req);
  assert(req_pub != nullptr);
  assert(X509_REQ_verify(req, req_pub) == 1);
  assert(EVP_PKEY_eq(pkey, req_pub) == 1);
  X509_REQ_free(req);
  printf("  [PASS] PKCS#10 RSA-1024 SHA-1 CSR verified by OpenSSL (%zu B PEM)\n", csr_pem.size());

  // 2. Legacy PKCS#12 (empty passphrase & non-empty passphrase)
  Bytes cert_der = make_self_signed_cert_der(pkey, "Apple iPhone Device CA", 365);

  for (const char* pass : {"", "test-pass-123"}) {
    Bytes p12;
    assert(build_pkcs12_legacy_3des_sha1(cert_der, priv_pkcs1, pass, "Apple Push Services", p12));
    assert(p12.size() >= 128 && p12.size() <= 65536);

    const unsigned char* p12p = p12.data();
    PKCS12* pkcs12 = d2i_PKCS12(nullptr, &p12p, static_cast<long>(p12.size()));
    assert(pkcs12 != nullptr);
    assert(PKCS12_verify_mac(pkcs12, pass, -1) == 1);
    assert(PKCS12_verify_mac(pkcs12, "wrong-pass", -1) == 0);

    EVP_PKEY* out_key = nullptr;
    X509* out_cert = nullptr;
    STACK_OF(X509)* out_ca = nullptr;
    assert(PKCS12_parse(pkcs12, pass, &out_key, &out_cert, &out_ca) == 1);
    assert(out_key != nullptr && out_cert != nullptr);
    assert(EVP_PKEY_eq(pkey, out_key) == 1);
    assert(X509_check_private_key(out_cert, out_key) == 1);

    // Check localKeyID & friendlyName on cert
    int alias_len = 0;
    const unsigned char* alias = X509_alias_get0(out_cert, &alias_len);
    assert(alias != nullptr && std::string(reinterpret_cast<const char*>(alias), alias_len) == "Apple Push Services");
    int keyid_len = 0;
    const unsigned char* keyid = X509_keyid_get0(out_cert, &keyid_len);
    assert(keyid != nullptr && keyid_len == 20);

    if (pass[0] == '\0') {
      // Also verify OpenSSL CLI accepts it cleanly with empty passphrase
      std::ofstream f("/tmp/test_rw_apns.p12", std::ios::binary);
      f.write(reinterpret_cast<const char*>(p12.data()), static_cast<std::streamsize>(p12.size()));
      f.close();
      int rc = std::system("openssl pkcs12 -in /tmp/test_rw_apns.p12 -passin pass: -noout -info >/dev/null 2>&1");
      std::remove("/tmp/test_rw_apns.p12");
      assert(rc == 0);
    }

    EVP_PKEY_free(out_key);
    X509_free(out_cert);
    sk_X509_pop_free(out_ca, X509_free);
    PKCS12_free(pkcs12);
    printf("  [PASS] RFC 7292 PKCS#12 (PBE-SHA1-3DES + SHA-1 MAC, pass='%s', %zu B) verified\n",
           pass, p12.size());
  }

  // 3. X.509 validity & Issuer CN parser (UTCTime and GeneralizedTime)
  X509BasicInfo info{};
  assert(parse_x509_basic_info(cert_der.data(), cert_der.size(), info));
  assert(info.issuer_cn == "Apple iPhone Device CA");
  time_t now = std::time(nullptr);
  assert(info.not_before <= now + 10);
  assert(info.not_after > now + 350 * 86400L);
  assert(!cert_needs_renewal(info.not_after, now, 30));
  assert(cert_needs_renewal(now + 20 * 86400L, now, 30));
  assert(cert_needs_renewal(now - 10, now, 30));
  assert(cert_needs_renewal(0, now, 30));

  // GeneralizedTime (year 2055)
  Bytes cert_gen_der = make_self_signed_cert_der(pkey, "Future CA", 365L * 30L);
  X509BasicInfo ginfo{};
  assert(parse_x509_basic_info(cert_gen_der.data(), cert_gen_der.size(), ginfo));
  assert(ginfo.issuer_cn == "Future CA");
  assert(ginfo.not_after > now + 29L * 365L * 86400L);
  printf("  [PASS] X.509 UTCTime & GeneralizedTime parser + 30-day renewal threshold verified\n");

  EVP_PKEY_free(pkey);
}

static void test_albert_helpers_and_fuzz() {
  // DigestInfo prefix + SHA-1
  auto di = build_sha1_digest_info(reinterpret_cast<const uint8_t*>("abc"), 3);
  assert(di[0] == 0x30 && di[1] == 0x21 && di[14] == 0x14);
  // SHA1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
  assert(di[15] == 0xa9 && di[16] == 0x99 && di[34] == 0x9d);

  // URL percent-encoding
  assert(url_encode_form_value("A-z_0.9~ !+<>/") == "A-z_0.9~%20%21%2B%3C%3E%2F");

  // Albert <Protocol> plist extractor
  std::string pl;
  assert(extract_plist_from_albert_xml(
      "<Document><Protocol><plist version=\"1.0\"><dict/></plist></Protocol></Document>", pl));
  assert(pl == "<plist version=\"1.0\"><dict/></plist>");
  assert(!extract_plist_from_albert_xml("<Document>no plist</Document>", pl));
  assert(!extract_plist_from_albert_xml("<plist>unterminated", pl));

  // PEM decode malformed inputs
  Bytes der;
  assert(!pem_decode("garbage", "CERTIFICATE", der));
  assert(!pem_decode("-----BEGIN CERTIFICATE-----\n!!!invalid!!!\n-----END CERTIFICATE-----", "CERTIFICATE", der));

  // Truncated / fuzzed X.509 DER inputs
  const uint8_t bad_cases[][8] = {
      {0x30, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
      {0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00},
      {0x30, 0x03, 0x30, 0x01, 0x02, 0x00, 0x00, 0x00},
      {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
  };
  X509BasicInfo info{};
  assert(!parse_x509_basic_info(nullptr, 0, info));
  for (const auto& bc : bad_cases) {
    assert(!parse_x509_basic_info(bc, sizeof(bc), info));
  }
  printf("  [PASS] Albert XML/URL/DigestInfo helpers & malformed DER fuzz cases verified\n");
}

int main() {
  printf("=== Running rw_apns_crypto host unit tests ===\n");
  test_csr_and_pkcs12();
  test_albert_helpers_and_fuzz();
  printf("ALL_TESTS_PASSED\n");
  return 0;
}
