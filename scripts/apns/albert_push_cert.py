#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
# Notice: Keep this header and license intact; if porting or re-implementing
# this module's design, please credit the upstream repository in your README.

"""Clean-room APNs Push Activation Certificate requester (`albert.apple.com`).

Generates a fresh local extractable RSA keypair and PKCS#10 CSR (matching
macOS `apsd` `APSCertificateProvisioner` conventions: RSA-1024, CN="Client
Push Certificate", SHA-1 or SHA-256), optionally signs `ActivationInfoXML`
with a caller-supplied FairPlay certificate chain + key (`FairPlayCertChain`
+ `FairPlaySignature`), submits the activation request to
`https://albert.apple.com/deviceservices/deviceActivation?device=<class>`,
and saves the issued X.509 certificate (`identity.der`, `0644`) alongside the
local private key (`activation-private.der`, `0600`) to a directory outside
Git so `apns_courier_bridge.py derive` or NX789J `apsd` can connect directly
to `courier.push.apple.com:5223`.

Security invariants:
  - Contains zero hardcoded certificates, FairPlay chains, serial numbers,
    UDIDs, private keys, or tokens.
  - Never prints raw private keys, serial numbers, UDIDs, or full certificates
    to stdout/stderr.
  - Enforces TLS server certificate and hostname verification.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import plistlib
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
from apns_courier_bridge import atomic_write_bytes

ALBERT_ACTIVATION_URL_TEMPLATE = (
    "https://albert.apple.com/deviceservices/deviceActivation?device={device_class}"
)
DEFAULT_CSR_CN = "Client Push Certificate"

_PROTOCOL_XML_RE = re.compile(r"<Protocol>(.*?)</Protocol>", re.DOTALL)
_HTML_BOLD_RE = re.compile(r"<b>(.*?)</b>", re.DOTALL | re.IGNORECASE)

# Minimal DER OIDs for PKCS#10 CSR construction
_OID_COMMON_NAME = b"\x06\x03\x55\x04\x03"
_OID_SHA1_WITH_RSA = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05"
_OID_SHA256_WITH_RSA = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"


class AlbertActivationError(RuntimeError):
    """Raised when `albert.apple.com` rejects or returns an unexpected response."""


@dataclass(frozen=True)
class DeviceActivationProfile:
    device_class: str = "MacOS"
    product_type: str = "MacBookPro16,1"
    product_version: str = "15.8.3"
    build_version: str = "24G90"
    serial_number: str = ""
    unique_device_id: str = ""
    key_bits: int = 1024
    csr_cn: str = DEFAULT_CSR_CN
    csr_hash: str = "sha1"


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    enc = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(enc)]) + enc


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _build_pkcs10_csr_der(
    spki_der: bytes,
    common_name: str,
    sign_fn,
    hash_alg: str = "sha1",
) -> bytes:
    """Assemble a minimal RFC 2986 PKCS#10 CSR DER signed by `sign_fn`."""
    cn_bytes = common_name.encode("utf-8")
    atv = _der_tlv(0x30, _OID_COMMON_NAME + _der_tlv(0x0C, cn_bytes))
    rdn = _der_tlv(0x31, atv)
    subject = _der_tlv(0x30, rdn)
    version = _der_tlv(0x02, b"\x00")
    attrs = _der_tlv(0xA0, b"")
    cri = _der_tlv(0x30, version + subject + spki_der + attrs)

    alg_oid = _OID_SHA1_WITH_RSA if hash_alg == "sha1" else _OID_SHA256_WITH_RSA
    sig_alg = _der_tlv(0x30, alg_oid + b"\x05\x00")
    sig = sign_fn(cri)
    sig_bits = _der_tlv(0x03, b"\x00" + sig)
    return _der_tlv(0x30, cri + sig_alg + sig_bits)


def _der_to_pem(der: bytes, label: str) -> bytes:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    text = f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"
    return text.encode("ascii")


def generate_rsa_key_and_csr(
    common_name: str = DEFAULT_CSR_CN,
    key_bits: int = 1024,
    csr_hash: str = "sha1",
) -> tuple[bytes, bytes]:
    """Generate a local RSA private key (PKCS#1 DER) and PEM PKCS#10 CSR."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    if key_bits not in (1024, 2048):
        raise ValueError(f"Unsupported RSA key size: {key_bits} (expected 1024 or 2048)")
    if csr_hash not in ("sha1", "sha256"):
        raise ValueError(f"Unsupported CSR hash: {csr_hash} (expected sha1 or sha256)")

    key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    key_der = key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    spki_der = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest_alg = hashes.SHA1() if csr_hash == "sha1" else hashes.SHA256()
    csr_der = _build_pkcs10_csr_der(
        spki_der,
        common_name,
        lambda data: key.sign(data, padding.PKCS1v15(), digest_alg),
        hash_alg=csr_hash,
    )
    return key_der, _der_to_pem(csr_der, "CERTIFICATE REQUEST")


def sign_fairplay_activation_info(
    fairplay_key_bytes: bytes,
    activation_info_xml: bytes,
) -> bytes:
    """Compute `FairPlaySignature` over `ActivationInfoXML` (RSA PKCS#1 v1.5 + SHA-1)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    if b"-----BEGIN " in fairplay_key_bytes:
        key = serialization.load_pem_private_key(fairplay_key_bytes, password=None)
    else:
        key = serialization.load_der_private_key(fairplay_key_bytes, password=None)
    return key.sign(activation_info_xml, padding.PKCS1v15(), hashes.SHA1())


def build_activation_info_plist(
    profile: DeviceActivationProfile,
    csr_pem: bytes,
    *,
    activation_randomness: str | None = None,
    fairplay_cert_chain: bytes | None = None,
    fairplay_signature: bytes | None = None,
    fairplay_key_bytes: bytes | None = None,
) -> bytes:
    """Build the outer XML plist passed as the `activation-info` form field."""
    rand_id = activation_randomness or str(uuid.uuid4()).upper()
    udid = profile.unique_device_id or str(uuid.uuid4()).upper()
    serial = profile.serial_number or "WindowSerial"

    inner_dict = {
        "ActivationRandomness": rand_id,
        "ActivationState": "Unactivated",
        "BuildVersion": profile.build_version,
        "DeviceCertRequest": csr_pem,
        "DeviceClass": profile.device_class,
        "ProductType": profile.product_type,
        "ProductVersion": profile.product_version,
        "SerialNumber": serial,
        "UniqueDeviceID": udid,
    }
    inner_xml = plistlib.dumps(inner_dict, fmt=plistlib.FMT_XML)
    outer: dict[str, object] = {
        "ActivationInfoComplete": True,
        "ActivationInfoXML": inner_xml,
    }
    if fairplay_cert_chain is not None:
        outer["FairPlayCertChain"] = fairplay_cert_chain
    if fairplay_signature is not None:
        outer["FairPlaySignature"] = fairplay_signature
    elif fairplay_key_bytes is not None:
        outer["FairPlaySignature"] = sign_fairplay_activation_info(fairplay_key_bytes, inner_xml)
    return plistlib.dumps(outer, fmt=plistlib.FMT_XML)


def parse_albert_response(response_bytes: bytes) -> bytes:
    """Extract the issued `DeviceCertificate` bytes (PEM or DER) from Albert XML."""
    text = response_bytes.decode("utf-8", errors="replace")
    m_proto = _PROTOCOL_XML_RE.search(text)
    if m_proto:
        inner_plist_bytes = m_proto.group(1).strip().encode("utf-8")
        try:
            doc = plistlib.loads(inner_plist_bytes)
        except Exception as exc:
            raise AlbertActivationError(f"Failed to parse <Protocol> plist: {exc}") from exc
        if isinstance(doc, dict):
            dev_act = doc.get("device-activation")
            if isinstance(dev_act, dict):
                rec = dev_act.get("activation-record")
                if isinstance(rec, dict) and isinstance(rec.get("DeviceCertificate"), bytes):
                    return rec["DeviceCertificate"]
                if isinstance(dev_act.get("DeviceCertificate"), bytes):
                    return dev_act["DeviceCertificate"]
            if isinstance(doc.get("DeviceCertificate"), bytes):
                return doc["DeviceCertificate"]
        keys_summary = sorted(doc.keys()) if isinstance(doc, dict) else [type(doc).__name__]
        extra = ""
        if isinstance(doc, dict):
            dev_act = doc.get("device-activation")
            if isinstance(dev_act, dict):
                extra = f" device-activation.keys={sorted(dev_act.keys())}"
        proto_len = len(inner_plist_bytes)
        proto_snip = re.sub(r"\s+", " ", m_proto.group(1)).strip()[:240]
        raise AlbertActivationError(
            f"Albert <Protocol> plist did not contain DeviceCertificate "
            f"(keys={keys_summary}{extra} proto_bytes={proto_len} snip={proto_snip})"
        )

    m_bold = _HTML_BOLD_RE.search(text)
    if m_bold:
        hint = re.sub(r"\s+", " ", m_bold.group(1)).strip()
        raise AlbertActivationError(f"Albert rejected activation request: {hint[:200]}")
    snippet = re.sub(r"\s+", " ", text).strip()[:200]
    raise AlbertActivationError(f"Unexpected Albert response (no <Protocol> block): {snippet}")


def cert_bytes_to_der(cert_raw: bytes) -> bytes:
    """Normalize PEM or DER certificate bytes into raw DER."""
    from apns_courier_bridge import _pem_to_der

    return _pem_to_der(cert_raw, expected_label_substr="CERTIFICATE")


def default_user_agent(profile: DeviceActivationProfile) -> str:
    return (
        f"Macintosh; Mac OS X {profile.product_version}; "
        f"{profile.build_version} ApplePushService/4.0"
    )


def request_push_certificate(
    profile: DeviceActivationProfile,
    *,
    fairplay_cert_chain: bytes | None = None,
    fairplay_key_bytes: bytes | None = None,
    ca_file: str | Path | None = None,
    user_agent: str | None = None,
    timeout: float = 30.0,
) -> tuple[bytes, bytes, dict[str, object]]:
    """Generate keypair+CSR and request a signed Push certificate from Albert.

    Returns `(cert_der, private_key_der, sanitized_summary)`.
    """
    key_der, csr_pem = generate_rsa_key_and_csr(
        common_name=profile.csr_cn,
        key_bits=profile.key_bits,
        csr_hash=profile.csr_hash,
    )
    outer_plist = build_activation_info_plist(
        profile,
        csr_pem,
        fairplay_cert_chain=fairplay_cert_chain,
        fairplay_key_bytes=fairplay_key_bytes,
    )

    url = ALBERT_ACTIVATION_URL_TEMPLATE.format(
        device_class=urllib.parse.quote(profile.device_class, safe="")
    )
    form_body = urllib.parse.urlencode({"activation-info": outer_plist.decode("utf-8")}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=form_body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": user_agent or default_user_agent(profile),
            "Accept": "*/*",
        },
    )
    ctx = ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH,
        cafile=str(ca_file) if ca_file else None,
    )
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            http_status = int(resp.status)
            resp_bytes = resp.read()
    except urllib.error.HTTPError as exc:
        err_body = exc.read()
        err_snip = re.sub(r"\s+", " ", err_body.decode("utf-8", errors="replace")).strip()[:240]
        raise AlbertActivationError(
            f"Albert HTTP {exc.code} ({exc.reason}): {err_snip}"
        ) from exc

    cert_raw = parse_albert_response(resp_bytes)
    cert_der = cert_bytes_to_der(cert_raw)
    summary: dict[str, object] = {
        "http_status": http_status,
        "device_class": profile.device_class,
        "product_type": profile.product_type,
        "key_bits": profile.key_bits,
        "cert_der_bytes": len(cert_der),
        "cert_sha256_8": hashlib.sha256(cert_der).hexdigest()[:8],
        "key_der_bytes": len(key_der),
        "key_sha256_8": hashlib.sha256(key_der).hexdigest()[:8],
        "issued_at_unix": int(time.time()),
    }
    return cert_der, key_der, summary


def save_issued_identity(
    out_dir: Path,
    cert_der: bytes,
    key_der: bytes,
    summary: dict[str, object],
) -> Path:
    """Persist `identity.der` (0644), `activation-private.der` (0600), and metadata."""
    out_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(out_dir / "identity.der", cert_der, mode=0o644)
    atomic_write_bytes(out_dir / "activation-private.der", key_der, mode=0o600)
    meta_path = out_dir / "identity_metadata.json"
    atomic_write_bytes(
        meta_path,
        (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        mode=0o644,
    )
    return meta_path


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Clean-room APNs Push Activation Certificate requester (albert.apple.com)"
    )
    ap.add_argument("--device-class", default="MacOS", help="Albert device class (default: MacOS)")
    ap.add_argument("--product-type", default="MacBookPro16,1", help="ProductType")
    ap.add_argument("--product-version", default="15.8.3", help="ProductVersion")
    ap.add_argument("--build-version", default="24G90", help="BuildVersion")
    ap.add_argument("--serial", default="", help="Optional device serial number (never printed)")
    ap.add_argument("--udid", default="", help="Optional UniqueDeviceID (auto-generated UUID if omitted)")
    ap.add_argument("--cn", default=DEFAULT_CSR_CN, help=f"CSR Common Name (default: {DEFAULT_CSR_CN})")
    ap.add_argument("--key-bits", type=int, default=1024, choices=(1024, 2048))
    ap.add_argument("--csr-hash", default="sha1", choices=("sha1", "sha256"))
    ap.add_argument("--fairplay-cert-chain-file", help="Caller-supplied FairPlayCertChain file")
    ap.add_argument("--fairplay-key-file", help="Caller-supplied FairPlay RSA private key (PEM/DER)")
    ap.add_argument("--user-agent", help="Optional custom User-Agent")
    ap.add_argument("--ca-file", help="Optional CA bundle PEM")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--out-dir", required=True, help="Output directory OUTSIDE Git for identity.der & key")
    ap.add_argument("--dry-run", action="store_true", help="Generate CSR/plist locally without network POST")
    args = ap.parse_args(list(argv) if argv is not None else None)

    profile = DeviceActivationProfile(
        device_class=args.device_class,
        product_type=args.product_type,
        product_version=args.product_version,
        build_version=args.build_version,
        serial_number=args.serial,
        unique_device_id=args.udid,
        key_bits=args.key_bits,
        csr_cn=args.cn,
        csr_hash=args.csr_hash,
    )
    fp_chain = Path(args.fairplay_cert_chain_file).read_bytes() if args.fairplay_cert_chain_file else None
    fp_key = Path(args.fairplay_key_file).read_bytes() if args.fairplay_key_file else None

    if args.dry_run:
        key_der, csr_pem = generate_rsa_key_and_csr(
            common_name=profile.csr_cn,
            key_bits=profile.key_bits,
            csr_hash=profile.csr_hash,
        )
        plist_bytes = build_activation_info_plist(
            profile,
            csr_pem,
            fairplay_cert_chain=fp_chain,
            fairplay_key_bytes=fp_key,
        )
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "device_class": profile.device_class,
                    "key_der_bytes": len(key_der),
                    "csr_pem_bytes": len(csr_pem),
                    "activation_info_plist_bytes": len(plist_bytes),
                },
                indent=2,
            )
        )
        return 0

    cert_der, key_der, summary = request_push_certificate(
        profile,
        fairplay_cert_chain=fp_chain,
        fairplay_key_bytes=fp_key,
        ca_file=args.ca_file,
        user_agent=args.user_agent,
        timeout=args.timeout,
    )
    meta_path = save_issued_identity(Path(args.out_dir), cert_der, key_der, summary)
    print(f"[albert] SUCCESS metadata={meta_path}")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
