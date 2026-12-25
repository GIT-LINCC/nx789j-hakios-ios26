#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
# Notice: Keep this header and license intact; if porting or re-implementing
# this module's design, please credit the upstream repository in your README.

"""Clean-room APNs Courier client & NX789J on-device token bridge.

Implements the observed Apple Push Notification service (APNs) device-side
Courier binary framing protocol over TLS (`courier.push.apple.com:5223`,
ALPN `apns-security-v3`) without bundling any certificates, private keys, or
device tokens.

Modes:
  A. `derive`       -- Authenticate with your own device's activation X.509
                       certificate and matching RSA private key, mint/reuse a
                       base token, derive topic-scoped token(s), and optionally
                       inject into NX789J `/private/var/hakios_sapd/apns_token.txt`.
  B. `import-token` -- Validate an existing APNs hex token from your own device
                       and inject it into NX789J via `scripts/host/hot.py`,
                       verifying with `redwood_bio_ctl apns-token status`.
  C. `listen`       -- Subscribe to a topic, maintain keepalive, receive and
                       acknowledge notification frames, record sanitized JSONL
                       events, and invoke an optional forwarding hook for
                       Stage-2 on-device `apsd` relay integration.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from typing import Callable, Iterable, Sequence

# ---------------------------------------------------------------------------
# Protocol constants (Observed Courier binary frame specification)
# ---------------------------------------------------------------------------

DEFAULT_COURIER_HOST = "courier.push.apple.com"
DEFAULT_COURIER_PORT = 5223
COURIER_ALPN = "apns-security-v3"

MAX_FRAME_BODY_BYTES = 1024 * 1024  # 1 MiB safety cap
MAX_FIELD_VALUE_BYTES = 65535       # u16 field length limit

CMD_CONNECT = 7
CMD_CONNECT_ACK = 8
CMD_FILTER = 9
CMD_MESSAGE = 10
CMD_RECEIPT = 11
CMD_KEEPALIVE = 12
CMD_KEEPALIVE_ACK = 13
CMD_SCOPED_TOKEN_REQUEST = 17
CMD_SCOPED_TOKEN_RESPONSE = 18
CMD_SET_STATE = 20

DEFAULT_TOPICS = (
    "com.apple.apsd",
    "com.apple.akd",
    "com.apple.icloud.fmfd",
)

DEVICE_APNS_TOKEN_PATH = "/private/var/hakios_sapd/apns_token.txt"
DEVICE_BIO_CTL_PATH = "/redwood/bin/redwood_bio_ctl"
TOKEN_MIN_HEX_LEN = 64
TOKEN_MAX_HEX_LEN = 128


class CourierProtocolError(RuntimeError):
    """Raised when a Courier wire frame or server status violates expectations."""


# ---------------------------------------------------------------------------
# Token validation, redaction & safe atomic persistence
# ---------------------------------------------------------------------------


def normalize_apns_token_hex(raw: str) -> str:
    """Validate and normalize a 64..128 even-length hex APNs token to lowercase."""
    if not isinstance(raw, str):
        raise ValueError("APNs token must be a string")
    cleaned = raw.strip()
    if len(cleaned) < TOKEN_MIN_HEX_LEN or len(cleaned) > TOKEN_MAX_HEX_LEN:
        raise ValueError(
            f"APNs token hex length must be between {TOKEN_MIN_HEX_LEN} and "
            f"{TOKEN_MAX_HEX_LEN} characters (got {len(cleaned)})"
        )
    if len(cleaned) % 2 != 0:
        raise ValueError("APNs token hex length must be even")
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("APNs token contains non-hexadecimal characters") from exc
    return cleaned.lower()


def redact_token_hex(token_hex: str) -> str:
    """Return a non-secret summary (length, bytes, first4..last4, sha256 prefix)."""
    norm = normalize_apns_token_hex(token_hex)
    digest8 = hashlib.sha256(bytes.fromhex(norm)).hexdigest()[:8]
    return (
        f"len={len(norm)} bytes={len(norm) // 2} "
        f"preview={norm[:4]}...{norm[-4:]} sha256_8={digest8}"
    )


def topic_sha1(topic: str) -> bytes:
    """Compute the 20-byte SHA-1 topic identifier used by Courier frames."""
    if not topic or not topic.strip():
        raise ValueError("Topic must be a non-empty string")
    return hashlib.sha1(topic.encode("utf-8")).digest()


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes to `path` via a sibling temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            try:
                os.fsync(fp.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def save_state_dir(
    state_dir: Path,
    topic: str,
    base_token: bytes,
    scoped_token: bytes,
) -> Path:
    """Persist binary tokens (`0600`) and non-secret `metadata.json` atomically."""
    state_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(state_dir / "base-token.bin", base_token, mode=0o600)
    atomic_write_bytes(state_dir / "scoped-token.bin", scoped_token, mode=0o600)
    meta = {
        "topic": topic,
        "topic_sha1": topic_sha1(topic).hex(),
        "base_token_bytes": len(base_token),
        "base_token_sha256": hashlib.sha256(base_token).hexdigest(),
        "scoped_token_bytes": len(scoped_token),
        "scoped_token_sha256": hashlib.sha256(scoped_token).hexdigest(),
        "updated_at_unix": int(time.time()),
    }
    meta_path = state_dir / "metadata.json"
    atomic_write_bytes(
        meta_path,
        (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        mode=0o644,
    )
    return meta_path


# ---------------------------------------------------------------------------
# Courier binary frame codec
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CourierFrame:
    command: int
    fields: tuple[tuple[int, bytes], ...]

    def get_field(self, field_id: int) -> bytes | None:
        for fid, val in self.fields:
            if fid == field_id:
                return val
        return None

    def get_fields(self, field_id: int) -> list[bytes]:
        return [val for fid, val in self.fields if fid == field_id]


def encode_frame(command: int, fields: Sequence[tuple[int, bytes]]) -> bytes:
    """Serialize a Courier command frame (`u8 cmd || u32be len || TLV fields`)."""
    if not (0 <= command <= 0xFF):
        raise ValueError(f"Courier command out of range: {command}")
    body = bytearray()
    for field_id, value in fields:
        if not (0 <= field_id <= 0xFFFF):
            raise ValueError(f"Courier field_id out of range: {field_id}")
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise TypeError(f"Courier field {field_id} value must be bytes-like")
        raw = bytes(value)
        if len(raw) > MAX_FIELD_VALUE_BYTES:
            raise ValueError(
                f"Courier field {field_id} exceeds {MAX_FIELD_VALUE_BYTES} bytes ({len(raw)})"
            )
        body.extend(struct.pack(">HH", field_id, len(raw)))
        body.extend(raw)
        if len(body) > MAX_FRAME_BODY_BYTES:
            raise ValueError(f"Courier frame body exceeds {MAX_FRAME_BODY_BYTES} bytes")
    return struct.pack(">BI", command, len(body)) + bytes(body)


def decode_frame_body(command: int, body: bytes) -> CourierFrame:
    """Parse TLV fields from a Courier frame body."""
    if not (0 <= command <= 0xFF):
        raise CourierProtocolError(f"Invalid command byte: {command}")
    if len(body) > MAX_FRAME_BODY_BYTES:
        raise CourierProtocolError(f"Frame body too large: {len(body)} > {MAX_FRAME_BODY_BYTES}")
    fields: list[tuple[int, bytes]] = []
    pos = 0
    total = len(body)
    while pos < total:
        if pos + 4 > total:
            raise CourierProtocolError(f"Truncated TLV header at offset {pos}/{total}")
        field_id, field_len = struct.unpack_from(">HH", body, pos)
        pos += 4
        if pos + field_len > total:
            raise CourierProtocolError(
                f"Truncated TLV payload for field {field_id}: need {field_len}, have {total - pos}"
            )
        fields.append((field_id, body[pos : pos + field_len]))
        pos += field_len
    return CourierFrame(command=command, fields=tuple(fields))


def decode_frame(raw: bytes) -> tuple[CourierFrame, bytes]:
    """Decode one Courier frame from a byte buffer, returning `(frame, remainder)`."""
    if len(raw) < 5:
        raise CourierProtocolError(f"Frame header truncated ({len(raw)} < 5 bytes)")
    command, body_len = struct.unpack_from(">BI", raw, 0)
    if body_len > MAX_FRAME_BODY_BYTES:
        raise CourierProtocolError(f"Frame body length {body_len} exceeds {MAX_FRAME_BODY_BYTES}")
    end = 5 + body_len
    if len(raw) < end:
        raise CourierProtocolError(f"Frame body truncated ({len(raw) - 5} < {body_len} bytes)")
    frame = decode_frame_body(command, raw[5:end])
    return frame, raw[end:]


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Connection closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def read_frame(sock: socket.socket) -> CourierFrame:
    """Read and decode one complete Courier frame from a stream socket."""
    hdr = _recv_exact(sock, 5)
    command, body_len = struct.unpack(">BI", hdr)
    if body_len > MAX_FRAME_BODY_BYTES:
        raise CourierProtocolError(f"Incoming frame body {body_len} exceeds {MAX_FRAME_BODY_BYTES}")
    body = _recv_exact(sock, body_len) if body_len else b""
    return decode_frame_body(command, body)


# ---------------------------------------------------------------------------
# Nonce construction & Activation identity (DER/PEM + RSA-SHA1 PKCS#1 v1.5)
# ---------------------------------------------------------------------------


def build_connect_nonce(
    timestamp_ms: int | None = None,
    rand_bytes: bytes | None = None,
) -> bytes:
    """Build the 17-byte Connect nonce: `0x00 || u64be(unix_ms) || 8 random bytes`."""
    ts = int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms)
    if ts < 0 or ts >= (1 << 64):
        raise ValueError(f"timestamp_ms out of u64 range: {ts}")
    rb = secrets.token_bytes(8) if rand_bytes is None else bytes(rand_bytes)
    if len(rb) != 8:
        raise ValueError(f"Nonce random suffix must be 8 bytes (got {len(rb)})")
    return b"\x00" + struct.pack(">Q", ts) + rb


def _pem_to_der(raw: bytes, expected_label_substr: str = "CERTIFICATE") -> bytes:
    """Convert a PEM block to raw DER bytes; pass through if already DER."""
    if b"-----BEGIN " not in raw:
        return raw
    lines = raw.decode("ascii", errors="strict").splitlines()
    b64_lines: list[str] = []
    in_block = False
    for line in lines:
        s = line.strip()
        if s.startswith("-----BEGIN "):
            if expected_label_substr and expected_label_substr not in s:
                continue
            in_block = True
            continue
        if s.startswith("-----END "):
            if in_block:
                break
            continue
        if in_block and s:
            b64_lines.append(s)
    if not b64_lines:
        raise ValueError(f"No PEM block matching '{expected_label_substr}' found")
    return base64.b64decode("".join(b64_lines), validate=True)


def _sign_rsa_pkcs1v15_sha1(private_key_bytes: bytes, payload: bytes) -> bytes:
    """Sign `payload` using RSA PKCS#1 v1.5 + SHA-1 (cryptography or openssl CLI)."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        if b"-----BEGIN " in private_key_bytes:
            key = serialization.load_pem_private_key(private_key_bytes, password=None)
        else:
            key = serialization.load_der_private_key(private_key_bytes, password=None)
        return key.sign(payload, padding.PKCS1v15(), hashes.SHA1())
    except ImportError:
        pass

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise RuntimeError(
            "RSA signing requires either Python 'cryptography' package or 'openssl' CLI on PATH"
        )
    key_is_pem = b"-----BEGIN " in private_key_bytes
    with tempfile.TemporaryDirectory(prefix="apns_sign_") as td:
        key_path = Path(td) / ("key.pem" if key_is_pem else "key.der")
        atomic_write_bytes(key_path, private_key_bytes, mode=0o600)
        cmd = [openssl_bin, "dgst", "-sha1", "-sign", str(key_path)]
        if not key_is_pem:
            cmd.extend(["-keyform", "DER"])
        proc = subprocess.run(cmd, input=payload, capture_output=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"openssl RSA-SHA1 signing failed (rc={proc.returncode}): "
                f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
            )
        return proc.stdout


@dataclass
class ActivationIdentity:
    """Device activation X.509 certificate (DER) + signer callable."""

    cert_der: bytes
    signer: Callable[[bytes], bytes]

    @classmethod
    def from_files(cls, cert_path: str | Path, key_path: str | Path) -> "ActivationIdentity":
        cert_raw = Path(cert_path).read_bytes()
        key_raw = Path(key_path).read_bytes()
        cert_der = _pem_to_der(cert_raw, expected_label_substr="CERTIFICATE")
        if not cert_der:
            raise ValueError("Activation certificate file is empty")
        if not key_raw:
            raise ValueError("Activation private key file is empty")
        return cls(
            cert_der=cert_der,
            signer=lambda data: _sign_rsa_pkcs1v15_sha1(key_raw, data),
        )


# ---------------------------------------------------------------------------
# Courier protocol client
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CourierNotification:
    destination_token: bytes
    topic_hash: bytes
    payload_raw: bytes
    message_id: bytes
    payload_json: object | None


class CourierClient:
    """Clean-room client for APNs Courier binary protocol over TLS or injected socket."""

    def __init__(self, sock: socket.socket, identity: ActivationIdentity):
        self._sock = sock
        self._identity = identity
        self.base_token: bytes | None = None

    @classmethod
    def connect(
        cls,
        identity: ActivationIdentity,
        host: str = DEFAULT_COURIER_HOST,
        port: int = DEFAULT_COURIER_PORT,
        ca_file: str | Path | None = None,
        timeout: float = 30.0,
        existing_base_token: bytes | None = None,
    ) -> "CourierClient":
        ctx = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH,
            cafile=str(ca_file) if ca_file else None,
        )
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        try:
            ctx.set_alpn_protocols([COURIER_ALPN])
        except NotImplementedError:
            pass

        raw_sock = socket.create_connection((host, port), timeout=timeout)
        try:
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            tls_sock.settimeout(timeout)
        except BaseException:
            raw_sock.close()
            raise

        client = cls(tls_sock, identity)
        try:
            client.handshake(existing_base_token=existing_base_token)
        except BaseException:
            client.close()
            raise
        return client

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self) -> "CourierClient":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def _send_frame(self, command: int, fields: Sequence[tuple[int, bytes]]) -> None:
        self._sock.sendall(encode_frame(command, fields))

    def handshake(
        self,
        existing_base_token: bytes | None = None,
        nonce: bytes | None = None,
    ) -> bytes:
        """Perform Connect (7) -> ConnectAck (8) handshake and return base token."""
        fresh_nonce = build_connect_nonce() if nonce is None else nonce
        sig = self._identity.signer(fresh_nonce)
        fields: list[tuple[int, bytes]] = []
        if existing_base_token is not None:
            fields.append((1, bytes(existing_base_token)))
        fields.extend(
            [
                (2, b"\x01"),
                (5, struct.pack(">I", 65)),
                (12, self._identity.cert_der),
                (13, fresh_nonce),
                (14, b"\x01\x01" + sig),
                (16, struct.pack(">H", 11)),
            ]
        )
        self._send_frame(CMD_CONNECT, fields)

        ack = read_frame(self._sock)
        if ack.command != CMD_CONNECT_ACK:
            raise CourierProtocolError(f"Expected ConnectAck ({CMD_CONNECT_ACK}), got {ack.command}")
        status_b = ack.get_field(1)
        if not status_b or status_b != b"\x00":
            code = status_b[0] if status_b else -1
            raise CourierProtocolError(f"Courier Connect rejected with status={code}")

        minted = ack.get_field(3)
        if minted is not None:
            self.base_token = minted
        elif existing_base_token is not None:
            self.base_token = bytes(existing_base_token)
        else:
            raise CourierProtocolError("ConnectAck omitted base token (field 3) on fresh connect")
        return self.base_token

    def request_scoped_token(self, topic: str) -> bytes:
        """Send ScopedTokenRequest (17) and verify ScopedTokenResponse (18)."""
        if not self.base_token:
            raise CourierProtocolError("Cannot request scoped token before handshake")
        want_hash = topic_sha1(topic)
        self._send_frame(
            CMD_SCOPED_TOKEN_REQUEST,
            [
                (1, self.base_token),
                (2, want_hash),
            ],
        )
        while True:
            resp = read_frame(self._sock)
            if resp.command != CMD_SCOPED_TOKEN_RESPONSE:
                continue
            status_b = resp.get_field(1)
            if not status_b or status_b != b"\x00":
                code = status_b[0] if status_b else -1
                raise CourierProtocolError(
                    f"ScopedTokenResponse for '{topic}' failed with status={code}"
                )
            got_hash = resp.get_field(3)
            if got_hash != want_hash:
                raise CourierProtocolError("ScopedTokenResponse topic SHA-1 mismatch")
            scoped = resp.get_field(2)
            if not scoped:
                raise CourierProtocolError("ScopedTokenResponse missing scoped token (field 2)")
            return scoped

    def keepalive(self) -> None:
        """Send KeepAlive (12) and wait for KeepAliveAck (13)."""
        self._send_frame(CMD_KEEPALIVE, [])
        while True:
            frame = read_frame(self._sock)
            if frame.command == CMD_KEEPALIVE_ACK:
                return

    def subscribe(self, topic: str) -> None:
        """Send Filter (9), SetState (20), and confirm session with KeepAlive (12/13)."""
        if not self.base_token:
            raise CourierProtocolError("Cannot subscribe before handshake")
        self._send_frame(
            CMD_FILTER,
            [
                (1, self.base_token),
                (2, topic_sha1(topic)),
            ],
        )
        self._send_frame(
            CMD_SET_STATE,
            [
                (1, b"\x01"),
                (2, struct.pack(">I", 0x7FFFFFFF)),
            ],
        )
        self.keepalive()

    def send_receipt(self, destination_token: bytes, message_id: bytes) -> None:
        """Send Receipt (11) acknowledging delivery of a matching notification."""
        self._send_frame(
            CMD_RECEIPT,
            [
                (1, destination_token),
                (4, message_id),
                (8, b"\x00"),
            ],
        )

    def wait_for_notification(
        self,
        topic: str,
        expected_scoped_token: bytes | None = None,
        timeout: float = 120.0,
        acknowledge: bool = True,
    ) -> CourierNotification:
        """Wait for one matching Notification (10) frame; ignore unrelated frames."""
        want_hash = topic_sha1(topic)
        deadline = time.monotonic() + timeout
        old_timeout = self._sock.gettimeout()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"Timed out waiting for notification on topic '{topic}'")
                self._sock.settimeout(remaining)
                frame = read_frame(self._sock)
                if frame.command == CMD_KEEPALIVE:
                    self._send_frame(CMD_KEEPALIVE_ACK, [])
                    continue
                if frame.command != CMD_MESSAGE:
                    continue
                dest_tok = frame.get_field(1) or b""
                got_hash = frame.get_field(2) or b""
                payload_raw = frame.get_field(3) or b""
                msg_id = frame.get_field(4) or b""
                if got_hash != want_hash:
                    continue
                if expected_scoped_token is not None and dest_tok != expected_scoped_token:
                    continue
                if acknowledge and msg_id:
                    self.send_receipt(dest_tok, msg_id)
                parsed_json: object | None = None
                try:
                    parsed_json = json.loads(payload_raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed_json = None
                return CourierNotification(
                    destination_token=dest_tok,
                    topic_hash=got_hash,
                    payload_raw=payload_raw,
                    message_id=msg_id,
                    payload_json=parsed_json,
                )
        finally:
            try:
                self._sock.settimeout(old_timeout)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Device injection via scripts/host/hot.py
# ---------------------------------------------------------------------------


def default_hot_py_path() -> Path:
    return Path(__file__).resolve().parents[1] / "host" / "hot.py"


def inject_token_via_hot(
    token_hex: str,
    *,
    hot_py: Path | None = None,
    port: str | None = None,
    via_ctl: bool = False,
    dry_run: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess] | None = None,
) -> dict[str, object]:
    """Safely write a validated APNs token to NX789J and verify with `redwood_bio_ctl`.

    By default, writes the token to a `0600` temporary file and pushes it via
    `hot.py push ... /private/var/hakios_sapd/apns_token.txt --mode 0644` so the
    secret token never appears in host or device process command-line arguments.
    Use `via_ctl=True` to invoke `redwood_bio_ctl apns-token set <hex>` directly.
    """
    norm = normalize_apns_token_hex(token_hex)
    summary = redact_token_hex(norm)
    hot_script = Path(hot_py) if hot_py is not None else default_hot_py_path()
    exec_fn = runner or (
        lambda cmd: subprocess.run(cmd, capture_output=True, text=True, check=False)
    )

    base_cmd = [sys.executable, str(hot_script)]
    if port:
        base_cmd.extend(["--port", port])

    if dry_run:
        return {
            "dry_run": True,
            "method": "via_ctl" if via_ctl else "via_push",
            "remote_path": DEVICE_APNS_TOKEN_PATH,
            "redacted": summary,
        }

    if via_ctl:
        set_cmd = base_cmd + ["run", DEVICE_BIO_CTL_PATH, "apns-token", "set", norm]
        res_set = exec_fn(set_cmd)
        if res_set.returncode != 0:
            raise RuntimeError(
                f"Device apns-token set failed (rc={res_set.returncode}): "
                f"{(res_set.stderr or res_set.stdout or '').strip()}"
            )
    else:
        with tempfile.TemporaryDirectory(prefix="apns_inject_") as td:
            tmp_tok = Path(td) / "apns_token.txt"
            atomic_write_bytes(tmp_tok, (norm + "\n").encode("ascii"), mode=0o600)
            push_cmd = base_cmd + ["push", str(tmp_tok), DEVICE_APNS_TOKEN_PATH, "--mode", "0644"]
            res_push = exec_fn(push_cmd)
            if res_push.returncode != 0:
                raise RuntimeError(
                    f"hot.py push to {DEVICE_APNS_TOKEN_PATH} failed (rc={res_push.returncode}): "
                    f"{(res_push.stderr or res_push.stdout or '').strip()}"
                )

    status_cmd = base_cmd + ["run", DEVICE_BIO_CTL_PATH, "apns-token", "status"]
    res_status = exec_fn(status_cmd)
    status_out = (res_status.stdout or "").strip()
    if res_status.returncode != 0 or "APNS_TOKEN=configured" not in status_out:
        raise RuntimeError(
            f"Device apns-token status verification failed (rc={res_status.returncode}): "
            f"{status_out or (res_status.stderr or '').strip()}"
        )
    return {
        "dry_run": False,
        "method": "via_ctl" if via_ctl else "via_push",
        "remote_path": DEVICE_APNS_TOKEN_PATH,
        "redacted": summary,
        "device_status": status_out,
    }


# ---------------------------------------------------------------------------
# Stage-2 notification event logging & forwarding hook
# ---------------------------------------------------------------------------


def record_notification_event(
    log_jsonl: Path,
    topic: str,
    notif: CourierNotification,
    *,
    include_payload: bool = False,
) -> dict[str, object]:
    """Append a sanitized notification record to `log_jsonl` (for Stage-2 bridge)."""
    record: dict[str, object] = {
        "ts_unix": int(time.time()),
        "topic": topic,
        "topic_sha1": notif.topic_hash.hex(),
        "dest_token_sha256_8": hashlib.sha256(notif.destination_token).hexdigest()[:8],
        "message_id_hex": notif.message_id.hex(),
        "payload_bytes": len(notif.payload_raw),
        "payload_sha256": hashlib.sha256(notif.payload_raw).hexdigest(),
    }
    if include_payload:
        if notif.payload_json is not None:
            record["payload_json"] = notif.payload_json
        else:
            record["payload_b64"] = base64.b64encode(notif.payload_raw).decode("ascii")
    log_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with log_jsonl.open("a", encoding="utf-8") as fp:
        fp.write(json.dumps(record, sort_keys=True) + "\n")
    return record


# ---------------------------------------------------------------------------
# CLI entrypoints
# ---------------------------------------------------------------------------


def _cmd_derive(args: argparse.Namespace) -> int:
    identity = ActivationIdentity.from_files(args.cert, args.key)
    existing_base: bytes | None = None
    if args.base_token_file:
        existing_base = Path(args.base_token_file).read_bytes()

    topics: list[str] = [args.topic]
    for extra in args.extra_topics or []:
        if extra not in topics:
            topics.append(extra)

    with CourierClient.connect(
        identity,
        host=args.host,
        port=args.courier_port,
        ca_file=args.ca_file,
        timeout=args.timeout,
        existing_base_token=existing_base,
    ) as client:
        assert client.base_token is not None
        base_hex = client.base_token.hex()
        print(f"[derive] base_token: {redact_token_hex(base_hex)}")
        derived: dict[str, bytes] = {}
        for t in topics:
            tok = client.request_scoped_token(t)
            derived[t] = tok
            print(f"[derive] topic={t} scoped_token: {redact_token_hex(tok.hex())}")

    primary_scoped = derived[args.topic]
    if args.state_dir:
        meta_path = save_state_dir(Path(args.state_dir), args.topic, client.base_token, primary_scoped)
        print(f"[derive] state saved (metadata only is non-secret): {meta_path}")

    if args.inject:
        inject_target = client.base_token.hex() if args.inject_base else primary_scoped.hex()
        res = inject_token_via_hot(
            inject_target,
            port=args.port,
            via_ctl=args.via_ctl,
            dry_run=args.dry_run,
        )
        print(f"[derive] device inject result: {json.dumps(res, ensure_ascii=False)}")
    return 0


def _cmd_import_token(args: argparse.Namespace) -> int:
    if args.stdin:
        raw = sys.stdin.read()
    elif args.token_file:
        raw = Path(args.token_file).read_text(encoding="utf-8")
    elif args.token:
        raw = args.token
    else:
        raise ValueError("Specify one of --token, --token-file, or --stdin")

    norm = normalize_apns_token_hex(raw)
    res = inject_token_via_hot(
        norm,
        port=args.port,
        via_ctl=args.via_ctl,
        dry_run=args.dry_run,
    )
    print(f"[import-token] {json.dumps(res, ensure_ascii=False)}")
    return 0


def _cmd_listen(args: argparse.Namespace) -> int:
    identity = ActivationIdentity.from_files(args.cert, args.key)
    state_dir = Path(args.state_dir) if args.state_dir else None
    existing_base: bytes | None = None
    expected_scoped: bytes | None = None
    if state_dir and (state_dir / "base-token.bin").is_file():
        existing_base = (state_dir / "base-token.bin").read_bytes()
    if state_dir and (state_dir / "scoped-token.bin").is_file():
        expected_scoped = (state_dir / "scoped-token.bin").read_bytes()

    with CourierClient.connect(
        identity,
        host=args.host,
        port=args.courier_port,
        ca_file=args.ca_file,
        timeout=args.timeout,
        existing_base_token=existing_base,
    ) as client:
        assert client.base_token is not None
        if expected_scoped is None:
            expected_scoped = client.request_scoped_token(args.topic)
            if state_dir:
                save_state_dir(state_dir, args.topic, client.base_token, expected_scoped)
        client.subscribe(args.topic)
        print(
            f"[listen] subscribed topic={args.topic} "
            f"scoped={redact_token_hex(expected_scoped.hex())}"
        )

        received = 0
        max_events = args.max_events
        while max_events == 0 or received < max_events:
            notif = client.wait_for_notification(
                args.topic,
                expected_scoped_token=expected_scoped,
                timeout=args.timeout,
                acknowledge=not args.no_ack,
            )
            received += 1
            print(
                f"[listen] event#{received} topic={args.topic} "
                f"msg_id={notif.message_id.hex()} bytes={len(notif.payload_raw)}"
            )
            if args.log_jsonl:
                record_notification_event(
                    Path(args.log_jsonl),
                    args.topic,
                    notif,
                    include_payload=args.include_payload,
                )
            if args.forward_cmd:
                subprocess.run(
                    args.forward_cmd,
                    shell=True,
                    input=notif.payload_raw,
                    check=False,
                )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Clean-room APNs Courier token derivation & NX789J device bridge"
    )
    sub = ap.add_subparsers(dest="mode", required=True)

    pa = sub.add_parser(
        "derive",
        help="Mode A: Connect to APNs Courier with your own activation cert/key and derive token(s)",
    )
    pa.add_argument("--cert", required=True, help="Activation X.509 certificate (DER or PEM)")
    pa.add_argument("--key", required=True, help="Matching activation RSA private key (DER or PEM)")
    pa.add_argument("--ca-file", help="Optional custom Apple root CA bundle (PEM)")
    pa.add_argument("--host", default=DEFAULT_COURIER_HOST)
    pa.add_argument("--courier-port", type=int, default=DEFAULT_COURIER_PORT)
    pa.add_argument("--timeout", type=float, default=30.0)
    pa.add_argument(
        "--topic",
        default=DEFAULT_TOPICS[0],
        help=f"Primary APNs topic (default: {DEFAULT_TOPICS[0]}; common: {', '.join(DEFAULT_TOPICS)})",
    )
    pa.add_argument(
        "--extra-topics",
        nargs="*",
        default=[],
        help="Optional extra topics to derive in the same Courier session",
    )
    pa.add_argument("--base-token-file", help="Optional existing binary base-token file for reconnect")
    pa.add_argument("--state-dir", help="Directory to persist base/scoped tokens (0600) & metadata.json")
    pa.add_argument("--inject", action="store_true", help="Inject derived token into NX789J via hot.py")
    pa.add_argument(
        "--inject-base",
        action="store_true",
        help="When --inject is set, inject the 32-byte base token instead of the topic-scoped token",
    )
    pa.add_argument("--port", help="Explicit USB COM port for hot.py")
    pa.add_argument("--via-ctl", action="store_true", help="Use redwood_bio_ctl apns-token set instead of hot.py push")
    pa.add_argument("--dry-run", action="store_true", help="Validate without touching the device")
    pa.set_defaults(func=_cmd_derive)

    pb = sub.add_parser(
        "import-token",
        help="Mode B: Validate an existing APNs hex token and inject into NX789J via hot.py",
    )
    pb.add_argument("--token", help="64..128 even hex APNs token")
    pb.add_argument("--token-file", help="File containing the APNs hex token")
    pb.add_argument("--stdin", action="store_true", help="Read APNs hex token from stdin")
    pb.add_argument("--port", help="Explicit USB COM port for hot.py")
    pb.add_argument("--via-ctl", action="store_true", help="Use redwood_bio_ctl apns-token set instead of hot.py push")
    pb.add_argument("--dry-run", action="store_true", help="Validate without touching the device")
    pb.set_defaults(func=_cmd_import_token)

    pc = sub.add_parser(
        "listen",
        help="Mode C: Subscribe to a topic, acknowledge notifications, and log/forward for Stage-2 relay",
    )
    pc.add_argument("--cert", required=True, help="Activation X.509 certificate (DER or PEM)")
    pc.add_argument("--key", required=True, help="Matching activation RSA private key (DER or PEM)")
    pc.add_argument("--ca-file", help="Optional custom Apple root CA bundle (PEM)")
    pc.add_argument("--host", default=DEFAULT_COURIER_HOST)
    pc.add_argument("--courier-port", type=int, default=DEFAULT_COURIER_PORT)
    pc.add_argument("--timeout", type=float, default=120.0)
    pc.add_argument("--topic", default=DEFAULT_TOPICS[0])
    pc.add_argument("--state-dir", help="State directory containing/storing base-token.bin & scoped-token.bin")
    pc.add_argument("--log-jsonl", help="Append sanitized notification events to this JSONL file")
    pc.add_argument("--include-payload", action="store_true", help="Include raw/JSON payload in --log-jsonl")
    pc.add_argument("--forward-cmd", help="Optional shell command receiving raw payload on stdin (Stage-2 hook)")
    pc.add_argument("--max-events", type=int, default=1, help="Stop after N matching notifications (0=forever)")
    pc.add_argument("--no-ack", action="store_true", help="Do not send Receipt (11) frames")
    pc.set_defaults(func=_cmd_listen)

    return ap


def main(argv: Iterable[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(list(argv) if argv is not None else None)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
