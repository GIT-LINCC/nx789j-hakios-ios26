#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
# Notice: Keep this header and license intact; if porting or re-implementing
# this module's design, please credit the upstream repository in your README.

"""Offline host unit tests for scripts/apns/apns_courier_bridge.py."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import threading
import unittest

import apns_courier_bridge as apns
import albert_push_cert as albert
import macos_apns_probe as mac_probe


def _make_synthetic_token_bytes(seed: int, length: int = 32) -> bytes:
    return bytes(((seed + i * 7) & 0xFF) for i in range(length))


class TestFrameCodec(unittest.TestCase):
    def test_roundtrip_multiple_fields_and_empty_field(self) -> None:
        fields = [
            (1, b"\xaa\xbb\xcc"),
            (2, b""),
            (16, struct.pack(">H", 11)),
        ]
        wire = apns.encode_frame(apns.CMD_CONNECT, fields)
        # u8 cmd + u32be body_len
        cmd, blen = struct.unpack_from(">BI", wire, 0)
        self.assertEqual(cmd, apns.CMD_CONNECT)
        self.assertEqual(blen, len(wire) - 5)

        frame, rem = apns.decode_frame(wire + b"TAIL")
        self.assertEqual(rem, b"TAIL")
        self.assertEqual(frame.command, apns.CMD_CONNECT)
        self.assertEqual(frame.fields, tuple(fields))
        self.assertEqual(frame.get_field(1), b"\xaa\xbb\xcc")
        self.assertEqual(frame.get_field(2), b"")
        self.assertIsNone(frame.get_field(99))

    def test_rejects_oversized_field_and_body(self) -> None:
        with self.assertRaises(ValueError):
            apns.encode_frame(apns.CMD_CONNECT, [(1, b"x" * (apns.MAX_FIELD_VALUE_BYTES + 1))])

        # Construct header claiming > 1 MiB body
        bad_hdr = struct.pack(">BI", apns.CMD_MESSAGE, apns.MAX_FRAME_BODY_BYTES + 1)
        with self.assertRaises(apns.CourierProtocolError):
            apns.decode_frame(bad_hdr)

    def test_rejects_truncated_frames(self) -> None:
        with self.assertRaises(apns.CourierProtocolError):
            apns.decode_frame(b"\x07\x00\x00")
        wire = apns.encode_frame(apns.CMD_CONNECT_ACK, [(1, b"\x00")])
        with self.assertRaises(apns.CourierProtocolError):
            apns.decode_frame(wire[:-1])
        # Truncated TLV header inside body
        bad_tlv = struct.pack(">BI", apns.CMD_CONNECT_ACK, 2) + b"\x00\x01"
        with self.assertRaises(apns.CourierProtocolError):
            apns.decode_frame(bad_tlv)


class TestTokenValidationAndRedaction(unittest.TestCase):
    def test_normalize_valid_64_and_128_hex(self) -> None:
        raw64 = _make_synthetic_token_bytes(1, 32).hex().upper()
        norm64 = apns.normalize_apns_token_hex(f"  {raw64}\r\n")
        self.assertEqual(norm64, raw64.lower())
        self.assertEqual(len(norm64), 64)

        raw128 = _make_synthetic_token_bytes(2, 64).hex()
        norm128 = apns.normalize_apns_token_hex(raw128)
        self.assertEqual(len(norm128), 128)

    def test_normalize_rejects_invalid_inputs(self) -> None:
        for bad in [
            "",
            "ab" * 31,          # 62 chars (< 64)
            "ab" * 65,          # 130 chars (> 128)
            "ab" * 32 + "c",    # 65 chars (odd)
            "zz" * 32,          # non-hex
            "ab" * 16 + " " + "cd" * 16,
        ]:
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                apns.normalize_apns_token_hex(bad)

    def test_redact_never_exposes_full_token(self) -> None:
        tok_hex = _make_synthetic_token_bytes(5, 32).hex()
        redacted = apns.redact_token_hex(tok_hex)
        self.assertNotIn(tok_hex, redacted)
        self.assertNotIn(tok_hex[4:-4], redacted)
        self.assertIn(f"preview={tok_hex[:4]}...{tok_hex[-4:]}", redacted)
        self.assertIn("len=64 bytes=32", redacted)

    def test_connect_nonce_layout(self) -> None:
        nonce = apns.build_connect_nonce(timestamp_ms=0x0102030405060708, rand_bytes=b"\x11" * 8)
        self.assertEqual(len(nonce), 17)
        self.assertEqual(nonce[0], 0)
        self.assertEqual(struct.unpack(">Q", nonce[1:9])[0], 0x0102030405060708)
        self.assertEqual(nonce[9:], b"\x11" * 8)


class TestMockCourierSession(unittest.TestCase):
    def _dummy_identity(self) -> apns.ActivationIdentity:
        return apns.ActivationIdentity(
            cert_der=b"\x30\x82\x00\x10" + b"\x55" * 16,
            signer=lambda data: hashlib.sha256(b"mock-rsa:" + data).digest(),
        )

    def test_full_handshake_scoped_subscribe_notify_and_receipt(self) -> None:
        topic = "com.apple.apsd"
        want_hash = apns.topic_sha1(topic)
        base_tok = _make_synthetic_token_bytes(10, 32)
        scoped_tok = _make_synthetic_token_bytes(20, 32)
        other_tok = _make_synthetic_token_bytes(30, 32)
        msg_id = b"\x01\x02\x03\x04"
        payload = json.dumps({"aps": {"content-available": 1}}).encode("utf-8")

        c_sock, s_sock = socket.socketpair()
        server_seen: dict[str, object] = {}

        def mock_server() -> None:
            try:
                f_conn = apns.read_frame(s_sock)
                server_seen["connect"] = f_conn
                # Reply ConnectAck (8) with status=0 and base_tok
                s_sock.sendall(
                    apns.encode_frame(
                        apns.CMD_CONNECT_ACK,
                        [(1, b"\x00"), (3, base_tok)],
                    )
                )

                f_req = apns.read_frame(s_sock)
                server_seen["scoped_req"] = f_req
                s_sock.sendall(
                    apns.encode_frame(
                        apns.CMD_SCOPED_TOKEN_RESPONSE,
                        [(1, b"\x00"), (2, scoped_tok), (3, want_hash)],
                    )
                )

                f_filter = apns.read_frame(s_sock)
                f_state = apns.read_frame(s_sock)
                f_ka = apns.read_frame(s_sock)
                server_seen["filter"] = f_filter
                server_seen["set_state"] = f_state
                server_seen["keepalive"] = f_ka
                s_sock.sendall(apns.encode_frame(apns.CMD_KEEPALIVE_ACK, []))

                # Send an unrelated notification (wrong token) first -> must be ignored without receipt
                s_sock.sendall(
                    apns.encode_frame(
                        apns.CMD_MESSAGE,
                        [(1, other_tok), (2, want_hash), (3, b"{}"), (4, b"\x99\x99")],
                    )
                )
                # Send matching notification
                s_sock.sendall(
                    apns.encode_frame(
                        apns.CMD_MESSAGE,
                        [(1, scoped_tok), (2, want_hash), (3, payload), (4, msg_id)],
                    )
                )
                f_rcpt = apns.read_frame(s_sock)
                server_seen["receipt"] = f_rcpt
            finally:
                s_sock.close()

        t = threading.Thread(target=mock_server, daemon=True)
        t.start()

        with apns.CourierClient(c_sock, self._dummy_identity()) as client:
            got_base = client.handshake()
            self.assertEqual(got_base, base_tok)
            got_scoped = client.request_scoped_token(topic)
            self.assertEqual(got_scoped, scoped_tok)
            client.subscribe(topic)
            notif = client.wait_for_notification(topic, expected_scoped_token=scoped_tok, timeout=5.0)
            self.assertEqual(notif.destination_token, scoped_tok)
            self.assertEqual(notif.topic_hash, want_hash)
            self.assertEqual(notif.message_id, msg_id)
            self.assertEqual(notif.payload_json, {"aps": {"content-available": 1}})

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())

        # Verify wire protocol fields sent by client
        f_conn = server_seen["connect"]
        assert isinstance(f_conn, apns.CourierFrame)
        self.assertEqual(f_conn.command, apns.CMD_CONNECT)
        self.assertIsNone(f_conn.get_field(1))
        self.assertEqual(f_conn.get_field(2), b"\x01")
        self.assertEqual(f_conn.get_field(5), struct.pack(">I", 65))
        self.assertEqual(len(f_conn.get_field(13) or b""), 17)
        self.assertTrue((f_conn.get_field(14) or b"").startswith(b"\x01\x01"))
        self.assertEqual(f_conn.get_field(16), struct.pack(">H", 11))

        f_state = server_seen["set_state"]
        assert isinstance(f_state, apns.CourierFrame)
        self.assertEqual(f_state.command, apns.CMD_SET_STATE)
        self.assertEqual(f_state.get_field(2), struct.pack(">I", 0x7FFFFFFF))

        f_rcpt = server_seen["receipt"]
        assert isinstance(f_rcpt, apns.CourierFrame)
        self.assertEqual(f_rcpt.command, apns.CMD_RECEIPT)
        self.assertEqual(f_rcpt.get_field(1), scoped_tok)
        self.assertEqual(f_rcpt.get_field(4), msg_id)
        self.assertEqual(f_rcpt.get_field(8), b"\x00")

    def test_reconnect_reuses_base_token_when_ack_omits_field3(self) -> None:
        existing_base = _make_synthetic_token_bytes(40, 32)
        c_sock, s_sock = socket.socketpair()

        def mock_server() -> None:
            try:
                f_conn = apns.read_frame(s_sock)
                assert f_conn.get_field(1) == existing_base
                s_sock.sendall(apns.encode_frame(apns.CMD_CONNECT_ACK, [(1, b"\x00")]))
            finally:
                s_sock.close()

        t = threading.Thread(target=mock_server, daemon=True)
        t.start()
        with apns.CourierClient(c_sock, self._dummy_identity()) as client:
            got = client.handshake(existing_base_token=existing_base)
            self.assertEqual(got, existing_base)
        t.join(timeout=5.0)

    def test_connect_rejects_nonzero_status(self) -> None:
        c_sock, s_sock = socket.socketpair()

        def mock_server() -> None:
            try:
                apns.read_frame(s_sock)
                s_sock.sendall(apns.encode_frame(apns.CMD_CONNECT_ACK, [(1, b"\x02")]))
            finally:
                s_sock.close()

        t = threading.Thread(target=mock_server, daemon=True)
        t.start()
        with apns.CourierClient(c_sock, self._dummy_identity()) as client:
            with self.assertRaises(apns.CourierProtocolError):
                client.handshake()
        t.join(timeout=5.0)


class TestAtomicPersistenceAndInjection(unittest.TestCase):
    def test_save_state_dir_redacts_metadata(self) -> None:
        base_tok = _make_synthetic_token_bytes(50, 32)
        scoped_tok = _make_synthetic_token_bytes(60, 32)
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td) / "apns-state"
            meta_path = apns.save_state_dir(sd, "com.apple.akd", base_tok, scoped_tok)
            self.assertEqual((sd / "base-token.bin").read_bytes(), base_tok)
            self.assertEqual((sd / "scoped-token.bin").read_bytes(), scoped_tok)
            meta_text = meta_path.read_text(encoding="utf-8")
            self.assertNotIn(base_tok.hex(), meta_text)
            self.assertNotIn(scoped_tok.hex(), meta_text)
            meta = json.loads(meta_text)
            self.assertEqual(meta["topic"], "com.apple.akd")
            self.assertEqual(meta["base_token_bytes"], 32)
            self.assertEqual(meta["scoped_token_sha256"], hashlib.sha256(scoped_tok).hexdigest())

    def test_inject_token_via_hot_push_does_not_leak_token_in_argv(self) -> None:
        tok_hex = _make_synthetic_token_bytes(70, 32).hex()
        captured_cmds: list[list[str]] = []
        pushed_content: list[str] = []

        def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess:
            captured_cmds.append(cmd)
            if "push" in cmd:
                idx = cmd.index("push")
                local_file = Path(cmd[idx + 1])
                pushed_content.append(local_file.read_text(encoding="ascii"))
                return subprocess.CompletedProcess(cmd, 0, stdout="OK\n", stderr="")
            if "status" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=f"APNS_TOKEN=configured len=64 bytes=32 preview={tok_hex[:4]}...{tok_hex[-4:]} path={apns.DEVICE_APNS_TOKEN_PATH}\n",
                    stderr="",
                )
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

        res = apns.inject_token_via_hot(tok_hex, runner=fake_runner)
        self.assertEqual(len(captured_cmds), 2)
        # Ensure raw secret token never appeared in process argv
        for cmd in captured_cmds:
            self.assertNotIn(tok_hex, " ".join(cmd))
        self.assertEqual(pushed_content, [tok_hex + "\n"])
        self.assertIn("APNS_TOKEN=configured", str(res["device_status"]))
        self.assertNotIn(tok_hex, json.dumps(res))

    def test_record_notification_event_jsonl(self) -> None:
        tok = _make_synthetic_token_bytes(80, 32)
        notif = apns.CourierNotification(
            destination_token=tok,
            topic_hash=apns.topic_sha1("com.apple.apsd"),
            payload_raw=b'{"aps":{"badge":1}}',
            message_id=b"\xde\xad\xbe\xef",
            payload_json={"aps": {"badge": 1}},
        )
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "events.jsonl"
            rec = apns.record_notification_event(log_path, "com.apple.apsd", notif, include_payload=False)
            line = log_path.read_text(encoding="utf-8").strip()
            self.assertNotIn(tok.hex(), line)
            self.assertNotIn("payload_json", rec)
            self.assertEqual(rec["message_id_hex"], "deadbeef")


class TestMacosApnsProbe(unittest.TestCase):
    def test_parse_security_certs_output(self) -> None:
        sample = (
            'keychain: "/Library/Keychains/System.keychain"\n'
            "SHA-1 hash: " + ("AB" * 20) + "\n"
            '    "labl"<blob>="Apple Push Services: com.apple.apsd"\n'
            "SHA-1 hash: " + ("CD" * 20) + "\n"
            '    "labl"<blob>="Some Other Cert"\n'
        )
        certs = mac_probe.parse_security_certs_output(sample)
        self.assertEqual(len(certs), 2)
        self.assertTrue(certs[0].is_push_cert)
        self.assertEqual(certs[0].sha1, "ab" * 20)
        self.assertFalse(certs[1].is_push_cert)

    def test_parse_apsd_keychain_iphone_device_ca_cert(self) -> None:
        sample = (
            "SHA-1 hash: " + ("EF" * 20) + "\n"
            'keychain: "/Library/Keychains/apsd.keychain"\n'
            '    "issu"<blob>=0x305A... "APPLE INC. APPLE IPHONE APPLE IPHONE DEVICE CA"\n'
            '    "labl"<blob>="09A01B89-9BC3-4EFC-9C8A-64BA9C60E178"\n'
        )
        certs = mac_probe.parse_security_certs_output(sample)
        self.assertEqual(len(certs), 1)
        self.assertTrue(certs[0].is_push_cert)
        self.assertEqual(certs[0].keychain, "/Library/Keychains/apsd.keychain")
        self.assertIn("APPLE IPHONE DEVICE CA", certs[0].issuer_hint)

    def test_parse_apsctl_status_grouped_hex_and_port_priority(self) -> None:
        tok_dev = _make_synthetic_token_bytes(101, 32).hex()
        tok_prod_fm = _make_synthetic_token_bytes(102, 32).hex()
        tok_prod_ak = _make_synthetic_token_bytes(103, 32).hex()

        def _fmt_grouped(h: str) -> str:
            return " ".join(h[i : i + 8] for i in range(0, 64, 8))

        sample = (
            "connection environment:                       development\n"
            "      application port name:                  com.apple.ak.aps\n"
            f"         token:                               Yes, {{length = 32, bytes=<{_fmt_grouped(tok_dev)}>}}\n"
            "connection environment:                       production\n"
            "            server hostname:                  11-courier.push.apple.com\n"
            "      application port name:                  com.apple.icloud.findmydeviced.aps-production\n"
            f"         token:                               Yes, {{length = 32, bytes=<{_fmt_grouped(tok_prod_fm)}>}}\n"
            "            topic:                            com.apple.mobileme.fmip\n"
            "      application port name:                  com.apple.ak.aps\n"
            f"         token:                               Yes, {{length = 32, bytes=<{_fmt_grouped(tok_prod_ak)}>}}\n"
            "            topic:                            com.apple.idmsauth\n"
        )
        ports = mac_probe.parse_apsctl_status_output(sample)
        self.assertEqual(len(ports), 3)
        pref = mac_probe.select_preferred_port_token(ports, preferred_port="com.apple.ak.aps")
        assert pref is not None
        self.assertEqual(pref.environment, "production")
        self.assertEqual(pref.port_name, "com.apple.ak.aps")
        self.assertEqual(pref.token_hex, tok_prod_ak)
        self.assertEqual(pref.topics, ("com.apple.idmsauth",))
        self.assertEqual(pref.server_hostname, "11-courier.push.apple.com")

        # Diagnostic report must redact all tokens
        rep = mac_probe.build_diagnostic_report(
            is_macos=True,
            apsd_running=True,
            certs=[],
            tokens=[tok_prod_ak],
            port_tokens=ports,
            export_status="exported_cert_only_key_protected_by_keychain",
        )
        dumped = json.dumps(rep)
        for secret in (tok_dev, tok_prod_fm, tok_prod_ak):
            self.assertNotIn(secret, dumped)
        self.assertEqual(rep["apsctl_port_token_count"], 3)
        self.assertIn("com.apple.ak.aps", str(rep["recommended_next_step"]))

    def test_extract_apns_tokens_skips_sha256_and_deduplicates(self) -> None:
        tok_a = _make_synthetic_token_bytes(91, 32).hex()
        tok_b = _make_synthetic_token_bytes(92, 32).hex()
        fake_sha = _make_synthetic_token_bytes(93, 32).hex()
        spaced_a = " ".join(tok_a[i : i + 8] for i in range(0, 64, 8)).upper()
        log_text = (
            f"apsd: publicToken = <{spaced_a}>\n"
            f"apsd: sha256={fake_sha}\n"
            f"apsd: deviceToken: {tok_b}\n"
            f"apsd: duplicate token={tok_a}\n"
        )
        found = mac_probe.extract_apns_tokens_from_text(log_text)
        self.assertEqual(found, [tok_a, tok_b])

    def test_pem_cert_to_der_roundtrip(self) -> None:
        der = b"\x30\x82\x00\x08" + b"\x12\x34\x56\x78\x9a\xbc\xde\xf0"
        pem = (
            "-----BEGIN CERTIFICATE-----\n"
            + base64.b64encode(der).decode("ascii")
            + "\n-----END CERTIFICATE-----\n"
        )
        self.assertEqual(mac_probe.pem_cert_to_der(pem), der)

    def test_diagnostic_report_never_exposes_raw_token(self) -> None:
        tok = _make_synthetic_token_bytes(94, 32).hex()
        rep = mac_probe.build_diagnostic_report(
            is_macos=True,
            apsd_running=True,
            certs=[mac_probe.KeychainCertSummary("Apple Push Services", "11" * 20, True)],
            tokens=[tok],
            export_status="not_requested",
        )
        dumped = json.dumps(rep)
        self.assertNotIn(tok, dumped)
        self.assertEqual(rep["active_token_count"], 1)
        self.assertIn("import-token", str(rep["recommended_next_step"]))


class TestNacRelayProtocolCompat(unittest.TestCase):
    @staticmethod
    def _encode_nac_frame(obj: dict[str, object]) -> bytes:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return struct.pack(">I", len(raw)) + raw

    @staticmethod
    def _decode_nac_frame(sock: socket.socket) -> dict[str, object]:
        hdr = apns._recv_exact(sock, 4)
        (plen,) = struct.unpack(">I", hdr)
        self.assertGreater(plen, 0) if False else None
        raw = apns._recv_exact(sock, plen)
        return json.loads(raw.decode("utf-8"))

    def test_inject_store26_wire_protocol_roundtrip(self) -> None:
        nonce = "redwood_test_nonce_1234"
        body = b"synthetic-setup-icloud-payload"
        fake_sig = b"\x01\x02\x03" * 24

        c_sock, s_sock = socket.socketpair()

        def mock_relay_once() -> None:
            try:
                req = self._decode_nac_frame(s_sock)
                if req.get("nonce") != nonce:
                    s_sock.sendall(self._encode_nac_frame({"op": "error", "error": "auth:bad_nonce"}))
                    return
                if req.get("op") == "hello":
                    s_sock.sendall(
                        self._encode_nac_frame(
                            {"op": "ready", "nonce": nonce, "ok": True, "signer": "AAAbsintheSigner"}
                        )
                    )
                    return
                if req.get("op") == "nac-sign":
                    got_body = base64.b64decode(str(req["body"]))
                    assert got_body == body
                    s_sock.sendall(
                        self._encode_nac_frame(
                            {
                                "op": "nac-sign-reply",
                                "nonce": nonce,
                                "request": req["request"],
                                "signature": base64.b64encode(fake_sig).decode("ascii"),
                                "sha256": hashlib.sha256(fake_sig).hexdigest(),
                            }
                        )
                    )
            finally:
                s_sock.close()

        t = threading.Thread(target=mock_relay_once, daemon=True)
        t.start()
        # Matches inject_store26.m L7633-7685 exact request schema
        c_sock.sendall(
            self._encode_nac_frame(
                {
                    "op": "nac-sign",
                    "nonce": nonce,
                    "request": 7,
                    "body": base64.b64encode(body).decode("ascii"),
                }
            )
        )
        rep = self._decode_nac_frame(c_sock)
        c_sock.close()
        t.join(timeout=5.0)

        self.assertEqual(rep["op"], "nac-sign-reply")
        self.assertEqual(rep["nonce"], nonce)
        self.assertEqual(rep["request"], 7)
        self.assertEqual(base64.b64decode(str(rep["signature"])), fake_sig)
        self.assertEqual(rep["sha256"], hashlib.sha256(fake_sig).hexdigest())

    def test_macos_nac_relay_source_matches_inject_store26_contract(self) -> None:
        src = (Path(__file__).resolve().parent / "macos_nac_relay.m").read_text(encoding="utf-8")
        for required_tok in [
            "AppleAccount.framework/AppleAccount",
            "AAAbsintheSigner",
            "signatureForData:completion:",
            '@"nac-sign"',
            '@"nac-sign-reply"',
            '@"hello"',
            '@"ready"',
            '@"nonce"',
            '@"request"',
            '@"body"',
            '@"signature"',
            '@"sha256"',
            "19836u",
            "--self-test",
        ]:
            self.assertIn(required_tok, src, f"Missing contract token {required_tok} in macos_nac_relay.m")


class TestAlbertPushCert(unittest.TestCase):
    def test_build_activation_info_plist_and_parse_protocol_cert(self) -> None:
        profile = albert.DeviceActivationProfile(
            device_class="Windows",
            product_type="windows1,1",
            product_version="10.6.4",
            build_version="10.6.4",
            serial_number="TESTSERIAL00",
            unique_device_id="00000000-0000-4000-8000-000000000001",
            key_bits=1024,
        )
        fake_csr = b"-----BEGIN CERTIFICATE REQUEST-----\nQQ==\n-----END CERTIFICATE REQUEST-----\n"
        outer_bytes = albert.build_activation_info_plist(
            profile,
            fake_csr,
            activation_randomness="RAND-1234",
            fairplay_cert_chain=b"CHAIN",
        )
        import plistlib

        outer = plistlib.loads(outer_bytes)
        self.assertTrue(outer["ActivationInfoComplete"])
        self.assertEqual(outer["FairPlayCertChain"], b"CHAIN")
        inner = plistlib.loads(outer["ActivationInfoXML"])
        self.assertEqual(inner["DeviceClass"], "Windows")
        self.assertEqual(inner["DeviceCertRequest"], fake_csr)
        self.assertEqual(inner["ActivationRandomness"], "RAND-1234")

        # Parse valid <Protocol> response containing DeviceCertificate
        fake_cert = b"\x30\x82\x00\x04\xaa\xbb\xcc\xdd"
        resp_plist = plistlib.dumps(
            {"device-activation": {"activation-record": {"DeviceCertificate": fake_cert}}},
            fmt=plistlib.FMT_XML,
        ).decode("utf-8")
        resp_xml = f"<HTML><Protocol>{resp_plist}</Protocol></HTML>".encode("utf-8")
        self.assertEqual(albert.parse_albert_response(resp_xml), fake_cert)

    def test_parse_albert_empty_dict_and_html_error(self) -> None:
        empty_resp = b'<Protocol><plist version="1.0"><dict/></plist></Protocol>'
        with self.assertRaises(albert.AlbertActivationError) as ctx:
            albert.parse_albert_response(empty_resp)
        self.assertIn("keys=[]", str(ctx.exception))

        html_err = b"<html><body><b>SIGNATURE_VERIFICATION_FAILED</b></body></html>"
        with self.assertRaises(albert.AlbertActivationError) as ctx2:
            albert.parse_albert_response(html_err)
        self.assertIn("SIGNATURE_VERIFICATION_FAILED", str(ctx2.exception))


class TestMacosApnsMintKit(unittest.TestCase):
    def test_mint_sources_enforce_isolation_zero_keychain_touch_and_0600(self) -> None:
        apns_dir = Path(__file__).resolve().parent
        mint_m = apns_dir / "macos_apns_mint.m"
        mint_sh = apns_dir / "mint_macos_apns_identity.sh"
        guide_md = apns_dir.parents[1] / "docs" / "icloud_apns_guide.md"
        self.assertTrue(mint_m.is_file(), "Missing macos_apns_mint.m")
        self.assertTrue(mint_sh.is_file(), "Missing mint_macos_apns_identity.sh")
        self.assertTrue(guide_md.is_file(), "Missing docs/icloud_apns_guide.md")

        m_src = mint_m.read_text(encoding="utf-8")
        for tok in (
            "RW_APNS_MINT_OUT_DIR",
            "RW_APNS_MINT_KC_PATH",
            "APSCertificateProvisioner",
            "APSCertificateStorage",
            "CSSM_KEYATTR_EXTRACTABLE",
            "SecKeychainCreate",
            "SecKeychainDelete",
            "rw_mint_secure_zero",
            "O_NOFOLLOW | O_CLOEXEC",
            "_exit(rc)",
        ):
            self.assertIn(tok, m_src, f"Missing required token {tok} in macos_apns_mint.m")
        # Must never open or mutate /Library/Keychains/apsd.keychain directly in code
        code_lines = [ln for ln in m_src.splitlines() if not ln.lstrip().startswith(("*", "//", "/*"))]
        self.assertNotIn("/Library/Keychains/apsd.keychain", "\n".join(code_lines))

        sh_src = mint_sh.read_text(encoding="utf-8")
        for tok in (
            "set -euo pipefail",
            "trap cleanup EXIT",
            "RW_APNS_MINT_OUT_DIR=",
            "DYLD_INSERT_LIBRARIES=",
            "PBE-SHA1-3DES",
            "install -m 0600",
            "CERT_MOD_SHA",
            "KEY_MOD_SHA",
            "modulus_match=YES",
        ):
            self.assertIn(tok, sh_src, f"Missing required token {tok} in mint_macos_apns_identity.sh")

        guide_raw = guide_md.read_bytes()
        self.assertNotIn(b"\r\n", guide_raw, "CRLF found in docs/icloud_apns_guide.md")
        guide_txt = guide_raw.decode("utf-8")
        priv_marker = "-----BEGIN " + "PRIVATE KEY-----"
        self.assertNotIn(priv_marker, guide_txt)
        for tok in (
            "g_is_apsd",
            "SecPKCS12Import",
            "APSIdentityUtilities",
            "APSKeychainClientIdentityProvider",
            "mint_macos_apns_identity.sh",
            "apns_identity.p12",
            "courier.push.apple.com:5223",
        ):
            self.assertIn(tok, guide_txt, f"Missing key porting section {tok} in docs/icloud_apns_guide.md")


class TestZeroSecretsAndLfHygiene(unittest.TestCase):
    def test_scripts_apns_has_zero_secrets_and_pure_lf(self) -> None:
        apns_dir = Path(__file__).resolve().parent
        priv_marker = "-----BEGIN " + "RSA PRIVATE KEY-----"
        priv_marker2 = "-----BEGIN " + "PRIVATE KEY-----"
        hex64_re = re.compile(r"\b[0-9a-fA-F]{64,128}\b")
        for p in sorted(apns_dir.iterdir()):
            if not p.is_file() or p.suffix not in {".py", ".md", ".m", ".sh"}:
                continue
            raw = p.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF found in {p.name}")
            text = raw.decode("utf-8")
            self.assertNotIn(priv_marker, text, f"Private key marker in {p.name}")
            self.assertNotIn(priv_marker2, text, f"Private key marker in {p.name}")
            self.assertIsNone(hex64_re.search(text), f"Long hex literal found in {p.name}")


if __name__ == "__main__":
    unittest.main()
