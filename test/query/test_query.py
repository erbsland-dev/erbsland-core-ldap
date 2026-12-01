# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0

"""Exercise the query executable against an independent loopback LDAP peer."""

import errno
import os
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

TOOL = None
PASSWORD = b"test-only-ldap-secret"


def tlv(tag, value):
    length = len(value)
    if length < 128:
        return bytes((tag, length)) + value
    octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((tag, 0x80 | len(octets))) + octets + value


def read_tlv(data):
    tag = data[0]
    size = data[1]
    offset = 2
    if size & 0x80:
        count = size & 0x7F
        size = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + size
    if end > len(data):
        raise ValueError("Incomplete BER payload")
    return tag, data[offset:end], data[end:]


def elements(data):
    values = []
    while data:
        tag, value, data = read_tlv(data)
        values.append((tag, value))
    return values


def receive_exact(stream, size):
    result = bytearray()
    while len(result) < size:
        part = stream.recv(size - len(result))
        if not part:
            raise EOFError("LDAP peer closed the connection")
        result.extend(part)
    return bytes(result)


def receive(stream):
    tag, size = receive_exact(stream, 2)
    if tag != 0x30:
        raise ValueError("Expected an LDAP envelope")
    if size & 0x80:
        size = int.from_bytes(receive_exact(stream, size & 0x7F), "big")
    (id_tag, message_id), (operation, payload) = elements(receive_exact(stream, size))
    if id_tag != 2:
        raise ValueError("Expected an LDAP message ID")
    return message_id, operation, elements(payload)


def reply(message_id, operation, payload):
    return tlv(0x30, tlv(2, message_id) + tlv(operation, payload))


def result(message_id, code=0, diagnostic=b"", operation=0x65, matched=b""):
    return reply(message_id, operation, tlv(10, bytes((code,))) + tlv(4, matched) + tlv(4, diagnostic))


def entry(message_id, dn, attrs=()):
    attributes = b"".join(
        tlv(0x30, tlv(4, name) + tlv(0x31, b"".join(tlv(4, value) for value in values))) for name, values in attrs
    )
    return reply(message_id, 0x64, tlv(4, dn) + tlv(0x30, attributes))


class Peer:
    """Run one LDAP exchange on an ephemeral loopback port."""

    def __init__(self, script, tls=None, expect_handshake_failure=False):
        self.script = script
        self.tls = tls
        self.expect_handshake_failure = expect_handshake_failure
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(8)
        self.port = self.listener.getsockname()[1]
        self.error = None
        self.thread = threading.Thread(target=self.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, error_type, _error, _traceback):
        self.thread.join(timeout=9)
        self.listener.close()
        if error_type is None:
            if self.thread.is_alive():
                raise AssertionError("Loopback LDAP peer did not finish")
            if self.error:
                raise self.error

    def run(self):
        try:
            transport, _ = self.listener.accept()
            with transport:
                transport.settimeout(6)
                if self.tls is None:
                    self.script(transport)
                    return
                with self.tls.wrap_socket(transport, server_side=True) as secure:
                    self.script(secure)
                    secure.unwrap().close()
        except (ssl.SSLError, EOFError, ConnectionResetError) as error:
            if not self.expect_handshake_failure:
                self.error = error
        except BaseException as error:
            self.error = error

    def options(self):
        return ["--transport", "tcp", "--endpoint", f"127.0.0.1:{self.port}"]


def invoke(*args, stdin=None):
    return subprocess.run([TOOL, *args], input=stdin, capture_output=True, timeout=8)


def invoke_pty(*args, key_input=None):
    import fcntl
    import pty
    import struct
    import termios

    master, terminal = pty.openpty()
    try:
        fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
        environment = dict(os.environ, TERM="xterm-256color")
        with subprocess.Popen(
            [TOOL, *args], stdin=terminal, stdout=terminal, stderr=terminal, env=environment
        ) as process:
            os.close(terminal)
            terminal = None
            output = bytearray()
            deadline = time.monotonic() + 8
            try:
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([master], [], [], 0.1)
                    if not ready:
                        continue
                    try:
                        data = os.read(master, 65536)
                    except OSError as error:
                        if error.errno == errno.EIO:
                            break
                        raise
                    if not data:
                        break
                    output.extend(data)
                    if key_input is not None and b"LDAP bind password" in output:
                        os.write(master, key_input)
                        key_input = None
                return process.wait(timeout=1), bytes(output)
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(master)
        if terminal is not None:
            os.close(terminal)


class QueryTest(unittest.TestCase):
    def test_binary_search_and_order(self):
        def script(stream):
            first, operation, fields = receive(stream)
            self.assertEqual(operation, 0x63)
            self.assertEqual(
                fields,
                [
                    (4, b"dc=one"),
                    (10, b"\x01"),
                    (10, b"\x00"),
                    (2, b"\x05"),
                    (2, b"\x02"),
                    (1, b"\x00"),
                    (0xA3, tlv(4, b"photo") + tlv(4, b"\xff\x00")),
                    (0x30, tlv(4, b"photo")),
                ],
            )
            second, operation, fields = receive(stream)
            self.assertEqual(operation, 0x63)
            self.assertEqual(fields[0], (4, b"dc=two"))
            stream.sendall(
                entry(second, b"cn=second,dc=two")
                + result(second)
                + entry(first, b"cn=first,dc=one", [(b"photo", [b"\xff\x00"]), (b"empty", [])])
                + reply(first, 0x73, tlv(4, b"ldap://other.example.test/dc=ref"))
                + result(first)
            )
            self.assertEqual(receive(stream)[1], 0x42)

        with Peer(script) as peer:
            output = invoke(
                "search",
                *peer.options(),
                "--scope",
                "one",
                "--size-limit",
                "5",
                "--time-limit",
                "2",
                "-a",
                "photo",
                "--filter-attribute",
                "photo",
                "--show-types",
                "--equal-hex",
                "ff00",
                "dc=one",
                "dc=two",
            )
        self.assertEqual(output.returncode, 0, output.stderr)
        self.assertEqual(output.stderr, b"")
        self.assertEqual(
            output.stdout.replace(b"\r\n", b"\n"),
            b"version: 1\n\ndn: cn=first,dc=one\nphoto:: /wA=\n# No values for empty\n\n"
            b"# Search reference\n# URI: ldap://other.example.test/dc=ref\n\ndn: cn=second,dc=two\n\n",
        )

    def test_large_outbound_search_and_empty_success(self):
        # Cross the 16 KiB transport chunk boundary within the Windows command-line limit.
        assertion = b"x" * (24 * 1024)

        def script(stream):
            message_id, operation, fields = receive(stream)
            self.assertEqual(operation, 0x63)
            self.assertEqual(fields[6], (0xA3, tlv(4, b"cn") + tlv(4, assertion)))
            stream.sendall(result(message_id))
            self.assertEqual(receive(stream)[1], 0x42)

        with Peer(script) as peer:
            output = invoke("search", *peer.options(), "--filter-attribute", "cn", "--equal", assertion.decode(), "")
        self.assertEqual(output.returncode, 0, output.stderr)
        self.assertEqual(output.stdout, b"")
        self.assertEqual(output.stderr, b"")

    def test_connection_settings_from_elcl(self):
        def script(stream):
            message_id, operation, fields = receive(stream)
            self.assertEqual(operation, 0x63)
            self.assertEqual(fields[-1], (0x30, tlv(4, b"1.1")))
            stream.sendall(result(message_id, 32, b"missing entry", matched=b"dc=example"))
            self.assertEqual(receive(stream)[1], 0x42)

        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "query.elcl"
            with Peer(script) as peer:
                config.write_text(f'[LDAP]\nEndpoint: "127.0.0.1:{peer.port}"\nTransport: "tcp"\n')
                output = invoke("get", "--config", str(config), "-a", "1.1", "cn=missing,dc=example")
        self.assertNotEqual(output.returncode, 0)
        self.assertIn(b"LDAP 32", output.stderr)
        self.assertIn(b"Matched DN: dc=example", output.stderr)
        self.assertEqual(output.stdout, b"")

    def test_empty_and_partial_get(self):
        def script(stream):
            first, op, fields = receive(stream)
            self.assertEqual(op, 0x63)
            self.assertEqual(fields[:2], [(4, b""), (10, b"\x00")])
            self.assertEqual(fields[6], (0x87, b"objectClass"))
            second, op, _ = receive(stream)
            self.assertEqual(op, 0x63)
            stream.sendall(result(first) + entry(second, b"cn=first") + result(second, 4, b"entry limit"))
            self.assertEqual(receive(stream)[1], 0x42)

        with Peer(script) as peer:
            output = invoke("get", *peer.options(), "", "cn=first")
        self.assertNotEqual(output.returncode, 0)
        self.assertIn(b"entry limit", output.stderr)
        self.assertIn(b"LDAP 4", output.stderr)
        self.assertIn(b"dn: cn=first", output.stdout)

    def test_password_sources_and_error_redaction(self):
        def reject_bind(stream):
            message_id, op, fields = receive(stream)
            self.assertEqual(op, 0x60)
            self.assertEqual(fields, [(2, b"\x03"), (4, b"user@example.test"), (0x80, PASSWORD)])
            stream.sendall(result(message_id, 49, b"Rejected " + PASSWORD, operation=0x61))

        for source in (["--password-stdin"], ["--unsafe-password", PASSWORD.decode()]):
            with self.subTest(source=source[0]):
                with Peer(reject_bind) as peer:
                    output = invoke(
                        "get", *peer.options(), "--bind-user", "user@example.test", *source, "", stdin=PASSWORD + b"\n"
                    )
                self.assertNotEqual(output.returncode, 0)
                self.assertIn(b"LDAP 49", output.stderr)
                self.assertIn(b"[redacted]", output.stderr)
                self.assertNotIn(PASSWORD, output.stderr + output.stdout)

    @unittest.skipUnless(os.name == "posix", "Pseudo-terminals are available on POSIX")
    def test_interactive_colors_and_masked_password(self):
        def script(stream):
            bind_id, operation, fields = receive(stream)
            self.assertEqual(operation, 0x60)
            self.assertEqual(fields[2], (0x80, PASSWORD))
            stream.sendall(result(bind_id, operation=0x61))
            search_id, operation, _ = receive(stream)
            self.assertEqual(operation, 0x63)
            stream.sendall(entry(search_id, b"cn=example", [(b"cn", [b"example"])]) + result(search_id))
            self.assertEqual(receive(stream)[1], 0x42)

        with Peer(script) as peer:
            code, output = invoke_pty(
                "get",
                *peer.options(),
                "--bind-user",
                "reader",
                "cn=example",
                key_input=PASSWORD + b"\r",
            )
        self.assertEqual(code, 0, output)
        self.assertIn(b"LDAP bind password", output)
        self.assertNotIn(PASSWORD, output)
        self.assertRegex(output, rb"\x1b\[[0-9;]*96[0-9;]*mdn")
        self.assertRegex(output, rb"\x1b\[[0-9;]*32[0-9;]*mcn")

    @unittest.skipUnless(os.name == "posix", "Pseudo-terminals are available on POSIX")
    def test_interactive_password_cancellation(self):
        code, output = invoke_pty("get", "--bind-user", "reader", "cn=example", key_input=b"\x1b")
        self.assertNotEqual(code, 0)
        self.assertIn(b"cancelled", output)

    @unittest.skipUnless(shutil.which("openssl") and ssl.HAS_TLSv1_3, "OpenSSL and Python TLS 1.3 are required")
    def test_tls_verification(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            context = self.tls_context(root)
            config = root / "query.elcl"
            # The standard Core TLS role array uses the ELCL repeated-section notation.
            config.write_text('*[TLS.Client]\nLabel: "tls/ldap-test"\nTrust Anchors File: "ca.pem"\n')

            def script(stream):
                message_id, operation, fields = receive(stream)
                self.assertEqual(operation, 0x63)
                self.assertEqual(fields[0], (4, b""))
                stream.sendall(entry(message_id, b"", [(b"supportedLDAPVersion", [b"3"])]) + result(message_id))
                self.assertEqual(receive(stream)[1], 0x42)

            with Peer(script, tls=context) as peer:
                accepted = invoke(
                    "get",
                    "--endpoint",
                    f"localhost:{peer.port}",
                    "--config",
                    str(config),
                    "--tls-profile",
                    "tls/ldap-test",
                    "",
                )
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertIn(b"supportedLDAPVersion: 3", accepted.stdout)

            def unexpected(stream):
                receive(stream)
                self.fail("The client accepted an unverified TLS endpoint")

            with Peer(unexpected, tls=context, expect_handshake_failure=True) as peer:
                unknown_ca = invoke("get", "--endpoint", f"localhost:{peer.port}", "")
            self.assertNotEqual(unknown_ca.returncode, 0)
            self.assertIn(b"LDAP session", unknown_ca.stderr)
            self.assertEqual(unknown_ca.stdout, b"")

            with Peer(unexpected, tls=context, expect_handshake_failure=True) as peer:
                wrong_host = invoke(
                    "get",
                    "--endpoint",
                    f"127.0.0.1:{peer.port}",
                    "--config",
                    str(config),
                    "--tls-profile",
                    "tls/ldap-test",
                    "",
                )
            self.assertNotEqual(wrong_host.returncode, 0)
            self.assertIn(b"LDAP session", wrong_host.stderr)
            self.assertEqual(wrong_host.stdout, b"")

    def tls_context(self, root):
        settings = root / "openssl.cnf"
        settings.write_text(
            "[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
            "[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
        )

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True, timeout=5)

        openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ca.key")
        openssl(
            "req",
            "-new",
            "-sha256",
            "-x509",
            "-config",
            settings.name,
            "-extensions",
            "ca",
            "-key",
            "ca.key",
            "-subj",
            "/CN=LDAP loopback test CA",
            "-days",
            "2",
            "-out",
            "ca.pem",
        )
        openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "leaf.key")
        openssl(
            "req", "-new", "-config", settings.name, "-key", "leaf.key", "-subj", "/CN=localhost", "-out", "leaf.csr"
        )
        openssl(
            "x509",
            "-req",
            "-sha256",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "2",
            "-extfile",
            settings.name,
            "-extensions",
            "leaf",
            "-days",
            "2",
            "-out",
            "leaf.pem",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(root / "leaf.pem", root / "leaf.key")
        return context


if __name__ == "__main__":
    TOOL = sys.argv.pop(1)
    unittest.main()
