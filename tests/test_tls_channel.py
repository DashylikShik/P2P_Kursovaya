"""Unit/integration/negative tests of the new Stage 4.1 TLS transport."""
from __future__ import annotations

import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from identity import load_or_create_identity
from scripts.tls_nodes import SECRET_MARKER, provision
from tls_channel import (
    PeerIdentityError, client_tls_context, server_tls_context,
    issue_demo_leaf, ensure_demo_ca, verify_expected_peer,
)
from tls_demo_service import CapturingTcpRelay, one_client_connection, one_server_connection


class ServerHarness:
    def __init__(self, server_context, expected_client_id):
        self.context = server_context
        self.expected_id = expected_client_id
        self.actions = []
        self.error = None
        self.result = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(1)
        self.sock.settimeout(4)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            accepted, _ = self.sock.accept()
            self.result = one_server_connection(accepted, self.context,
                                                self.expected_id, actions=self.actions)
        except Exception as exc:
            self.error = exc
        finally:
            self.sock.close()

    def close(self):
        self.thread.join(timeout=6)
        if self.thread.is_alive():
            self.sock.close()
            raise AssertionError('test server did not stop')


class SecureChannelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        identities = provision(self.base)
        self.aid, self.acred = identities['A']
        self.bid, self.bcred = identities['B']

    def start_server(self, expected_id=None, ctx=None):
        server = ServerHarness(ctx or server_tls_context(self.acred),
                               expected_id if expected_id is not None else self.bid.node_id)
        self.addCleanup(server.close)
        return server

    def test_tls_context_requires_v13_and_mutual_verification(self):
        for ctx in (client_tls_context(self.bcred), server_tls_context(self.acred)):
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)
            self.assertEqual(ctx.maximum_version, ssl.TLSVersion.TLSv1_3)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx.options & ssl.OP_NO_TICKET)

    def test_leaf_is_signed_by_ca_not_self_signed(self):
        peer = x509.load_pem_x509_certificate(self.acred.cert_path.read_bytes())
        ca = x509.load_pem_x509_certificate(self.acred.ca_path.read_bytes())
        self.assertEqual(peer.issuer, ca.subject)
        self.assertNotEqual(peer.subject, peer.issuer)
        self.assertEqual(peer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, False)
        raw = peer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.assertEqual(raw, self.aid.public_key_bytes)

    def test_successful_tls13_ping_and_pong(self):
        server = self.start_server()
        reply = one_client_connection('127.0.0.1', server.port, client_tls_context(self.bcred),
                                       self.aid.node_id, SECRET_MARKER, self.aid.public_key_bytes)
        server.close()
        self.assertEqual(reply.version, 'TLSv1.3')
        self.assertEqual(reply.response, 'PONG received')
        self.assertEqual(server.actions, [SECRET_MARKER])

    def test_wrong_expected_server_node_id_rejected_before_sending(self):
        server = self.start_server()
        with self.assertRaises(PeerIdentityError):
            one_client_connection('127.0.0.1', server.port, client_tls_context(self.bcred),
                                  self.bid.node_id, SECRET_MARKER)
        server.close()
        self.assertEqual(server.actions, [])

    def test_wrong_expected_server_public_key_rejected_before_sending(self):
        server = self.start_server()
        with self.assertRaises(PeerIdentityError):
            one_client_connection('127.0.0.1', server.port, client_tls_context(self.bcred),
                                  self.aid.node_id, SECRET_MARKER, self.bid.public_key_bytes)
        server.close()
        self.assertEqual(server.actions, [])

    def test_wrong_expected_client_node_id_rejected_before_app_action(self):
        server = self.start_server(expected_id=self.aid.node_id)
        with self.assertRaises((ConnectionError, OSError, ValueError, ssl.SSLError)):
            one_client_connection('127.0.0.1', server.port, client_tls_context(self.bcred),
                                  self.aid.node_id, SECRET_MARKER)
        server.close()
        self.assertIsInstance(server.error, PeerIdentityError)
        self.assertEqual(server.actions, [])

    def test_client_does_not_trust_unrelated_ca(self):
        server = self.start_server()
        other_ca_file, _ = ensure_demo_ca(self.base / 'unrelated_ca')
        ctx = client_tls_context(self.bcred)
        # Replace client trust by rebuilding context with our trusted CA absent.
        untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        untrusted.minimum_version = untrusted.maximum_version = ssl.TLSVersion.TLSv1_3
        untrusted.check_hostname = False
        untrusted.verify_mode = ssl.CERT_REQUIRED
        untrusted.load_verify_locations(cafile=str(other_ca_file))
        untrusted.load_cert_chain(str(self.bcred.cert_path), str(self.bcred.key_path))
        with self.assertRaises(ssl.SSLError):
            one_client_connection('127.0.0.1', server.port, untrusted,
                                  self.aid.node_id, SECRET_MARKER)
        server.close()
        self.assertEqual(server.actions, [])

    def test_no_client_certificate_rejected(self):
        server = self.start_server()
        no_cert = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        no_cert.minimum_version = no_cert.maximum_version = ssl.TLSVersion.TLSv1_3
        no_cert.check_hostname = False
        no_cert.verify_mode = ssl.CERT_REQUIRED
        no_cert.load_verify_locations(cafile=str(self.acred.ca_path))
        with self.assertRaises((ssl.SSLError, OSError, ConnectionError)):
            one_client_connection('127.0.0.1', server.port, no_cert,
                                  self.aid.node_id, SECRET_MARKER)
        server.close()
        self.assertEqual(server.actions, [])

    def test_tls12_downgrade_rejected(self):
        server = self.start_server()
        old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_2
        old.check_hostname = False
        old.verify_mode = ssl.CERT_REQUIRED
        old.load_verify_locations(cafile=str(self.acred.ca_path))
        old.load_cert_chain(str(self.bcred.cert_path), str(self.bcred.key_path))
        with self.assertRaises(ssl.SSLError):
            one_client_connection('127.0.0.1', server.port, old,
                                  self.aid.node_id, SECRET_MARKER)
        server.close()
        self.assertEqual(server.actions, [])

    def test_plain_tcp_client_rejected(self):
        server = self.start_server()
        with socket.create_connection(('127.0.0.1', server.port), timeout=3) as sock:
            sock.sendall(b'PING in plaintext (not TLS)')
        server.close()
        self.assertIsNotNone(server.error)
        self.assertEqual(server.actions, [])

    def test_certification_requires_same_private_key_as_identity(self):
        ca_file, ca_key = ensure_demo_ca(self.base / 'tls_demo')
        with self.assertRaisesRegex(ValueError, 'different identity'):
            issue_demo_leaf(self.aid, self.bcred.key_path, 'A', ca_file, ca_key,
                            self.base / 'bad_cert.pem')

    def test_identity_nodeid_stable_while_certificate_changes(self):
        orig = self.aid.node_id
        new_a = load_or_create_identity(self.base / 'node_a')
        self.assertEqual(orig, new_a.node_id)
        ca_file, ca_key = ensure_demo_ca(self.base / 'tls_demo')
        fresh = issue_demo_leaf(new_a, self.acred.key_path, 'A', ca_file, ca_key,
                                self.base / 'fresh_cert.pem')
        cert = x509.load_pem_x509_certificate(fresh.cert_path.read_bytes())
        raw = cert.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.assertEqual(raw, self.aid.public_key_bytes)

    def test_ciphertext_observed_without_application_plaintext(self):
        server = self.start_server()
        relay = CapturingTcpRelay('127.0.0.1', server.port)
        try:
            outcome = one_client_connection('127.0.0.1', relay.port, client_tls_context(self.bcred),
                                           self.aid.node_id, SECRET_MARKER)
        finally:
            relay.close()
        server.close()
        self.assertEqual(outcome.version, 'TLSv1.3')
        self.assertGreater(len(relay.captured), 1000)
        self.assertNotIn(SECRET_MARKER.encode('utf-8'), relay.captured)
        self.assertEqual(server.actions, [SECRET_MARKER])


if __name__ == '__main__':
    unittest.main()
