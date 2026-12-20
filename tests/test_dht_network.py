"""Негативные и интеграционные тесты Kademlia-lite (часть 3)."""
import socket
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from dht_network import (
    DHTNode, make_envelope, parse_contact, verify_envelope, wire_contact,
)
from identity import load_or_create_identity
from protocol import PING, make_frame


class RpcSigningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.a = load_or_create_identity(Path(self.temp.name) / 'a')
        self.b = load_or_create_identity(Path(self.temp.name) / 'b')
        self.rid = uuid.uuid4().bytes

    def test_signed_rpc_and_node_id_are_valid(self):
        data = make_envelope(self.a, self.rid, 'PING', {}, '127.0.0.1', 5111)
        contact, public_key, body = verify_envelope(data, self.rid, 'PING')
        self.assertEqual(contact.node_id, self.a.node_id)
        self.assertEqual(public_key, self.a.public_key_bytes)
        self.assertEqual(body, {})

    def test_tampered_body_rejected(self):
        data = make_envelope(self.a, self.rid, 'PING', {}, '127.0.0.1', 5111)
        data['body'] = {'change': True}
        with self.assertRaisesRegex(ValueError, 'подпись'):
            verify_envelope(data, self.rid, 'PING')

    def test_wrong_request_id_rejected(self):
        data = make_envelope(self.a, self.rid, 'PING', {}, '127.0.0.1', 5111)
        with self.assertRaisesRegex(ValueError, 'request_id'):
            verify_envelope(data, uuid.uuid4().bytes, 'PING')

    def test_wrong_expected_identity_rejected(self):
        data = make_envelope(self.b, self.rid, 'PING', {}, '127.0.0.1', 5111)
        with self.assertRaisesRegex(ValueError, 'NodeID'):
            verify_envelope(data, self.rid, 'PING', expected_id=self.a.node_id)

    def test_node_id_spoofing_rejected(self):
        data = make_envelope(self.a, self.rid, 'PING', {}, '127.0.0.1', 5111)
        data['node_id'] = self.b.node_id.hex()
        with self.assertRaisesRegex(ValueError, 'NodeID'):
            verify_envelope(data, self.rid, 'PING')

    def test_bad_signature_does_not_verify(self):
        data = make_envelope(self.a, self.rid, 'PING', {}, '127.0.0.1', 5111)
        data['signature'] = self.b.sign(b'unrelated').hex()
        with self.assertRaisesRegex(ValueError, 'подпись'):
            verify_envelope(data, self.rid, 'PING')

    def test_advertised_contact_needs_matching_public_key(self):
        from routing import Contact
        contact = Contact(self.a.node_id, '127.0.0.1', 5111)
        encoded = wire_contact(contact, self.a.public_key_bytes)
        self.assertEqual(parse_contact(encoded)[0], contact)
        encoded['public_key'] = self.b.public_key_bytes.hex()
        with self.assertRaisesRegex(ValueError, 'NodeID'):
            parse_contact(encoded)


class FiveNodeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.nodes = []
        for name in 'ABCDE':
            identity = load_or_create_identity(Path(self.temp.name) / name)
            node = DHTNode(identity, name, timeout=0.5)
            node.start()
            self.nodes.append(node)
        self.addCleanup(lambda: [node.stop() for node in self.nodes])
        for one, next_one in zip(self.nodes[:-1], self.nodes[1:]):
            one.bootstrap((next_one.host, next_one.port))

    def test_bootstrap_learns_only_seed(self):
        a, b, c, d, e = self.nodes
        known = {p.node_id for group in a.routing.bucket_contents().values() for p in group}
        self.assertEqual(known, {b.identity.node_id})
        self.assertNotIn(d.identity.node_id, known)

    def test_find_node_over_intermediates(self):
        a, b, c, d, e = self.nodes
        result = a.lookup_node(d.identity.node_id)
        self.assertTrue(result.found, result.as_dict())
        self.assertEqual(result.result_port, d.port)
        self.assertGreaterEqual(result.iterations, 2)
        self.assertGreaterEqual(result.rpc_count, 3)

    def test_seed_disappears_but_search_still_succeeds(self):
        a, b, c, d, e = self.nodes
        self.assertTrue(a.lookup_node(d.identity.node_id).found)
        b.stop()
        result = a.lookup_node(e.identity.node_id)
        self.assertTrue(result.found, result.as_dict())

    def test_invalid_signed_ping_does_not_change_table(self):
        a, b, c, d, e = self.nodes
        before = a.routing.size()
        rid = uuid.uuid4().bytes
        data = make_envelope(e.identity, rid, 'PING', {}, '127.0.0.1', e.port)
        data['body'] = {'tampered': 'yes'}
        with socket.create_connection((a.host, a.port), timeout=1) as sock:
            sock.sendall(make_frame(PING, data, request_id=rid))
        # Handler might complete just after socket closes; wait for dispatch.
        time.sleep(0.07)
        self.assertEqual(a.routing.size(), before)

    def test_each_node_keeps_bounded_buckets(self):
        a, b, c, d, e = self.nodes
        a.lookup_node(e.identity.node_id)
        for node in self.nodes:
            for bucket in node.routing.bucket_contents().values():
                self.assertLessEqual(len(bucket), 3)


if __name__ == '__main__':
    unittest.main()
