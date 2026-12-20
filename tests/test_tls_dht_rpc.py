"""Stage 4.2: all real DHT RPCs run over mutually authenticated TLS 1.3."""
import socket
import ssl
import tempfile
import unittest
import uuid
from pathlib import Path

from dht_network import DHTNode, make_envelope
from dht_records import make_node_record, record_key
from identity import load_or_create_identity
from protocol import PING, PONG, make_frame, read_frame
from tls_channel import (PeerIdentityError, client_tls_context,
                         ensure_demo_ca, issue_demo_leaf,
                         verify_expected_peer)


class TwoSecurePeers(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='stage4_dht_tls_test_')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        ca_path, ca_key = ensure_demo_ca(self.base / 'ca')
        self.ids, self.creds = {}, {}
        for name in 'ABC':
            d = self.base / f'identity_{name}'
            self.ids[name] = load_or_create_identity(d)
            self.creds[name] = issue_demo_leaf(self.ids[name], d / 'identity.pem', name,
                                               ca_path, ca_key, self.base / f'{name}.crt')
        self.a = DHTNode(self.ids['A'], 'A', timeout=0.5, tls_credentials=self.creds['A'])
        self.b = DHTNode(self.ids['B'], 'B', timeout=0.5, tls_credentials=self.creds['B'])
        self.a.start()
        self.b.start()
        self.addCleanup(self.a.stop)
        self.addCleanup(self.b.stop)

    def boot(self, node_id=None, key=None):
        return self.a.bootstrap((self.b.host, self.b.port),
                                expected_node_id=node_id or self.ids['B'].node_id,
                                expected_public_key=key or self.ids['B'].public_key_bytes)

    def test_secure_bootstrap_and_ping(self):
        self.assertEqual(self.boot().node_id, self.b.identity.node_id)
        self.assertTrue(self.a.ping(self.b.contact))
        self.assertGreaterEqual(self.a.tls_statistics()['outbound_tls13'], 2)
        self.assertGreaterEqual(self.b.tls_statistics()['inbound_tls13'], 2)

    def test_bootstrap_requires_pinned_identity(self):
        with self.assertRaisesRegex(ValueError, 'TLS bootstrap'):
            self.a.bootstrap((self.b.host, self.b.port))
        self.assertEqual(self.a.tls_statistics()['outbound_tls13'], 0)

    def test_wrong_expected_node_id_rejected(self):
        with self.assertRaises(PeerIdentityError):
            self.boot(node_id=self.ids['C'].node_id)
        self.assertEqual(self.a.routing.size(), 0)

    def test_wrong_expected_public_key_rejected(self):
        with self.assertRaises(PeerIdentityError):
            self.boot(key=self.ids['C'].public_key_bytes)
        self.assertEqual(self.a.routing.size(), 0)

    def test_reject_plaintext_ping_frame(self):
        rid = uuid.uuid4().bytes
        payload = make_envelope(self.ids['A'], rid, 'PING', {}, self.a.host, self.a.port)
        with socket.create_connection((self.b.host, self.b.port), timeout=0.5) as conn:
            conn.settimeout(0.5)
            conn.sendall(make_frame(PING, payload, request_id=rid))
            try:
                output = conn.recv(4096)
            except (ConnectionResetError, OSError, socket.timeout):
                output = b''
        self.assertNotIn(b'"kind":"PONG"', output)
        self.assertEqual(self.b.routing.size(), 0)
        self.assertEqual(self.b.tls_statistics()['inbound_tls13'], 0)

    def test_ssl_envelope_identity_must_match_peer_certificate(self):
        # Client presents valid A TLS certificate but signs its RPC as C.
        # Server must NOT perform any routing-table update.
        rid = uuid.uuid4().bytes
        fake = make_envelope(self.ids['C'], rid, 'PING', {}, self.a.host, self.a.port)
        with socket.create_connection((self.b.host, self.b.port), timeout=0.5) as raw:
            with client_tls_context(self.creds['A']).wrap_socket(raw, server_hostname=None) as secured:
                verify_expected_peer(secured, self.b.identity.node_id)
                secured.sendall(make_frame(PING, fake, request_id=rid))
                try:
                    response = read_frame(secured)
                except (OSError, ValueError, ConnectionError):
                    response = None
        self.assertIsNone(response)
        self.assertEqual(self.b.routing.size(), 0)

    def test_local_identity_must_match_tls_certificate(self):
        with self.assertRaises(PeerIdentityError):
            DHTNode(self.ids['A'], 'fake', tls_credentials=self.creds['B'])

    def test_plaintext_dht_node_is_not_accepted_by_secure_client(self):
        with tempfile.TemporaryDirectory(prefix='plain_node_') as tmp:
            ident = load_or_create_identity(Path(tmp))
            plain = DHTNode(ident, 'plain', timeout=0.5)
            plain.start()
            try:
                with self.assertRaises((ssl.SSLError, OSError, ConnectionError)):
                    self.a.bootstrap((plain.host, plain.port),
                                     expected_node_id=ident.node_id,
                                     expected_public_key=ident.public_key_bytes)
            finally:
                plain.stop()
        self.assertEqual(self.a.routing.size(), 0)

    def test_tls12_is_rejected_by_dht_server(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(self.creds['A'].ca_path))
        ctx.load_cert_chain(str(self.creds['A'].cert_path), str(self.creds['A'].key_path))
        with socket.create_connection((self.b.host, self.b.port), timeout=0.5) as raw:
            with self.assertRaises(ssl.SSLError):
                ctx.wrap_socket(raw, server_hostname=None)
        self.assertEqual(self.b.routing.size(), 0)

    def test_untrusted_ca_certificate_rejected(self):
        rogue_ca, rogue_key = ensure_demo_ca(self.base / 'other_ca')
        rogue = issue_demo_leaf(self.ids['C'], self.base / 'identity_C' / 'identity.pem',
                                'C', rogue_ca, rogue_key, self.base / 'rogue.crt')
        # Client trusts legitimate B; server B does NOT trust rogue C.
        ctx = client_tls_context(rogue)
        ctx.load_verify_locations(cafile=str(self.creds['B'].ca_path))
        with socket.create_connection((self.b.host, self.b.port), timeout=0.5) as raw:
            with self.assertRaises((ssl.SSLError, OSError, ConnectionError)):
                with ctx.wrap_socket(raw, server_hostname=None) as secured:
                    secured.sendall(b'data')
                    secured.recv(1)
        self.assertEqual(self.b.routing.size(), 0)


class FiveSecurePeers(unittest.TestCase):
    def setUp(self):
        from scripts.secure_dht_demo import create_secure_nodes, pin_bootstrap
        self.tmp = tempfile.TemporaryDirectory(prefix='stage4_full_dht_')
        self.addCleanup(self.tmp.cleanup)
        self.nodes = create_secure_nodes(Path(self.tmp.name), timeout=0.8)
        self.addCleanup(lambda: [node.stop() for node in self.nodes])
        for left, right in zip(self.nodes[:-1], self.nodes[1:]):
            pin_bootstrap(left, right)
        pin_bootstrap(self.nodes[4], self.nodes[2])
        self.a, self.b, self.c, self.d, self.e = self.nodes

    def test_find_node_via_multiple_tls_hops(self):
        known = {p.node_id for v in self.a.routing.bucket_contents().values() for p in v}
        self.assertNotIn(self.d.identity.node_id, known)
        result = self.a.lookup_node(self.d.identity.node_id)
        self.assertTrue(result.found, result.as_dict())
        self.assertGreaterEqual(result.rpc_count, 2)
        self.assertTrue(all(node.tls_enabled for node in self.nodes))

    def test_remote_store_and_multihop_find_value_over_tls(self):
        record = make_node_record(self.e.identity, [{'host':self.e.host,'port':self.e.port}],1)
        self.assertEqual(self.e.store_record_at(self.c.contact, record), 'stored')
        out = self.a.lookup_value(record_key(self.e.identity.node_id))
        self.assertTrue(out.found, out.as_dict())
        self.assertGreaterEqual(out.rpc_count, 2)

    def test_three_replicas_remain_readable_after_keeper_down_over_tls(self):
        record = make_node_record(self.e.identity, [{'host':self.e.host,'port':self.e.port}],1)
        result = self.e.store_replicated(record)
        self.assertTrue(result.succeeded, result.as_dict())
        self.assertEqual(sum(ack['ack'] for ack in result.acknowledgements), 3)
        keepers = {x['node_id'] for x in result.selected}
        fail = next(node for node in self.nodes if node.identity.node_id.hex() in keepers)
        fail.stop()
        non_keeper = next(node for node in self.nodes
                          if node.identity.node_id.hex() not in keepers and node is not fail)
        out = non_keeper.lookup_value(record_key(self.e.identity.node_id))
        self.assertTrue(out.found, out.as_dict())
        self.assertGreater(out.rpc_count, 0)


if __name__ == '__main__':
    unittest.main()
