"""Simulate slow LRU maintenance at D while a real mTLS RELAY arrives."""
from pathlib import Path
import tempfile
import threading
import unittest
from checks.live_worker import DemoNode
from identity import load_or_create_identity
from routing import RoutingTable, Contact
from tls_channel import ensure_demo_ca, issue_demo_leaf


class LiveTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        ca, key = ensure_demo_ca(base/'ca')
        nodes = []
        for name in 'ABCD':
            state = base/name
            ident = load_or_create_identity(state)
            cert = issue_demo_leaf(ident, state/'identity.pem', name, ca, key,
                                   base/'certs'/f'{name}.pem')
            peer = DemoNode(ident, name, timeout=1.0, tls_credentials=cert)
            peer.start()
            self.addCleanup(peer.stop)
            nodes.append(peer)
        self.a, self.b, self.c, self.d = nodes
        self.session = self.a.create_tunnel([(n.contact, n.identity.public_key_bytes)
                                             for n in nodes], max_hops=3)
        self.tid = str(self.session.route.tunnel_id)

    def test_slow_oldest_contact_does_not_block_delivery(self):
        d = self.d
        # Synthetic contacts fill the predecessor's bucket. No real probes
        # to these addresses. Only the LRU probe is replaced with a wait.
        origin = int.from_bytes(d.identity.node_id, 'big')
        pred = int.from_bytes(self.c.identity.node_id, 'big')
        bit = (origin ^ pred).bit_length() - 1
        self.assertGreaterEqual(bit, 2)
        with d._lock:
            d.routing = RoutingTable(d.identity.node_id, 3)
            d._keys.clear()
            for i in (1, 2, 3):
                nid = (pred ^ i).to_bytes(32, 'big')
                d.routing.observe(Contact(nid, '127.0.0.1', 5000+i))
                d._keys[nid] = bytes(32)
        started, release, done = threading.Event(), threading.Event(), threading.Event()
        def slow(contact, key):
            started.set()
            release.wait(5)
            done.set()
            return False
        d._probe = slow
        try:
            result = self.a.send_relay(self.session, 'test')
            self.assertTrue(result['ack_verified'])
            self.assertTrue(started.wait(1))
            self.assertFalse(done.is_set())
            self.assertEqual(d.received_messages(self.tid), ['test'])
        finally:
            release.set()
            if started.is_set():
                done.wait(1)

    def test_replay_does_not_duplicate_delivery(self):
        self.assertTrue(self.a.send_relay(self.session, 'once')['ack_verified'])
        self.assertFalse(self.a.repeat()['reply_received'])
        self.assertEqual(self.d.received_messages(self.tid), ['once'])
        self.assertEqual(self.b.replay_statistics()['rejected'], 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
