"""Этап 2, часть 4: настоящие PING для LRU, join, self-lookup и refresh."""
import tempfile
import time
import unittest
from pathlib import Path

from dht_network import DHTNode
from identity import load_or_create_identity
from routing import bucket_index


class MaintenanceIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.nodes = []

    def make_node(self, name):
        identity = load_or_create_identity(Path(self.temp.name) / name)
        node = DHTNode(identity, name, timeout=0.22)
        node.start()
        self.nodes.append(node)
        return node

    def tearDown(self):
        for node in reversed(self.nodes):
            node.stop()

    def test_join_discovers_more_than_seed(self):
        a, b, c, d = [self.make_node(n) for n in 'ABCD']
        b.bootstrap((c.host, c.port))
        c.bootstrap((d.host, d.port))
        report = a.join([(b.host, b.port)])
        self.assertEqual(report['contacts_before'], 0)
        self.assertEqual(len(report['seeds_connected']), 1)
        self.assertGreaterEqual(report['self_lookup_rpc'], 2)
        discovered = {c.node_id for peers in a.routing.bucket_contents().values() for c in peers}
        self.assertIn(c.identity.node_id, discovered)
        self.assertNotEqual(report['contacts_after'], 1)

    def test_join_rejects_no_seeds(self):
        node = self.make_node('A')
        with self.assertRaises(ValueError):
            node.join([])

    def test_join_reports_bad_seed_but_uses_good_one(self):
        a = self.make_node('A')
        b = self.make_node('B')
        report = a.join([('127.0.0.1', 0), (b.host, b.port)])
        self.assertEqual(len(report['seeds_connected']), 1)
        self.assertEqual(len(report['seeds_failed']), 1)

    def test_refresh_targets_belong_to_visited_buckets(self):
        a, b = [self.make_node(n) for n in 'AB']
        a.bootstrap((b.host, b.port))
        result = a.refresh_once(bucket_limit=1)
        self.assertEqual(len(result['buckets']), 1)
        sample = result['buckets'][0]
        self.assertEqual(bucket_index(a.identity.node_id, bytes.fromhex(sample['target'])), sample['bucket'])
        self.assertGreaterEqual(result['total_rpc'], 1)
        self.assertEqual(a.refresh_runs, 1)

    def test_periodic_refresh_can_start_and_stop(self):
        a, b = [self.make_node(n) for n in 'AB']
        a.bootstrap((b.host, b.port))
        a.start_periodic_refresh(interval_seconds=0.04, bucket_limit=1)
        deadline = time.monotonic() + 2.0
        while a.refresh_runs < 1 and time.monotonic() < deadline:
            time.sleep(0.025)
        self.assertGreaterEqual(a.refresh_runs, 1)
        a.stop_periodic_refresh()
        count = a.refresh_runs
        time.sleep(0.10)
        self.assertEqual(count, a.refresh_runs)

    def test_bad_refresh_configuration_rejected(self):
        a = self.make_node('A')
        for val in [0, -1, float('inf'), float('nan'), True]:
            with self.assertRaises(ValueError):
                a.start_periodic_refresh(interval_seconds=val)
        with self.assertRaises(ValueError):
            a.refresh_once(bucket_limit=0)


class RealPingReplacementTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.nodes = []
        self.owner = self.make_node('Owner')
        self.candidates = []
        # Не выбираем первый попавшийся bucket: он может быть редким.
        # Накапливаем группы и используем первую, где нашлось четыре ключа.
        groups = {}
        selected_bucket = None
        selected_identities = None
        for i in range(120):
            identity = load_or_create_identity(Path(self.temp.name) / f'candidate_{i}')
            idx = bucket_index(self.owner.identity.node_id, identity.node_id)
            groups.setdefault(idx, []).append((i, identity))
            if len(groups[idx]) >= 4:
                selected_bucket = idx
                selected_identities = groups[idx][:4]
                break
        if selected_identities is None:
            self.fail('Не удалось подобрать четыре контакта одного bucket')
        for i, identity in selected_identities:
            peer = DHTNode(identity, f'P{i}', timeout=0.22)
            peer.start()
            self.nodes.append(peer)
            self.candidates.append(peer)
        self.index = selected_bucket
        for peer in self.candidates[:3]:
            self.owner.bootstrap((peer.host, peer.port))
        self.assertEqual(len(self.owner.routing.bucket_contents()[self.index]), 3)

    def make_node(self, name):
        identity = load_or_create_identity(Path(self.temp.name) / name)
        node = DHTNode(identity, name, timeout=0.22)
        node.start()
        self.nodes.append(node)
        return node

    def tearDown(self):
        for node in reversed(self.nodes):
            node.stop()

    def test_live_oldest_stays_new_contact_rejected(self):
        old = self.candidates[0]
        newcomer = self.candidates[3]
        self.owner.bootstrap((newcomer.host, newcomer.port))
        after = [c.node_id for c in self.owner.routing.bucket_contents()[self.index]]
        self.assertIn(old.identity.node_id, after)
        self.assertNotIn(newcomer.identity.node_id, after)
        history = self.owner.probe_history()
        self.assertTrue(history[-1]['alive'], history)
        self.assertEqual(history[-1]['decision'], 'kept_old')

    def test_dead_oldest_replaced_after_network_timeout(self):
        old = self.candidates[0]
        newcomer = self.candidates[3]
        old.stop()
        self.owner.bootstrap((newcomer.host, newcomer.port))
        after = [c.node_id for c in self.owner.routing.bucket_contents()[self.index]]
        self.assertNotIn(old.identity.node_id, after)
        self.assertIn(newcomer.identity.node_id, after)
        history = self.owner.probe_history()
        self.assertFalse(history[-1]['alive'], history)
        self.assertEqual(history[-1]['decision'], 'replaced')
        self.assertEqual(len(after), 3)


if __name__ == '__main__':
    unittest.main()
