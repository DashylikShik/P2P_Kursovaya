"""Этап 3.3: R=3, выбор ближайших доступных хранителей, 2/3 ACK, отказ."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dht_network import DHTNode
from dht_records import RecordRejected, make_node_record, record_key
from identity import load_or_create_identity
from routing import xor_distance


class ReplicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='p2p_replication_')
        self.addCleanup(temp.cleanup)
        self.nodes = []
        for name in 'ABCDE':
            identity = load_or_create_identity(Path(temp.name) / name)
            node = DHTNode(identity, name, timeout=0.35)
            node.start()
            self.nodes.append(node)
        self.addCleanup(lambda: [node.stop() for node in self.nodes])
        self.a, self.b, self.c, self.d, self.e = self.nodes
        for left, right in zip(self.nodes[:-1], self.nodes[1:]):
            left.bootstrap((right.host, right.port))
        self.e.bootstrap((self.c.host, self.c.port))
        self.record = make_node_record(self.e.identity, [{'host': self.e.host, 'port': self.e.port}], 1)
        self.key = record_key(self.e.identity.node_id)

    def test_three_nearest_live_keep_record_and_one_does_not(self):
        result = self.e.store_replicated(self.record)
        self.assertTrue(result.succeeded, result.as_dict())
        self.assertEqual(len(result.selected), 3)
        self.assertEqual(result.as_dict()['ack_count'], 3)
        expected = sorted(self.nodes, key=lambda node: (xor_distance(node.identity.node_id, self.key), node.identity.node_id))[:3]
        self.assertEqual([x['node_id'] for x in result.selected], [n.identity.node_id.hex() for n in expected])
        holders = [node for node in self.nodes if node.record_store.get(self.key) is not None]
        self.assertEqual({node.identity.node_id for node in holders}, {node.identity.node_id for node in expected})

    def test_read_survives_one_holder_shutdown(self):
        result = self.e.store_replicated(self.record)
        self.assertTrue(result.succeeded, result.as_dict())
        first_id = result.selected[0]['node_id']
        failed = next(n for n in self.nodes if n.identity.node_id.hex() == first_id)
        self.assertTrue(self.a.lookup_value(self.key).found)
        failed.stop()
        # Ищем с другого узла и проверяем подпись уже найденной записи.
        seeker = self.a if failed is not self.a else self.b
        found = seeker.lookup_value(self.key)
        self.assertTrue(found.found, found.as_dict())
        self.assertEqual(found.record, self.record)

    def test_two_confirmations_suffice_if_third_store_fails(self):
        original = self.e.store_record_at
        failures = []
        def one_error(peer, record):
            if not failures:
                failures.append(peer.node_id)
                raise ConnectionError('Контрольная инъекция отказа одного хранителя')
            return original(peer, record)
        with patch.object(self.e, 'store_record_at', side_effect=one_error):
            res = self.e.store_replicated(self.record)
        self.assertTrue(res.succeeded, res.as_dict())
        self.assertEqual(res.as_dict()['ack_count'], 2)
        self.assertEqual(len(res.selected), 3)
        self.assertEqual(len(failures), 1)

    def test_one_confirmation_not_enough(self):
        with patch.object(self.e, 'store_record_at', side_effect=ConnectionError('Контрольная блокировка')):
            res = self.e.store_replicated(self.record)
        self.assertFalse(res.succeeded)
        self.assertLess(res.as_dict()['ack_count'], 2)

    def test_signature_rejected_before_any_discovery(self):
        tampered = copy.deepcopy(self.record)
        tampered['addresses'][0]['port'] = self.e.port + 1
        with patch.object(self.e, '_discover_live_contacts') as discovery:
            with self.assertRaises(RecordRejected):
                self.e.store_replicated(tampered)
            discovery.assert_not_called()

    def test_repeated_put_returns_duplicate_and_still_three_acks(self):
        first = self.e.store_replicated(self.record)
        second = self.e.store_replicated(self.record)
        self.assertTrue(first.succeeded)
        self.assertTrue(second.succeeded)
        self.assertEqual(second.as_dict()['ack_count'], 3)
        self.assertTrue(all(item['status'] == 'duplicate' for item in second.acknowledgements))

    def test_newer_version_replaces_old_and_rollback_blocked(self):
        old = self.e.store_replicated(self.record)
        updated = make_node_record(self.e.identity, [{'host': self.e.host, 'port': self.e.port}], 2)
        new = self.e.store_replicated(updated)
        self.assertTrue(old.succeeded)
        self.assertTrue(new.succeeded)
        self.assertTrue(all(item['status'] == 'updated' for item in new.acknowledgements))
        rollback = self.e.store_replicated(self.record)
        self.assertFalse(rollback.succeeded)
        self.assertEqual(rollback.as_dict()['ack_count'], 0)

    def test_reachable_excludes_stopped_peer(self):
        self.d.stop()
        res = self.e.store_replicated(self.record)
        self.assertTrue(res.succeeded, res.as_dict())
        self.assertNotIn(self.d.identity.node_id.hex(), [item['node_id'] for item in res.selected])
        self.assertEqual(len(res.selected), 3)

    def test_requires_three_reachable_holders_even_with_two_acks(self):
        self.a.stop()
        self.b.stop()
        self.c.stop()
        res = self.e.store_replicated(self.record)
        self.assertFalse(res.succeeded, res.as_dict())
        self.assertLess(len(res.selected), 3)

    def test_reports_rpc_and_no_duplicate_holders(self):
        res = self.e.store_replicated(self.record)
        self.assertGreater(res.discovery_rpc, 0)
        self.assertGreater(res.discovery_iterations, 0)
        self.assertEqual(len({s['node_id'] for s in res.selected}), 3)
        self.assertEqual(res.replication_factor, 3)
        self.assertEqual(res.required_acks, 2)
        self.assertGreaterEqual(res.elapsed_ms, 0)


if __name__ == '__main__':
    unittest.main()
