"""Этап 3.4: republish, TTL, сохранение подписи и удалённое чтение."""
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from dht_network import DHTNode
from dht_records import LocalRecordStore, RecordRejected, make_node_record, record_key
from identity import load_or_create_identity
from record_publisher import RecordPublisher


class RepublishTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='p2p_republish_')
        self.addCleanup(self.temp.cleanup)
        self.nodes = []
        for name in 'ABCDE':
            n = DHTNode(load_or_create_identity(Path(self.temp.name) / name), name, timeout=0.35)
            n.start()
            self.nodes.append(n)
        self.addCleanup(lambda: [node.stop() for node in self.nodes])
        self.a, self.b, self.c, self.d, self.e = self.nodes
        for current, seed in zip(self.nodes[:-1], self.nodes[1:]):
            current.bootstrap((seed.host, seed.port))
        self.e.bootstrap((self.c.host, self.c.port))

    def test_initial_publish_places_three_and_increments_version(self):
        pub = RecordPublisher(self.e)
        first, second = pub.publish_once(), pub.publish_once()
        self.assertTrue(first['succeeded'] and second['succeeded'])
        self.assertEqual([first['sequence_number'], second['sequence_number']], [1, 2])
        key = record_key(self.e.identity.node_id)
        holders = [n for n in self.nodes if n.record_store.get(key)]
        self.assertEqual(len(holders), 3)
        self.assertTrue(all(n.record_store.get(key)['sequence_number'] == 2 for n in holders))

    def test_failed_publish_retries_identical_record(self):
        pub = RecordPublisher(self.e)
        originals = self.e.store_replicated
        attempts = []
        def failure_then_success(record):
            attempts.append(record)
            if len(attempts) == 1:
                raise ConnectionError('test failure')
            return originals(record)
        with patch.object(self.e, 'store_replicated', side_effect=failure_then_success):
            first = pub.publish_once()
            second = pub.publish_once()
        self.assertFalse(first['succeeded'])
        self.assertTrue(second['succeeded'])
        self.assertTrue(second['retry_same_record'])
        self.assertEqual(attempts[0], attempts[1])
        self.assertEqual(first['sequence_number'], second['sequence_number'])
        self.assertEqual(pub.publish_once()['sequence_number'], 2)

    def test_background_republish_increases_sequence(self):
        pub = RecordPublisher(self.e, ttl=120, interval_seconds=0.08)
        self.assertTrue(pub.publish_once()['succeeded'])
        try:
            pub.start()
            deadline = time.monotonic() + 4
            while pub.automatic_runs < 1 and time.monotonic() < deadline:
                time.sleep(0.025)
            self.assertGreaterEqual(pub.automatic_runs, 1)
        finally:
            pub.stop()
        self.assertTrue(pub.history()[-1]['succeeded'])
        self.assertGreaterEqual(pub.history()[-1]['sequence_number'], 2)

    def test_republish_interval_restriction(self):
        for interval in [0, -1, 61, float('nan'), float('inf'), True]:
            with self.subTest(interval=interval):
                with self.assertRaises(ValueError):
                    RecordPublisher(self.e, ttl=120, interval_seconds=interval)
        self.assertIsInstance(RecordPublisher(self.e, ttl=120, interval_seconds=60), RecordPublisher)

    def test_republish_sequence_and_ttl_validation(self):
        for ttl in [119, 301, True, 180.2]:
            with self.subTest(ttl=ttl):
                with self.assertRaises(ValueError):
                    RecordPublisher(self.e, ttl=ttl, interval_seconds=30)
        with self.assertRaises(ValueError):
            RecordPublisher(self.e, initial_sequence=0)

    def test_local_expiry_and_fresh_owner_signature_with_simulated_time(self):
        t = int(time.time())
        a = make_node_record(self.e.identity, [{'host': self.e.host, 'port': self.e.port}], 1, now=t, ttl=120)
        store = LocalRecordStore()
        key = record_key(self.e.identity.node_id)
        store.put(a, now=t)
        self.assertIsNotNone(store.get(key, now=t+119))
        self.assertIsNone(store.get(key, now=t+120))
        fresh = make_node_record(self.e.identity, [{'host': self.e.host, 'port': self.e.port}], 2, now=t+120, ttl=120)
        self.assertEqual(store.put(fresh, now=t+120), 'updated')
        self.assertEqual(store.get(key, now=t+120)['sequence_number'], 2)
        with self.assertRaises(RecordRejected):
            store.put(a, now=t)

    def test_remote_nonholder_reads_after_one_keeper_fails(self):
        pub = RecordPublisher(self.e)
        report = pub.publish_once()
        self.assertTrue(report['succeeded'])
        key = record_key(self.e.identity.node_id)
        keepers = [n for n in self.nodes if n.record_store.get(key) is not None]
        nonkeepers = [n for n in self.nodes if n not in keepers]
        self.assertEqual(len(nonkeepers), 2)
        failed = next(n for n in keepers if n is not self.e) if any(n is not self.e for n in keepers) else keepers[0]
        failed.stop()
        query = nonkeepers[0].lookup_value(key)
        self.assertTrue(query.found, query.as_dict())
        self.assertGreater(query.rpc_count, 0, query.as_dict())
        self.assertEqual(query.record['sequence_number'], 1)

    def test_stop_without_start_and_restart(self):
        pub = RecordPublisher(self.e, ttl=120, interval_seconds=0.1)
        pub.stop()
        pub.start()
        with self.assertRaises(RuntimeError):
            pub.start()
        pub.stop()
        pub.start()
        pub.stop()

    def test_sequence_state_survives_publisher_restart(self):
        path = Path(self.temp.name) / 'E' / 'publisher.json'
        p1 = RecordPublisher(self.e, sequence_path=path)
        self.assertEqual(p1.publish_once()['sequence_number'], 1)
        p2 = RecordPublisher(self.e, sequence_path=path)
        self.assertEqual(p2.publish_once()['sequence_number'], 2)
        self.assertNotIn('private', path.read_text(encoding='utf-8'))

    def test_sequence_state_rejects_wrong_identity(self):
        path = Path(self.temp.name) / 'E' / 'publisher.json'
        RecordPublisher(self.e, sequence_path=path).publish_once()
        with self.assertRaises(ValueError):
            RecordPublisher(self.a, sequence_path=path)

    def test_history_does_not_contain_private_key(self):
        pub = RecordPublisher(self.e)
        pub.publish_once()
        events = pub.history()
        self.assertEqual(len(events), 1)
        self.assertIn('sequence_number', events[0])
        self.assertNotIn('private_key', str(events).lower())

    def test_publisher_only_works_on_running_node(self):
        self.e.stop()
        pub = RecordPublisher(self.e)
        with self.assertRaises(RuntimeError):
            pub.publish_once()
        with self.assertRaises(RuntimeError):
            pub.start()


if __name__ == '__main__':
    unittest.main()
