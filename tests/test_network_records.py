"""Этап 3.2: реальные TCP STORE/FIND_VALUE и отрицательные проверки."""
import copy
import socket
import tempfile
import unittest
from pathlib import Path

from dht_network import DHTNode
from dht_records import RecordRejected, make_node_record, record_key
from identity import load_or_create_identity
from protocol import (STORE_REQUEST, STORE_RESPONSE, FIND_VALUE_REQUEST,
                      FIND_VALUE_RESPONSE, make_frame, read_frame)


class StoreAndLookupIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='p2p_stage3_network_')
        self.addCleanup(self.tmp.cleanup)
        self.nodes = []
        for name in 'ABCDE':
            identity = load_or_create_identity(Path(self.tmp.name) / name)
            node = DHTNode(identity, name, timeout=0.35)
            node.start()
            self.nodes.append(node)
        self.addCleanup(lambda: [node.stop() for node in self.nodes])
        for current, seed in zip(self.nodes[:-1], self.nodes[1:]):
            current.bootstrap((seed.host, seed.port))
        self.a, self.b, self.c, self.d, self.e = self.nodes
        # Только E знает адрес C благодаря отдельному bootstrap.
        self.e.bootstrap((self.c.host, self.c.port))
        self.record = self.make_record(1)
        self.key = record_key(self.e.identity.node_id)

    def make_record(self, seq):
        return make_node_record(self.e.identity,
                                [{'host': '127.0.0.1', 'port': self.e.port}], seq)

    def test_rpc_message_types_registered(self):
        for kind in [STORE_REQUEST, STORE_RESPONSE, FIND_VALUE_REQUEST, FIND_VALUE_RESPONSE]:
            self.assertIsInstance(make_frame(kind, {'a': 1}), bytes)

    def test_remote_store_and_duplicate(self):
        self.assertEqual(self.e.store_record_at(self.c.contact, self.record), 'stored')
        self.assertEqual(self.e.store_record_at(self.c.contact, self.record), 'duplicate')
        self.assertEqual(self.c.record_store.get(self.key)['node_id'], self.e.identity.node_id.hex())

    def test_remote_store_does_not_auto_replicate(self):
        self.e.store_record_at(self.c.contact, self.record)
        self.assertEqual(len(self.c.record_store), 1)
        self.assertEqual(len(self.a.record_store), 0)
        self.assertEqual(len(self.b.record_store), 0)
        self.assertEqual(len(self.d.record_store), 0)

    def test_multihop_find_value(self):
        self.assertNotIn(self.c.identity.node_id,
                         [peer.node_id for bucket in self.a.routing.bucket_contents().values() for peer in bucket])
        self.e.store_record_at(self.c.contact, self.record)
        outcome = self.a.lookup_value(self.key)
        self.assertTrue(outcome.found, outcome.as_dict())
        self.assertEqual(outcome.record, self.record)
        self.assertGreaterEqual(outcome.iterations, 2)
        self.assertGreaterEqual(outcome.rpc_count, 2)

    def test_lookup_missing_key_returns_failure(self):
        missing = b'\xff' * 32
        outcome = self.a.lookup_value(missing)
        self.assertFalse(outcome.found)
        self.assertIsNone(outcome.record)
        self.assertGreaterEqual(outcome.rpc_count, 1)

    def test_lookup_local_store_avoids_network(self):
        self.e.store_record_at(self.c.contact, self.record)
        outcome = self.c.lookup_value(self.key)
        self.assertTrue(outcome.found)
        self.assertEqual(outcome.rpc_count, 0)

    def test_remote_updates_and_rollback_blocked(self):
        self.assertEqual(self.e.store_record_at(self.c.contact, self.record), 'stored')
        updated = self.make_record(2)
        self.assertEqual(self.e.store_record_at(self.c.contact, updated), 'updated')
        with self.assertRaises((OSError, ValueError, ConnectionError)):
            self.e.store_record_at(self.c.contact, self.record)
        self.assertEqual(self.c.record_store.get(self.key)['sequence_number'], 2)

    def test_tampered_record_is_rejected_at_sender(self):
        bad = copy.deepcopy(self.record)
        bad['addresses'][0]['port'] = self.e.port + 1
        with self.assertRaises(RecordRejected):
            self.e.store_record_at(self.c.contact, bad)
        self.assertEqual(len(self.c.record_store), 0)

    def test_valid_rpc_envelope_with_wrong_record_key_is_rejected_by_receiver(self):
        # _call подписывает RPC, но тело содержит не тот ключ: получатель отвергает.
        with self.assertRaises((OSError, ValueError, ConnectionError)):
            self.e._call(self.c.host, self.c.port, STORE_REQUEST, 'STORE_REQUEST',
                STORE_RESPONSE, 'STORE_RESPONSE',
                {'key': ('00'*32), 'record': self.record}, expected_id=self.c.identity.node_id)
        self.assertEqual(len(self.c.record_store), 0)

    def test_invalid_record_in_server_request_is_not_saved(self):
        bad = copy.deepcopy(self.record)
        bad['signature'] = '00' * 64
        with self.assertRaises((OSError, ValueError, ConnectionError)):
            self.e._call(self.c.host, self.c.port, STORE_REQUEST, 'STORE_REQUEST',
                STORE_RESPONSE, 'STORE_RESPONSE',
                {'key': self.key.hex(), 'record': bad}, expected_id=self.c.identity.node_id)
        self.assertEqual(len(self.c.record_store), 0)

    def test_storage_can_be_read_by_other_node(self):
        self.e.store_record_at(self.c.contact, self.record)
        out = self.a.lookup_value(self.key)
        self.assertEqual(out.record['identity_public_key'], self.e.identity.public_key_bytes.hex())
        self.assertEqual(out.as_dict()['record_sequence'], 1)

    def test_keeper_failure_without_replication_loses_value(self):
        self.e.store_record_at(self.c.contact, self.record)
        self.assertTrue(self.a.lookup_value(self.key).found)
        self.c.stop()
        # Ещё нет R=3: контрольный потерянный хранитель намеренно показывает пробел.
        self.assertFalse(self.a.lookup_value(self.key).found)


if __name__ == '__main__':
    unittest.main()
