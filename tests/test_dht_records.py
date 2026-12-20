import copy
import tempfile
import unittest

from identity import load_or_create_identity
from dht_records import (LocalRecordStore, RecordRejected, make_node_record,
                         record_key, verify_node_record)

T = 1_800_000_000


class NodeRecordTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.a = load_or_create_identity(self.tmp.name + '/A')
        self.b = load_or_create_identity(self.tmp.name + '/B')
        self.addresses = [{'host': '127.0.0.1', 'port': 5001}]
        self.record = make_node_record(self.a, self.addresses, 1, now=T)

    def test_valid_signed_record_and_key(self):
        self.assertEqual(verify_node_record(self.record, now=T), record_key(self.a.node_id))

    def test_signature_tamper_rejected(self):
        r = copy.deepcopy(self.record)
        r['addresses'][0]['port'] = 5002
        with self.assertRaises(RecordRejected):
            verify_node_record(r, now=T)

    def test_wrong_public_key_rejected(self):
        r = copy.deepcopy(self.record)
        r['identity_public_key'] = self.b.public_key_bytes.hex()
        with self.assertRaises(RecordRejected):
            verify_node_record(r, now=T)

    def test_wrong_node_id_rejected(self):
        r = copy.deepcopy(self.record)
        r['node_id'] = self.b.node_id.hex()
        with self.assertRaises(RecordRejected):
            verify_node_record(r, now=T)

    def test_expired_record_rejected(self):
        with self.assertRaises(RecordRejected):
            verify_node_record(self.record, now=T + 180)

    def test_invalid_ttl_rejected(self):
        with self.assertRaises(RecordRejected):
            make_node_record(self.a, self.addresses, 1, now=T, ttl=60)

    def test_future_timestamp_rejected(self):
        r = make_node_record(self.a, self.addresses, 1, now=T+61)
        with self.assertRaises(RecordRejected):
            verify_node_record(r, now=T)

    def test_invalid_address_rejected(self):
        with self.assertRaises(RecordRejected):
            make_node_record(self.a, [{'host': 'not_a_host', 'port': 5001}], 1, now=T)

    def test_banned_extra_field_rejected(self):
        r = copy.deepcopy(self.record)
        r['unexpected'] = 'value'
        with self.assertRaises(RecordRejected):
            verify_node_record(r, now=T)

    def test_duplicate_accepted_without_duplication(self):
        store = LocalRecordStore()
        self.assertEqual(store.put(self.record, now=T), 'stored')
        self.assertEqual(store.put(self.record, now=T), 'duplicate')
        self.assertEqual(len(store), 1)

    def test_higher_version_replaces_old(self):
        store = LocalRecordStore()
        self.assertEqual(store.put(self.record, now=T), 'stored')
        updated = make_node_record(self.a, [{'host':'127.0.0.1','port':5002}], 2, now=T+10)
        self.assertEqual(store.put(updated, now=T+10), 'updated')
        self.assertEqual(store.get(record_key(self.a.node_id), now=T+10)['sequence_number'], 2)

    def test_rollback_rejected(self):
        store = LocalRecordStore()
        store.put(self.record, now=T)
        updated = make_node_record(self.a, self.addresses, 2, now=T+1)
        store.put(updated, now=T+1)
        with self.assertRaises(RecordRejected):
            store.put(self.record, now=T+1)

    def test_same_version_conflict_rejected(self):
        store = LocalRecordStore()
        store.put(self.record, now=T)
        other = make_node_record(self.a, [{'host':'127.0.0.1','port':5003}], 1, now=T)
        with self.assertRaises(RecordRejected):
            store.put(other, now=T)

    def test_expiration_removes_value_but_not_version_watermark(self):
        store = LocalRecordStore()
        store.put(self.record, now=T)
        self.assertIsNone(store.get(record_key(self.a.node_id), now=T+181))
        self.assertEqual(len(store), 0)
        newer = make_node_record(self.a, self.addresses, 2, now=T+182)
        store.put(newer, now=T+182)
        with self.assertRaises(RecordRejected):
            store.put(self.record, now=T+182)

    def test_get_returns_copy(self):
        store = LocalRecordStore()
        store.put(self.record, now=T)
        got = store.get(record_key(self.a.node_id), now=T)
        got['addresses'][0]['port'] = 5999
        self.assertEqual(store.get(record_key(self.a.node_id), now=T)['addresses'][0]['port'],5001)

    def test_capacity_limit(self):
        store = LocalRecordStore(max_records=1)
        store.put(self.record, now=T)
        second = make_node_record(self.b, self.addresses, 1, now=T)
        with self.assertRaises(RecordRejected):
            store.put(second, now=T)

    def test_reject_oversized_addresses(self):
        with self.assertRaises(RecordRejected):
            make_node_record(self.a, [{'host':'127.0.0.1','port':5000+i} for i in range(5)], 1, now=T)


if __name__ == '__main__':
    unittest.main()
