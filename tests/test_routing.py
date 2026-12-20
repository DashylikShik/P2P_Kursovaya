"""Tests for the first portion of stage 2; no external packages required."""
import unittest
from routing import Contact, RoutingTable, bucket_index, xor_distance


def node_id(number: int) -> bytes:
    """Synthetic 256-bit IDs for deterministic unit tests ONLY."""
    return number.to_bytes(32, 'big')


def contact(number: int) -> Contact:
    return Contact(node_id(number), '127.0.0.1', 5000 + number)


class RoutingTests(unittest.TestCase):
    def test_xor_distance(self):
        self.assertEqual(xor_distance(node_id(3), node_id(6)), 5)
        self.assertEqual(xor_distance(node_id(6), node_id(6)), 0)

    def test_bucket_index(self):
        self.assertIsNone(bucket_index(node_id(0), node_id(0)))
        self.assertEqual(bucket_index(node_id(0), node_id(1)), 0)
        self.assertEqual(bucket_index(node_id(0), node_id(2)), 1)
        self.assertEqual(bucket_index(node_id(0), node_id(7)), 2)
        self.assertEqual(bucket_index(node_id(0), node_id(1 << 255)), 255)

    def test_ignore_own_id_and_invalid_ids(self):
        table = RoutingTable(node_id(0), 3)
        self.assertEqual(table.observe(contact(0)), 'ignored_self')
        self.assertEqual(table.size(), 0)
        with self.assertRaises(ValueError):
            xor_distance(b'123', node_id(1))
        with self.assertRaises(ValueError):
            Contact(node_id(1), '127.0.0.1', 70000)

    def test_bucket_capacity_and_no_eviction_without_ping(self):
        table = RoutingTable(node_id(0), 3)
        for number in (8, 9, 10):
            self.assertEqual(table.observe(contact(number)), 'added')
        self.assertEqual(table.observe(contact(11)), 'needs_ping')
        self.assertEqual([c.port for c in table.bucket_contents()[3]], [5008, 5009, 5010])

    def test_alive_lru_contact_kept_and_moved_to_back(self):
        table = RoutingTable(node_id(0), 3)
        for number in (8, 9, 10):
            table.observe(contact(number))
        probes = []
        self.assertEqual(table.observe(contact(11), ping_oldest=lambda old: probes.append(old.port) or True), 'kept_old')
        self.assertEqual(probes, [5008])
        self.assertEqual([c.port for c in table.bucket_contents()[3]], [5009, 5010, 5008])

    def test_dead_lru_contact_replaced(self):
        table = RoutingTable(node_id(0), 3)
        for number in (8, 9, 10):
            table.observe(contact(number))
        self.assertEqual(table.observe(contact(11), ping_oldest=lambda old: False), 'replaced')
        self.assertEqual([c.port for c in table.bucket_contents()[3]], [5009, 5010, 5011])

    def test_duplicate_refreshes_and_updates_address(self):
        table = RoutingTable(node_id(0))
        for number in (8, 9):
            table.observe(contact(number))
        new = Contact(node_id(8), 'localhost', 9008)
        self.assertEqual(table.observe(new), 'updated')
        self.assertEqual(table.size(), 2)
        self.assertEqual([c.port for c in table.bucket_contents()[3]], [5009, 9008])

    def test_closest_known_contacts(self):
        table = RoutingTable(node_id(0), 3)
        for number in (8, 9, 2, 4):
            table.observe(contact(number))
        # target 3: distance to 2 = 1; 4 = 7; 8 = 11; 9 = 10
        self.assertEqual([c.port for c in table.nearest(node_id(3), 3)], [5002, 5004, 5009])

    def test_buckets_are_independent(self):
        table = RoutingTable(node_id(0), 3)
        for number in (1, 2, 4, 8, 9, 10):
            table.observe(contact(number))
        self.assertEqual(table.size(), 6)
        self.assertEqual({b:len(v) for b,v in table.bucket_contents().items()}, {0:1,1:1,2:1,3:3})


if __name__ == '__main__':
    unittest.main()
