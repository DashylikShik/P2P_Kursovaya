"""Validate bounded end-to-end wait for nested tunnel RPC responses."""
import unittest
from dht_network import DHTNode
from tunnel_network import TunnelNode


class NestedTunnelTimeoutTests(unittest.TestCase):
    def make_node(self, timeout=0.5):
        # Pure arithmetic helper: no keys, sockets or services required.
        node = object.__new__(TunnelNode)
        node.timeout = timeout
        return node

    def test_single_hop_keeps_normal_wait(self):
        node = self.make_node(0.5)
        self.assertEqual(node._tunnel_response_timeout(1), 0.5)

    def test_three_hop_wait_includes_downstream_processing(self):
        node = self.make_node(0.5)
        self.assertAlmostEqual(node._tunnel_response_timeout(2), 1.25)
        self.assertAlmostEqual(node._tunnel_response_timeout(3), 2.0)

    def test_rejects_bad_hop_counts(self):
        node = self.make_node()
        for hops in (True, 0, -1, 8, 1.5):
            with self.subTest(hops=hops), self.assertRaises(ValueError):
                node._tunnel_response_timeout(hops)

    def test_invalid_response_timeout_rejected_before_connection(self):
        node = object.__new__(DHTNode)
        for value in (0, -1, float('inf'), float('nan'), True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                node._call('127.0.0.1', 1, 1, 'PING', 2, 'PONG', {}, response_timeout=value)


if __name__ == '__main__':
    unittest.main()
