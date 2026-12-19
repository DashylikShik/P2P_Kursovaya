"""Детерминированные проверки отказов из серии Windows."""
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from dht_network import DHTNode
from identity import load_or_create_identity
from tunnel_dht_recovery import DHTRelayDiscovery
from tunnel_network import TunnelNode


class RecoveryRegression(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.nodes = []
        for name in 'ABC':
            node = DHTNode(load_or_create_identity(Path(tmp.name) / name), name)
            node.start()
            self.addCleanup(node.stop)
            self.nodes.append(node)

    def lookup(self, outcomes, rounds=20):
        a, b, _ = self.nodes
        a._remember(b.contact, b.identity.public_key_bytes)
        with patch.object(a, '_find_node', side_effect=outcomes):
            return a.lookup_node(b.identity.node_id, max_rounds=rounds)

    def test_timeout_then_success_keeps_trace(self):
        result = self.lookup([TimeoutError(), []])
        self.assertTrue(result.found)
        self.assertEqual((result.rpc_count, len(result.errors)), (2, 1))

    def test_two_timeouts_stop(self):
        result = self.lookup([TimeoutError(), TimeoutError()])
        self.assertFalse(result.found)
        self.assertEqual(result.rpc_count, 2)

    def test_round_cap(self):
        self.assertFalse(self.lookup([TimeoutError()], 1).found)

    def test_validation_error_no_retry(self):
        self.assertFalse(self.lookup([ValueError('bad signature')]).found)

    def discover(self, limit):
        a, b, c = self.nodes
        source = Mock(spec=TunnelNode)
        source.tls_enabled = True
        source.identity = a.identity
        source._lock = threading.RLock()
        source.routing = a.routing
        source._find_node.return_value = []
        peers = [(n.contact, n.identity.public_key_bytes) for n in (b, c)]
        return DHTRelayDiscovery(source, max_queries=limit).discover(
            peers, exclude=set(), probe=Mock(side_effect=[False, True]))

    def test_unavailable_first_candidate(self):
        peers, report = self.discover(2)
        self.assertEqual(report.queries, 2)
        self.assertEqual([p[0].short_id for p in peers], report.queried[1:])
        self.assertIn('probe_failed:' + report.queried[0], report.errors)

    def test_discovery_limit_still_applies(self):
        peers, report = self.discover(1)
        self.assertFalse(peers)
        self.assertTrue(report.reached_limit)
