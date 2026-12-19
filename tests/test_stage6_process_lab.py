import json
import tempfile
import unittest
from pathlib import Path

from stage6_process_lab import bootstrap_pairs, validate, make_peer_configs, ManagedPeer


class Stage6ProcessTests(unittest.TestCase):
    def test_two_bootstrap_graphs(self):
        self.assertEqual(len(bootstrap_pairs(15, 'star')), 14)
        self.assertEqual(len(bootstrap_pairs(15, 'ring')), 15)
        self.assertEqual(bootstrap_pairs(15, 'ring')[-1], (14, 0))

    def test_requires_scale(self):
        for n in (1, 5, 11, 16, True):
            with self.subTest(n=n), self.assertRaises(ValueError):
                validate(n, 'ring', 30, 1.5)

    def test_minimum_30_lookups(self):
        with self.assertRaises(ValueError):
            validate(15, 'ring', 29, 1.5)

    def test_scheme_rejected(self):
        with self.assertRaises(ValueError):
            validate(15, 'tree', 30, 1.5)

    def test_timeout_limit(self):
        with self.assertRaises(ValueError):
            validate(15, 'ring', 30, 0.01)

    def test_separate_keys_and_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfgs = make_peer_configs(Path(tmp), 3, 1.5)
            self.assertEqual(len({x['node_id'] for x in cfgs}), 3)
            self.assertEqual(len({x['port'] for x in cfgs}), 3)
            self.assertTrue(all(x['config_path'].is_file() for x in cfgs))

    def test_independent_os_processes_tls_join_and_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfgs = make_peer_configs(root / 'private', 2, 1.5)
            peers = []
            try:
                for cfg in cfgs:
                    peers.append(ManagedPeer(cfg['config_path'],
                        root / f"{cfg['name']}.jsonl", root / f"{cfg['name']}.log"))
                self.assertNotEqual(peers[0].p.pid, peers[1].p.pid)
                seed = peers[1].ready
                joins = peers[0].call('join', seeds=[{'host':'127.0.0.1',
                    'port': seed['port'], 'node_id': seed['node_id'],
                    'public_key': seed['public_key']}])
                self.assertEqual(len(joins['seeds_connected']), 1)
                found = peers[0].call('lookup_node', target=seed['node_id'])
                self.assertTrue(found['found'])
                status = peers[0].call('status')
                self.assertEqual(status['pid'], peers[0].p.pid)
                self.assertTrue(status['tls_enabled'])
            finally:
                for p in reversed(peers):
                    p.close()


if __name__ == '__main__':
    unittest.main()
