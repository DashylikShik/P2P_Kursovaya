"""Этап 2, часть 5: проверки star/ring и сохранения свойств эксперимента."""
import json
import tempfile
import unittest
from pathlib import Path

from bootstrap_topologies import load_scheme, run_scheme, summarize

ROOT = Path(__file__).resolve().parents[1]


class ConfigTests(unittest.TestCase):
    def test_star_configuration(self):
        cfg = load_scheme(ROOT / 'configs/bootstrap_star.json')
        self.assertEqual(cfg['scheme'], 'star')
        self.assertEqual(len(cfg['bootstrap_edges']), 4)

    def test_ring_configuration(self):
        cfg = load_scheme(ROOT / 'configs/bootstrap_ring.json')
        self.assertEqual(cfg['scheme'], 'ring')
        self.assertEqual(len(cfg['bootstrap_edges']), 5)

    def test_rejects_bad_config(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / 'bad.json'
            cfg = load_scheme(ROOT / 'configs/bootstrap_star.json')
            cfg['bootstrap_edges'][0] = ['A', 'B']
            bad.write_text(json.dumps(cfg), encoding='utf-8')
            with self.assertRaises(ValueError):
                load_scheme(bad)

    def test_stats_no_fabricated_quantiles(self):
        stats = summarize([{'found':True,'unknown_before':True,'iterations':3,
                             'rpc_count':4,'elapsed_ms':12},
                            {'found':False,'unknown_before':False,'iterations':1,
                             'rpc_count':1,'elapsed_ms':20}])
        self.assertEqual(stats['median_lookup_ms'], 16)
        self.assertEqual(stats['multihop_unknown'], 1)
        self.assertNotIn('p99', stats)


class NetworkCompareTests(unittest.TestCase):
    def test_star_and_ring_same_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            state_root = Path(directory) / 'identity'
            pairs = [('B','E'), ('E','B'), ('C','D')]
            star = run_scheme(load_scheme(ROOT / 'configs/bootstrap_star.json'), state_root, pair_names=pairs)
            ring = run_scheme(load_scheme(ROOT / 'configs/bootstrap_ring.json'), state_root, pair_names=pairs)
            self.assertEqual([(x['from'], x['to']) for x in star['lookups']], pairs)
            self.assertEqual([(x['from'], x['to']) for x in ring['lookups']], pairs)
            self.assertEqual([x['node_id'] for x in star['nodes']], [x['node_id'] for x in ring['nodes']])
            self.assertTrue(all(x['found'] for x in star['lookups']), star['lookups'])
            self.assertTrue(all(x['found'] for x in ring['lookups']), ring['lookups'])
            for data in (star, ring):
                for node in data['routing_after_lookup'].values():
                    self.assertTrue(all(n <= 3 for n in node['bucket_occupancy'].values()))
                self.assertTrue(all(len(join['seeds_connected']) == 1 for join in data['joins'].values()))


if __name__ == '__main__':
    unittest.main()
