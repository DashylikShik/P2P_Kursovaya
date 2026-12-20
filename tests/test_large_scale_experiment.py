"""Fast deterministic tests; real 12/15-node TLS acceptance is run via CLI."""
import csv
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from large_scale_experiment import (validate_options, bootstrap_pairs,
    bounded_fraction, unknown_lookup_suite, probe_pair, save_report,
    restore_services_before_seed_failure)
from routing import Contact


class FakeLookup:
    def as_dict(self):
        return {'target':'ab'*32, 'found':True, 'result_host':'127.0.0.1',
                'result_port':5555, 'iterations':2,'rpc_count':3,
                'queried_by_round':[['aa'*6],['bb'*6]],
                'elapsed_ms':2.5, 'errors':[]}


class FakeRouting:
    def __init__(self, contacts=()):
        self.contacts = list(contacts)
    def bucket_contents(self):
        return {200:self.contacts}
    def size(self):
        return len(self.contacts)


class FakeNode:
    def __init__(self, n, contacts=()):
        self.name = f'N{n:02d}'
        self.identity = SimpleNamespace(node_id=n.to_bytes(32,'big'))
        self.routing = FakeRouting(contacts)
    def lookup_node(self, target):
        return FakeLookup()


class LargeScaleContractTests(unittest.TestCase):
    def test_required_node_bounds(self):
        for invalid in (0, 5, 11, 16, True, 12.0):
            with self.assertRaises(ValueError):
                validate_options(invalid,30,'ring',0.8)
        validate_options(12,30,'ring',0.8)
        validate_options(15,30,'star',0.8)

    def test_minimum_unknown_target_count(self):
        for invalid in (29,0,True,30.0):
            with self.assertRaises(ValueError):
                validate_options(12,invalid,'ring',0.8)

    def test_reject_invalid_scheme_timeout(self):
        for scheme in ('tree','RING',None):
            with self.assertRaises(ValueError):
                validate_options(12,30,scheme,0.8)
        for t in (True,0.3,4.1,'0.8'):
            with self.assertRaises(ValueError):
                validate_options(12,30,'ring',t)

    def test_bootstrap_graph_is_only_single_pinned_seed(self):
        self.assertEqual(bootstrap_pairs(12,'ring')[0],(0,1))
        self.assertEqual(bootstrap_pairs(12,'ring')[-1],(11,0))
        self.assertEqual(bootstrap_pairs(12,'star'),[(i,0) for i in range(1,12)])
        with self.assertRaises(ValueError): bootstrap_pairs(12,'tree')

    def test_fraction_non_full_uses_actual_routing_sizes(self):
        nodes = [FakeNode(i) for i in range(12)]
        self.assertEqual(bounded_fraction(nodes),1)
        nodes[0].routing=FakeRouting([object()]*11)
        self.assertAlmostEqual(bounded_fraction(nodes),11/12)
        for node in nodes[:3]:
            node.routing=FakeRouting([object()]*11)
        self.assertLess(bounded_fraction(nodes),.8)

    def test_known_target_cannot_count_as_unknown(self):
        nodes = [FakeNode(i) for i in range(12)]
        target_contact=Contact(nodes[1].identity.node_id,'127.0.0.1',5001)
        nodes[0].routing.contacts.append(target_contact)
        with self.assertRaises(ValueError):
            probe_pair(nodes,0,1,unknown_only=True)
        self.assertFalse(probe_pair(nodes,0,1)['unknown_before'])

    def test_deterministic_unknown_samples_never_invent_success(self):
        nodes = [FakeNode(i) for i in range(12)]
        samples,_ = unknown_lookup_suite(nodes,30)
        self.assertEqual(len(samples),30)
        self.assertEqual(len({(x['origin'],x['destination']) for x in samples}),30)
        self.assertTrue(all(x['unknown_before'] and x['intermediate_queried'] for x in samples))
        again,_ = unknown_lookup_suite(nodes,30)
        self.assertEqual([(x['origin'],x['destination']) for x in samples],
                         [(x['origin'],x['destination']) for x in again])

    def test_seed_failure_reset_restores_only_stopped_services(self):
        class Service:
            def __init__(self, name, stopped):
                self.name = name
                self._server = None if stopped else object()
                self.starts = 0
            def start(self):
                self._server = object()
                self.starts += 1
        keeper = Service('N07', stopped=True)
        relay = Service('N01', stopped=True)
        healthy = Service('N03', stopped=False)
        restored = restore_services_before_seed_failure(
            [keeper, relay, healthy], [keeper, relay, relay, healthy])
        self.assertEqual(restored, ['N07', 'N01'])
        self.assertEqual((keeper.starts, relay.starts, healthy.starts), (1, 1, 0))
        self.assertTrue(all(x._server is not None for x in (keeper, relay, healthy)))

    def test_seed_failure_reset_is_idempotent(self):
        class Service:
            name = 'N07'
            def __init__(self):
                self._server = None
                self.starts = 0
            def start(self):
                self.starts += 1
                self._server = object()
        keeper = Service()
        self.assertEqual(restore_services_before_seed_failure([], [keeper]), ['N07'])
        self.assertEqual(restore_services_before_seed_failure([], [keeper]), [])
        self.assertEqual(keeper.starts, 1)

    def test_report_has_json_and_machine_readable_csv_without_secrets(self):
        report={'N':12,'scheme':'ring','success':False,
                'phases':{'unknown_lookups':{'items':[{'origin':'N00','destination':'N01',
                    'unknown_before':True,'found':False,'intermediate_queried':True,
                    'iterations':2,'rpc_count':3,'elapsed_ms':9.4,'errors':['TimeoutError']}]},
                    'routing_final':[{'name':'N00','node_id':'00'*32,
                       'contacts':{'contact_count':1,'bucket_occupancy':{'255':1}}}]}}
        with tempfile.TemporaryDirectory() as root:
            folder=save_report(report,root)
            self.assertTrue((folder/'report.json').is_file())
            self.assertFalse(json.loads((folder/'report.json').read_text(encoding='utf-8'))['success'])
            self.assertTrue((folder/'summary.csv').is_file())
            with (folder/'unknown_lookups.csv').open(encoding='utf-8-sig',newline='') as f:
                items=list(csv.DictReader(f))
            self.assertEqual(items[0]['found'],'False')
            self.assertEqual(items[0]['errors'],'TimeoutError')
            with (folder/'routing_tables.csv').open(encoding='utf-8-sig',newline='') as f:
                route=list(csv.DictReader(f))
            self.assertEqual(route[0]['bucket_count'],'1')
            for output in folder.iterdir():
                self.assertNotIn('PRIVATE KEY',output.read_text(encoding='utf-8-sig'))


if __name__=='__main__':unittest.main()
