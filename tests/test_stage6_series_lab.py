"""Pure aggregation tests; no TLS nodes started."""
import json
import tempfile
import unittest
from pathlib import Path
from stage6_series_lab import plan, row_from_report, lookup_rows, aggregate, save_series, _p95_nearest_rank


class Stage6SeriesTests(unittest.TestCase):
    def test_plan_paired_seeds(self):
        x=plan(['star','ring'],['cold','keeper','relay'],5,2026)
        self.assertEqual(len(x),30)
        self.assertEqual((x[0]['random_seed'],x[1]['random_seed']),(2026,2026))
        self.assertEqual(x[-1]['random_seed'],2030)

    def test_invalid_run_count(self):
        for n in (0,-1,101,1.2):
            with self.subTest(n=n),self.assertRaises(ValueError):
                plan(['star'],['cold'],n,2026)

    def test_duplicate_scheme_rejected(self):
        with self.assertRaises(ValueError):
            plan(['star','star'],['cold'],5,2026)

    def test_keeper_replication_detail(self):
        m=dict(scheme='ring',scenario='keeper',repetition=1,random_seed=10)
        r={'success':True,'checks':{},'errors':[],'phases':{'replication':{'placement':{
            'acknowledgements':[{'ack':True},{'ack':True},{'ack':True}]}},
            'after_failure_value':{'found':True}}}
        row=row_from_report(m,r,Path('run'))
        self.assertEqual(row['store_acks'],3)
        self.assertTrue(row['remote_value_found'])

    def test_missing_data_not_marked_success(self):
        m=dict(scheme='star',scenario='relay',repetition=2,random_seed=7)
        r=row_from_report(m,None,None,'RuntimeError: launch failed')
        self.assertFalse(r['success'])
        self.assertIsNone(r['relay_recovery_ms'])
        self.assertIn('launch failed',r['error'])

    def test_recovery_metric_not_tunnel_latency(self):
        m=dict(scheme='star',scenario='relay',repetition=1,random_seed=7)
        r=row_from_report(m,{'success':True,'checks':{'e2e_ack_after_recovery':True},
             'phases':{'recovery':{'elapsed_ms':350.2}},'errors':[]},Path('run'))
        self.assertEqual(r['relay_recovery_ms'],350.2)
        self.assertTrue(r['e2e_ack_after_recovery'])

    def test_failed_trials_in_denominator(self):
        base=[dict(scheme='star',scenario='relay',success=s,relay_recovery_ms=v,
                   elapsed_ms=1200) for s,v in ((True,200),(False,None),(True,400))]
        a=[x for x in aggregate(base,[]) if x['measure']=='relay_recovery_and_delivery_ms'][0]
        self.assertEqual((a['attempted'],a['passed'],a['failed']),(3,2,1))
        self.assertEqual((a['observations'],a['median'],a['p95']),(2,300,None))

    def test_cold_convergence_timing(self):
        m=dict(scheme='star',scenario='cold',repetition=1,random_seed=42)
        r={'success':True,'checks':{'converged':True},'errors':[],
           'convergence_elapsed_ms':1250.4,'elapsed_ms':5000,
           'phases':{'convergence':[{'round':1},{'round':2}]}}
        row=row_from_report(m,r,Path('run'))
        self.assertEqual(row['convergence_elapsed_ms'],1250.4)
        self.assertEqual(row['convergence_rounds'],2)

    def test_p95_minimum_20(self):
        self.assertIsNone(_p95_nearest_rank(list(range(19))))
        self.assertEqual(_p95_nearest_rank(list(range(1,21))),19)

    def test_raw_lookup_roundtrip(self):
        m=dict(scheme='ring',scenario='cold',repetition=1,random_seed=5)
        r={'phases':{'lookups':[{'origin':'N02','destination':'N11','found':True,
            'unknown_before':True,'intermediate_queried':True,'rpc_count':6,
            'iterations':3,'elapsed_ms':18.4}]}}
        self.assertEqual(lookup_rows(m,r)[0]['elapsed_ms'],18.4)

    def test_csv_and_json_created(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            m=dict(scheme='star',scenario='cold',repetition=1,random_seed=7)
            save_series(p,[m],[row_from_report(m,None,None,'test failure')],[],finished=True)
            self.assertTrue((p/'runs.csv').exists())
            self.assertTrue((p/'lookups.csv').exists())
            self.assertTrue((p/'aggregate.csv').exists())
            self.assertEqual(json.loads((p/'summary.json').read_text(encoding='utf-8'))['attempted'],1)

if __name__=='__main__':
    unittest.main()
