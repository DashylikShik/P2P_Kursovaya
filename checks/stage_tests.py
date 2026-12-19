"""Run one stage's test files, checking that the mapping covers discovery."""
import sys
import unittest
from pathlib import Path

GROUPS = {
    '1':'protocol stage1_config review',
    '2':'identity routing dht_network dht_maintenance bootstrap_compare',
    '3':'dht_records network_records replication record_publisher',
    '4':'tls_channel tls_dht_rpc replay_tls',
    '5':'tunnel_model tunnel_network tunnel_relay tunnel_recovery tunnel_dht_recovery tunnel_timeout_budget',
    '6':'large_scale_experiment stage6_failure_lab stage6_process_lab stage6_relay_process_lab stage6_series_lab stage6_regression',
}


def main():
    directory=Path(__file__).resolve().parents[1]/'tests'
    sys.path.insert(0,str(directory))
    names=['test_'+s for group in GROUPS.values() for s in group.split()]
    found={p.stem for p in directory.glob('test_*.py')}
    if found!=set(names) or len(found)!=len(names):
        raise SystemExit('Update GROUPS or run demo.cmd T | '+str(found.symmetric_difference(names)))
    group=sys.argv[1]
    suite=unittest.defaultTestLoader.loadTestsFromNames(['test_'+s for s in GROUPS[group].split()])
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or not result.testsRun:
        raise SystemExit(1)


if __name__=='__main__':
    main()
