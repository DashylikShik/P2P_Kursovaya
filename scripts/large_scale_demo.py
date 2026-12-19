"""Start 12–15 real mTLS localhost nodes and save measured acceptance artifacts."""
from __future__ import annotations

import argparse
from large_scale_experiment import run_experiment, save_report


def main():
    parser=argparse.ArgumentParser(description='12–15 node Kademlia and tunnel acceptance experiment')
    parser.add_argument('--nodes',type=int,default=15)
    parser.add_argument('--scheme',choices=['ring','star'],default='ring')
    parser.add_argument('--lookups',type=int,default=30)
    parser.add_argument('--timeout',type=float,default=0.8)
    parser.add_argument('--output',default='results')
    parser.add_argument('--dht-only',action='store_true',help='diagnostic only; skips tunnel acceptance')
    args=parser.parse_args()
    report=run_experiment(n=args.nodes,unknown_lookups=args.lookups,
             scheme=args.scheme,timeout=args.timeout,
             include_tunnel=not args.dht_only)
    where=save_report(report,args.output)
    print(f"Measured N={args.nodes}, scheme={args.scheme}, k=3, alpha=3, TLS 1.3")
    for section, data in report['phases'].items():
        if section=='convergence':
            print('Convergence:',data['converged'],'rounds =',len(data['rounds']))
        if section=='unknown_lookups':
            print('Unknown-target FIND_NODE:',data['successful'],'/',data['collected'],
                   '| multihop:',data['multihop_successes'],'| mean RPC:',data['mean_rpc'])
        if section=='nondegeneracy':
            print('Non-full routing tables:',data['fraction_not_full'])
        if section=='replication':
            print('STORE ACK:',data['store']['ack_count'],'| keeper down:',data['failed_keeper'],
                   '| remote read:',data['after']['found'] if data['after'] else None)
        if section=='tunnel':
            print('Tunnel route:', ' -> '.join(data['initial_route']),'=>',' -> '.join(data['replacement_route']))
            print('Active TLS tunnel message observations:',data['active_delivery_count'], '| median ms:',data['active_delivery_median_ms'])
            print('E2E relay ACK after recovery:',data['recovery_ack'],
                  '| delivery:',data['delivered_after_failure'])
        if section=='seed_failure':
            print('Isolated seed failure: True | prior services restored:', data.get('restored_prior_services', []))
            print('Live replica holders after seed failure:', data.get('live_replica_holders_after_seed', []))
            print('After seed failure FIND_NODE:',data['find_node']['found'],
                  '| FIND_VALUE:',data['find_value']['found'])
    print('PASS:',report['success'])
    print('Failed checks:',report['failures'])
    print('Results directory:',where.resolve())
    if not report['success']:
        raise SystemExit(1)


if __name__=='__main__':
    main()
