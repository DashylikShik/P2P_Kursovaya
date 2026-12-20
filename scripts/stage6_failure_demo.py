"""Independent-process seed/keeper failure testing. One failure per fresh experiment."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from stage6_failure_lab import run, validate_failure


def main():
    ap=argparse.ArgumentParser(description='Stage 6.2 process failures in mutually authenticated TLS DHT')
    ap.add_argument('--config',type=Path,required=True,help='stage6_star.json or stage6_ring.json')
    ap.add_argument('--failure', choices=['seed','keeper'],required=True)
    ap.add_argument('--output',type=Path,default=Path('results'))
    args=ap.parse_args()
    cfg=json.loads(args.config.read_text(encoding='utf-8'))
    n=int(cfg['nodes']);scheme=cfg['scheme'];timeout=float(cfg['timeout_seconds'])
    if any(cfg.get(k)!=v for k,v in (('k',3),('alpha',3),('replication_factor',3))):
        raise ValueError('Requires k=3, alpha=3, R=3')
    validate_failure(n,scheme,args.failure,timeout)
    report,folder=run(n,scheme,args.failure,timeout,args.output,
                      random_seed=int(cfg.get('random_seed',2026)))
    pub=report['phases'].get('replication',{}).get('placement',{})
    injected=report['phases'].get('failure_injection',{})
    after=report['phases'].get('after_failure_value',{})
    print(f"Stage 6.2: N={n}, scheme={scheme}, failure={args.failure}, independent TLS processes")
    print('STORE selected keepers:',len(pub.get('selected',[])),'ACK:',
          sum(bool(x['ack']) for x in pub.get('acknowledgements',[])))
    print('Terminated process:',injected.get('victim_name'), 'PID:',injected.get('victim_pid'),
          '| killed:',injected.get('killed'))
    print('Live replica holders:',injected.get('live_holder_names'))
    print('Remote FIND_VALUE after failure:',after.get('found'),
          '| RPC:',after.get('rpc_count'))
    if args.failure=='seed':
        node=report['phases'].get('after_failure_node',{})
        print('Unknown FIND_NODE after seed failure:',node.get('result',{}).get('found'),
              '| RPC:',node.get('result',{}).get('rpc_count'))
    print('PASS:',report['success'])
    print('Checks:',report['checks'])
    print('Errors:',report['errors'])
    print('Results directory:',folder.resolve())
    print('NOTE: each invocation starts fresh processes; no accumulated outages.')
    if not report['success']:
        raise SystemExit(1)

if __name__=='__main__':
    main()
