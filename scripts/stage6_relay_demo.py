"""Stage 6.3: real Windows/Linux process relay failure and DHT recovery."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from stage6_relay_process_lab import run, validate


def main():
    ap=argparse.ArgumentParser(description='Stage 6.3 independent TLS E2E relay recovery')
    ap.add_argument('--config',type=Path,required=True)
    ap.add_argument('--output',type=Path,default=Path('results'))
    args=ap.parse_args()
    cfg=json.loads(args.config.read_text(encoding='utf-8'))
    if any(cfg.get(k)!=v for k,v in (('k',3),('alpha',3),('replication_factor',3))):
        raise ValueError('Requires k=3 alpha=3 R=3')
    n=int(cfg['nodes']); scheme=cfg['scheme']; timeout=float(cfg['timeout_seconds'])
    validate(n,scheme,30,timeout)
    report,folder=run(n,scheme,timeout,args.output,random_seed=int(cfg.get('random_seed',2026)))
    killed=report['phases'].get('failed_relay',{})
    r=report['phases'].get('recovery',{})
    print(f'Stage 6.3: N={n}, scheme={scheme}, independent TLS 1.3 processes')
    print('Initial route:', ' -> '.join(report['phases'].get('initial_route_names',[])))
    print('Initial E2E ACK:',report['checks'].get('initial_ack'))
    print('Killed relay process:',killed.get('name'),'PID:',killed.get('pid'),
          '| terminated:',killed.get('terminated'))
    print('Replacement route:', ' -> '.join(r.get('route_names',[])))
    print('DHT discovery RPC:',sum(x.get('find_node_rpc',0) for x in
              r.get('source_result',{}).get('discovery_reports',[])))
    print('New tunnel ID:',report['checks'].get('fresh_tunnel_id'))
    print('E2E ACK after recovery:',report['checks'].get('e2e_ack_after_recovery'))
    print('Destination verified:',report['checks'].get('destination_received_after_recovery'))
    print('Recovery + delivery ms:',r.get('elapsed_ms'))
    print('PASS:',report['success'])
    print('Checks:',report['checks'])
    print('Errors:',report['errors'])
    if report.get('failure_stage'):
        print('Failure stage:',report['failure_stage'])
    print('Results directory:',folder.resolve())
    print('NOTE: no retry after ambiguous ACK; one relay failure in a fresh process network.')
    if not report['success']:
        raise SystemExit(1)

if __name__=='__main__':
    main()
