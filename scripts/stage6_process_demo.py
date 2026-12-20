"""Launch one reproducible stage 6.1 independent-process experiment."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from stage6_process_lab import run, validate


def main() -> None:
    ap = argparse.ArgumentParser(description='15 separate OS processes: mTLS Kademlia stage 6.1')
    ap.add_argument('--config', type=Path, help='JSON configuration for star/ring')
    ap.add_argument('--nodes', type=int, default=None)
    ap.add_argument('--scheme', choices=['star','ring'], default=None)
    ap.add_argument('--lookups', type=int, default=None)
    ap.add_argument('--timeout', type=float, default=None)
    ap.add_argument('--random-seed', type=int, default=None)
    ap.add_argument('--output', type=Path, default=Path('results'))
    args = ap.parse_args()
    settings = {}
    if args.config is not None:
        settings = json.loads(args.config.read_text(encoding='utf-8'))
        if any(settings.get(k) != v for k,v in (('k',3),('alpha',3),('replication_factor',3))):
            raise ValueError('Only simplified-level k=3, alpha=3, R=3 are supported')
    n = args.nodes if args.nodes is not None else settings.get('nodes', 15)
    scheme = args.scheme if args.scheme is not None else settings.get('scheme', 'ring')
    lookups = args.lookups if args.lookups is not None else settings.get('lookups', 30)
    timeout = args.timeout if args.timeout is not None else settings.get('timeout_seconds', 1.5)
    random_seed = args.random_seed if args.random_seed is not None else settings.get('random_seed', 2026)
    validate(n, scheme, lookups, timeout)
    report, folder = run(n, scheme, lookups, timeout,
                         args.output, random_seed=random_seed)
    print(f"Stage 6.1: N={n}, independent processes, scheme={scheme}, TLS 1.3")
    print('Distinct PIDs:', len(set(x['pid'] for x in report['phases'].get('processes', []))))
    print('Converged:', report['checks'].get('converged'))
    print('Fraction non-full routing tables:', report.get('fraction_nonfull'))
    print('Unknown multihop lookups:', report.get('lookups_successful_multihop'),
          '/', report.get('lookups_collected'))
    print('Mean lookup RPC:', report.get('mean_rpc'))
    print('PASS:', report['success'])
    print('Checks:', report['checks'])
    print('Errors:', report['errors'])
    print('Results directory:', folder.resolve())
    print('NOTE: stage 6.1 covers isolated-process startup and DHT, not keeper/relay failures yet.')
    if not report['success']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
