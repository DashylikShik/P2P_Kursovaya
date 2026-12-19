"""CMD: py -m scripts.bootstrap_compare --scheme both --runs 1

Сравнение начальных знакомств star/ring, НЕ IP-топологии и НЕ туннелей.
Сырые данные в JSON и построчном CSV. Все узлы слушают localhost.
"""
import argparse
import csv
import json
import os
import platform
import time
from datetime import datetime
from pathlib import Path

from bootstrap_topologies import load_scheme, run_scheme, summarize


def default_root():
    base = os.environ.get('LOCALAPPDATA')
    return (Path(base) if base else Path.home() / '.local' / 'share') / 'secure_p2p_coursework' / 'bootstrap_compare'


def main(argv=None):
    parser = argparse.ArgumentParser(description='Пилот star/ring для Kademlia DHT')
    parser.add_argument('--scheme', choices=['star', 'ring', 'both'], default='both')
    parser.add_argument('--runs', type=int, default=1, help='Повторов для каждой схемы, 1..10')
    parser.add_argument('--result-dir', type=Path, default=Path('results'))
    parser.add_argument('--state-root', type=Path, default=default_root())
    args = parser.parse_args(argv)
    if not 1 <= args.runs <= 10:
        parser.error('--runs должен быть от 1 до 10')
    root = Path(__file__).resolve().parents[1]
    schemes = ['star', 'ring'] if args.scheme == 'both' else [args.scheme]
    configs = {name: load_scheme(root / 'configs' / f'bootstrap_{name}.json') for name in schemes}
    if len(configs) == 2:
        a, b = configs.values()
        for key in ('nodes', 'k', 'alpha', 'timeout_seconds'):
            if a[key] != b[key]:
                raise ValueError(f'В сравниваемых схемах отличается {key}')
    args.result_dir.mkdir(parents=True, exist_ok=True)
    directory = args.result_dir / ('bootstrap_compare_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    directory.mkdir(parents=True, exist_ok=False)
    all_lookups = []
    trial_summaries = []
    print('PILOT: localhost, N=5, k=3, ALPHA=3 (not the final 12-node experiment)')
    print('Topologies are bootstrap GRAPHS, not physical/IP topology.')
    for round_no in range(1, args.runs + 1):
        for name in schemes:
            print(f'Run {round_no}/{args.runs}, scheme={name}: starting 5 nodes...', flush=True)
            start = time.perf_counter()
            data = run_scheme(configs[name], args.state_root)
            data['run_number'] = round_no
            data['wall_seconds'] = round(time.perf_counter() - start, 3)
            file = directory / f'{name}_run_{round_no:02d}.json'
            file.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
            for lookup in data['lookups']:
                all_lookups.append({'run': round_no, 'scheme': name,
                                    'from': lookup['from'], 'to': lookup['to'],
                                    'unknown_before': lookup['unknown_before'],
                                    'found': lookup['found'], 'rpc_count': lookup['rpc_count'],
                                    'iterations': lookup['iterations'], 'elapsed_ms': lookup['elapsed_ms'],
                                    'errors': json.dumps(lookup['errors'], ensure_ascii=False)})
            stat = data['summary']
            trial_summaries.append({'scheme': name, 'run': round_no, **stat})
            print(f"  success {stat['successes']}/{stat['count']}, "
                  f"unknown at lookup {stat['unknown_before']}, "
                  f"mean join {stat['mean_join_ms']} ms, "
                  f"mean contacts {stat['mean_contacts_after_join']}, "
                  f"median lookup {stat['median_lookup_ms']} ms")
            print('  raw JSON:', file)
    with (directory / 'lookups.csv').open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=list(all_lookups[0]))
        writer.writeheader()
        writer.writerows(all_lookups)
    with (directory / 'summary.csv').open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=list(trial_summaries[0]))
        writer.writeheader()
        writer.writerows(trial_summaries)
    manifest = {'experiment': 'stage2_bootstrap_pilot',
                'created': datetime.now().isoformat(), 'python': platform.python_version(),
                'platform': platform.platform(), 'number_of_nodes': 5,
                'runs_per_scheme': args.runs, 'schemes': schemes,
                'same_node_ids_per_scheme': True, 'same_lookup_pairs': True,
                'k': 3, 'alpha': 3, 'timeout_seconds': list(configs.values())[0]['timeout_seconds'],
                'encryption': False,
                'note': 'Pilot only; 5-node routing tables may become full. Not proof of non-degenerate DHT.'}
    (directory / 'manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding='utf-8')
    print('SUCCESS: bootstrap pilot completed. Raw data:', directory.resolve())
    print('NOTE: no TLS, no tunnel, no proof of 12-node DHT non-degeneracy.')
    return directory


if __name__ == '__main__':
    main()
