"""CMD: py -m scripts.dht_maintenance_demo

Этап 2, часть 4: join + self-lookup + refresh + настоящий сетевой PING LRU.
"""
import argparse
import json
import os
import tempfile
import time
from datetime import datetime
from pathlib import Path

from dht_network import DHTNode
from identity import load_or_create_identity
from routing import bucket_index


def state_root():
    base = os.environ.get('LOCALAPPDATA')
    return (Path(base) if base else Path.home() / '.local' / 'share') / 'secure_p2p_coursework'


def main():
    parser = argparse.ArgumentParser(description='Stage 2: join, refresh and LRU PING')
    parser.add_argument('--state-root', type=Path, default=state_root())
    parser.add_argument('--result-dir', type=Path, default=Path('results'))
    parser.add_argument('--refresh-interval', type=float, default=0.10)
    args = parser.parse_args()
    report = {'experiment': 'stage2_maintenance_pilot', 'timestamp': datetime.now().isoformat(),
              'limits': {'k': 3, 'alpha': 3, 'encryption': False}}
    nodes = []
    try:
        for name in 'ABCDE':
            identity = load_or_create_identity(args.state_root / ('node_' + name.lower()))
            node = DHTNode(identity, name, timeout=0.35)
            node.start()
            nodes.append(node)
        a, b, c, d, e = nodes
        # Bootstrap chain: B knows C, C knows D, D knows E. A starts empty.
        b.bootstrap((c.host, c.port))
        c.bootstrap((d.host, d.port))
        d.bootstrap((e.host, e.port))
        report['bootstrap_edges'] = [['B', 'C'], ['C', 'D'], ['D', 'E'], ['A', 'B']]
        print('1) A connects only to seed B and runs self-lookup:')
        report['join'] = a.join([(b.host, b.port)])
        print(json.dumps(report['join'], ensure_ascii=False, indent=2))
        report['lookup_e'] = a.lookup_node(e.identity.node_id).as_dict()
        print('2) Lookup E after join: found =', report['lookup_e']['found'])
        if not report['lookup_e']['found']:
            raise RuntimeError('A has not found E after join')
        report['refresh_once'] = a.refresh_once(bucket_limit=2)
        print('3) Manual refresh:', len(report['refresh_once']['buckets']), 'bucket(s); RPC =',
              report['refresh_once']['total_rpc'])
        # В фоне: реальный периодический self-maintenance, а не ручной вызов.
        before = a.refresh_runs
        a.start_periodic_refresh(interval_seconds=args.refresh_interval, bucket_limit=1)
        deadline = time.monotonic() + 3.0
        while a.refresh_runs <= before and time.monotonic() < deadline:
            time.sleep(0.03)
        a.stop_periodic_refresh()
        report['periodic_refresh_runs'] = a.refresh_runs - before
        print('4) Periodic refresh completed:', report['periodic_refresh_runs'])
        if report['periodic_refresh_runs'] < 1:
            raise RuntimeError('Periodical refresh did not execute')

        # Отдельная таблица для воспроизводимого теста переполнения одного bucket.
        print('5) Full k-bucket: live/dead LRU contact network probes:')
        with tempfile.TemporaryDirectory() as tmp:
            owner = DHTNode(load_or_create_identity(Path(tmp) / 'owner'), 'Owner', timeout=0.25)
            owner.start()
            peers = []
            chosen = None
            try:
                groups = {}
                selected = None
                for i in range(120):
                    identity = load_or_create_identity(Path(tmp) / f'p{i}')
                    ix = bucket_index(owner.identity.node_id, identity.node_id)
                    groups.setdefault(ix, []).append((i, identity))
                    if len(groups[ix]) >= 4:
                        chosen = ix
                        selected = groups[ix][:4]
                        break
                if selected is None:
                    raise RuntimeError('Could not produce four same-bucket contacts')
                for i, identity in selected:
                    p = DHTNode(identity, f'P{i}', timeout=0.25)
                    p.start()
                    peers.append(p)
                for peer in peers[:3]:
                    owner.bootstrap((peer.host, peer.port))
                owner.bootstrap((peers[3].host, peers[3].port))
                live = owner.probe_history()[-1]
                # Live LRU moved to end; after first probe second candidate is LRU.
                peers[1].stop()
                owner.bootstrap((peers[3].host, peers[3].port))
                dead = owner.probe_history()[-1]
                report['lru_ping'] = {'bucket': chosen, 'live': live, 'dead': dead,
                                      'bucket_size_after': len(owner.routing.bucket_contents()[chosen])}
                print('    live oldest:', live['alive'], '->', live['decision'])
                print('    dead oldest:', dead['alive'], '->', dead['decision'])
                if live['decision'] != 'kept_old' or dead['decision'] != 'replaced':
                    raise RuntimeError('LRU behaviour incorrect')
            finally:
                owner.stop()
                for p in peers:
                    p.stop()
        report['routing_after'] = {n.name: n.table_snapshot() for n in nodes}
        args.result_dir.mkdir(parents=True, exist_ok=True)
        path = args.result_dir / ('dht_maintenance_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.json')
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
        print('\nSUCCESS: join, manual+periodic refresh, live/dead LRU PING.')
        print('Results saved to:', path.resolve())
        print('NOTE: Transport is NOT encrypted. This is not the final 12-node experiment.')
    finally:
        for n in nodes:
            n.stop()


if __name__ == '__main__':
    main()
