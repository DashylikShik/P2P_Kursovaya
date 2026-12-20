"""CMD: py -m scripts.dht_demo -- иллюстрация 5 независимых DHT-узлов."""
import argparse
import json
import os
from datetime import datetime
from pathlib import Path
from dht_network import DHTNode
from identity import load_or_create_identity


def default_state_root():
    base = os.environ.get('LOCALAPPDATA')
    return (Path(base) if base else Path.home() / '.local' / 'share') / 'secure_p2p_coursework'


def main():
    parser = argparse.ArgumentParser(description='Этап 2: 5 узлов и многопереходный FIND_NODE')
    parser.add_argument('--state-root', type=Path, default=default_state_root())
    parser.add_argument('--result-dir', type=Path, default=Path('results'))
    args = parser.parse_args()

    nodes = []
    report = {'experiment': 'stage2_find_node_pilot', 'bootstrap_edges': [], 'nodes': []}
    try:
        for name in 'ABCDE':
            identity = load_or_create_identity(args.state_root / ('node_' + name.lower()))
            node = DHTNode(identity, name)
            node.start()
            nodes.append(node)
            print(f'Node {name}: 127.0.0.1:{node.port}, NodeID={node.identity.node_id.hex()[:12]}...')
            report['nodes'].append({'name': name, 'node_id': node.identity.node_id.hex(),
                                    'port': node.port})

        # Начальные знакомства: только сосед с соседом, НЕ полный каталог!
        print('\nBootstrap: A -> B -> C -> D -> E')
        for source, seed in zip(nodes[:-1], nodes[1:]):
            source.bootstrap((seed.host, seed.port))
            report['bootstrap_edges'].append([source.name, seed.name])
        a, b, c, d, e = nodes
        before = a.table_snapshot()
        initial_id_set = {peer.node_id for peers in a.routing.bucket_contents().values() for peer in peers}
        print('A routing table BEFORE:', before)
        assert d.identity.node_id not in initial_id_set, 'A already knows D; bad lookup test'

        print('\nFIND_NODE: A searches for D (D was absent from A routing table)')
        first = a.lookup_node(d.identity.node_id)
        report['lookup_d'] = first.as_dict()
        print(json.dumps(first.as_dict(), ensure_ascii=False, indent=2))
        if not first.found or first.rpc_count < 2 or first.iterations < 2:
            raise RuntimeError('Многопереходный поиск D не удался')

        print('\nStopping B (seed) and searching E via other known contacts...')
        b.stop()
        second = a.lookup_node(e.identity.node_id)
        report['lookup_e_after_seed_failure'] = second.as_dict()
        print(json.dumps(second.as_dict(), ensure_ascii=False, indent=2))
        if not second.found:
            raise RuntimeError('Поиск E после отключения B не удался')

        report['routing_after'] = {n.name: n.table_snapshot() for n in nodes if n != b}
        args.result_dir.mkdir(parents=True, exist_ok=True)
        filename = 'dht_pilot_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.json'
        path = args.result_dir / filename
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        print('\nSUCCESS: live network FIND_NODE, seed failure recovery.')
        print('Results saved to:', path.resolve())
        print('NOTE: This is Stage 2. Transport is NOT encrypted yet.')
    finally:
        for node in nodes:
            node.stop()


if __name__ == '__main__':
    main()
