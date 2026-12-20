"""Одна команда: py -m scripts.replication_demo — этап 3, часть 3."""
from __future__ import annotations

import json
import tempfile
from datetime import datetime
from pathlib import Path

from dht_network import DHTNode
from dht_records import make_node_record, record_key
from identity import load_or_create_identity


def main() -> None:
    nodes: list[DHTNode] = []
    report: dict = {'experiment': 'stage3_r3_replication_failure', 'N': 5,
                    'k': 3, 'alpha': 3, 'replication_factor': 3, 'required_acks': 2,
                    'tls': False, 'note': 'Pilot, not a nondegenerate 12-node DHT proof'}
    try:
        with tempfile.TemporaryDirectory(prefix='p2p_r3_demo_') as temp:
            for name in 'ABCDE':
                node = DHTNode(load_or_create_identity(Path(temp) / name), name, timeout=0.35)
                node.start()
                nodes.append(node)
            a, b, c, d, e = nodes
            print('Bootstrap: A -> B -> C -> D -> E')
            for current, seed in zip(nodes[:-1], nodes[1:]):
                current.bootstrap((seed.host, seed.port))
            e.bootstrap((c.host, c.port))
            key = record_key(e.identity.node_id)
            record = make_node_record(e.identity, [{'host': e.host, 'port': e.port}], 1, ttl=180)
            print('1) E finds the three closest live keepers via FIND_NODE and STOREs a signed NodeRecord')
            placement = e.store_replicated(record)
            summary = placement.as_dict()
            print(json.dumps({k: summary[k] for k in ('replication_factor', 'required_acks',
                   'ack_count', 'discovery_rpc', 'discovery_iterations', 'succeeded')},
                   ensure_ascii=False, indent=2))
            names_by_id = {n.identity.node_id.hex(): n.name for n in nodes} # Только тестовый оркестратор
            holders = [names_by_id[entry['node_id']] for entry in summary['selected']]
            print('   Selected keepers:', ', '.join(holders))
            assert summary['succeeded'] and summary['ack_count'] == 3
            assert len(summary['selected']) == 3
            print('2) A reads signed record using FIND_VALUE')
            before = a.lookup_value(key)
            print('   Before failure: found =', before.found)
            assert before.found and before.record == record
            victim_id = summary['selected'][0]['node_id']
            victim = next(n for n in nodes if n.identity.node_id.hex() == victim_id)
            print(f'3) Stop keeper {victim.name} and repeat FIND_VALUE from another running node')
            victim.stop()
            requester = a if a is not victim else b
            after = requester.lookup_value(key)
            print('   After one keeper stopped: found =', after.found)
            print('   RPC =', after.rpc_count, '| errors =', len(after.errors))
            assert after.found and after.record == record
            report.update({'record_key': key.hex(), 'keeper_names': holders,
                           'stopped_keeper': victim.name, 'placement': summary,
                           'before_failure': before.as_dict(), 'after_failure': after.as_dict(),
                           'passed': True})
            folder = Path('results')
            folder.mkdir(exist_ok=True)
            dest = folder / ('record_replication_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.json')
            dest.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
            print('SUCCESS: R=3 replication, 2/3 threshold, and FIND_VALUE after one keeper failure.')
            print('Results saved to:', dest.resolve())
            print('NOTE: no TLS yet; N=5 pilot, not the final 12-node experiment.')
    finally:
        for node in nodes:
            node.stop()


if __name__ == '__main__':
    main()
