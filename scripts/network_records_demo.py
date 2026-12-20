"""Запуск: py -m scripts.network_records_demo (Stage 3, Part 2)."""
import json
import tempfile
from datetime import datetime
from pathlib import Path

from dht_network import DHTNode
from dht_records import make_node_record, record_key
from identity import load_or_create_identity


def main():
    nodes = []
    report = {'experiment': 'stage3_network_store_find_value',
              'level': 'single keeper; no replication, no TLS',
              'bootstrap_edges': [], 'nodes': []}
    try:
        with tempfile.TemporaryDirectory(prefix='p2p_network_records_') as temp:
            for name in 'ABCDE':
                identity = load_or_create_identity(Path(temp) / name)
                node = DHTNode(identity, name, timeout=0.5)
                node.start()
                nodes.append(node)
                report['nodes'].append({'name': name, 'node_id': node.identity.node_id.hex(),
                                        'port': node.port})
            a, b, c, d, e = nodes
            print('Bootstrap: A -> B -> C -> D -> E')
            for left, right in zip(nodes[:-1], nodes[1:]):
                left.bootstrap((right.host, right.port))
                report['bootstrap_edges'].append([left.name, right.name])
            e.bootstrap((c.host, c.port))
            report['bootstrap_edges'].append(['E', 'C'])

            key = record_key(e.identity.node_id)
            record = make_node_record(e.identity,
                                      [{'host': e.host, 'port': e.port}], 1, ttl=180)
            known_ids_before = [p.node_id for group in a.routing.bucket_contents().values()
                                for p in group]
            print('A knows C before FIND_VALUE:', c.identity.node_id in known_ids_before)
            assert c.identity.node_id not in known_ids_before

            print('1) E performs STORE on remote keeper C')
            stored = e.store_record_at(c.contact, record)
            print('   STORE result:', stored)
            print('   Keeper C contains record:', c.record_store.get(key) is not None)
            assert stored == 'stored'
            assert len(a.record_store) == len(b.record_store) == len(d.record_store) == 0

            print('2) A searches signed record via FIND_VALUE (through B -> C)')
            read = a.lookup_value(key)
            print(json.dumps(read.as_dict(), ensure_ascii=False, indent=2))
            assert read.found and read.record == record and read.iterations >= 2

            print('3) Stop single keeper C and retry FIND_VALUE')
            c.stop()
            after = a.lookup_value(key)
            print('   After C stopped, found:', after.found)
            assert not after.found, 'Репликации пока нет, запись не должна находиться'

            report.update({'key': key.hex(), 'store_status': stored,
                           'lookup_before_failure': read.as_dict(),
                           'lookup_after_failure': after.as_dict(),
                           'tests_passed': True})
            folder = Path('results')
            folder.mkdir(exist_ok=True)
            filename = 'record_network_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.json'
            output = folder / filename
            output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
            print('SUCCESS: remote STORE, multihop FIND_VALUE and no-replica failure illustrated.')
            print('Results saved to:', output.resolve())
            print('NOTE: R=3 replication and TLS are NOT implemented yet.')
    finally:
        for node in nodes:
            node.stop()


if __name__ == '__main__':
    main()
