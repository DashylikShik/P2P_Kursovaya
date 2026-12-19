"""CMD: py -m scripts.republish_demo

Пилот N=5: STORE R=3, periodic republish, TTL и удалённый FIND_VALUE.
"""
from __future__ import annotations

import json
import tempfile
import time
from datetime import datetime
from pathlib import Path

from dht_network import DHTNode
from dht_records import LocalRecordStore, make_node_record, record_key
from identity import load_or_create_identity
from record_publisher import RecordPublisher


def main() -> None:
    nodes: list[DHTNode] = []
    report = {'experiment': 'stage3_periodic_owner_republish', 'N': 5, 'k': 3,
              'alpha': 3, 'replication_factor': 3, 'tls': False,
              'warning': 'Pilot N=5, not final nondegeneracy experiment'}
    publisher = None
    try:
        with tempfile.TemporaryDirectory(prefix='p2p_republish_demo_') as temporary:
            for name in 'ABCDE':
                node = DHTNode(load_or_create_identity(Path(temporary) / name), name, timeout=0.5)
                node.start()
                nodes.append(node)
            a, b, c, d, e = nodes
            print('Bootstrap: A -> B -> C -> D -> E')
            for left, right in zip(nodes[:-1], nodes[1:]):
                left.bootstrap((right.host, right.port))
            e.bootstrap((c.host, c.port))

            # Для быстрой демонстрации интервал ускорен до 0.12 с.
            # Реальная конфигурация обычно: TTL=180, interval=60.
            publisher = RecordPublisher(e, ttl=120, interval_seconds=0.12,
                           sequence_path=Path(temporary) / 'E' / 'publisher.json')
            first = publisher.publish_once()
            assert first['succeeded'] and first['ack_count'] == 3
            print('1) First signed publication: sequence =', first['sequence_number'],
                  '| ACK =', first['ack_count'])
            publisher.start()
            deadline = time.monotonic() + 6
            while publisher.automatic_runs < 1 and time.monotonic() < deadline:
                time.sleep(0.02)
            publisher.stop()
            records = publisher.history()
            assert publisher.automatic_runs >= 1 and records[-1]['succeeded'], records
            assert records[-1]['sequence_number'] >= 2, records
            print('2) Automatic republish completed:', publisher.automatic_runs,
                  '| newest sequence =', records[-1]['sequence_number'],
                  '| ACK =', records[-1]['ack_count'])
            key = record_key(e.identity.node_id)
            keepers = [n for n in nodes if n.record_store.get(key) is not None]
            nonkeepers = [n for n in nodes if n not in keepers]
            assert len(keepers) == 3 and len(nonkeepers) == 2
            print('3) Replicas:', ', '.join(n.name for n in keepers))
            stopped = next(n for n in keepers if n is not e)
            stopped.stop()
            reader = nonkeepers[0]
            assert reader.record_store.get(key) is None
            found = reader.lookup_value(key)
            print(f'4) Stop keeper {stopped.name}; read from NON-keeper {reader.name}:',
                  'found =', found.found, '| RPC =', found.rpc_count)
            assert found.found and found.rpc_count > 0, found.as_dict()
            assert found.record['sequence_number'] == records[-1]['sequence_number']

            # Сценарий истечения времени без ожидания 120 секунд.
            print('5) Simulate TTL using controlled timestamps (no 120-second wait)')
            now = int(time.time())
            probe = LocalRecordStore()
            expiring = make_node_record(e.identity, [{'host': e.host, 'port': e.port}],
                                        50, now=now, ttl=120)
            probe.put(expiring, now=now)
            alive_before = probe.get(key, now=now + 119) is not None
            expired_at_ttl = probe.get(key, now=now + 120) is None
            assert alive_before and expired_at_ttl
            print('   Before TTL: exists =', alive_before)
            print('   At TTL: expired =', expired_at_ttl)

            report.update({
                'initial': first, 'automatic_runs': publisher.automatic_runs,
                'publish_events': records, 'keeper_names': [n.name for n in keepers],
                'stopped_keeper': stopped.name, 'reader': reader.name,
                'after_failure': found.as_dict(),
                'controlled_ttl': {'seconds': 120, 'found_at_119s': alive_before,
                                   'expired_at_120s': expired_at_ttl},
                'passed': True,
            })
            output_dir = Path('results')
            output_dir.mkdir(exist_ok=True)
            output = output_dir / ('record_republish_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.json')
            output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
            print('SUCCESS: periodic republish, TTL and remote lookup after keeper failure.')
            print('Results saved to:', output.resolve())
            print('NOTE: no TLS; N=5; interval accelerated only for demonstration.')
    finally:
        if publisher is not None:
            publisher.stop()
        for node in nodes:
            node.stop()


if __name__ == '__main__':
    main()
