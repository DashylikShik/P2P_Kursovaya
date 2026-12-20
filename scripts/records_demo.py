"""Демонстрация: подпись, хранение, откат и истечение NodeRecord.

Запуск из корня проекта: py -m scripts.records_demo
НЕ выполняет сетевые STORE/FIND_VALUE: это следующий подэтап.
"""
import json
import tempfile
import time
from datetime import datetime
from pathlib import Path

from dht_records import (LocalRecordStore, RecordRejected, make_node_record,
                         record_key, verify_node_record)
from identity import load_or_create_identity


def main():
    now = int(time.time())
    with tempfile.TemporaryDirectory(prefix='p2p_records_') as temp:
        a = load_or_create_identity(Path(temp) / 'A')
        store = LocalRecordStore()
        rec = make_node_record(a, [{'host':'127.0.0.1','port':5001}], 1, now=now, ttl=180)
        key = verify_node_record(rec, now=now)
        print('NodeID A:', a.node_id.hex()[:16] + '...')
        print('DHT record key:', key.hex()[:16] + '...')
        print('Signature valid:', True)
        first = store.put(rec, now=now)
        print('Local STORE:', first)
        print('Local GET:', store.get(record_key(a.node_id), now=now) is not None)

        newer = make_node_record(a, [{'host':'127.0.0.1','port':5002}], 2,
                                 now=now + 10, ttl=180)
        second = store.put(newer, now=now + 10)
        try:
            store.put(rec, now=now + 10)
            rollback = False
        except RecordRejected:
            rollback = True
        print('New version:', second)
        print('Rollback rejected:', rollback)

        expired = store.get(key, now=now + 191) is None
        print('Expired record removed:', expired)
        result = {
            'experiment': 'stage3_local_record',
            'note': 'local in-memory store; NOT RPC STORE/FIND_VALUE, NOT replication',
            'node_id': a.node_id.hex(), 'record_key': key.hex(),
            'ttl_seconds': 180, 'first_put': first, 'second_put': second,
            'rollback_rejected': rollback, 'expired_record_removed': expired,
            'checks_passed': (rollback and expired and second == 'updated')
        }
        folder = Path('results')
        folder.mkdir(exist_ok=True)
        target = folder / ('record_local_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.json')
        target.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
        print('Results saved to:', target.resolve())
        print('SUCCESS: signed NodeRecord, TTL and rollback.' if result['checks_passed'] else 'FAILED')
        if not result['checks_passed']:
            raise SystemExit(1)


if __name__ == '__main__':
    main()
