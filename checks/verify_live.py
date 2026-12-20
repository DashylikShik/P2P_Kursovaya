"""Cross-check the archived Windows demonstration without starting the nodes."""
import csv
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'evidence/windows_demo'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify():
    folder = ROOT / 'live_5cd5e29b'
    events = [json.loads(row) for row in (folder / 'N00_events.jsonl').read_text(encoding='utf-8-sig').splitlines()]
    sends = [e for e in events if e['operation'] == 'tunnel_send']
    with (folder / 'measurements.csv').open(encoding='utf-8-sig', newline='') as f:
        rows = list(csv.DictReader(f))
    require(len(sends) == len(rows) == 2, 'Expected two deliveries')
    ids = {}
    for path in folder.glob('N*_events.jsonl'):
        ready = json.loads(path.read_text(encoding='utf-8-sig').splitlines()[0])['response']
        ids[ready['node_id']] = ready['name']
    require(len(ids) == 15, 'Expected 15 nodes')
    for i, (row, event) in enumerate(zip(rows, sends)):
        response = event['response']
        result = response['result']
        require(response['ok'] and result['delivered'] and result['ack_verified']
                and row['ack_verified'] == 'True', 'Delivery not confirmed')
        require(all(row[k] == result[k] for k in ('tunnel_id', 'message_id')), 'ID mismatch')
        require(row['route'] == '-'.join(ids[x] for x in result['route']), 'Route mismatch')
        require(int(row['recovery_count']) == result['recovery_count'] == i, 'Recovery count')
        require(abs(float(row['worker_ms']) - response['elapsed_ms']) < 0.001, 'Timing mismatch')
    for field in ('tunnel_id', 'message_id', 'route'):
        require(rows[0][field] != rows[1][field], 'Unchanged ' + field)
    data = (folder / '47001fe0.pcap').read_bytes()
    require(data[:4] == bytes.fromhex('d4c3b2a1'), 'Expected little-endian pcap')
    pos = 24
    count = 0
    while pos < len(data):
        require(pos + 16 <= len(data), 'Short header')
        length = struct.unpack_from('<I', data, pos + 8)[0]
        pos += 16 + length
        require(length and pos <= len(data), 'Short packet')
        count += 1
    marker = sends[0]['arguments']['message'].encode('utf-8')
    require(count == 42 and marker and marker not in data, 'Check capture and marker')
    print('Windows demo OK | 15 nodes | 2 ACK | 1 recovery | 42 packets | marker_found = False')


if __name__ == '__main__':
    verify()
