"""Этап 4.3: воспроизводимая replay-проверка приложения поверх взаимного TLS 1.3.

Запуск: py -m scripts.replay_demo
"""
from __future__ import annotations

import json
import socket
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from dht_network import make_envelope, verify_envelope
from dht_records import make_node_record, record_key
from protocol import PING, PONG, STORE_REQUEST, STORE_RESPONSE, make_frame, read_frame
from scripts.secure_dht_demo import create_secure_nodes
from tls_channel import TlsCredentials, client_tls_context, verify_expected_peer


def main() -> None:
    peers = []
    with tempfile.TemporaryDirectory(prefix='coursework_replay_tls_') as workspace:
        try:
            peers = create_secure_nodes(Path(workspace), names='AB', timeout=1)
            a, b = peers
            client_ctx = client_tls_context(_credentials_for_a(Path(workspace)))
            def connect():
                raw = socket.create_connection((b.host, b.port), timeout=1)
                raw.settimeout(1)
                wrapped = client_ctx.wrap_socket(raw, server_hostname=None)
                verify_expected_peer(wrapped, b.identity.node_id, b.identity.public_key_bytes)
                return wrapped

            record = make_node_record(a.identity, [{'host':a.host,'port':a.port}], 1, ttl=180)
            key = record_key(a.identity.node_id)
            rid, sid, mid = uuid.uuid4().bytes, uuid.uuid4().bytes, uuid.uuid4().bytes
            signed = make_envelope(a.identity, rid, 'STORE_REQUEST',
                                   {'key':key.hex(),'record':record}, a.host,a.port,
                                   session_id=sid,message_id=mid)
            frame = make_frame(STORE_REQUEST, signed, request_id=rid)
            print('Mutual TLS 1.3: A -> B')
            with patch.object(b.record_store, 'put', wraps=b.record_store.put) as put_counter:
                with connect() as channel:
                    print('TLS version:', channel.version())
                    channel.sendall(frame)
                    response = read_frame(channel)
                    assert response['type'] == STORE_RESPONSE
                    _, _, result = verify_envelope(response['payload'], rid, 'STORE_RESPONSE',
                        expected_id=b.identity.node_id, require_replay=True,
                        expected_session_id=sid, expected_message_id=mid)
                    print('1) First signed STORE:', result['status'])
                    channel.sendall(frame)
                    rejected_same = _no_reply(channel)
                    print('2) Replay in SAME TLS session rejected:', rejected_same)
                with connect() as channel:
                    channel.sendall(frame)
                    rejected_next = _no_reply(channel)
                    print('3) Replay in NEW TLS session rejected:', rejected_next)
                print('4) STORE executions:', put_counter.call_count)
                assert put_counter.call_count == 1

            rid2, sid2, mid2 = uuid.uuid4().bytes, uuid.uuid4().bytes, uuid.uuid4().bytes
            fresh = make_frame(PING, make_envelope(a.identity, rid2,'PING',{},a.host,a.port,
                              session_id=sid2,message_id=mid2),request_id=rid2)
            with connect() as channel:
                channel.sendall(fresh)
                response = read_frame(channel)
                assert response['type']==PONG
                verify_envelope(response['payload'], rid2, 'PONG', expected_id=b.identity.node_id,
                                require_replay=True, expected_session_id=sid2,expected_message_id=mid2)
                print('5) Different message_id accepted:', True)
            counters = b.replay_statistics()
            print('Replay counters:', json.dumps(counters,ensure_ascii=False))
            assert rejected_same and rejected_next
            assert counters['accepted'] == 2 and counters['rejected'] == 2
            assert b.record_store.get(key) is not None
            result = {
                'experiment':'stage4_tls_rpc_replay', 'node_count':2,
                'tls_version':'TLSv1.3','same_session_replay_blocked':rejected_same,
                'new_session_replay_blocked':rejected_next,
                'store_apply_count':put_counter.call_count, 'fresh_message_accepted':True,
                'replay_counters':counters,
                'limitations':['Cache lives only in one node process',
                               'Accepted IDs expire after 3600s and capacity is capped at 4096',
                               'No TLS pcap provided; no end-to-end tunnel encryption'],
            }
            out = Path('results');out.mkdir(exist_ok=True)
            file = out / ('tls_replay_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'.json')
            file.write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
            print('SUCCESS: same-session and new-session RPC replay blocked.')
            print('Results saved to:',file.resolve())
            print('NOTE: anti-replay state is in-memory; no tunnel or pcap yet.')
        finally:
            for node in peers:
                node.stop()


def _credentials_for_a(path: Path) -> TlsCredentials:
    # Read paths from the private temporary PKI, never log or export private data.
    # This uses the same path scheme as the pilot's private PKI helper.
    return TlsCredentials(path / 'certs' / 'A.pem', path / 'node_a' / 'identity.pem',
                          path / 'demo_ca' / 'demo_ca_cert.pem')


def _no_reply(channel)->bool:
    try:
        reply = read_frame(channel)
        return False if reply is not None else True
    except (OSError,ConnectionError,ValueError):
        return True

if __name__=='__main__':
    main()
