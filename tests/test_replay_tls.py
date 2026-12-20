"""Этап 4.3: app-level anti-replay поверх TLS 1.3 (не TLS record replay)."""
from __future__ import annotations

import socket
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from dht_network import DHTNode, make_envelope, verify_envelope
from dht_records import make_node_record, record_key
from identity import load_or_create_identity
from protocol import PING, PONG, STORE_REQUEST, STORE_RESPONSE, make_frame, read_frame
from replay_guard import ReplayGuard
from tls_channel import client_tls_context, ensure_demo_ca, issue_demo_leaf, verify_expected_peer


class GuardUnitTests(unittest.TestCase):
    def test_duplicate_same_or_different_sessions(self):
        g = ReplayGuard()
        n = b'A' * 32
        m = b'M' * 16
        g.check_and_mark(n, b'S' * 16, m)
        for session in [b'S' * 16, b'T' * 16]:
            with self.assertRaisesRegex(ValueError, 'Replay'):
                g.check_and_mark(n, session, m)
        self.assertEqual(g.statistics()['accepted'], 1)
        self.assertEqual(g.statistics()['rejected'], 2)

    def test_same_message_id_from_different_sender_is_allowed(self):
        g = ReplayGuard()
        g.check_and_mark(b'A'*32, b'S'*16, b'M'*16)
        g.check_and_mark(b'B'*32, b'S'*16, b'M'*16)
        self.assertEqual(g.statistics()['accepted'], 2)

    def test_full_guard_fails_closed(self):
        g = ReplayGuard(max_entries=1)
        g.check_and_mark(b'A'*32, b'S'*16, b'1'*16)
        with self.assertRaisesRegex(ValueError, 'переполнен'):
            g.check_and_mark(b'A'*32, b'S'*16, b'2'*16)
        self.assertEqual(g.statistics()['cached_message_ids'], 1)

    def test_expiration_is_explicit_limitation(self):
        g = ReplayGuard(window_seconds=10)
        with patch('replay_guard.time.monotonic', side_effect=[100.0, 111.0]):
            g.check_and_mark(b'A'*32, b'S'*16, b'M'*16)
            g.check_and_mark(b'A'*32, b'T'*16, b'M'*16)
        self.assertEqual(g.statistics()['accepted'], 2)

    def test_invalid_field_sizes_rejected(self):
        g = ReplayGuard()
        with self.assertRaisesRegex(ValueError, 'session_id'):
            g.check_and_mark(b'A'*32, b'S', b'M'*16)


class AuthenticatedReplayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='coursework_replay_')
        self.addCleanup(self.temp.cleanup)
        path = Path(self.temp.name)
        ca, ca_key = ensure_demo_ca(path/'ca')
        self.identities, self.credentials = {}, {}
        for name in 'AB':
            home = path / name
            identity = load_or_create_identity(home)
            creds = issue_demo_leaf(identity, home/'identity.pem', name, ca, ca_key, path/f'{name}.crt')
            self.identities[name] = identity
            self.credentials[name] = creds
        self.a = DHTNode(self.identities['A'], 'A', timeout=0.8, tls_credentials=self.credentials['A'])
        self.b = DHTNode(self.identities['B'], 'B', timeout=0.8, tls_credentials=self.credentials['B'])
        self.b.start()
        self.a.start()
        self.addCleanup(self.a.stop)
        self.addCleanup(self.b.stop)

    def signed_frame(self, message_type=PING, kind='PING', body=None, *,
                     session=None, message=None):
        rid = uuid.uuid4().bytes
        session = session or uuid.uuid4().bytes
        message = message or uuid.uuid4().bytes
        envelope = make_envelope(self.a.identity, rid, kind, body or {}, self.a.host, self.a.port,
                                 session_id=session, message_id=message)
        return make_frame(message_type, envelope, request_id=rid), (rid, session, message)

    def _connect(self):
        raw = socket.create_connection((self.b.host, self.b.port), timeout=0.8)
        raw.settimeout(0.8)
        context = client_tls_context(self.credentials['A'])
        channel = context.wrap_socket(raw, server_hostname=None)
        verify_expected_peer(channel, self.b.identity.node_id, self.b.identity.public_key_bytes)
        return channel

    def test_two_different_messages_in_same_tls_session(self):
        session = uuid.uuid4().bytes
        with self._connect() as channel:
            for _ in range(2):
                frame, (rid, sid, mid) = self.signed_frame(session=session)
                channel.sendall(frame)
                reply = read_frame(channel)
                self.assertEqual(reply['type'], PONG)
                _,_,body = verify_envelope(reply['payload'], rid, 'PONG',
                    expected_id=self.b.identity.node_id, require_replay=True,
                    expected_session_id=sid, expected_message_id=mid)
                self.assertTrue(body['ok'])
        self.assertEqual(self.b.replay_statistics()['accepted'], 2)
        self.assertEqual(self.b.replay_statistics()['rejected'], 0)

    def test_replay_same_tls_session_does_not_run_twice(self):
        frame, _ = self.signed_frame()
        with self._connect() as channel:
            channel.sendall(frame)
            self.assertEqual(read_frame(channel)['type'], PONG)
            channel.sendall(frame)
            with self.assertRaises((OSError, ConnectionError, ValueError)):
                read_frame(channel)
        self.assertEqual(self.b.replay_statistics()['accepted'], 1)
        self.assertEqual(self.b.replay_statistics()['rejected'], 1)

    def test_replay_from_new_tls_session_is_rejected(self):
        frame, _ = self.signed_frame()
        with self._connect() as channel:
            channel.sendall(frame)
            self.assertEqual(read_frame(channel)['type'], PONG)
        with self._connect() as channel:
            channel.sendall(frame)
            with self.assertRaises((OSError, ConnectionError, ValueError)):
                read_frame(channel)
        self.assertEqual(self.b.replay_statistics()['accepted'], 1)
        self.assertEqual(self.b.replay_statistics()['rejected'], 1)

    def test_same_message_id_different_signed_session_is_rejected(self):
        mid = uuid.uuid4().bytes
        for i in range(2):
            frame, _ = self.signed_frame(message=mid)
            with self._connect() as channel:
                channel.sendall(frame)
                if i == 0:
                    self.assertEqual(read_frame(channel)['type'], PONG)
                else:
                    with self.assertRaises((OSError, ConnectionError, ValueError)):
                        read_frame(channel)
        stats = self.b.replay_statistics()
        self.assertEqual(stats['accepted'], 1)
        self.assertEqual(stats['rejected'], 1)

    def test_signed_store_replayed_is_not_executed_twice(self):
        record = make_node_record(self.a.identity, [{'host': self.a.host,'port':self.a.port}],1,ttl=150)
        key = record_key(self.a.identity.node_id)
        frame, _ = self.signed_frame(STORE_REQUEST, 'STORE_REQUEST',
                                     {'key':key.hex(), 'record':record})
        with patch.object(self.b.record_store, 'put', wraps=self.b.record_store.put) as counted:
            with self._connect() as channel:
                channel.sendall(frame)
                self.assertEqual(read_frame(channel)['type'], STORE_RESPONSE)
                channel.sendall(frame)
                with self.assertRaises((OSError, ConnectionError, ValueError)):
                    read_frame(channel)
            self.assertEqual(counted.call_count, 1)
        self.assertIsNotNone(self.b.record_store.get(key))
        self.assertEqual(self.b.replay_statistics()['rejected'], 1)

    def test_missing_replay_metadata_in_tls_is_rejected(self):
        rid = uuid.uuid4().bytes
        legacy = make_envelope(self.a.identity, rid, 'PING', {}, self.a.host, self.a.port)
        with self._connect() as channel:
            channel.sendall(make_frame(PING, legacy, request_id=rid))
            with self.assertRaises((OSError, ConnectionError, ValueError)):
                read_frame(channel)
        self.assertEqual(self.b.routing.size(), 0)

    def test_tampering_replay_field_breaks_signature(self):
        rid = uuid.uuid4().bytes
        envelope = make_envelope(self.a.identity,rid,'PING',{},self.a.host,self.a.port,
                                 session_id=uuid.uuid4().bytes, message_id=uuid.uuid4().bytes)
        envelope['message_id'] = uuid.uuid4().hex
        with self.assertRaisesRegex(ValueError, 'подпись'):
            verify_envelope(envelope,rid,'PING',require_replay=True)

    def test_response_wrong_message_id_rejected(self):
        rid = uuid.uuid4().bytes
        sid,mid = uuid.uuid4().bytes,uuid.uuid4().bytes
        response = make_envelope(self.b.identity,rid,'PONG',{'ok':True},self.b.host,self.b.port,
                                 session_id=sid,message_id=mid)
        with self.assertRaisesRegex(ValueError, 'message_id'):
            verify_envelope(response,rid,'PONG',require_replay=True,
                            expected_session_id=sid,expected_message_id=uuid.uuid4().bytes)


if __name__ == '__main__':
    unittest.main()
