"""Stage 5.2: REAL TLS 1.3 CREATE/CREATED and DESTROY/DESTROYED."""
from __future__ import annotations

import socket
import tempfile
import time
import unittest
from pathlib import Path
from uuid import uuid4

from dht_network import canonical_bytes
from identity import load_or_create_identity
from protocol import TUNNEL_CREATE, TUNNEL_CREATED, TUNNEL_DESTROY, TUNNEL_DESTROYED
from tls_channel import ensure_demo_ca, issue_demo_leaf
from tunnel_model import TunnelState
from tunnel_network import (SIGN_CREATE, TunnelNode, TunnelProtocolError,
                            make_attestation, parse_manifest, verify_attestations,
                            _manifest_digest)


class TunnelCryptoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='stage5_manifest_')
        self.addCleanup(self.temp.cleanup)
        self.identities = [load_or_create_identity(Path(self.temp.name) / str(n)) for n in range(4)]

    def manifest(self):
        route = []
        for i, identity in enumerate(self.identities):
            route.append({'node_id':identity.node_id.hex(), 'public_key':identity.public_key_bytes.hex(),
                          'host':'127.0.0.1', 'port': 40001 + i})
        now = int(time.time())
        return {'tunnel_id':str(uuid4()), 'route':route, 'ttl_seconds':120,
                'max_hops':3, 'issued_at':now, 'expires_at':now+120}

    def signed(self, manifest):
        return self.identities[0].sign(SIGN_CREATE + canonical_bytes(manifest)).hex()

    def test_valid_signed_manifest_and_acks(self):
        m = self.manifest()
        contacts, keys, tid = parse_manifest(m, self.signed(m))
        digest = _manifest_digest(m)
        acks = [make_attestation(self.identities[i], digest, str(tid), i) for i in (1,2,3)]
        verify_attestations(acks, contacts, keys, digest, str(tid), 1)

    def test_tampered_signed_route_rejected(self):
        m = self.manifest()
        signature = self.signed(m)
        m['route'][1]['port'] += 1
        with self.assertRaises(TunnelProtocolError):
            parse_manifest(m, signature)

    def test_wrong_origin_signature_rejected(self):
        m = self.manifest()
        signature = self.identities[1].sign(SIGN_CREATE + canonical_bytes(m)).hex()
        with self.assertRaises(TunnelProtocolError):
            parse_manifest(m, signature)

    def test_loop_and_ttl_rejected(self):
        m = self.manifest()
        m['route'][2] = dict(m['route'][1])
        with self.assertRaises(TunnelProtocolError):
            parse_manifest(m, self.signed(m))
        m = self.manifest()
        m['expires_at'] -= 1
        with self.assertRaises(TunnelProtocolError):
            parse_manifest(m, self.signed(m))

    def test_expired_manifest_rejected(self):
        m = self.manifest()
        m['issued_at'] -= 400
        m['expires_at'] = m['issued_at'] + m['ttl_seconds']
        with self.assertRaises(TunnelProtocolError):
            parse_manifest(m, self.signed(m))

    def test_forged_or_reordered_attestations_rejected(self):
        m = self.manifest()
        contacts, keys, tid = parse_manifest(m, self.signed(m))
        digest = _manifest_digest(m)
        att = [make_attestation(self.identities[i], digest, str(tid), i) for i in (1,2,3)]
        with self.assertRaises(TunnelProtocolError):
            verify_attestations(att[::-1], contacts, keys, digest, str(tid), 1)
        forged = dict(att[0]); forged['index'] = 2
        with self.assertRaises(TunnelProtocolError):
            verify_attestations([forged] + att[1:], contacts, keys, digest, str(tid), 1)

    def test_protocol_types_registered(self):
        from protocol import KNOWN_TYPES
        self.assertTrue({TUNNEL_CREATE, TUNNEL_CREATED, TUNNEL_DESTROY, TUNNEL_DESTROYED} <= KNOWN_TYPES)


class RealTLSRouteTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='stage5_real_tls_')
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        ca, ca_key = ensure_demo_ca(base / 'ca')
        self.nodes = []
        for name in 'ABCD':
            folder = base / name
            identity = load_or_create_identity(folder)
            credentials = issue_demo_leaf(identity, folder / 'identity.pem', name,
                                          ca, ca_key, base / 'certs' / (name + '.pem'))
            node = TunnelNode(identity, name, timeout=0.8, tls_credentials=credentials)
            node.start()
            self.nodes.append(node)
        self.addCleanup(lambda: [node.stop() for node in self.nodes])
        self.a, self.b, self.c, self.d = self.nodes
        self.peers = [(n.contact, n.identity.public_key_bytes) for n in self.nodes]

    def test_create_three_tls_hops_and_verified_attestations(self):
        session = self.a.create_tunnel(self.peers, max_hops=3)
        tid = str(session.route.tunnel_id)
        self.assertEqual(session.state, TunnelState.ACTIVE)
        self.assertEqual(len(session.confirmed_relays), 2)
        self.assertTrue(all(tid in n.tunnel_reservations() for n in self.nodes))
        self.assertGreater(self.b.tls_statistics()['outbound_tls13'], 0)
        self.assertGreater(self.c.tls_statistics()['outbound_tls13'], 0)
        self.assertGreater(self.d.tls_statistics()['inbound_tls13'], 0)

    def test_destroy_propagates_to_every_hop(self):
        session = self.a.create_tunnel(self.peers, max_hops=3)
        tid = str(session.route.tunnel_id)
        self.assertEqual(self.a.destroy_tunnel(session), TunnelState.DEAD)
        self.assertTrue(all(tid not in n.tunnel_reservations() for n in self.nodes))
        self.assertTrue(any(x['event']=='DESTROYED' for x in self.d.tunnel_events()))

    def test_destination_down_prevents_active(self):
        self.d.stop()
        with self.assertRaises((OSError, ConnectionError, ValueError)):
            self.a.create_tunnel(self.peers, max_hops=3)
        self.assertFalse(self.b.tunnel_reservations())
        self.assertFalse(self.c.tunnel_reservations())

    def test_wrong_previous_hop_rejected(self):
        m = self._make_manifest()
        sig = self.a.identity.sign(SIGN_CREATE + canonical_bytes(m)).hex()
        # C tries to act as A when contacting B, but TLS identifies C.
        with self.assertRaises((OSError, ConnectionError, ValueError)):
            self.c._call(self.b.host, self.b.port, TUNNEL_CREATE, 'TUNNEL_CREATE',
                         TUNNEL_CREATED, 'TUNNEL_CREATED',
                         {'manifest':m, 'origin_signature':sig, 'index':1},
                         expected_id=self.b.identity.node_id,
                         expected_key=self.b.identity.public_key_bytes)
        self.assertFalse(self.b.tunnel_reservations())

    def test_unsigned_modified_route_fails_without_state(self):
        m = self._make_manifest()
        sig = self.a.identity.sign(SIGN_CREATE + canonical_bytes(m)).hex()
        m['route'][2]['port'] += 10
        with self.assertRaises((OSError, ConnectionError, ValueError)):
            self.a._call(self.b.host, self.b.port, TUNNEL_CREATE, 'TUNNEL_CREATE',
                         TUNNEL_CREATED, 'TUNNEL_CREATED',
                         {'manifest':m, 'origin_signature':sig, 'index':1},
                         expected_id=self.b.identity.node_id,
                         expected_key=self.b.identity.public_key_bytes)
        self.assertFalse(self.b.tunnel_reservations())

    def test_duplicate_create_does_not_install_second_tunnel(self):
        session = self.a.create_tunnel(self.peers, max_hops=3)
        m, sig, _ = self.a._active_manifest[str(session.route.tunnel_id)]
        with self.assertRaises((OSError, ConnectionError, ValueError)):
            self.a._call(self.b.host,self.b.port,TUNNEL_CREATE,'TUNNEL_CREATE',
                         TUNNEL_CREATED,'TUNNEL_CREATED',
                         {'manifest':m, 'origin_signature':sig, 'index':1},
                         expected_id=self.b.identity.node_id,expected_key=self.b.identity.public_key_bytes)
        self.assertEqual(len(self.b.tunnel_reservations()),1)

    def test_plain_tcp_cannot_send_create(self):
        with socket.create_connection((self.b.host,self.b.port),timeout=0.5) as raw:
            raw.settimeout(0.5)
            raw.sendall(b'CREATE without TLS')
            try:
                got=raw.recv(1024)
            except (OSError, ConnectionError, TimeoutError):
                got=b''
        # A TLS alert record may be sent; it is NOT an accepted CREATE/CREATED frame.
        self.assertTrue(not got or got.startswith(b'\x15\x03'))
        self.assertFalse(self.b.tunnel_reservations())

    def _make_manifest(self):
        from tunnel_model import TunnelRoute
        route = TunnelRoute.create([x[0].node_id for x in self.peers], max_hops=3)
        now=int(time.time())
        from dht_network import wire_contact
        return {'tunnel_id':str(route.tunnel_id),
                'route':[wire_contact(*p) for p in self.peers],
                'ttl_seconds':120,'max_hops':3,'issued_at':now,'expires_at':now+120}


if __name__=='__main__':
    unittest.main()
