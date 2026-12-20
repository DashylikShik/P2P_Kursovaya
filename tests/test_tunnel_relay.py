"""Stage 5.3: multi-hop mTLS RELAY + signed E2E X25519/AES-GCM delivery."""
from __future__ import annotations

import base64
import copy
import hashlib
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from dht_network import canonical_bytes
from identity import load_or_create_identity
from protocol import KNOWN_TYPES, TUNNEL_RELAY, TUNNEL_RELAYED
from tls_channel import ensure_demo_ca, issue_demo_leaf
from tunnel_model import TunnelState
from tunnel_network import (
    TunnelNode, TunnelProtocolError, _public_x25519, _shared_key, _payload_aad,
    make_destination_key_attestation, verify_destination_key_attestation,
    validate_relay_packet, SIGN_RELAY, MAX_MESSAGE_BYTES)


class EndToEndCryptoUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='e2e_relay_crypto_')
        self.addCleanup(self.tmp.cleanup)
        self.origin = load_or_create_identity(Path(self.tmp.name)/'A')
        self.destination = load_or_create_identity(Path(self.tmp.name)/'D')
        from routing import Contact
        self.dest_contact = Contact(self.destination.node_id, '127.0.0.1', 5004)
        self.digest = hashlib.sha256(b'signed route').digest()
        self.tid = str(uuid4())

    def test_signed_destination_key_offer_verifies(self):
        private = X25519PrivateKey.generate()
        offer = make_destination_key_attestation(self.destination, self.tid,
                              self.digest, _public_x25519(private))
        actual = verify_destination_key_attestation(offer, self.tid, self.digest,
                               self.dest_contact, self.destination.public_key_bytes)
        self.assertEqual(actual, _public_x25519(private))

    def test_tampered_or_misbound_key_offer_rejected(self):
        private = X25519PrivateKey.generate()
        offer = make_destination_key_attestation(self.destination, self.tid,
                              self.digest, _public_x25519(private))
        wrong = dict(offer); wrong['x25519_public'] = '00'*32
        with self.assertRaises(TunnelProtocolError):
            verify_destination_key_attestation(wrong, self.tid, self.digest,
                               self.dest_contact, self.destination.public_key_bytes)
        with self.assertRaises(TunnelProtocolError):
            verify_destination_key_attestation(offer, str(uuid4()), self.digest,
                               self.dest_contact, self.destination.public_key_bytes)
        with self.assertRaises(TunnelProtocolError):
            verify_destination_key_attestation(offer, self.tid, b'0'*32,
                               self.dest_contact, self.destination.public_key_bytes)

    def test_x25519_hkdf_same_key_both_endpoints(self):
        source = X25519PrivateKey.generate()
        dest = X25519PrivateKey.generate()
        a = _shared_key(source, _public_x25519(dest), self.digest, self.tid)
        b = _shared_key(dest, _public_x25519(source), self.digest, self.tid)
        self.assertEqual(a,b)
        self.assertEqual(len(a), 32)
        self.assertNotEqual(a,_shared_key(source, _public_x25519(dest), b'1'*32, self.tid))

    def test_packet_signature_rejects_tampered_ciphertext(self):
        msg = {'tunnel_id': self.tid, 'path_digest': self.digest.hex(),
               'message_id': uuid4().hex, 'ephemeral_public': _public_x25519(X25519PrivateKey.generate()).hex(),
               'nonce': secrets.token_bytes(12).hex(),
               'ciphertext': base64.b64encode(b'x'*16).decode('ascii')}
        msg['origin_signature'] = self.origin.sign(SIGN_RELAY+canonical_bytes(msg)).hex()
        validate_relay_packet(msg, self.tid, self.digest, self.origin.public_key_bytes)
        wrong = dict(msg); wrong['ciphertext'] = base64.b64encode(b'y'*16).decode('ascii')
        with self.assertRaises(TunnelProtocolError):
            validate_relay_packet(wrong, self.tid, self.digest, self.origin.public_key_bytes)

    def test_relay_types_are_known_and_message_limit(self):
        self.assertTrue({TUNNEL_RELAY, TUNNEL_RELAYED} <= KNOWN_TYPES)
        self.assertEqual(MAX_MESSAGE_BYTES, 2048)


class RealEncryptedTunnelTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='stage5_real_relay_')
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        ca, ca_priv = ensure_demo_ca(base/'ca')
        self.nodes=[]
        for name in 'ABCD':
            state = base/name
            identity = load_or_create_identity(state)
            creds = issue_demo_leaf(identity, state/'identity.pem', name, ca, ca_priv,
                                    base/'certs'/f'{name}.pem')
            node = TunnelNode(identity, name, timeout=1.2, tls_credentials=creds)
            node.start()
            self.nodes.append(node)
        self.addCleanup(lambda: [n.stop() for n in self.nodes])
        self.a, self.b, self.c, self.d = self.nodes
        peers = [(n.contact,n.identity.public_key_bytes) for n in self.nodes]
        self.session = self.a.create_tunnel(peers,max_hops=3)
        self.tid = str(self.session.route.tunnel_id)

    def test_real_tls_forwarding_and_destination_delivery(self):
        text = 'Привет, D! Секретный текст через B и C.'
        result = self.a.send_relay(self.session, text)
        self.assertEqual(result['hops'],3)
        self.assertTrue(result['delivered'] and result['ack_verified'])
        self.assertEqual(self.d.received_messages(self.tid),[text])
        self.assertEqual(self.b.received_messages(self.tid),[])
        self.assertEqual(self.c.received_messages(self.tid),[])
        self.assertIn('RELAY_FORWARDED',[x['event'] for x in self.b.tunnel_events()])
        self.assertIn('RELAY_FORWARDED',[x['event'] for x in self.c.tunnel_events()])
        self.assertIn('RELAY_DELIVERED',[x['event'] for x in self.d.tunnel_events()])
        self.assertGreater(self.b.tls_statistics()['outbound_tls13'],0)
        self.assertGreater(self.c.tls_statistics()['outbound_tls13'],0)

    def test_two_messages_have_different_ids_and_are_received_once(self):
        first = self.a.send_relay(self.session,'первое')
        second = self.a.send_relay(self.session,'второе')
        self.assertNotEqual(first['message_id'],second['message_id'])
        self.assertEqual(self.d.received_messages(self.tid),['первое','второе'])

    def test_relay_only_has_ciphertext_and_cannot_decrypt(self):
        self.a.send_relay(self.session,'ТЕКСТ ДОЛЖЕН БЫТЬ СКРЫТ')
        for relay in (self.b,self.c):
            metadata=relay._tunnel_meta[self.tid]
            self.assertIsNone(metadata['dest_private'])
            self.assertNotIn('dest_public',metadata)
            self.assertNotIn('ТЕКСТ',str(relay.tunnel_events()))
            self.assertNotIn('ТЕКСТ',str(relay.tunnel_reservations()))
        self.assertEqual(self.d.received_messages(self.tid),['ТЕКСТ ДОЛЖЕН БЫТЬ СКРЫТ'])

    def test_wrong_previous_hop_rejected_and_not_delivered(self):
        body={'tunnel_id':self.tid, 'index':1, 'packet':{}}
        with self.assertRaises((OSError, ValueError, ConnectionError)):
            self.c._call(self.b.host,self.b.port,TUNNEL_RELAY,'TUNNEL_RELAY',
                         TUNNEL_RELAYED,'TUNNEL_RELAYED',body,
                         expected_id=self.b.identity.node_id,
                         expected_key=self.b.identity.public_key_bytes)
        self.assertFalse(self.d.received_messages(self.tid))

    def test_wrong_relay_index_rejected(self):
        body={'tunnel_id':self.tid, 'index':2, 'packet':{}}
        with self.assertRaises((OSError, ValueError, ConnectionError)):
            self.a._call(self.b.host,self.b.port,TUNNEL_RELAY,'TUNNEL_RELAY',
                         TUNNEL_RELAYED,'TUNNEL_RELAYED',body,
                         expected_id=self.b.identity.node_id,
                         expected_key=self.b.identity.public_key_bytes)

    def test_signed_but_corrupt_ciphertext_fails_aead_at_destination(self):
        original=self.a._call
        flipped={'done':False}
        def modified(*args,**kwargs):
            if args[2]==TUNNEL_RELAY and not flipped['done']:
                body=copy.deepcopy(args[6])
                packet=body['packet']
                raw=bytearray(base64.b64decode(packet['ciphertext']))
                raw[-1]^=1
                packet['ciphertext']=base64.b64encode(raw).decode('ascii')
                packet['origin_signature']=self.a.identity.sign(
                    SIGN_RELAY+canonical_bytes({k:v for k,v in packet.items() if k!='origin_signature'})).hex()
                args=list(args)
                args[6]=body
                flipped['done']=True
            return original(*args,**kwargs)
        with patch.object(self.a,'_call',side_effect=modified):
            with self.assertRaises((OSError, ValueError, ConnectionError)):
                self.a.send_relay(self.session,'содержимое')
        self.assertTrue(flipped['done'])
        self.assertEqual(self.d.received_messages(self.tid),[])

    def test_intermediate_cannot_forge_valid_signed_origin_packet(self):
        original=self.a._call
        def modified(*args,**kwargs):
            if args[2]==TUNNEL_RELAY:
                body=copy.deepcopy(args[6]); body['packet']['nonce']='aa'*12
                args=list(args); args[6]=body
            return original(*args,**kwargs)
        with patch.object(self.a,'_call',side_effect=modified):
            with self.assertRaises((OSError, ValueError, ConnectionError)):
                self.a.send_relay(self.session,'без подмены')
        self.assertEqual(self.d.received_messages(self.tid),[])

    def test_downed_destination_blocks_delivery(self):
        self.d.stop()
        with self.assertRaises((OSError, ValueError, ConnectionError)):
            self.a.send_relay(self.session,'доставить нельзя')
        self.assertEqual(self.d.received_messages(self.tid),[])

    def test_destroy_disables_relay_and_cleans_key_state(self):
        self.assertEqual(self.a.destroy_tunnel(self.session), TunnelState.DEAD)
        self.assertNotIn(self.tid,self.a._tunnel_meta)
        self.assertNotIn(self.tid,self.d._tunnel_meta)
        with self.assertRaises(TunnelProtocolError):
            self.a.send_relay(self.session,'после DESTROY')

    def test_plaintext_message_size_is_bounded(self):
        with self.assertRaises(TunnelProtocolError):
            self.a.send_relay(self.session,'x'*(MAX_MESSAGE_BYTES+1))
        with self.assertRaises(TunnelProtocolError):
            self.a.send_relay(self.session,'')
        self.assertEqual(self.d.received_messages(self.tid),[])

    def test_e2e_message_id_replay_rejected_even_on_fresh_tls_connection(self):
        captured={}
        original=self.a._call
        def observe(*args,**kwargs):
            if args[2]==TUNNEL_RELAY and 'body' not in captured:
                captured['body']=copy.deepcopy(args[6])
            return original(*args,**kwargs)
        with patch.object(self.a,'_call',side_effect=observe):
            result=self.a.send_relay(self.session,'доставить только один раз')
        self.assertTrue(result['delivered'])
        with self.assertRaises((OSError, ValueError, ConnectionError)):
            self.a._call(self.b.host,self.b.port,TUNNEL_RELAY,'TUNNEL_RELAY',
                 TUNNEL_RELAYED,'TUNNEL_RELAYED',captured['body'],
                 expected_id=self.b.identity.node_id, expected_key=self.b.identity.public_key_bytes)
        self.assertEqual(self.d.received_messages(self.tid),['доставить только один раз'])

    def test_ack_corruption_is_rejected_by_origin(self):
        original = self.b._handle_tunnel_relay
        def corrupt(body,sender):
            reply=original(body,sender)
            if 'ack' in reply:
                result=copy.deepcopy(reply)
                result['ack']['nonce']='00'*12
                return result
            return reply
        with patch.object(self.b,'_handle_tunnel_relay',side_effect=corrupt):
            with self.assertRaises(TunnelProtocolError):
                self.a.send_relay(self.session,'подтверждение повреждено')
        # Destination did receive the message; origin correctly refuses to report verified ACK.
        self.assertEqual(self.d.received_messages(self.tid),['подтверждение повреждено'])


if __name__=='__main__':
    unittest.main()
