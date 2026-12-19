"""Stage 5.3: authenticated CREATE / RELAY / DESTROY over mutual TLS 1.3.

The final node signs a fresh X25519 public key during CREATE. RELAY carries
source-signed AEAD ciphertext via B and C to D; only D decrypts. A verifies
an encrypted delivery acknowledgement returned from D. No automatic reroute.
"""
from __future__ import annotations

import hashlib
import base64
import binascii
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Sequence
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from dht_network import DHTNode, canonical_bytes, parse_contact, wire_contact
from identity import verify_signature
from protocol import (TUNNEL_CREATE, TUNNEL_CREATED, TUNNEL_DESTROY, TUNNEL_DESTROYED,
                      TUNNEL_RELAY, TUNNEL_RELAYED)
from routing import Contact
from tunnel_model import TunnelRoute, TunnelSession, TunnelState, TunnelStateError

SIGN_CREATE = b'coursework-tunnel-create-v1:'
SIGN_CREATED = b'coursework-tunnel-created-v1:'
SIGN_DESTROY = b'coursework-tunnel-destroy-v1:'
SIGN_E2E_KEY = b'coursework-tunnel-destination-x25519-v1:'
SIGN_RELAY = b'coursework-tunnel-relay-payload-v1:'
AAD_RELAY = b'coursework-tunnel-aead-data-v1:'
AAD_ACK = b'coursework-tunnel-aead-ack-v1:'
MAX_MESSAGE_BYTES = 2048
MAX_MESSAGES_PER_TUNNEL = 256
MAX_ROUTE_NODES = 8


class TunnelProtocolError(ValueError):
    """The requested tunnel or a downstream confirmation was invalid."""


def _strict_hex(value: str, length: int) -> bytes:
    if type(value) is not str or len(value) != length * 2:
        raise TunnelProtocolError('invalid hex field')
    try:
        decoded = bytes.fromhex(value)
    except ValueError as exc:
        raise TunnelProtocolError('invalid hex field') from exc
    if len(decoded) != length:
        raise TunnelProtocolError('invalid hex size')
    return decoded


def _manifest_digest(manifest: dict) -> bytes:
    return hashlib.sha256(canonical_bytes(manifest)).digest()


def parse_manifest(manifest: dict, origin_signature: str, *, now: int | None = None):
    """Validate complete immutable origin-signed path, TTL and all NodeID keys."""
    if type(manifest) is not dict or set(manifest) != {
            'tunnel_id', 'route', 'ttl_seconds', 'max_hops', 'issued_at', 'expires_at'}:
        raise TunnelProtocolError('invalid CREATE manifest fields')
    try:
        tunnel_id = UUID(manifest['tunnel_id'])
    except (ValueError, TypeError, AttributeError) as exc:
        raise TunnelProtocolError('invalid tunnel UUID') from exc
    if tunnel_id.version != 4 or str(tunnel_id) != manifest['tunnel_id']:
        raise TunnelProtocolError('tunnel_id must be canonical UUIDv4')
    raw_route = manifest['route']
    if type(raw_route) is not list or not 4 <= len(raw_route) <= MAX_ROUTE_NODES:
        raise TunnelProtocolError('route must have source, >=2 relays, destination')
    contacts = []
    keys = []
    for entry in raw_route:
        try:
            contact, key = parse_contact(entry)
        except (ValueError, TypeError, AttributeError) as exc:
            raise TunnelProtocolError('invalid route contact') from exc
        contacts.append(contact)
        keys.append(key)
    if len({c.node_id for c in contacts}) != len(contacts):
        raise TunnelProtocolError('route contains loops or duplicate nodes')
    ttl = manifest['ttl_seconds']
    hops = manifest['max_hops']
    issued = manifest['issued_at']
    expiry = manifest['expires_at']
    if (type(ttl) is not int or not 1 <= ttl <= 3600 or
            type(hops) is not int or hops < 3 or hops > MAX_ROUTE_NODES - 1 or
            len(contacts) - 1 > hops or
            type(issued) is not int or type(expiry) is not int or expiry - issued != ttl):
        raise TunnelProtocolError('invalid tunnel lifetime or hop count')
    now = int(time.time()) if now is None else now
    if issued > now + 5 or expiry <= now or now - issued > ttl:
        raise TunnelProtocolError('expired or future tunnel manifest')
    signature = _strict_hex(origin_signature, 64)
    if not verify_signature(keys[0], SIGN_CREATE + canonical_bytes(manifest), signature):
        raise TunnelProtocolError('invalid origin CREATE signature')
    return contacts, keys, tunnel_id


def make_attestation(identity, manifest_digest: bytes, tunnel_id: str, index: int) -> dict:
    unsigned = {'tunnel_id': tunnel_id, 'route_digest': manifest_digest.hex(),
                'node_id': identity.node_id.hex(), 'index': index, 'status': 'created'}
    return {**unsigned, 'signature': identity.sign(SIGN_CREATED + canonical_bytes(unsigned)).hex()}


def verify_attestations(acks: list, contacts: list[Contact], keys: list[bytes], digest: bytes, tunnel_id: str, start: int):
    if type(acks) is not list or len(acks) != len(contacts) - start:
        raise TunnelProtocolError('missing or duplicated CREATED attestations')
    for i, ack in enumerate(acks, start):
        if type(ack) is not dict or set(ack) != {'tunnel_id', 'route_digest', 'node_id', 'index', 'status', 'signature'}:
            raise TunnelProtocolError('invalid CREATED attestation format')
        if (ack['tunnel_id'] != tunnel_id or ack['route_digest'] != digest.hex() or
                ack['node_id'] != contacts[i].node_id.hex() or type(ack['index']) is not int or
                ack['index'] != i or ack['status'] != 'created'):
            raise TunnelProtocolError('wrong or reordered CREATED attestation')
        signature = _strict_hex(ack['signature'], 64)
        unsigned = {k: v for k, v in ack.items() if k != 'signature'}
        if not verify_signature(keys[i], SIGN_CREATED + canonical_bytes(unsigned), signature):
            raise TunnelProtocolError('invalid CREATED signature')




def _public_x25519(private: X25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def make_destination_key_attestation(identity, tunnel_id: str, digest: bytes,
                                     public: bytes) -> dict:
    unsigned = {'tunnel_id': tunnel_id, 'path_digest': digest.hex(),
                'destination_node_id': identity.node_id.hex(),
                'x25519_public': public.hex()}
    return {**unsigned, 'signature': identity.sign(SIGN_E2E_KEY + canonical_bytes(unsigned)).hex()}


def verify_destination_key_attestation(offer: dict, tunnel_id: str,
                                       digest: bytes, destination: Contact, key: bytes) -> bytes:
    expected = {'tunnel_id', 'path_digest', 'destination_node_id', 'x25519_public', 'signature'}
    if type(offer) is not dict or set(offer) != expected:
        raise TunnelProtocolError('invalid signed destination E2E key offer')
    if (offer['tunnel_id'] != tunnel_id or offer['path_digest'] != digest.hex() or
            offer['destination_node_id'] != destination.node_id.hex()):
        raise TunnelProtocolError('destination E2E key offer is for a different tunnel')
    public = _strict_hex(offer['x25519_public'], 32)
    sig = _strict_hex(offer['signature'], 64)
    unsigned = {name: value for name, value in offer.items() if name != 'signature'}
    if not verify_signature(key, SIGN_E2E_KEY + canonical_bytes(unsigned), sig):
        raise TunnelProtocolError('invalid destination E2E key signature')
    return public


def _shared_key(private: X25519PrivateKey, peer_public: bytes,
                digest: bytes, tunnel_id: str) -> bytes:
    try:
        shared = private.exchange(X25519PublicKey.from_public_bytes(peer_public))
        return HKDF(algorithm=SHA256(), length=32, salt=digest,
                    info=b'coursework-tunnel-aes256gcm-v1:' + UUID(tunnel_id).bytes).derive(shared)
    except (ValueError, TypeError) as exc:
        raise TunnelProtocolError('invalid X25519 public key') from exc


def _payload_aad(tunnel_id: str, digest: str, message_id: str,
                 ephemeral_public: str) -> bytes:
    return AAD_RELAY + canonical_bytes({'tunnel_id': tunnel_id, 'path_digest': digest,
                                         'message_id': message_id, 'ephemeral_public': ephemeral_public})


def _ack_aad(tunnel_id: str, digest: str, message_id: str) -> bytes:
    return AAD_ACK + canonical_bytes({'tunnel_id': tunnel_id, 'path_digest': digest,
                                      'message_id': message_id})


def validate_relay_packet(packet: dict, tunnel_id: str, digest: bytes,
                          origin_key: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    required = {'tunnel_id', 'path_digest', 'message_id', 'ephemeral_public',
                'nonce', 'ciphertext', 'origin_signature'}
    if type(packet) is not dict or set(packet) != required:
        raise TunnelProtocolError('invalid RELAY packet fields')
    if packet['tunnel_id'] != tunnel_id or packet['path_digest'] != digest.hex():
        raise TunnelProtocolError('RELAY message belongs to a different tunnel')
    message_id = _strict_hex(packet['message_id'], 16)
    ephemeral = _strict_hex(packet['ephemeral_public'], 32)
    nonce = _strict_hex(packet['nonce'], 12)
    signature = _strict_hex(packet['origin_signature'], 64)
    encoded = packet['ciphertext']
    if type(encoded) is not str or len(encoded) > 4000:
        raise TunnelProtocolError('RELAY ciphertext is too large')
    try:
        ciphertext = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise TunnelProtocolError('invalid RELAY ciphertext encoding') from exc
    if len(ciphertext) < 16 or len(ciphertext) > MAX_MESSAGE_BYTES + 16:
        raise TunnelProtocolError('invalid RELAY ciphertext length')
    unsigned = {k: v for k, v in packet.items() if k != 'origin_signature'}
    if not verify_signature(origin_key, SIGN_RELAY + canonical_bytes(unsigned), signature):
        raise TunnelProtocolError('RELAY origin signature invalid')
    return message_id, ephemeral, nonce, ciphertext

@dataclass(frozen=True)
class TunnelReservation:
    tunnel_id: str
    path_digest: str
    previous_id: str
    next_id: str | None
    expires_at: int
    state: str = 'ACTIVE'


class TunnelNode(DHTNode):
    """TLS-only DHT node supporting CREATE, encrypted RELAY and DESTROY."""

    def __init__(self, *args, **kwargs):
        if kwargs.get('tls_credentials') is None:
            raise ValueError('TunnelNode requires mutual TLS 1.3 credentials')
        super().__init__(*args, **kwargs)
        self._tunnel_lock = threading.RLock()
        self._tunnels: dict[str, TunnelReservation] = {}
        self._tunnel_events: list[dict] = []
        # Private endpoint E2E keys live only in memory, never on intermediate relays.
        self._tunnel_meta: dict[str, dict] = {}
        self._delivered: dict[str, list[bytes]] = {}

    def _tunnel_response_timeout(self, remaining_hops: int) -> float:
        """Bound the response wait for nested CREATE/RELAY/DESTROY TLS RPC.

        Each downstream hop may need its own configured timeout. The extra
        quarter-second per forwarding boundary accounts for scheduling and
        processing overhead. Connection setup still uses self.timeout.
        """
        if type(remaining_hops) is not int or not 1 <= remaining_hops <= MAX_ROUTE_NODES - 1:
            raise ValueError('remaining_hops must be within the tunnel limit')
        return self.timeout * remaining_hops + 0.25 * (remaining_hops - 1)

    def tunnel_reservations(self) -> dict[str, dict]:
        with self._tunnel_lock:
            now = int(time.time())
            return {k: vars(v).copy() for k, v in self._tunnels.items() if v.expires_at > now}

    def tunnel_events(self) -> list[dict]:
        with self._tunnel_lock:
            return [dict(row) for row in self._tunnel_events]

    def _trace(self, event: str, tunnel_id: str):
        with self._tunnel_lock:
            self._tunnel_events.append({'node': self.name, 'event': event, 'tunnel_id': tunnel_id})

    def _handle_tunnel_create(self, body: dict, sender: Contact) -> dict:
        if type(body) is not dict or set(body) != {'manifest', 'origin_signature', 'index'}:
            raise TunnelProtocolError('invalid CREATE body')
        manifest = body['manifest']
        contacts, keys, tunnel_id = parse_manifest(manifest, body['origin_signature'])
        index = body['index']
        if type(index) is not int or not 1 <= index < len(contacts):
            raise TunnelProtocolError('invalid CREATE hop index')
        if contacts[index].node_id != self.identity.node_id or keys[index] != self.identity.public_key_bytes:
            raise TunnelProtocolError('CREATE addressed to a different relay identity')
        if sender.node_id != contacts[index - 1].node_id:
            raise TunnelProtocolError('CREATE arrived from non-predecessor')
        digest = _manifest_digest(manifest)
        tid = str(tunnel_id)
        with self._tunnel_lock:
            if tid in self._tunnels and self._tunnels[tid].expires_at > int(time.time()):
                raise TunnelProtocolError('duplicate tunnel_id on relay')
        # A complete chain of VERIFIED attestations is needed before installing local state.
        if index == len(contacts) - 1:
            downstream = []
            dest_e2e_private = X25519PrivateKey.generate()
            key_offer = make_destination_key_attestation(self.identity, tid, digest,
                                                         _public_x25519(dest_e2e_private))
        else:
            nxt = contacts[index + 1]
            _, _, result = self._call(nxt.host, nxt.port,
                TUNNEL_CREATE, 'TUNNEL_CREATE', TUNNEL_CREATED, 'TUNNEL_CREATED',
                {'manifest': manifest, 'origin_signature': body['origin_signature'], 'index': index + 1},
                expected_id=nxt.node_id, expected_key=keys[index + 1],
                response_timeout=self._tunnel_response_timeout(len(contacts) - index - 1))
            if type(result) is not dict or set(result) != {'acks', 'key_offer'}:
                raise TunnelProtocolError('invalid downstream CREATED response')
            downstream = result['acks']
            key_offer = result['key_offer']
            verify_destination_key_attestation(key_offer, tid, digest, contacts[-1], keys[-1])
            dest_e2e_private = None
            verify_attestations(downstream, contacts, keys, digest, tid, index + 1)
        this_ack = make_attestation(self.identity, digest, tid, index)
        with self._tunnel_lock:
            self._tunnels[tid] = TunnelReservation(tid, digest.hex(), sender.node_id.hex(),
                                                  (contacts[index + 1].node_id.hex()
                                                   if index + 1 < len(contacts) else None),
                                                  manifest['expires_at'])
            self._tunnel_meta[tid] = {'contacts': contacts, 'keys': keys, 'index': index,
                                      'dest_private': dest_e2e_private, 'key_offer': key_offer,
                                      'seen_ids': set()}
        self._trace('CREATED', tid)
        return {'acks': [this_ack] + downstream, 'key_offer': key_offer}

    def _handle_tunnel_destroy(self, body: dict, sender: Contact) -> dict:
        if type(body) is not dict or set(body) != {'manifest', 'origin_signature', 'destroy_signature', 'index'}:
            raise TunnelProtocolError('invalid DESTROY body')
        manifest = body['manifest']
        contacts, keys, tunnel_id = parse_manifest(manifest, body['origin_signature'])
        index = body['index']
        tid = str(tunnel_id)
        if type(index) is not int or not 1 <= index < len(contacts):
            raise TunnelProtocolError('invalid DESTROY hop index')
        if contacts[index].node_id != self.identity.node_id or sender.node_id != contacts[index - 1].node_id:
            raise TunnelProtocolError('DESTROY wrong node/predecessor')
        digest = _manifest_digest(manifest)
        if not verify_signature(keys[0], SIGN_DESTROY + digest, _strict_hex(body['destroy_signature'], 64)):
            raise TunnelProtocolError('DESTROY signature invalid')
        with self._tunnel_lock:
            existing = self._tunnels.get(tid)
            if existing is None or existing.path_digest != digest.hex():
                raise TunnelProtocolError('unknown tunnel or wrong route digest')
        if index < len(contacts) - 1:
            nxt = contacts[index + 1]
            _, _, reply = self._call(nxt.host, nxt.port,
                TUNNEL_DESTROY, 'TUNNEL_DESTROY', TUNNEL_DESTROYED, 'TUNNEL_DESTROYED',
                {**body, 'index': index + 1},
                expected_id=nxt.node_id, expected_key=keys[index + 1],
                response_timeout=self._tunnel_response_timeout(len(contacts) - index - 1))
            if reply != {'closed': True, 'tunnel_id': tid}:
                raise TunnelProtocolError('invalid downstream DESTROYED')
        with self._tunnel_lock:
            del self._tunnels[tid]
            self._tunnel_meta.pop(tid, None)
            self._delivered.pop(tid, None)
        self._trace('DESTROYED', tid)
        return {'closed': True, 'tunnel_id': tid}

    def get_record(self, node_id: bytes) -> dict:
        from dht_records import record_key, verify_node_record
        key = record_key(node_id)
        result = self.lookup_value(key)
        if not result.found or result.record is None:
            raise LookupError('Destination NodeRecord unavailable')
        record = result.record
        if verify_node_record(record) != key or record['node_id'] != node_id.hex():
            raise TunnelProtocolError('Wrong destination NodeRecord')
        return record

    def resolve_destination(self, node_id: bytes):
        record = self.get_record(node_id)
        addr = record['addresses'][0]
        dest = Contact(node_id, addr['host'], addr['port'])
        return dest, bytes.fromhex(record['identity_public_key'])

    def create_tunnel_to(self, node_id: bytes, relays, **options):
        source = (self.contact, self.identity.public_key_bytes)
        return self.create_tunnel([source, *relays, self.resolve_destination(node_id)], **options)

    def create_tunnel(self, peers: Sequence[tuple[Contact, bytes]], *, ttl_seconds: int = 120,
                      max_hops: int = 4) -> TunnelSession:
        """Source plans a fixed VERIFIED-ID route; no automatic route discovery yet."""
        if not self.tls_enabled or self._server is None:
            raise RuntimeError('A running mutual-TLS TunnelNode is required')
        if not peers or peers[0][0].node_id != self.identity.node_id or peers[0][1] != self.identity.public_key_bytes:
            raise TunnelProtocolError('source of route must be this node')
        route = TunnelRoute.create([p[0].node_id for p in peers],
                                   ttl_seconds=ttl_seconds, max_hops=max_hops)
        now = int(time.time())
        manifest = {'tunnel_id': str(route.tunnel_id),
                    'route': [wire_contact(c, key) for c, key in peers],
                    'ttl_seconds': ttl_seconds, 'max_hops': max_hops,
                    'issued_at': now, 'expires_at': now + ttl_seconds}
        sig = self.identity.sign(SIGN_CREATE + canonical_bytes(manifest)).hex()
        contacts, keys, tunnel_id = parse_manifest(manifest, sig, now=now)
        first = contacts[1]
        _, _, response = self._call(first.host, first.port,
            TUNNEL_CREATE, 'TUNNEL_CREATE', TUNNEL_CREATED, 'TUNNEL_CREATED',
            {'manifest': manifest, 'origin_signature': sig, 'index': 1},
            expected_id=first.node_id, expected_key=keys[1],
            response_timeout=self._tunnel_response_timeout(len(contacts) - 1))
        if type(response) is not dict or set(response) != {'acks', 'key_offer'}:
            raise TunnelProtocolError('CREATE response missing acks/E2E key offer')
        verify_attestations(response['acks'], contacts, keys, _manifest_digest(manifest), str(tunnel_id), 1)
        destination_key = verify_destination_key_attestation(
            response['key_offer'], str(tunnel_id), _manifest_digest(manifest), contacts[-1], keys[-1])
        session = TunnelSession(route)
        for contact in contacts[1:-1]:
            session.confirm_relay(contact.node_id)
        if session.state != TunnelState.ACTIVE:
            raise TunnelProtocolError('Relay confirmations incomplete')
        # Local metadata for signed DESTROY and verified E2E destination key.
        with self._tunnel_lock:
            self._tunnels[str(tunnel_id)] = TunnelReservation(
                str(tunnel_id), _manifest_digest(manifest).hex(), self.identity.node_id.hex(),
                first.node_id.hex(), manifest['expires_at'])
        with self._tunnel_lock:
            self._tunnel_meta[str(tunnel_id)] = {'contacts': contacts, 'keys': keys, 'index': 0,
                'dest_public': destination_key, 'key_offer': response['key_offer'],
                'seen_ids': set()}
        self._trace('ACTIVE', str(tunnel_id))
        self._active_manifest = getattr(self, '_active_manifest', {})
        self._active_manifest[str(tunnel_id)] = (manifest, sig, session)
        return session

    def destroy_tunnel(self, session: TunnelSession) -> TunnelState:
        if not isinstance(session, TunnelSession) or session.route.source != self.identity.node_id:
            raise TunnelProtocolError('only origin can destroy its tunnel')
        tid = str(session.route.tunnel_id)
        try:
            manifest, signature, known_session = self._active_manifest[tid]
        except (AttributeError, KeyError) as exc:
            raise TunnelProtocolError('unknown tunnel id at source') from exc
        if known_session is not session:
            raise TunnelProtocolError('different session object')
        contacts, keys, _ = parse_manifest(manifest, signature)
        digest = _manifest_digest(manifest)
        first = contacts[1]
        _, _, reply = self._call(first.host, first.port,
            TUNNEL_DESTROY, 'TUNNEL_DESTROY', TUNNEL_DESTROYED, 'TUNNEL_DESTROYED',
            {'manifest': manifest, 'origin_signature': signature,
             'destroy_signature': self.identity.sign(SIGN_DESTROY + digest).hex(), 'index': 1},
            expected_id=first.node_id, expected_key=keys[1],
            response_timeout=self._tunnel_response_timeout(len(contacts) - 1))
        if reply != {'closed': True, 'tunnel_id': tid}:
            raise TunnelProtocolError('invalid DESTROY reply')
        session.begin_close()
        session.finish_close()
        with self._tunnel_lock:
            self._tunnels.pop(tid, None)
            self._tunnel_meta.pop(tid, None)
            del self._active_manifest[tid]
        self._trace('DEAD', tid)
        return session.state


    def received_messages(self, tunnel_id: str) -> list[str]:
        """Only the destination holds decrypted application messages."""
        with self._tunnel_lock:
            return [part.decode('utf-8') for part in self._delivered.get(tunnel_id, [])]

    def _handle_tunnel_relay(self, body: dict, sender: Contact) -> dict:
        if type(body) is not dict or set(body) != {'tunnel_id', 'index', 'packet'}:
            raise TunnelProtocolError('invalid RELAY request body')
        tid = body['tunnel_id']
        index = body['index']
        if type(tid) is not str or type(index) is not int:
            raise TunnelProtocolError('invalid RELAY tunnel/index')
        with self._tunnel_lock:
            reservation = self._tunnels.get(tid)
            meta = self._tunnel_meta.get(tid)
            if (reservation is None or meta is None or reservation.expires_at <= int(time.time()) or
                    index != meta['index'] or index <= 0 or
                    sender.node_id.hex() != reservation.previous_id):
                raise TunnelProtocolError('RELAY wrong predecessor, index or expired tunnel')
            contacts = meta['contacts']
            keys = meta['keys']
            digest = bytes.fromhex(reservation.path_digest)
        packet = body['packet']
        msg_id, ephemeral, nonce, ciphertext = validate_relay_packet(packet, tid, digest, keys[0])
        if index < len(contacts) - 1:
            nxt = contacts[index + 1]
            _, _, reply = self._call(nxt.host, nxt.port,
                TUNNEL_RELAY, 'TUNNEL_RELAY', TUNNEL_RELAYED, 'TUNNEL_RELAYED',
                {'tunnel_id': tid, 'index': index + 1, 'packet': packet},
                expected_id=nxt.node_id, expected_key=keys[index + 1],
                response_timeout=self._tunnel_response_timeout(len(contacts) - index - 1))
            if type(reply) is not dict or set(reply) != {'ack'}:
                raise TunnelProtocolError('downstream RELAY ACK malformed')
            self._trace('RELAY_FORWARDED', tid)
            return reply
        # Only the destination has the private X25519 key. Relays never decrypt.
        with self._tunnel_lock:
            seen = meta['seen_ids']
            if msg_id in seen:
                raise TunnelProtocolError('duplicate end-to-end message_id')
            if len(seen) >= MAX_MESSAGES_PER_TUNNEL:
                raise TunnelProtocolError('message-id capacity exceeded; fail closed')
            e2e_private = meta['dest_private']
            if e2e_private is None:
                raise TunnelProtocolError('destination key missing')
            aes_key = _shared_key(e2e_private, ephemeral, digest, tid)
            aad = _payload_aad(tid, digest.hex(), packet['message_id'], packet['ephemeral_public'])
            try:
                plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, aad)
                plaintext.decode('utf-8')
            except (InvalidTag, UnicodeError) as exc:
                raise TunnelProtocolError('invalid E2E ciphertext or Unicode') from exc
            if len(plaintext) > MAX_MESSAGE_BYTES:
                raise TunnelProtocolError('plaintext length exceeds limit')
            seen.add(msg_id)
            self._delivered.setdefault(tid, []).append(plaintext)
            ack_plain = canonical_bytes({'tunnel_id': tid, 'message_id': packet['message_id'],
                                         'status': 'delivered',
                                         'sha256': hashlib.sha256(plaintext).hexdigest()})
            ack_nonce = secrets.token_bytes(12)
            ack_ct = AESGCM(aes_key).encrypt(ack_nonce, ack_plain,
                _ack_aad(tid, digest.hex(), packet['message_id']))
        self._trace('RELAY_DELIVERED', tid)
        return {'ack': {'nonce': ack_nonce.hex(), 'ciphertext': base64.b64encode(ack_ct).decode('ascii')}}

    def send_relay(self, session: TunnelSession, message: str) -> dict:
        """Encrypt message end-to-end to final peer, forward over mutual TLS hops."""
        if not isinstance(session, TunnelSession) or session.state != TunnelState.ACTIVE:
            raise TunnelProtocolError('only an ACTIVE tunnel can deliver RELAY')
        if session.route.source != self.identity.node_id:
            raise TunnelProtocolError('only tunnel source can send payload')
        if type(message) is not str:
            raise TunnelProtocolError('RELAY plaintext must be a text string')
        plaintext = message.encode('utf-8')
        if not 1 <= len(plaintext) <= MAX_MESSAGE_BYTES:
            raise TunnelProtocolError('RELAY plaintext size must be 1..2048 bytes')
        tid = str(session.route.tunnel_id)
        with self._tunnel_lock:
            reservation = self._tunnels.get(tid)
            meta = self._tunnel_meta.get(tid)
            if (reservation is None or meta is None or reservation.expires_at <= int(time.time()) or
                    meta['index'] != 0):
                raise TunnelProtocolError('tunnel is not active at source')
            contacts, keys = meta['contacts'], meta['keys']
            dest_public = meta['dest_public']
            digest = bytes.fromhex(reservation.path_digest)
        ephemeral_private = X25519PrivateKey.generate()
        ephemeral_public = _public_x25519(ephemeral_private)
        symmetric_key = _shared_key(ephemeral_private, dest_public, digest, tid)
        message_id = uuid4().hex
        nonce = secrets.token_bytes(12)
        aad = _payload_aad(tid, digest.hex(), message_id, ephemeral_public.hex())
        encrypted = AESGCM(symmetric_key).encrypt(nonce, plaintext, aad)
        packet = {'tunnel_id': tid, 'path_digest': digest.hex(),
                  'message_id': message_id, 'ephemeral_public': ephemeral_public.hex(),
                  'nonce': nonce.hex(), 'ciphertext': base64.b64encode(encrypted).decode('ascii')}
        packet['origin_signature'] = self.identity.sign(SIGN_RELAY + canonical_bytes(packet)).hex()
        first = contacts[1]
        _, _, result = self._call(first.host, first.port,
            TUNNEL_RELAY, 'TUNNEL_RELAY', TUNNEL_RELAYED, 'TUNNEL_RELAYED',
            {'tunnel_id': tid, 'index': 1, 'packet': packet},
            expected_id=first.node_id, expected_key=keys[1],
            response_timeout=self._tunnel_response_timeout(len(contacts) - 1))
        if type(result) is not dict or set(result) != {'ack'}:
            raise TunnelProtocolError('missing end-to-end RELAY acknowledgement')
        ack = result['ack']
        if type(ack) is not dict or set(ack) != {'nonce', 'ciphertext'}:
            raise TunnelProtocolError('invalid RELAY acknowledgement')
        ack_nonce = _strict_hex(ack['nonce'], 12)
        try:
            ack_ct = base64.b64decode(ack['ciphertext'], validate=True)
            ack_text = AESGCM(symmetric_key).decrypt(ack_nonce, ack_ct,
                _ack_aad(tid, digest.hex(), message_id))
            import json
            payload = json.loads(ack_text.decode('utf-8'))
        except (ValueError, TypeError, binascii.Error, InvalidTag, UnicodeError) as exc:
            raise TunnelProtocolError('E2E acknowledgement failed verification') from exc
        expected = {'tunnel_id': tid, 'message_id': message_id, 'status': 'delivered',
                    'sha256': hashlib.sha256(plaintext).hexdigest()}
        if payload != expected:
            raise TunnelProtocolError('E2E acknowledgement mismatch')
        self._trace('RELAY_ACK_VERIFIED', tid)
        return {'delivered': True, 'ack_verified': True, 'message_id': message_id,
                'hops': len(contacts)-1}
