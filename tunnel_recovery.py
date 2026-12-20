"""Stage 5.4: bounded, identity-pinned replacement of failed tunnel relays.

This controller probes the existing TLS relays *before* handing off a NEW
message. After a verified relay failure, it builds a fresh signed route and
E2E key agreement. An uncertain delivery is never resent automatically.
"""
from __future__ import annotations

import threading
import time
from typing import Sequence

from protocol import PING, PONG
from routing import Contact
from tunnel_model import TunnelSession, TunnelState
from tunnel_network import TunnelNode, TunnelProtocolError


class RecoveryError(RuntimeError):
    """Recovery is not possible without violating route requirements."""


class DeliveryUncertain(RecoveryError):
    """Send may have reached D; caller must not blindly resend the same message."""


def _verify_peer(peer: tuple[Contact, bytes]):
    if (not isinstance(peer, tuple) or len(peer) != 2 or
            not isinstance(peer[0], Contact) or
            type(peer[1]) is not bytes or len(peer[1]) != 32):
        raise ValueError('peer must be (Contact, 32-byte Ed25519 public key)')
    from identity import verify_node_id
    if not verify_node_id(peer[0].node_id, peer[1]):
        raise ValueError('peer public key does not match NodeID')


class ResilientTunnel:
    """Serial sender for an explicit, pre-pinned pool of backup relays.

    The pool is not an anonymous or automatic DHT-discovered route. Every
    peer is pinned to its NodeID and public key before any TLS request.
    """

    def __init__(self, source: TunnelNode, initial_route: Sequence[tuple[Contact, bytes]],
                 alternatives: Sequence[tuple[Contact, bytes]], *,
                 ttl_seconds: int = 120, max_hops: int = 4):
        if not isinstance(source, TunnelNode) or not source.tls_enabled:
            raise ValueError('source must be a TLS-enabled TunnelNode')
        route = tuple(initial_route)
        backups = tuple(alternatives)
        if not 4 <= len(route) <= 8:
            raise ValueError('at least two intermediate relays are required')
        for item in route + backups:
            _verify_peer(item)
        node_ids = [p[0].node_id for p in route]
        if (len(set(node_ids)) != len(node_ids) or
                node_ids[0] != source.identity.node_id or
                route[0][1] != source.identity.public_key_bytes or
                len(route) - 1 > max_hops):
            raise ValueError('invalid source, duplicate node or max_hops')
        if len({p[0].node_id for p in backups}) != len(backups):
            raise ValueError('backup pool contains duplicate identities')
        if any(item[0].node_id in (node_ids[0], node_ids[-1]) for item in backups):
            raise ValueError('backup cannot be source or destination')
        self.source = source
        self.route = route
        self.alternatives = backups
        self.ttl_seconds = ttl_seconds
        self.max_hops = max_hops
        self._session: TunnelSession | None = None
        self._lock = threading.RLock()
        self._events: list[dict] = []
        self.recovery_count = 0

    @property
    def session(self) -> TunnelSession | None:
        return self._session

    def _event(self, name: str, **fields):
        self._events.append({'event': name, 'at_monotonic': round(time.monotonic(), 4), **fields})

    def events(self) -> list[dict]:
        with self._lock:
            return [dict(record) for record in self._events]

    def open(self) -> TunnelSession:
        with self._lock:
            if self._session is not None:
                raise RecoveryError('tunnel already opened')
            self._session = self.source.create_tunnel(self.route,
                ttl_seconds=self.ttl_seconds, max_hops=self.max_hops)
            self._event('OPENED', tunnel_id=str(self._session.route.tunnel_id),
                        route=[p[0].node_id.hex()[:12] for p in self.route])
            return self._session

    def _probe(self, peer: tuple[Contact, bytes]) -> bool:
        contact, key = peer
        try:
            self.source._call(contact.host, contact.port, PING, 'PING', PONG, 'PONG', {},
                              expected_id=contact.node_id, expected_key=key)
            return True
        except (OSError, ValueError, ConnectionError, TimeoutError) as exc:
            self._event('PROBE_FAILED', peer=contact.short_id, reason=type(exc).__name__)
            return False

    def _failed_hops(self) -> list[int]:
        # This is a DIRECT authenticated liveness probe from A, not an onion
        # or a proof that an arbitrary B->C hop is healthy.
        return [index for index in range(1, len(self.route))
                if not self._probe(self.route[index])]

    def _retire_old_source(self, previous: TunnelSession, failed_ids: list[bytes]):
        """Abandon the old route locally. Remote orphan reservations expire by TTL."""
        for failed in failed_ids:
            if failed in previous.route.relays and previous.state == TunnelState.ACTIVE:
                previous.fail_relay(failed)
        if previous.state in (TunnelState.ACTIVE, TunnelState.DEGRADED):
            previous.begin_close()
            previous.finish_close()
        tid = str(previous.route.tunnel_id)
        with self.source._tunnel_lock:
            self.source._tunnels.pop(tid, None)
            self.source._tunnel_meta.pop(tid, None)
            if hasattr(self.source, '_active_manifest'):
                self.source._active_manifest.pop(tid, None)
        self._event('OLD_ROUTE_RETIRED_LOCALLY', tunnel_id=tid,
                    warning='remote orphan reservations persist until TTL')

    def _select_replacements(self, failed: list[int]):
        new_route = list(self.route)
        used = {p[0].node_id for idx, p in enumerate(new_route) if idx not in failed}
        candidates = [p for p in self.alternatives if p[0].node_id not in used]
        for idx in failed:
            chosen = None
            for candidate in candidates:
                if candidate[0].node_id in used:
                    continue
                if self._probe(candidate):
                    chosen = candidate
                    break
            if chosen is None:
                self._event('NO_HEALTHY_ALTERNATE', failed_index=idx)
                raise RecoveryError('no authenticated, reachable alternate relay available')
            new_route[idx] = chosen
            used.add(chosen[0].node_id)
        return new_route

    def _replace(self, failed: list[int]) -> TunnelSession:
        assert self._session is not None
        if not failed:
            return self._session
        if len(self.route) - 1 in failed:
            self._event('DESTINATION_UNAVAILABLE')
            raise RecoveryError('destination unavailable; relay replacement cannot help')
        new_route = self._select_replacements(failed)
        # Establish replacement and verify all hop signatures before retiring
        # local state for the old route. No application message has been sent.
        fresh = self.source.create_tunnel(new_route,
            ttl_seconds=self.ttl_seconds, max_hops=self.max_hops)
        old = self._session
        old_id = str(old.route.tunnel_id)
        assert str(fresh.route.tunnel_id) != old_id
        self._retire_old_source(old, [self.route[i][0].node_id for i in failed])
        self._session = fresh
        self.route = tuple(new_route)
        self.recovery_count += 1
        self._event('REROUTED', old_tunnel_id=old_id,
                    new_tunnel_id=str(fresh.route.tunnel_id),
                    route=[p[0].node_id.hex()[:12] for p in new_route])
        return fresh

    def send(self, message: str) -> dict:
        """Check relay health, rebuild if needed, then send ONE new message.

        Never auto-retry an ambiguous RELAY send: D may have delivered it and
        the E2E acknowledgement may have been lost.
        """
        with self._lock:
            if self._session is None:
                raise RecoveryError('call open() first')
            if self._session.state not in (TunnelState.ACTIVE, TunnelState.DEGRADED):
                raise RecoveryError('tunnel is no longer usable')
            failed = self._failed_hops()
            if failed:
                self._event('PRE_SEND_FAILURE', failed_indices=failed)
                self._replace(failed)
            if self._session.state != TunnelState.ACTIVE:
                raise RecoveryError('no active tunnel after recovery')
            try:
                output = self.source.send_relay(self._session, message)
            except (OSError, ValueError, ConnectionError, TimeoutError) as exc:
                self._event('DELIVERY_UNCERTAIN', error=type(exc).__name__)
                raise DeliveryUncertain('delivery ACK unavailable; message was NOT automatically retried') from exc
            self._event('DELIVERY_CONFIRMED', tunnel_id=str(self._session.route.tunnel_id),
                        message_id=output['message_id'])
            return {**output, 'tunnel_id': str(self._session.route.tunnel_id),
                    'recovery_count': self.recovery_count}

    def close(self):
        with self._lock:
            if self._session is None:
                return
            if self._session.state == TunnelState.ACTIVE:
                self.source.destroy_tunnel(self._session)
                self._event('CLOSED', tunnel_id=str(self._session.route.tunnel_id))
            self._session = None
