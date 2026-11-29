"""Stage 5.1: validated fixed-route tunnel model and auditable state machine.

This module deliberately does NOT send packets, encrypt data, or confirm
remote relays. Local ``confirm_relay`` calls model future authenticated
CREATE/CREATED acknowledgements; actual network relay is a later step.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import time
from typing import Callable, Iterable
from uuid import UUID, uuid4

from routing import validate_node_id


class TunnelState(str, Enum):
    BUILDING = 'BUILDING'
    ACTIVE = 'ACTIVE'
    DEGRADED = 'DEGRADED'
    CLOSING = 'CLOSING'
    DEAD = 'DEAD'


class TunnelStateError(RuntimeError):
    """A prohibited tunnel lifecycle transition was requested."""


@dataclass(frozen=True)
class TunnelRoute:
    """Complete ordered path: sender, >=2 relays, destination.

    ``max_hops`` counts edges between successive peers, not just relays.
    ``ttl_seconds`` limits lifetime of the *whole tunnel*, not an IP TTL.
    """
    path: tuple[bytes, ...]
    tunnel_id: UUID = field(default_factory=uuid4)
    ttl_seconds: int = 120
    max_hops: int = 4

    def __post_init__(self) -> None:
        if not isinstance(self.path, tuple):
            raise TypeError('path must be a tuple of NodeID bytes')
        if len(self.path) < 4:
            raise ValueError('path requires source, at least two relays, destination')
        for node_id in self.path:
            validate_node_id(node_id)
        if len(set(self.path)) != len(self.path):
            raise ValueError('route must not contain duplicate nodes or loops')
        if not isinstance(self.tunnel_id, UUID) or self.tunnel_id.version != 4:
            raise ValueError('tunnel_id must be a UUID version 4')
        if (isinstance(self.max_hops, bool) or not isinstance(self.max_hops, int)
                or self.max_hops < 3):
            raise ValueError('max_hops must be an integer >= 3')
        if self.hop_count > self.max_hops:
            raise ValueError('route exceeds max_hops')
        if (isinstance(self.ttl_seconds, bool) or not isinstance(self.ttl_seconds, int)
                or not 1 <= self.ttl_seconds <= 86400):
            raise ValueError('ttl_seconds must be an integer from 1 to 86400')

    @classmethod
    def create(cls, nodes: Iterable[bytes], *, ttl_seconds: int = 120,
               max_hops: int = 4) -> 'TunnelRoute':
        return cls(path=tuple(nodes), ttl_seconds=ttl_seconds, max_hops=max_hops)

    @property
    def source(self) -> bytes:
        return self.path[0]

    @property
    def destination(self) -> bytes:
        return self.path[-1]

    @property
    def relays(self) -> tuple[bytes, ...]:
        return self.path[1:-1]

    @property
    def hop_count(self) -> int:
        return len(self.path) - 1

    def summary(self) -> dict:
        return {
            'tunnel_id': str(self.tunnel_id),
            'route': [item.hex()[:12] for item in self.path],
            'relay_count': len(self.relays),
            'hop_count': self.hop_count,
            'ttl_seconds': self.ttl_seconds,
            'max_hops': self.max_hops,
        }


class TunnelSession:
    """Local coordinator state, representing acknowledgements, not I/O.

    The caller is responsible for authenticating remote acknowledgements in
    the later network implementation. This class does not trust the network.
    Clock can be injected for reproducible TTL tests.
    """
    def __init__(self, route: TunnelRoute, *, clock: Callable[[], float] = time.monotonic):
        if not isinstance(route, TunnelRoute):
            raise TypeError('route must be a TunnelRoute')
        if not callable(clock):
            raise TypeError('clock must be callable')
        self.route = route
        self._clock = clock
        self._start = float(clock())
        self._state = TunnelState.BUILDING
        self._confirmed: set[bytes] = set()
        self._events: list[dict] = []
        self._log('created', TunnelState.BUILDING)

    @property
    def state(self) -> TunnelState:
        self._expire_if_needed()
        return self._state

    @property
    def confirmed_relays(self) -> tuple[bytes, ...]:
        return tuple(relay for relay in self.route.relays if relay in self._confirmed)

    @property
    def events(self) -> list[dict]:
        self._expire_if_needed()
        return [dict(e) for e in self._events]

    def _log(self, event: str, state: TunnelState, **details) -> None:
        entry = {'elapsed_seconds': round(max(0.0, self._clock() - self._start), 6),
                 'event': event, 'state': state.value}
        entry.update(details)
        self._events.append(entry)

    def _expire_if_needed(self) -> None:
        if self._state != TunnelState.DEAD and self._clock() - self._start >= self.route.ttl_seconds:
            self._state = TunnelState.DEAD
            self._log('ttl_expired', self._state)

    def confirm_relay(self, node_id: bytes) -> TunnelState:
        """Locally model a future verified CREATED acknowledgement."""
        self._expire_if_needed()
        validate_node_id(node_id)
        if self._state != TunnelState.BUILDING:
            raise TunnelStateError('relay confirmation is only allowed while BUILDING')
        if node_id not in self.route.relays:
            raise ValueError('the node is not one of the configured relays')
        if node_id in self._confirmed:
            self._log('duplicate_ack_ignored', self._state, relay=node_id.hex()[:12])
            return self._state
        self._confirmed.add(node_id)
        self._log('relay_ack', self._state, relay=node_id.hex()[:12])
        if len(self._confirmed) == len(self.route.relays):
            self._state = TunnelState.ACTIVE
            self._log('all_relays_confirmed', self._state)
        return self._state

    def fail_relay(self, node_id: bytes) -> TunnelState:
        self._expire_if_needed()
        validate_node_id(node_id)
        if node_id not in self.route.relays:
            raise ValueError('only a configured relay can fail in this model')
        if self._state == TunnelState.ACTIVE:
            self._state = TunnelState.DEGRADED
            self._log('relay_failed', self._state, relay=node_id.hex()[:12])
            return self._state
        if self._state == TunnelState.BUILDING:
            self._state = TunnelState.DEAD
            self._log('build_failed', self._state, relay=node_id.hex()[:12])
            return self._state
        raise TunnelStateError('relay failure not allowed in current state')

    def begin_close(self) -> TunnelState:
        self._expire_if_needed()
        if self._state not in (TunnelState.BUILDING, TunnelState.ACTIVE, TunnelState.DEGRADED):
            raise TunnelStateError('closing not allowed in current state')
        self._state = TunnelState.CLOSING
        self._log('close_requested', self._state)
        return self._state

    def finish_close(self) -> TunnelState:
        self._expire_if_needed()
        if self._state != TunnelState.CLOSING:
            raise TunnelStateError('finish_close only allowed from CLOSING')
        self._state = TunnelState.DEAD
        self._log('closed', self._state)
        return self._state

    def summary(self) -> dict:
        return {**self.route.summary(), 'state': self.state.value,
                'confirmed_relays': [r.hex()[:12] for r in self.confirmed_relays],
                'events': self.events}
