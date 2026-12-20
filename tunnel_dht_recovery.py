"""Stage 5.5: bounded on-demand DHT discovery of replacement tunnel relays.

A node learns candidates only from its own routing table, an existing pinned
route, and signed FIND_NODE replies. It does not access a global node catalog.
Each prospective relay must answer mutual-TLS PING with matching NodeID/key.
The lookup is a bounded pilot, not proof of 12-15-node DHT non-degeneracy.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import time
from typing import Callable, Sequence

from dht_network import DHTNode
from identity import verify_node_id
from protocol import PING, PONG
from routing import Contact, xor_distance
from tunnel_network import TunnelNode
from tunnel_recovery import ResilientTunnel, RecoveryError, _verify_peer

Peer = tuple[Contact, bytes]


@dataclass
class DiscoveryReport:
    queries: int = 0
    verified_candidates: list[str] = field(default_factory=list)
    queried: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    reached_limit: bool = False

    def to_dict(self):
        return {
            'find_node_rpc': self.queries,
            'verified_candidates': list(self.verified_candidates),
            'queried_nodeids': list(self.queried),
            'errors': list(self.errors),
            'reached_limit': self.reached_limit,
        }


class DHTRelayDiscovery:
    """One-shot bounded discovery; caller never supplies a full node directory."""

    def __init__(self, source: TunnelNode, *, max_queries: int = 12,
                 max_known: int = 24):
        if not isinstance(source, TunnelNode) or not source.tls_enabled:
            raise ValueError('A TLS-enabled TunnelNode is required')
        if type(max_queries) is not int or not 1 <= max_queries <= 64:
            raise ValueError('max_queries must be 1..64')
        if type(max_known) is not int or not 4 <= max_known <= 128:
            raise ValueError('max_known must be 4..128')
        self.source = source
        self.max_queries = max_queries
        self.max_known = max_known

    def discover(self, pinned_route: Sequence[Peer], *,
                 exclude: set[bytes], needed: int = 1,
                 probe: Callable[[Peer], bool] | None = None) -> tuple[list[Peer], DiscoveryReport]:
        if type(needed) is not int or not 1 <= needed <= 4:
            raise ValueError('needed must be 1..4')
        report = DiscoveryReport()
        source = self.source
        # Deterministic target is for querying *known* contacts, not a node registry.
        target = hashlib.sha256(b'coursework/tunnel-relay-discovery/v1' + source.identity.node_id).digest()
        known: dict[bytes, Peer] = {}

        def add(peer: Peer):
            _verify_peer(peer)
            c, key = peer
            if c.node_id == source.identity.node_id:
                return
            previous = known.get(c.node_id)
            if previous is not None:
                if previous[1] != key or previous[0] != c:
                    report.errors.append('conflicting_contact:' + c.short_id)
                return
            if len(known) < self.max_known:
                known[c.node_id] = peer
            else:
                report.reached_limit = True

        # A only knows authenticated route participants plus local k-buckets.
        for peer in pinned_route:
            add(peer)
        with source._lock:
            for group in source.routing.bucket_contents().values():
                for c in group:
                    if c.node_id in source._keys:
                        add((c, source._keys[c.node_id]))

        queried: set[bytes] = set()
        candidates: list[Peer] = []
        accepted: set[bytes] = set()
        # Bounded crawl via signed FIND_NODE responses. Do not stop after the
        # first candidate until it answered the authenticated liveness probe.
        while len(candidates) < needed and report.queries < self.max_queries:
            next_peers = [p for nid, p in known.items() if nid not in queried]
            if not next_peers:
                break
            next_peers.sort(key=lambda p: (xor_distance(p[0].node_id, target), p[0].node_id))
            peer = next_peers[0]
            c, key = peer
            queried.add(c.node_id)
            report.queries += 1
            report.queried.append(c.short_id)
            try:
                neighbors = source._find_node(c, key, target)
            except (OSError, ValueError, ConnectionError, TimeoutError) as exc:
                report.errors.append(c.short_id + ':' + type(exc).__name__)
                continue
            # Only a successfully contacted peer is considered live. It may
            # itself be a suitable relay (the source verifies via _find_node).
            if c.node_id not in exclude and c.node_id not in accepted:
                # Continue the same bounded search if the final mTLS PING fails.
                if probe is not None and not probe(peer):
                    report.errors.append('probe_failed:' + c.short_id)
                else:
                    candidates.append(peer)
                    accepted.add(c.node_id)
                    report.verified_candidates.append(c.short_id)
            for neighbor in neighbors:
                try:
                    add(neighbor)
                except (ValueError, TypeError):
                    report.errors.append('invalid_advertised_contact')
        if report.queries >= self.max_queries and len(candidates) < needed:
            report.reached_limit = True
        return candidates[:needed], report


class DHTResilientTunnel(ResilientTunnel):
    """Replace failed relays with verified peers discovered at recovery time."""

    def __init__(self, source: TunnelNode, initial_route: Sequence[Peer], *,
                 ttl_seconds: int = 120, max_hops: int = 4,
                 discovery_queries: int = 12):
        super().__init__(source, initial_route, (), ttl_seconds=ttl_seconds,
                         max_hops=max_hops)
        self.discoverer = DHTRelayDiscovery(source, max_queries=discovery_queries)
        self.discovery_reports: list[dict] = []

    def _select_replacements(self, failed: list[int]):
        excluded = {p[0].node_id for p in self.route}
        available, report = self.discoverer.discover(
            self.route, exclude=excluded, needed=len(failed), probe=self._probe)
        self.discovery_reports.append(report.to_dict())
        self._event('DHT_DISCOVERY', **report.to_dict())
        if len(available) < len(failed):
            raise RecoveryError('DHT could not discover enough authenticated replacement relays')
        new_route = list(self.route)
        for index, replacement in zip(failed, available):
            new_route[index] = replacement
        return new_route
