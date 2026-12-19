"""Stage 5.1 tunnel ROUTE and STATE tests (no actual network relaying)."""
import unittest
from uuid import UUID

from tunnel_model import TunnelRoute, TunnelSession, TunnelState, TunnelStateError


def nid(n):
    return n.to_bytes(32, 'big')


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class TunnelRouteTests(unittest.TestCase):
    def setUp(self):
        self.path = (nid(1), nid(2), nid(3), nid(4))

    def test_two_distinct_relays(self):
        r = TunnelRoute.create(self.path, max_hops=3)
        self.assertEqual(r.relays, (nid(2), nid(3)))
        self.assertEqual(r.source, nid(1))
        self.assertEqual(r.destination, nid(4))
        self.assertEqual(r.hop_count, 3)

    def test_three_relays_allowed_with_four_hops(self):
        r = TunnelRoute.create((*self.path[:3], nid(5), self.path[-1]), max_hops=4)
        self.assertEqual(len(r.relays), 3)
        self.assertEqual(r.hop_count, 4)

    def test_route_is_immutable(self):
        r = TunnelRoute.create(self.path)
        with self.assertRaises((AttributeError, TypeError)):
            r.path = (nid(1),)

    def test_id_is_random_v4(self):
        a = TunnelRoute.create(self.path)
        b = TunnelRoute.create(self.path)
        self.assertNotEqual(a.tunnel_id, b.tunnel_id)
        self.assertEqual(UUID(str(a.tunnel_id)).version, 4)

    def test_less_than_two_relays_rejected(self):
        with self.assertRaises(ValueError):
            TunnelRoute.create(self.path[:2] + self.path[-1:])

    def test_duplicate_relay_rejected(self):
        with self.assertRaises(ValueError):
            TunnelRoute.create((nid(1), nid(2), nid(2), nid(4)))

    def test_endpoint_loop_rejected(self):
        with self.assertRaises(ValueError):
            TunnelRoute.create((nid(1), nid(2), nid(3), nid(1)))

    def test_malformed_node_id_rejected(self):
        with self.assertRaises(ValueError):
            TunnelRoute.create((nid(1), b'short', nid(3), nid(4)))

    def test_max_hops_enforced(self):
        with self.assertRaises(ValueError):
            TunnelRoute.create((nid(1), nid(2), nid(3), nid(4), nid(5)), max_hops=3)

    def test_ttl_and_limits_rejected(self):
        for ttl in (0, -1, 86401, 1.5, True):
            with self.subTest(ttl=ttl), self.assertRaises(ValueError):
                TunnelRoute.create(self.path, ttl_seconds=ttl)
        with self.assertRaises(ValueError):
            TunnelRoute.create(self.path, max_hops=True)


class TunnelSessionTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.route = TunnelRoute.create((nid(1), nid(2), nid(3), nid(4)),
                                        ttl_seconds=10, max_hops=3)
        self.session = TunnelSession(self.route, clock=self.clock)

    def test_initial_state_building(self):
        self.assertEqual(self.session.state, TunnelState.BUILDING)
        self.assertEqual(len(self.session.confirmed_relays), 0)

    def test_requires_every_relay_ack_to_activate(self):
        self.assertEqual(self.session.confirm_relay(nid(2)), TunnelState.BUILDING)
        self.assertEqual(self.session.confirm_relay(nid(3)), TunnelState.ACTIVE)
        self.assertEqual(len(self.session.confirmed_relays), 2)

    def test_duplicate_ack_does_not_activate(self):
        self.session.confirm_relay(nid(2))
        self.assertEqual(self.session.confirm_relay(nid(2)), TunnelState.BUILDING)
        self.assertEqual(len(self.session.confirmed_relays), 1)

    def test_unknown_relay_ack_rejected(self):
        with self.assertRaises(ValueError):
            self.session.confirm_relay(nid(9))
        self.assertEqual(self.session.state, TunnelState.BUILDING)

    def test_active_relay_failure_degrades(self):
        self.session.confirm_relay(nid(2))
        self.session.confirm_relay(nid(3))
        self.assertEqual(self.session.fail_relay(nid(2)), TunnelState.DEGRADED)
        self.assertEqual(self.session.events[-1]['event'], 'relay_failed')

    def test_build_failure_is_dead(self):
        self.assertEqual(self.session.fail_relay(nid(2)), TunnelState.DEAD)
        with self.assertRaises(TunnelStateError):
            self.session.confirm_relay(nid(3))

    def test_close_from_degraded_to_dead(self):
        self.session.confirm_relay(nid(2))
        self.session.confirm_relay(nid(3))
        self.session.fail_relay(nid(2))
        self.assertEqual(self.session.begin_close(), TunnelState.CLOSING)
        self.assertEqual(self.session.finish_close(), TunnelState.DEAD)
        with self.assertRaises(TunnelStateError):
            self.session.begin_close()

    def test_expiration_marks_dead(self):
        self.clock.now += 10
        self.assertEqual(self.session.state, TunnelState.DEAD)
        self.assertEqual(self.session.events[-1]['event'], 'ttl_expired')
        with self.assertRaises(TunnelStateError):
            self.session.confirm_relay(nid(2))

    def test_failure_of_non_relay_rejected(self):
        with self.assertRaises(ValueError):
            self.session.fail_relay(nid(4))
        self.assertEqual(self.session.state, TunnelState.BUILDING)

    def test_event_log_snapshot_cannot_mutate_internal_history(self):
        self.session.confirm_relay(nid(2))
        snapshot = self.session.events
        snapshot[0]['event'] = 'corrupted'
        self.assertEqual(self.session.events[0]['event'], 'created')


if __name__ == '__main__':
    unittest.main()
