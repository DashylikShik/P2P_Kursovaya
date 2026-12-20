"""Stage 5.5: DHT-discovered TLS relay replacements without a global catalog."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf
from tunnel_network import TunnelNode
from tunnel_dht_recovery import DHTRelayDiscovery, DHTResilientTunnel
from tunnel_recovery import RecoveryError


class DHTRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='coursework_dht_recovery_')
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        ca, ca_key=ensure_demo_ca(root/'ca')
        self.nodes=[]
        for name in 'ABCDE':
            state=root/name
            identity=load_or_create_identity(state)
            credentials=issue_demo_leaf(identity,state/'identity.pem',name,
                                        ca,ca_key,root/'certs'/f'{name}.pem')
            n=TunnelNode(identity,name,timeout=0.5,tls_credentials=credentials)
            n.start(); self.nodes.append(n)
        self.addCleanup(lambda: [n.stop() for n in self.nodes])
        self.a,self.b,self.c,self.d,self.e=self.nodes
        for source, seed in zip(self.nodes[:-1],self.nodes[1:]):
            source.bootstrap((seed.host,seed.port),
                             expected_node_id=seed.identity.node_id,
                             expected_public_key=seed.identity.public_key_bytes)
        self.route=[(n.contact,n.identity.public_key_bytes) for n in
                    (self.a,self.b,self.c,self.d)]

    def manager(self, **kwargs):
        return DHTResilientTunnel(self.a,self.route,ttl_seconds=35,max_hops=3,**kwargs)

    def test_unknown_backup_discovered_via_tls_dht_not_registry(self):
        before={c.node_id for group in self.a.routing.bucket_contents().values() for c in group}
        self.assertNotIn(self.e.identity.node_id,before)
        lookup=DHTRelayDiscovery(self.a)
        found, audit=lookup.discover(self.route,
            exclude={p[0].node_id for p in self.route}, needed=1)
        self.assertEqual([p[0].node_id for p in found],[self.e.identity.node_id])
        self.assertGreater(audit.queries,0)
        self.assertLessEqual(audit.queries,12)
        self.assertTrue(audit.verified_candidates)

    def test_failing_b_causes_dynamic_dht_reroute_and_e2e_delivery(self):
        manager=self.manager(); old=manager.open(); self.b.stop()
        sent=manager.send('поиск резерва через DHT')
        tid=sent['tunnel_id']
        self.assertNotEqual(tid,str(old.route.tunnel_id))
        self.assertEqual([p[0].node_id for p in manager.route],
                         [n.identity.node_id for n in (self.a,self.e,self.c,self.d)])
        self.assertEqual(self.d.received_messages(tid),['поиск резерва через DHT'])
        self.assertFalse(self.c.received_messages(tid))
        self.assertFalse(self.e.received_messages(tid))
        self.assertTrue(sent['ack_verified'])
        self.assertGreaterEqual(manager.discovery_reports[-1]['find_node_rpc'],1)
        manager.close()
        self.assertFalse(any(tid in n.tunnel_reservations() for n in (self.a,self.e,self.c,self.d)))

    def test_no_failure_does_not_trigger_dht_discovery(self):
        manager=self.manager(); manager.open()
        result=manager.send('обычный путь')
        self.assertTrue(result['ack_verified'])
        self.assertEqual(manager.discovery_reports,[])
        manager.close()

    def test_followup_uses_repaired_route_without_another_lookup(self):
        manager=self.manager(); manager.open(); self.b.stop()
        first=manager.send('один')
        second=manager.send('два')
        self.assertEqual(first['tunnel_id'],second['tunnel_id'])
        self.assertEqual(len(manager.discovery_reports),1)
        self.assertEqual(self.d.received_messages(second['tunnel_id']),['один','два'])
        manager.close()

    def test_no_healthy_backup_fails_without_delivery(self):
        manager=self.manager(); old=manager.open(); self.b.stop(); self.e.stop()
        with self.assertRaisesRegex(RecoveryError,'could not discover'):
            manager.send('нельзя передавать')
        self.assertEqual(self.d.received_messages(str(old.route.tunnel_id)),[])
        self.assertEqual(manager.recovery_count,0)

    def test_query_budget_is_bounded_and_fails_closed(self):
        manager=self.manager(discovery_queries=1); old=manager.open(); self.b.stop()
        with self.assertRaises(RecoveryError):
            manager.send('не доставлять')
        self.assertEqual(manager.discovery_reports[-1]['find_node_rpc'],1)
        self.assertTrue(manager.discovery_reports[-1]['reached_limit'])
        self.assertEqual(self.d.received_messages(str(old.route.tunnel_id)),[])

    def test_destination_failure_is_not_replaced(self):
        manager=self.manager(); manager.open(); self.d.stop()
        with self.assertRaisesRegex(RecoveryError,'destination unavailable'):
            manager.send('нельзя')
        self.assertEqual(manager.discovery_reports,[])

    def test_tampered_advertised_key_not_accepted(self):
        lookup=DHTRelayDiscovery(self.a)
        invalid=(self.e.contact,self.b.identity.public_key_bytes)
        with patch.object(self.a,'_find_node', return_value=[invalid]):
            result,audit=lookup.discover(self.route,
                exclude={p[0].node_id for p in self.route},needed=1)
        self.assertEqual(result,[])
        self.assertIn('invalid_advertised_contact',audit.errors)

    def test_invalid_discovery_limits_rejected(self):
        with self.assertRaises(ValueError): DHTRelayDiscovery(self.a,max_queries=0)
        with self.assertRaises(ValueError): DHTRelayDiscovery(self.a,max_known=3)
        with self.assertRaises(ValueError): DHTRelayDiscovery(self.a,max_queries=True)
        with self.assertRaises(ValueError): DHTRelayDiscovery(self.a).discover(self.route,exclude=set(),needed=0)


if __name__=='__main__': unittest.main()
