"""Stage 5.4: automatic pre-send recovery, identity pinning, no unsafe resend."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf
from tunnel_model import TunnelState
from tunnel_network import TunnelNode
from tunnel_recovery import ResilientTunnel, RecoveryError, DeliveryUncertain


class RecoveryIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='coursework_tunnel_recovery_')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        ca, ca_key = ensure_demo_ca(root/'ca')
        self.nodes = []
        for name in 'ABCDE':
            state=root/name
            identity=load_or_create_identity(state)
            creds=issue_demo_leaf(identity,state/'identity.pem',name,
                                  ca,ca_key,root/'certs'/f'{name}.pem')
            node=TunnelNode(identity,name,timeout=0.6,tls_credentials=creds)
            node.start()
            self.nodes.append(node)
        self.addCleanup(lambda: [n.stop() for n in self.nodes])
        self.a,self.b,self.c,self.d,self.e=self.nodes
        self.route = [(n.contact,n.identity.public_key_bytes)
                      for n in (self.a,self.b,self.c,self.d)]
        self.backups = [(self.e.contact,self.e.identity.public_key_bytes)]

    def manager(self):
        return ResilientTunnel(self.a,self.route,self.backups,ttl_seconds=40,max_hops=3)

    def test_initial_route_sends_and_closes(self):
        manager = self.manager()
        initial = manager.open()
        sent = manager.send('первое сообщение')
        self.assertTrue(sent['delivered'] and sent['ack_verified'])
        self.assertEqual(sent['recovery_count'],0)
        self.assertEqual(self.d.received_messages(str(initial.route.tunnel_id)),['первое сообщение'])
        manager.close()
        self.assertEqual(initial.state,TunnelState.DEAD)
        self.assertEqual(self.a.tunnel_reservations(),{})

    def test_failed_b_automatically_replaced_with_e(self):
        manager=self.manager()
        first=manager.open()
        original_id=str(first.route.tunnel_id)
        self.b.stop()
        result=manager.send('сообщение после отказа B')
        second=manager.session
        self.assertTrue(result['ack_verified'])
        self.assertEqual(result['recovery_count'],1)
        self.assertNotEqual(original_id,str(second.route.tunnel_id))
        self.assertEqual(first.state,TunnelState.DEAD)
        self.assertEqual([p[0].node_id for p in manager.route],
                         [n.identity.node_id for n in (self.a,self.e,self.c,self.d)])
        self.assertEqual(self.d.received_messages(str(second.route.tunnel_id)),
                         ['сообщение после отказа B'])
        self.assertFalse(self.e.received_messages(str(second.route.tunnel_id)))
        self.assertFalse(self.c.received_messages(str(second.route.tunnel_id)))
        self.assertNotIn(original_id,self.a.tunnel_reservations())
        manager.close()
        self.assertFalse(any(str(second.route.tunnel_id) in n.tunnel_reservations()
                             for n in (self.a,self.c,self.d,self.e)))

    def test_recovery_preserves_new_route_for_followup(self):
        manager=self.manager(); manager.open(); self.b.stop()
        first=manager.send('один')
        second=manager.send('два')
        self.assertEqual(first['tunnel_id'],second['tunnel_id'])
        self.assertEqual(manager.recovery_count,1)
        self.assertEqual(self.d.received_messages(second['tunnel_id']),['один','два'])
        manager.close()

    def test_no_live_backup_fails_closed_without_sending(self):
        manager=self.manager(); old=manager.open(); self.b.stop(); self.e.stop()
        with self.assertRaises(RecoveryError):
            manager.send('не доставлять')
        self.assertEqual(self.d.received_messages(str(old.route.tunnel_id)),[])
        self.assertEqual(manager.recovery_count,0)
        self.assertTrue(any(x['event']=='NO_HEALTHY_ALTERNATE' for x in manager.events()))

    def test_destination_failure_is_not_masked_by_relay_replacement(self):
        manager=self.manager(); manager.open(); self.d.stop()
        with self.assertRaisesRegex(RecoveryError,'destination unavailable'):
            manager.send('нельзя доставлять')
        self.assertEqual(manager.recovery_count,0)

    def test_bad_backup_identity_is_rejected(self):
        wrong=(self.e.contact,self.b.identity.public_key_bytes)
        with self.assertRaises(ValueError):
            ResilientTunnel(self.a,self.route,[wrong])

    def test_duplicate_route_node_is_rejected(self):
        wrong=[self.route[0],self.route[1],self.route[1],self.route[3]]
        with self.assertRaises(ValueError):
            ResilientTunnel(self.a,wrong,self.backups)

    def test_max_hops_preserved(self):
        manager=self.manager(); manager.open(); self.b.stop()
        manager.send('маршрут 3 перехода')
        self.assertEqual(manager.session.route.hop_count,3)
        self.assertEqual(manager.session.route.max_hops,3)
        manager.close()

    def test_lost_delivery_ack_does_not_auto_repeat_message(self):
        manager=self.manager(); manager.open()
        real_send=self.a.send_relay
        def delivered_but_ack_missing(*args,**kwargs):
            real_send(*args,**kwargs)
            raise TimeoutError('lost ACK after destination delivery')
        with patch.object(self.a,'send_relay',side_effect=delivered_but_ack_missing) as send:
            with self.assertRaises(DeliveryUncertain):
                manager.send('возможно доставлено')
            self.assertEqual(send.call_count,1)
        tid=str(manager.session.route.tunnel_id)
        self.assertEqual(self.d.received_messages(tid),['возможно доставлено'])
        self.assertEqual(manager.recovery_count,0)
        manager.close()

    def test_not_opened_cannot_send(self):
        manager=self.manager()
        with self.assertRaises(RecoveryError):
            manager.send('до CREATE')


if __name__=='__main__':
    unittest.main()
