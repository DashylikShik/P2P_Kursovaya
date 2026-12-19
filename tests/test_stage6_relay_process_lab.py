"""Small unit tests plus a real three-process TLS tunnel smoke test.

15-process tests run separately via explicit CLI; avoid multiplying the suite.
"""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from stage6_process_lab import ManagedPeer,make_peer_configs
from stage6_relay_process_lab import route_participants,route_names,validate_replacement


class Stage6RelayTests(unittest.TestCase):
    def test_validate_replacement_accepts_unique_backup(self):
        self.assertTrue(validate_replacement(['a','b','c','d'],['a','e','c','d'],'b'))
    def test_validate_replacement_rejects_dead_relay(self):
        self.assertFalse(validate_replacement(['a','b','c','d'],['a','b','c','d'],'b'))
    def test_validate_replacement_rejects_destination_change(self):
        self.assertFalse(validate_replacement(['a','b','c','d'],['a','e','c','f'],'b'))
    def test_validate_replacement_rejects_duplicate_relay(self):
        self.assertFalse(validate_replacement(['a','b','c','d'],['a','c','c','d'],'b'))
    def test_validate_replacement_rejects_short_routes(self):
        self.assertFalse(validate_replacement(['a','b','c','d'],['a','e','d'],'b'))
    def test_invalid_route_indices(self):
        with self.assertRaises(ValueError):
            route_participants([], (0,0,1,2))
    def test_route_names_maps_real_keys(self):
        class Fake:
            def __init__(self,name): self.ready={'name':name}
        self.assertEqual(route_names(['id1','id2'],{'id1':Fake('N01')}),['N01','UNKNOWN'])
    def test_real_four_process_tls_tunnel_and_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            configs=make_peer_configs(root/'private',4,1.5)
            peers=[]
            try:
                for cfg in configs:
                    peers.append(ManagedPeer(cfg['config_path'],root/f"{cfg['name']}.jsonl",
                                             root/f"{cfg['name']}.log"))
                for i in range(1,4):
                    seed=peers[0].ready
                    peers[i].call('join',seeds=[{'host':'127.0.0.1','port':seed['port'],
                        'node_id':seed['node_id'],'public_key':seed['public_key']}])
                publication=peers[3].call('publish_record')
                self.assertGreaterEqual(publication['placement']['ack_count'],2)
                opened=peers[0].call('tunnel_open',route=route_participants(peers)[:3],
                                     destination_id=peers[3].ready['node_id'])
                self.assertEqual(opened['destination_lookup'],'get_record')
                self.assertEqual(opened['state'],'ACTIVE')
                text='test-encrypted-hop-message'
                sent=peers[0].call('tunnel_send',message=text)
                self.assertTrue(sent['ack_verified'])
                self.assertEqual(peers[3].call('tunnel_messages',
                    tunnel_id=sent['tunnel_id'])['sha256'],[hashlib.sha256(text.encode()).hexdigest()])
                self.assertEqual(peers[1].call('tunnel_messages',
                    tunnel_id=sent['tunnel_id'])['count'],0)
                self.assertEqual(peers[2].call('tunnel_messages',
                    tunnel_id=sent['tunnel_id'])['count'],0)
                self.assertTrue(peers[0].call('tunnel_close')['closed'])
            finally:
                for p in reversed(peers):
                    p.close()

if __name__=='__main__': unittest.main()
