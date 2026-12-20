"""On-demand replacement relay discovered using signed TLS DHT FIND_NODE."""
import json
import tempfile
import time
from datetime import datetime
from pathlib import Path

from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf
from tunnel_network import TunnelNode
from tunnel_dht_recovery import DHTResilientTunnel


def main():
    nodes=[]
    try:
        with tempfile.TemporaryDirectory(prefix='tunnel_dht_recovery_') as private:
            root=Path(private)
            ca,ca_key=ensure_demo_ca(root/'ca')
            for name in 'ABCDE':
                state=root/name
                identity=load_or_create_identity(state)
                creds=issue_demo_leaf(identity,state/'identity.pem',name,
                                      ca,ca_key,root/'certs'/f'{name}.pem')
                node=TunnelNode(identity,name,timeout=0.65,tls_credentials=creds)
                node.start(); nodes.append(node)
            a,b,c,d,e=nodes
            # Bootstrap through a CHAIN: A learns only B, B learns C, etc.
            for first,second in zip(nodes[:-1],nodes[1:]):
                first.bootstrap((second.host,second.port),
                    expected_node_id=second.identity.node_id,
                    expected_public_key=second.identity.public_key_bytes)
            route=[(n.contact,n.identity.public_key_bytes) for n in (a,b,c,d)]
            before={contact.node_id for group in a.routing.bucket_contents().values() for contact in group}
            print('1) TLS DHT chain: A -> B -> C -> D -> E')
            print('   E in A routing table before recovery:', e.identity.node_id in before)
            manager=DHTResilientTunnel(a,route,ttl_seconds=35,max_hops=3)
            first=manager.open()
            initial=manager.send('До отказа ретранслятора')
            print('   First tunnel ACTIVE:',first.state.value=='ACTIVE')
            print('   First delivery ACK:',initial['ack_verified'])
            b.stop()
            t0=time.perf_counter()
            sent=manager.send('После отказа через DHT')
            duration_ms=round((time.perf_counter()-t0)*1000,3)
            report=manager.discovery_reports[-1]
            new_tid=sent['tunnel_id']
            new_route=[next(n.name for n in nodes if n.identity.node_id==p[0].node_id) for p in manager.route]
            received=d.received_messages(new_tid)==['После отказа через DHT']
            hidden=not e.received_messages(new_tid) and not c.received_messages(new_tid)
            print('2) Stop B, discover replacement through signed FIND_NODE')
            print('   DHT FIND_NODE RPC:',report['find_node_rpc'])
            print('   Verified candidates:',report['verified_candidates'])
            print('   New path:',' -> '.join(new_route))
            print('   New tunnel_id:',new_tid!=str(first.route.tunnel_id))
            print('   D received second message:',received)
            print('   E/C have no plaintext:',hidden)
            print('   E2E ACK verified:',sent['ack_verified'])
            print('   Recovery and delivery elapsed_ms:',duration_ms)
            manager.close()
            cleared=all(new_tid not in node.tunnel_reservations() for node in (a,e,c,d))
            print('3) Signed DESTROY cleared replacement:',cleared)
            assert new_route==['A','E','C','D'] and received and hidden and cleared
            assert sent['ack_verified'] and report['find_node_rpc']>=1
            folder=Path('results'); folder.mkdir(exist_ok=True)
            path=folder/('tunnel_dht_recovery_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'.json')
            output={
                'experiment':'stage5_dht_discovered_backup','N':5,
                'bootstrap_graph':'chain','initial_route':['A','B','C','D'],
                'replacement_route':new_route,
                'known_e_before':e.identity.node_id in before,
                'discovery':report,
                'old_tunnel_id':str(first.route.tunnel_id),
                'new_tunnel_id':new_tid,'ack_verified':sent['ack_verified'],
                'delivered':received,'relays_hold_plaintext':not hidden,
                'cleanup_verified':cleared,'recovery_and_delivery_ms':duration_ms,
                'note':'5-node localhost pilot; DHT relay candidate discovered on demand, not a 12-15-node acceptance experiment'
            }
            path.write_text(json.dumps(output,ensure_ascii=False,indent=2),encoding='utf-8')
            print('SUCCESS: DHT-discovered TLS relay replacement and encrypted delivery.')
            print('Results saved to:',path.resolve())
            print('NOTE: five-node pilot, not DHT non-degeneracy or exactly-once guarantee.')
    finally:
        for node in nodes:
            node.stop()

if __name__=='__main__': main()
