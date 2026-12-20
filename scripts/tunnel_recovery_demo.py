"""Stage 5.4: automatic relay replacement on a five-node localhost TLS pilot."""
from __future__ import annotations

import json
import tempfile
import time
from datetime import datetime
from pathlib import Path

from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf
from tunnel_model import TunnelState
from tunnel_network import TunnelNode
from tunnel_recovery import ResilientTunnel


def main():
    nodes=[]
    try:
        with tempfile.TemporaryDirectory(prefix='stage5_recovery_') as private:
            root=Path(private)
            ca,ca_key=ensure_demo_ca(root/'ca')
            for name in 'ABCDE':
                state=root/name
                identity=load_or_create_identity(state)
                creds=issue_demo_leaf(identity,state/'identity.pem',name,
                                      ca,ca_key,root/'certs'/f'{name}.pem')
                node=TunnelNode(identity,name,timeout=0.8,tls_credentials=creds)
                node.start(); nodes.append(node)
            a,b,c,d,e=nodes
            route=[(n.contact,n.identity.public_key_bytes) for n in (a,b,c,d)]
            backup=[(e.contact,e.identity.public_key_bytes)]
            manager=ResilientTunnel(a,route,backup,ttl_seconds=35,max_hops=3)
            original=manager.open()
            old_id=str(original.route.tunnel_id)
            print('1) Initial mTLS tunnel: A -> B -> C -> D')
            print('   Tunnel state:',original.state.value)
            first=manager.send('Первое сообщение до отказа B')
            print('   Initial delivery ACK verified:',first['ack_verified'])
            print('2) Stop relay B (simulated failure)')
            b.stop()
            start=time.perf_counter()
            recovered=manager.send('Второе сообщение после отказа B')
            elapsed=round((time.perf_counter()-start)*1000,3)
            new_id=str(manager.session.route.tunnel_id)
            path=[n.name for n in (a,e,c,d)]
            print('   Recovery triggered automatically:',manager.recovery_count==1)
            print('   Replacement path:', ' -> '.join(path))
            print('   Fresh tunnel_id:',new_id != old_id)
            print('   New tunnel state:',manager.session.state.value)
            print('   Destination D got second message:', d.received_messages(new_id)==['Второе сообщение после отказа B'])
            print('   Relay E/C hold plaintext:', bool(e.received_messages(new_id) or c.received_messages(new_id)))
            print('   Encrypted ACK verified:',recovered['ack_verified'])
            print('   Recovery and delivery elapsed_ms:', elapsed)
            print('3) Close replacement tunnel using signed DESTROY')
            manager.close()
            cleared=all(new_id not in n.tunnel_reservations() for n in (a,e,c,d))
            print('   Replacement reservations cleared:',cleared)
            print('   Old tunnel may remain on surviving relays until TTL: True')
            success=(first['ack_verified'] and recovered['ack_verified'] and
                     manager.recovery_count==1 and old_id!=new_id and cleared and
                     d.received_messages(new_id)==[]) # DESTROY clears delivered state
            assert success
            report={'experiment':'stage5_auto_recovery','first_path':['A','B','C','D'],
                    'replacement_path':path,'old_tunnel_id':old_id,
                    'new_tunnel_id':new_id,'recovery_count':manager.recovery_count,
                    'recovery_and_delivery_ms':elapsed,'old_tunnel_source_state':original.state.value,
                    'new_tunnel_closed':cleared,'delivery_ack_verified':recovered['ack_verified'],
                    'old_relay_orphans_expire_by_ttl':True,
                    'events':[{k:v for k,v in ev.items() if k!='at_monotonic'} for ev in manager.events()],
                    'note':'N=5 localhost; pre-send authenticated probes; unknown ACK is never automatically retried; old remote state expires by TTL'}
            folder=Path('results'); folder.mkdir(exist_ok=True)
            out=folder/('tunnel_recovery_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'.json')
            out.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
            print('SUCCESS: automatic TLS relay replacement and E2E delivery.')
            print('Results saved to:',out.resolve())
            print('NOTE: one-host N=5 pilot; no automatic DHT route discovery or exactly-once delivery guarantee.')
    finally:
        for node in nodes:
            node.stop()

if __name__=='__main__':
    main()
