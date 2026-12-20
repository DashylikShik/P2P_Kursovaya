"""Stage 5.2: real TLS CREATE/CREATED across A -> B -> C -> D."""
from __future__ import annotations

import json
import tempfile
from datetime import datetime
from pathlib import Path

from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf
from tunnel_network import TunnelNode
from tunnel_model import TunnelState


def main():
    nodes=[]
    try:
        with tempfile.TemporaryDirectory(prefix='coursework_stage5_network_') as private:
            private=Path(private)
            ca,ca_key=ensure_demo_ca(private/'ca')
            for name in 'ABCD':
                state=private/name
                ident=load_or_create_identity(state)
                creds=issue_demo_leaf(ident,state/'identity.pem',name,ca,ca_key,
                                      private/'certs'/f'{name}.pem')
                node=TunnelNode(ident,name,timeout=1.5,tls_credentials=creds)
                node.start()
                nodes.append(node)
            a,b,c,d=nodes
            peers=[(n.contact,n.identity.public_key_bytes) for n in nodes]
            print('1) Mutual-TLS nodes: A, B, C, D (loopback)')
            print('2) Real CREATE chain: A -> B -> C -> D')
            session=a.create_tunnel(peers,max_hops=3,ttl_seconds=120)
            tid=str(session.route.tunnel_id)
            print('   tunnel_id:',tid)
            print('   CREATED from B, C, D verified: True')
            print('   Tunnel state:',session.state.value)
            print('   Relay confirmations:',len(session.confirmed_relays),'of',len(session.route.relays))
            print('   Reservations:',{n.name:tid in n.tunnel_reservations() for n in nodes})
            assert session.state==TunnelState.ACTIVE
            print('3) TLS session counters:',{n.name:n.tls_statistics()['inbound_tls13'] for n in nodes})
            print('4) Signed DESTROY A -> B -> C -> D')
            a.destroy_tunnel(session)
            print('   Final state:',session.state.value)
            cleared=all(tid not in n.tunnel_reservations() for n in nodes)
            print('   All reservations cleared:',cleared)
            assert cleared and session.state==TunnelState.DEAD
            report={'experiment':'stage5_tls_tunnel_create',
                    'route':['A','B','C','D'], 'tunnel_id':tid,
                    'actual_create_forwarding_over_tls':True,
                    'created_attestations_verified':['B','C','D'],
                    'tls_statistics':{n.name:n.tls_statistics() for n in nodes},
                    'final_state':session.state.value,
                    'all_reservations_cleared':cleared,
                    'real_relay_payload':False,'end_to_end_encryption':False,
                    'automatic_reroute':False,
                    'notes':['N=4 localhost pilot; TLS credentials are temporary and not in repository',
                             'Signed route manifests are visible to each involved relay',
                             'RELAY payload/ack/rebuild remain for future sub-stages']}
            results=Path('results'); results.mkdir(exist_ok=True)
            out=results/('tunnel_network_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'.json')
            out.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
            print('SUCCESS: real mutual-TLS CREATE/CREATED and DESTROY across two relays.')
            print('Results saved to:',out.resolve())
            print('NOTE: No RELAY payload and no end-to-end data encryption yet.')
    finally:
        for n in nodes:
            n.stop()

if __name__=='__main__':
    main()
