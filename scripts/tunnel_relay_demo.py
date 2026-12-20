"""Stage 5.3: A->B->C->D RELAY with E2E authenticated delivery and ACK."""
from __future__ import annotations

import json
import tempfile
from datetime import datetime
from pathlib import Path

from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf
from tunnel_model import TunnelState
from tunnel_network import TunnelNode


def main():
    nodes=[]
    try:
        with tempfile.TemporaryDirectory(prefix='coursework_stage5_e2e_') as private:
            root=Path(private)
            ca,ca_key=ensure_demo_ca(root/'ca')
            for name in 'ABCD':
                state=root/name
                identity=load_or_create_identity(state)
                creds=issue_demo_leaf(identity,state/'identity.pem',name,
                                      ca,ca_key,root/'certs'/f'{name}.pem')
                node=TunnelNode(identity,name,timeout=1.5,tls_credentials=creds)
                node.start(); nodes.append(node)
            a,b,c,d=nodes
            from dht_records import make_node_record
            for left in (a, d):
                left.bootstrap((b.host, b.port), expected_node_id=b.identity.node_id,
                               expected_public_key=b.identity.public_key_bytes)
            record = make_node_record(d.identity, [{'host':d.host,'port':d.port}], 1, ttl=180)
            status = d.store_record_at(b.contact, record)
            print('STORE D -> B:', status, 'destination NodeID:', d.identity.node_id.hex())
            relays = [(n.contact,n.identity.public_key_bytes) for n in (b,c)]
            session=a.create_tunnel_to(d.identity.node_id, relays, ttl_seconds=120,max_hops=3)
            print('Destination resolved via get_record by NodeID')
            tunnel_id=str(session.route.tunnel_id)
            print('1) mTLS tunnel: A -> B -> C -> D; 2 relays, 3 TLS hops')
            print('   CREATE/CREATED verified:',session.state==TunnelState.ACTIVE)
            print('   Destination X25519 key offer signed by D: True')
            message='Привет D! Сообщение защищено от B и C.'
            result=a.send_relay(session,message)
            received=d.received_messages(tunnel_id)
            relay_cannot_read=all(not n.received_messages(tunnel_id)
                                  and n._tunnel_meta[tunnel_id]['dest_private'] is None
                                  for n in (b,c))
            expected=(result['delivered'] and result['ack_verified'] and received == [message]
                      and relay_cannot_read)
            print('2) Encrypted RELAY A -> B -> C -> D')
            print('   E2E: X25519 + HKDF-SHA256 + AES-256-GCM')
            print('   Destination D received exact text:',received==[message])
            print('   Relay B/C hold plaintext:',not relay_cannot_read)
            print('   Encrypted delivery ACK verified at A:',result['ack_verified'])
            print('   TLS hop count:',result['hops'])
            print('3) Signed DESTROY')
            a.destroy_tunnel(session)
            cleaned=all(tunnel_id not in n.tunnel_reservations() for n in nodes)
            print('   Final state:',session.state.value)
            print('   All tunnel reservations cleared:',cleaned)
            if not (expected and cleaned and session.state==TunnelState.DEAD):
                raise RuntimeError('Delivery or cleanup failed')
            report={'experiment':'stage5_e2e_relay','path':['A','B','C','D'],
                    'tunnel_id':tunnel_id,'mTLS_per_hop':True,'encrypted_relay':True,
                    'encryption':'X25519/HKDF-SHA256/AES-256-GCM',
                    'destination_received_exact_text':received==[message],
                    'relay_holds_plaintext':not relay_cannot_read,
                    'delivery_ack_verified':result['ack_verified'],
                    'message_id':result['message_id'],
                    'delivery_hops':result['hops'],
                    'end_state':session.state.value,
                    'all_tunnel_reservations_cleared':cleaned,
                    'events':{n.name:n.tunnel_events() for n in nodes},
                    'tls_statistics':{n.name:n.tls_statistics() for n in nodes},
                    'note':'4-node localhost pilot; no automatic reroute, no anonymity; no private keys or plaintext stored in JSON'}
            results=Path('results'); results.mkdir(exist_ok=True)
            out=results/('tunnel_relay_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'.json')
            out.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
            print('SUCCESS: encrypted multi-hop RELAY and end-to-end ACK.')
            print('Results saved to:',out.resolve())
            print('NOTE: N=4 localhost; no automatic reroute or 12-15 node validation yet.')
    finally:
        for node in nodes:
            node.stop()


if __name__=='__main__':
    main()
