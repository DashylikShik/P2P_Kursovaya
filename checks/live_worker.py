"""Private local demo process. No network management endpoint."""
import argparse
import json
import socket
import sys
import time
import traceback
import threading
from pathlib import Path
import dht_network
from dht_records import make_node_record,record_key
from identity import load_or_create_identity
from protocol import TUNNEL_RELAY, read_frame
from routing import Contact, RoutingTable
from scripts.stage6_node_worker import execute,emit
from tls_channel import TlsCredentials,verify_expected_peer
from tunnel_dht_recovery import DHTResilientTunnel
from tunnel_network import TunnelNode


class DemoNode(TunnelNode):
    last_frame=None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._inbound = threading.local()

    def _remember(self, contact, key, *, defer_probe=False):
        pending = getattr(self._inbound, 'pending', None)
        if pending is None or defer_probe:
            return super()._remember(contact, key, defer_probe=defer_probe)
        # Keep signature/key checks and cheap table updates synchronous.
        # Only a full bucket needs a potentially blocking network probe.
        status = super()._remember(contact, key, defer_probe=True)
        if status == 'deferred':
            pending.append((contact, key))
        return status

    def _handle_frame(self, channel, tls_peer_id, tls_peer_key):
        pending = self._inbound.pending = []
        try:
            super()._handle_frame(channel, tls_peer_id, tls_peer_key)
        except Exception as exc:
            # Empty reads between complete requests are normal disconnects.
            # A downstream EOF inside a tunnel is logged by _call below.
            if not (type(exc) is ConnectionError and
                    str(exc) == 'Соединение закрыто до окончания кадра'):
                print(self.name, 'inbound', type(exc).__name__, str(exc),
                      file=sys.stderr, flush=True)
            raise
        finally:
            del self._inbound.pending
        # The authenticated response has already been sent. This is the
        # existing connection thread, with no new background pool or retries.
        for contact, key in pending:
            super()._remember(contact, key)

    def _call(self, *args, **kwargs):
        try:
            return self._observed_call(*args, **kwargs)
        except Exception as exc:
            if len(args) >= 4 and args[3].startswith('TUNNEL_'):
                print(self.name, args[3], 'next port', args[1],
                      type(exc).__name__, str(exc), file=sys.stderr, flush=True)
            raise

    def _observed_call(self,*args,**kwargs):
        if len(args)<3 or args[2]!=TUNNEL_RELAY or args[6].get('index')!=1:
            return super()._call(*args,**kwargs)
        # Observe only the locally generated signed RELAY request, before mTLS.
        # Save it only after the sender has received a validated response.
        encode=dht_network.make_frame
        captured=[]
        def observe(kind,*a,**kw):
            frame=encode(kind,*a,**kw)
            if kind==TUNNEL_RELAY and a[0]['body']['index']==1:
                captured.append(frame)
            return frame
        dht_network.make_frame=observe
        try:
            result=super()._call(*args,**kwargs)
        finally:
            dht_network.make_frame=encode
        if len(captured)==1:
            self.last_frame=(args[0],args[1],kwargs['expected_id'],kwargs['expected_key'],captured[0])
        return result

    def repeat(self):
        if not self.last_frame:
            raise ValueError('Send a message first')
        host,port,nid,key,frame=self.last_frame
        with socket.create_connection((host,port),timeout=self.timeout) as raw:
            with self._tls_client_context.wrap_socket(raw,server_hostname=None) as secure:
                verify_expected_peer(secure,nid,key)
                secure.sendall(frame)
                try:
                    reply=read_frame(secure,allow_eof=True)
                except (ConnectionError,OSError,ValueError):
                    reply=None
        return {'reply_received':reply is not None}


def handle(node,q):
    kind=q['command']
    if kind=='repeat':
        return node.repeat()
    if kind=='guard':
        return node.replay_statistics()
    if kind=='tune':
        if not (1<=q['alpha']<=8 and .1<=q['timeout']<=10):
            raise ValueError('alpha/timeout')
        node.alpha,node.timeout=q['alpha'],q['timeout']
        return {'alpha':node.alpha,'timeout':node.timeout}
    if kind=='store':
        record=make_node_record(node.identity,[dict(host=node.host,port=node.port)],q['seq'],ttl=q['ttl'])
        r=q['copies']
        if r==3:
            return node.store_replicated(record).as_dict()
        if not 1<=r<=5:
            raise ValueError('R must be 1..5')
        # Experimental replication counts use the same signed DHT discovery and STORE.
        key=record_key(node.identity.node_id)
        contacts,_,_,_=node._discover_live_contacts(key,20)
        acks=[]
        for c in contacts[:r]:
            status=node.record_store.put(record) if c.node_id==node.identity.node_id else node.store_record_at(c,record)
            acks.append(dict(node_id=c.node_id.hex(),ack=status in ('stored','updated','duplicate')))
        count=sum(x['ack'] for x in acks)
        return dict(acknowledgements=acks,ack_count=count,key=key.hex(),succeeded=len(acks)==r and count>=r//2+1)
    if kind=='open':
        peers=[(node.contact,node.identity.public_key_bytes)]
        for p in q['relays']:
            peers.append((Contact(bytes.fromhex(p['node_id']),p['host'],p['port']),bytes.fromhex(p['public_key'])))
        peers.append(node.resolve_destination(bytes.fromhex(q['target'])))
        manager=DHTResilientTunnel(node,peers,ttl_seconds=120,max_hops=len(peers)-1,discovery_queries=15)
        session=manager.open()
        node._stage6_tunnel=manager
        return dict(state=session.state.value,tid=str(session.route.tunnel_id))
    return execute(node,q)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--config',type=Path,required=True)
    c=json.loads(parser.parse_args().config.read_bytes())
    ident=load_or_create_identity(Path(c['state_dir']))
    creds=TlsCredentials(*(Path(c[k]) for k in ('cert_path','key_path','ca_path')))
    node=DemoNode(ident,c['name'],host=c['host'],port=c['port'],timeout=c['timeout'],tls_credentials=creds)
    if not 1<=c['k']<=8:
        raise ValueError('k must be 1..8')
    node.k=c['k']
    node.routing=RoutingTable(ident.node_id,c['k'])
    node.start()
    try:
        emit(dict(ready=True,name=node.name,node_id=ident.node_id.hex(),public_key=ident.public_key_bytes.hex(),
                  host=node.host,port=node.port))
        for line in sys.stdin:
            try:
                request=json.loads(line)
                start=time.monotonic()
                result=handle(node,request)
                emit(dict(ok=True,result=result,elapsed_ms=(time.monotonic()-start)*1000))
            except Exception as e:
                traceback.print_exc()
                emit(dict(ok=False,error_type=type(e).__name__,error=str(e)))
    finally:
        node.stop()


if __name__=='__main__':
    main()
