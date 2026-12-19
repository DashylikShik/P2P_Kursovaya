"""Two boundary experiments using isolated, disposable local identities."""
import argparse
from pathlib import Path
import socket
import tempfile
from uuid import uuid4

from dht_network import DHTNode,make_envelope,verify_envelope
from protocol import make_frame,read_frame,HEADER,PING,PONG
from scripts.tls_nodes import provision
from tls_channel import client_tls_context,verify_expected_peer


def size(n):
    if not 11<=n<=100000:
        raise ValueError('11..100000')
    try:
        frame=make_frame(PING,{'text':'x'*(n-11)})
    except ValueError as exc:
        if n<=65536:
            raise
        print('payload bytes',n,'REJECTED',exc)
    else:
        if n>65536 or len(frame)-HEADER.size!=n:
            raise ValueError('Unexpected length')
        print('payload bytes',n,'frame bytes',len(frame),'ACCEPTED')


def restart():
    with tempfile.TemporaryDirectory() as tmp:
        (a,ca),(b,cb)=provision(Path(tmp)).values()
        ctx=client_tls_context(ca)
        rid,sid,mid=[uuid4().bytes for _ in range(3)]
        body=make_envelope(a,rid,'PING',{},'127.0.0.1',57001,session_id=sid,message_id=mid)
        frame=make_frame(PING,body,request_id=rid)
        for step in (1,2):
            node=DHTNode(b,'B',tls_credentials=cb)
            node.start()
            try:
                with socket.create_connection((node.host,node.port),timeout=3) as raw:
                    with ctx.wrap_socket(raw,server_hostname=None) as conn:
                        verify_expected_peer(conn,b.node_id,b.public_key_bytes)
                        conn.sendall(frame)
                        reply=read_frame(conn)
                        if reply['type']!=PONG or reply['request_id']!=rid:
                            raise ValueError('PONG mismatch')
                        verify_envelope(reply['payload'],rid,'PONG',expected_id=b.node_id,
                            require_replay=True,expected_session_id=sid,expected_message_id=mid)
                print('instance',step,'B',b.node_id.hex()[:12],'message_id',mid.hex(),'PONG',node.replay_statistics())
            finally:
                node.stop()
        print('LIMIT: recreated receiver lost in-memory replay history. Same signed PING accepted.')


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--size',type=int)
    args=ap.parse_args()
    if args.size is None:
        restart()
    else:
        size(args.size)
