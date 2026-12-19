"""Stop a selected intermediate node inside an actual FIND_NODE round."""
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from dht_network import DHTNode
from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf


def main():
    out = Path('results') / datetime.now(timezone.utc).strftime('candidate_%Y%m%d_%H%M%S_%f')
    out.mkdir(parents=True)
    nodes = []
    trace = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ca, key = ensure_demo_ca(root / 'ca')
        try:
            for name in 'ABCD':
                ident = load_or_create_identity(root / name)
                creds = issue_demo_leaf(ident, root / name / 'identity.pem', name,
                                        ca, key, root / 'certs' / (name+'.pem'))
                node = DHTNode(ident, name, tls_credentials=creds)
                node.start()
                nodes.append(node)
            a, b, c, d = nodes
            for src, dst in [(a,b), (a,c), (c,d)]:
                src.bootstrap((dst.host,dst.port),expected_node_id=dst.identity.node_id,
                              expected_public_key=dst.identity.public_key_bytes)
            known = [p.node_id.hex() for p in a.routing.nearest(d.identity.node_id,256)]
            call = a._find_node
            victim = b.contact

            def inject(peer, public_key, target):
                if peer.node_id == victim.node_id:
                    b.stop()
                    trace.append({'event':'stop_before_selected_rpc','node':victim.short_id})
                return call(peer,public_key,target)

            a._find_node = inject
            result = a.lookup_node(d.identity.node_id)
            ok = (result.target not in known and len(trace)==1 and result.found
                  and result.iterations>=2 and any(e.startswith(victim.short_id) for e in result.errors))
            report = dict(known_before=known, events=trace, result=result.as_dict(),success=ok,
                          bootstrap=['A-B','A-C','C-D'],transport='mTLS',nodes=4)
            (out/'report.json').write_text(json.dumps(report,indent=2),encoding='utf8')
            print(out,'found =',result.found,'RPC =',result.rpc_count,'PASS =',ok)
            if not ok:
                raise SystemExit(1)
        finally:
            for node in nodes:
                node.stop()


if __name__=='__main__':
    main()
