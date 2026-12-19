"""Run: py -m scripts.secure_dht_demo (Stage 4.2 TLS-protected DHT pilot)."""
from __future__ import annotations

import json
import socket
import tempfile
import time
from datetime import datetime
from pathlib import Path

from dht_network import DHTNode
from dht_records import make_node_record, record_key
from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf


def create_secure_nodes(state_directory: Path, names: str = 'ABCDE', timeout: float = 1.2):
    """Educational TLS setup; CA and private keys kept outside Git checkout."""
    ca_path, ca_key = ensure_demo_ca(state_directory / 'demo_ca')
    nodes = []
    for name in names:
        state_path = state_directory / f'node_{name.lower()}'
        identity = load_or_create_identity(state_path)
        cred = issue_demo_leaf(identity, state_path / 'identity.pem', name,
                               ca_path, ca_key, state_directory / 'certs' / f'{name}.pem')
        node = DHTNode(identity, name, timeout=timeout, tls_credentials=cred)
        node.start()
        nodes.append(node)
    return nodes


def pin_bootstrap(sender: DHTNode, seed: DHTNode):
    return sender.bootstrap((seed.host, seed.port),
                            expected_node_id=seed.identity.node_id,
                            expected_public_key=seed.identity.public_key_bytes)


def main():
    nodes = []
    # The private PKI and keys are stored in a Windows temp directory, not in Git.
    try:
        with tempfile.TemporaryDirectory(prefix='coursework_secure_dht_') as private_dir:
            nodes = create_secure_nodes(Path(private_dir))
            a, b, c, d, e = nodes
            for left, right in zip(nodes[:-1], nodes[1:]):
                pin_bootstrap(left, right)
            pin_bootstrap(e, c)
            print('Bootstrap over mutual TLS 1.3: A -> B -> C -> D -> E')
            print('All DHT nodes require TLS:', all(node.tls_enabled for node in nodes))
            print('A knows C before FIND_VALUE:', any(
                c.identity.node_id == contact.node_id
                for bucket in a.routing.bucket_contents().values() for contact in bucket))
            print('TLS PING A -> B:', a.ping(b.contact))

            record = make_node_record(e.identity, [{'host': e.host, 'port': e.port}], 1, ttl=180)
            key = record_key(e.identity.node_id)
            stored = e.store_record_at(c.contact, record)
            print('TLS STORE E -> C:', stored)
            result = a.lookup_value(key)
            print('TLS FIND_VALUE A (through B -> C): found =', result.found,
                  '| RPC =', result.rpc_count, '| iterations =', result.iterations)
            assert stored == 'stored' and result.found and result.rpc_count >= 2

            found = a.lookup_node(d.identity.node_id)
            print('TLS FIND_NODE A -> D: found =', found.found,
                  '| RPC =', found.rpc_count)
            assert found.found

            # Sending a plaintext DHT frame to a TLS server must be rejected.
            # A short invalid record prompts TLS parser failure before any DHT action.
            before = b.routing.size()
            with socket.create_connection((b.host, b.port), timeout=0.6) as raw:
                raw.settimeout(0.6)
                raw.sendall(b'HELLO WITHOUT TLS')
                try:
                    plaintext_reply = raw.recv(128)
                except (socket.timeout, ConnectionResetError, OSError):
                    plaintext_reply = b''
            plaintext_refused = not plaintext_reply or not plaintext_reply.startswith(b'{')
            assert plaintext_refused and b.routing.size() == before
            print('Plain TCP request accepted as DHT RPC:', False)
            counters = {node.name: node.tls_statistics() for node in nodes}
            print('TLS 1.3 sessions (inbound/outbound):',
                  {name: (entry['inbound_tls13'], entry['outbound_tls13'])
                   for name, entry in counters.items()})
            assert all(item['tls_enabled'] for item in counters.values())
            output = {
                'experiment': 'stage4_tls_dht_rpc', 'node_count': len(nodes), 'tls_version': 'TLSv1.3',
                'tls_mutual_auth': True, 'bootstrap_scheme': 'chain-plus-E-to-C',
                'record_owner': e.identity.node_id.hex(), 'record_key': key.hex(),
                'store_status': stored, 'find_value': result.as_dict(),
                'find_node': found.as_dict(), 'plaintext_rpc_refused': plaintext_refused,
                'tls_sessions': counters, 'private_key_material_in_report': False,
                'warnings': [
                    'Teaching pilot N=5, not final N=12-15',
                    'Demo CA provisions certificates and is NOT a central DHT directory',
                    'TLS hop-by-hop only; no tunnel or end-to-end app protection yet',
                    'Separate local Python legacy demos are still plaintext',
                ],
            }
            folder = Path('results')
            folder.mkdir(exist_ok=True)
            destination = folder / ('tls_dht_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.json')
            destination.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding='utf-8')
            print('SUCCESS: mTLS 1.3 DHT PING, FIND_NODE, STORE and FIND_VALUE.')
            print('Results saved to:', destination.resolve())
            print('NOTE: No end-to-end tunnel yet; N=5 and no pcap file.')
    finally:
        for node in nodes:
            node.stop()


if __name__ == '__main__':
    main()
