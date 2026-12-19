"""Simple CMD demo: create/read persistent Ed25519 identity of a node."""
import argparse
import os
from pathlib import Path

from identity import load_or_create_identity, verify_node_id, verify_signature


def default_state_root() -> Path:
    # Windows: C:\Users\...\AppData\Local (outside project and Git).
    base = os.environ.get('LOCALAPPDATA')
    return (Path(base) if base else Path.home() / '.local' / 'share') / 'secure_p2p_coursework'


def main():
    parser = argparse.ArgumentParser(description='Demonstrate persistent node identity')
    parser.add_argument('--name', choices=['A', 'B'], required=True)
    parser.add_argument('--state-root', type=Path, default=default_state_root())
    args = parser.parse_args()

    path = args.state_root / ('node_' + args.name.lower())
    identity = load_or_create_identity(path)
    sample = b'coursework identity test'
    signature = identity.sign(sample)
    print('Node:', args.name)
    print('Status:', 'NEW identity created' if identity.created else 'Existing identity loaded')
    print('State directory:', path)
    print('Public key (hex):', identity.public_key_bytes.hex())
    print('NodeID (hex):    ', identity.node_id.hex())
    print('NodeID matches public key:', verify_node_id(identity.node_id, identity.public_key_bytes))
    print('Ed25519 signature verifies:', verify_signature(identity.public_key_bytes, sample, signature))
    print('NOTE: private key is NOT shown. Do not publish identity.pem.')


if __name__ == '__main__':
    main()
