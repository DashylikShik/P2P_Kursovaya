"""Windows CMD commands for a real two-process TLS 1.3 mutual-auth demo.

  py -m scripts.tls_nodes init
  py -m scripts.tls_nodes server     # first CMD window
  py -m scripts.tls_nodes client     # second CMD window
  py -m scripts.tls_nodes demo       # optional one-command smoke
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import tempfile
import threading
from pathlib import Path

from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf, server_tls_context, client_tls_context
from tls_demo_service import CapturingTcpRelay, one_client_connection, one_server_connection

DEFAULT_PORT = 5331
SECRET_MARKER = 'Конфиденциальный P2P текст TLS Stage4'


def default_base() -> Path:
    # Never use the Git checkout as a place to store identity/CA private keys.
    local = os.environ.get('LOCALAPPDATA')
    return (Path(local) if local else Path.home() / '.local' / 'share') / 'secure_p2p_coursework'


def provision(base: Path) -> dict:
    ca_folder = base / 'tls_demo'
    ca_path, ca_key = ensure_demo_ca(ca_folder)
    identities = {}
    for name in 'AB':
        state_path = base / f'node_{name.lower()}'
        ident = load_or_create_identity(state_path)
        creds = issue_demo_leaf(ident, state_path / 'identity.pem', name,
                                ca_path, ca_key, ca_folder / f'node_{name.lower()}.crt')
        identities[name] = (ident, creds)
    return identities


def run_server(base: Path, port: int = DEFAULT_PORT) -> None:
    info = provision(base)
    aid, acred = info['A']
    bid, _ = info['B']
    context = server_tls_context(acred)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('127.0.0.1', port))
        server.listen(1)
        print(f'A: listening on 127.0.0.1:{port} with mutual TLS 1.3', flush=True)
        accepted, _ = server.accept()
        try:
            result = one_server_connection(accepted, context, bid.node_id)
            print('A: TLS version:', result.version, flush=True)
            print('A: verified client NodeID:', result.verified_id[:16] + '...', flush=True)
            print('A: PING handled and PONG sent', flush=True)
        except (ssl.SSLError, OSError, ValueError, ConnectionError) as exc:
            print(f'A: rejected connection: {type(exc).__name__}: {exc}', flush=True)
            raise SystemExit(1) from exc


def run_client(base: Path, port: int = DEFAULT_PORT) -> None:
    info = provision(base)
    aid, _ = info['A']
    _, bcred = info['B']
    try:
        result = one_client_connection('127.0.0.1', port, client_tls_context(bcred),
                                       aid.node_id, SECRET_MARKER, aid.public_key_bytes)
    except (ssl.SSLError, OSError, ValueError, ConnectionError) as exc:
        print(f'B: rejected connection: {type(exc).__name__}: {exc}', flush=True)
        raise SystemExit(1) from exc
    print('B: TLS version:', result.version)
    print('B: verified server NodeID:', result.verified_id[:16] + '...')
    print('B: encrypted PING sent; matching PONG received')
    print('SUCCESS: mutual TLS 1.3 and expected NodeID checked')


def run_one_command_demo(base: Path) -> None:
    info = provision(base)
    aid, acred = info['A']
    bid, bcred = info['B']
    results = {}
    ready = threading.Event()
    def server_job():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(('127.0.0.1', 0))
            server.listen(1)
            results['port'] = server.getsockname()[1]
            ready.set()
            raw, _ = server.accept()
            try:
                results['server'] = one_server_connection(raw, server_tls_context(acred), bid.node_id)
            except Exception as exc:
                results['error'] = exc
    server_thread = threading.Thread(target=server_job, daemon=True)
    server_thread.start()
    if not ready.wait(5):
        raise RuntimeError('Demo server did not start')
    proxy = CapturingTcpRelay('127.0.0.1', results['port'])
    client_result = one_client_connection('127.0.0.1', proxy.port, client_tls_context(bcred),
                                          aid.node_id, SECRET_MARKER, aid.public_key_bytes)
    proxy.close()
    server_thread.join(timeout=8)
    if 'error' in results:
        raise results['error']
    if not results.get('server'):
        raise RuntimeError('No server response')
    marker = SECRET_MARKER.encode('utf-8')
    if marker in proxy.captured:
        raise AssertionError('Application plaintext visible on TCP observer!')
    print('A and B negotiated:', client_result.version)
    print('Server verified B NodeID: True')
    print('Client verified A NodeID: True')
    print('PING/PONG request_id match: True')
    print('Plaintext marker visible in TCP relay bytes:', False)
    print('Captured TCP bytes:', len(proxy.captured))
    folder = Path('results') / 'tls_streams'
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in zip(('client_to_server','server_to_client'), proxy.streams):
        (folder / (name+'.bin')).write_bytes(data)
    print('SUCCESS: TLS 1.3 mutual auth, NodeID pin, encrypted payload')
    print('TLS streams saved in results/tls_streams (TCP payload only, no PCAP).')


def main() -> None:
    parser = argparse.ArgumentParser(description='TLS 1.3 mutual-auth coursework demonstration')
    parser.add_argument('action', choices=['init', 'server', 'client', 'demo'])
    parser.add_argument('--port', type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    base = default_base()
    if args.action == 'init':
        provision(base)
        print('Demo credentials stored OUTSIDE Git:', base / 'tls_demo')
        print('A and B certificates issued from explicitly trusted demo CA')
        print('Never upload demo_ca_private.pem or identity.pem to GitHub')
    elif args.action == 'server':
        run_server(base, args.port)
    elif args.action == 'client':
        run_client(base, args.port)
    else:
        run_one_command_demo(base)


if __name__ == '__main__':
    main()
