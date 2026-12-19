"""One independent mTLS DHT peer, controlled only over its private stdin/stdout pipes.

The control pipe belongs to the test orchestrator; it is NOT a P2P directory,
DHT fallback, application transport, or remotely exposed network service.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path

from tunnel_network import TunnelNode
from tunnel_dht_recovery import DHTResilientTunnel
from routing import Contact
from identity import verify_node_id
import hashlib
from dht_records import make_node_record, record_key
from identity import load_or_create_identity
from tls_channel import TlsCredentials


def emit(value: dict) -> None:
    sys.stdout.write(json.dumps(value, ensure_ascii=False, separators=(',', ':')) + '\n')
    sys.stdout.flush()


def execute(node: TunnelNode, request: dict) -> dict:
    kind = request['command']
    if kind == 'status':
        contacts = node.routing.nearest(node.identity.node_id, 256)
        return {'pid': __import__('os').getpid(), 'name': node.name,
                'node_id': node.identity.node_id.hex(), 'port': node.port,
                'tls_enabled': node.tls_enabled,
                'contact_count': len(contacts),
                'known_node_ids': [c.node_id.hex() for c in contacts],
                'buckets': {str(k): v for k, v in node.table_snapshot().items()},
                'tls_counters': node.tls_statistics()}
    if kind == 'join':
        peers = [(p['host'], int(p['port']), bytes.fromhex(p['node_id']),
                  bytes.fromhex(p['public_key'])) for p in request['seeds']]
        return node.join(peers)
    if kind == 'lookup_node':
        return node.lookup_node(bytes.fromhex(request['target'])).as_dict()
    if kind == 'publish_record':
        # The private Ed25519 key never leaves this worker.
        record = make_node_record(node.identity,
                    [{'host': node.host, 'port': node.port}],
                    int(request.get('sequence_number', 1)), ttl=240)
        placement = node.store_replicated(record).as_dict()
        return {'key': record_key(node.identity.node_id).hex(),
                'owner_id': node.identity.node_id.hex(),
                'sequence_number': record['sequence_number'],
                'placement': placement}
    if kind == 'lookup_value':
        looked = node.lookup_value(bytes.fromhex(request['key']))
        summary = looked.as_dict()
        # No serialized private keys or full record body in controller log.
        return summary
    if kind == 'tunnel_open':
        if hasattr(node, '_stage6_tunnel') and node._stage6_tunnel is not None:
            raise ValueError('only one active stage6 tunnel per source')
        route_data = request.get('route')
        if type(route_data) is not list or len(route_data) != 3:
            raise ValueError('a source plus 2 relays and destination are required')
        route = []
        for item in route_data:
            if type(item) is not dict or set(item) != {'node_id','host','port','public_key'}:
                raise ValueError('incorrect pinned tunnel participant')
            c = Contact(bytes.fromhex(item['node_id']), item['host'], item['port'])
            key = bytes.fromhex(item['public_key'])
            if not verify_node_id(c.node_id, key):
                raise ValueError('NodeID/public key mismatch in pinned route')
            route.append((c,key))
        if route[0][0].node_id != node.identity.node_id:
            raise ValueError('route must start at local source')
        target_id = bytes.fromhex(request['destination_id'])
        route.append(node.resolve_destination(target_id))
        # Replacement pool is NOT sent by the controller. It is discovered by
        # this worker through the ordinary DHT and authenticated TLS requests.
        manager = DHTResilientTunnel(node, route, ttl_seconds=120,
                                     max_hops=3, discovery_queries=15)
        session = manager.open()
        node._stage6_tunnel = manager
        return {'tunnel_id':str(session.route.tunnel_id), 'state':session.state.value,
                'route':[c.node_id.hex() for c,k in manager.route],
                'destination_lookup':'get_record', 'discovery_mode':'DHT at recovery time'}
    if kind == 'tunnel_send':
        manager = getattr(node, '_stage6_tunnel', None)
        if manager is None or manager.session is None:
            raise ValueError('open tunnel before sending')
        message = request['message']
        result = manager.send(message)
        return {'delivered':result['delivered'], 'ack_verified':result['ack_verified'],
                'message_id':result['message_id'], 'tunnel_id':result['tunnel_id'],
                'hops':result['hops'], 'recovery_count':manager.recovery_count,
                'route':[c.node_id.hex() for c,k in manager.route],
                'discovery_reports':list(manager.discovery_reports)}
    if kind == 'tunnel_messages':
        tid = request['tunnel_id']
        messages = node.received_messages(tid)
        return {'count':len(messages), 'sha256':[hashlib.sha256(m.encode('utf-8')).hexdigest()
                                              for m in messages]}
    if kind == 'tunnel_status':
        manager = getattr(node, '_stage6_tunnel', None)
        return {'active':manager is not None and manager.session is not None,
                'tunnel_id':str(manager.session.route.tunnel_id) if manager and manager.session else None,
                'recovery_count':manager.recovery_count if manager else 0,
                'route':[c.node_id.hex() for c,k in manager.route] if manager else [],
                'events':manager.events() if manager else [],
                'discovery_reports':list(manager.discovery_reports) if manager else [],
                'reservations':list(node.tunnel_reservations())}
    if kind == 'tunnel_close':
        manager = getattr(node, '_stage6_tunnel', None)
        if manager is None:
            raise ValueError('no active stage6 tunnel')
        manager.close()
        node._stage6_tunnel = None
        return {'closed':True}
    if kind == 'shutdown':
        node.stop()
        return {'stopped': True}
    raise ValueError(f'Unsupported control command: {kind}')


def main() -> None:
    ap = argparse.ArgumentParser(description='Stage 6 independent DHT peer')
    ap.add_argument('--config', required=True)
    args = ap.parse_args()
    cfg = json.loads(Path(args.config).read_text(encoding='utf-8'))
    logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                        format='%(asctime)s %(levelname)s %(message)s')
    state_dir = Path(cfg['state_dir'])
    ident = load_or_create_identity(state_dir)
    creds = TlsCredentials(Path(cfg['cert_path']), Path(cfg['key_path']), Path(cfg['ca_path']))
    node = TunnelNode(ident, cfg['name'], host='127.0.0.1', port=cfg['port'],
                   k=cfg['k'], alpha=cfg['alpha'], timeout=cfg['timeout'],
                   tls_credentials=creds)
    node.start()
    logging.info('Node %s PID %s listening 127.0.0.1:%s', cfg['name'], __import__('os').getpid(), node.port)
    emit({'ready': True, 'name': cfg['name'], 'pid': __import__('os').getpid(),
          'port': node.port, 'node_id': ident.node_id.hex(),
          'public_key': ident.public_key_bytes.hex(), 'tls': 'TLSv1.3 mutual'})
    try:
        for raw in sys.stdin:
            if len(raw) > 65536:
                emit({'ok': False, 'error_type': 'ValueError', 'error': 'command too large'})
                continue
            try:
                request = json.loads(raw)
                started = time.perf_counter()
                response = execute(node, request)
                emit({'ok': True, 'result': response,
                      'elapsed_ms': round((time.perf_counter()-started)*1000, 3)})
                if request['command'] == 'shutdown':
                    break
            except Exception as exc:
                logging.exception('Control command failed')
                emit({'ok': False, 'error_type': type(exc).__name__, 'error': str(exc)})
    finally:
        node.stop()


if __name__ == '__main__':
    main()
