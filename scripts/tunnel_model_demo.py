"""Run: py -m scripts.tunnel_model_demo — Stage 5.1 LOCAL MODEL ONLY."""
from __future__ import annotations

import json
import tempfile
from datetime import datetime
from pathlib import Path

from identity import load_or_create_identity
from tunnel_model import TunnelRoute, TunnelSession, TunnelState


def main():
    # Temporary identities are real Ed25519 keys, but there are NO network sockets.
    with tempfile.TemporaryDirectory(prefix='coursework_tunnel_model_') as state_dir:
        identities = {name: load_or_create_identity(Path(state_dir) / name)
                      for name in 'ABCDE'}
        source = identities['A'].node_id
        target = identities['D'].node_id
        b = identities['B'].node_id
        c = identities['C'].node_id
        e = identities['E'].node_id
        old_route = TunnelRoute.create([source, b, c, target], max_hops=3, ttl_seconds=120)
        session = TunnelSession(old_route)
        print('1) Route A -> B -> C -> D (2 distinct relays)')
        print('   tunnel_id:', old_route.tunnel_id)
        print('   hops:', old_route.hop_count, '| max_hops:', old_route.max_hops,
              '| TTL:', old_route.ttl_seconds, 'seconds')
        print('   Initial state:', session.state.value)
        print('2) Simulated relay acknowledgements (NOT network RPC):')
        print('   B ->', session.confirm_relay(b).value)
        print('   C ->', session.confirm_relay(c).value)
        assert session.state == TunnelState.ACTIVE
        print('3) Simulated B failure ->', session.fail_relay(b).value)
        assert session.state == TunnelState.DEGRADED
        print('   Close old tunnel:', session.begin_close().value, '->', session.finish_close().value)

        replacement = TunnelRoute.create([source, e, c, target], max_hops=3, ttl_seconds=120)
        new_session = TunnelSession(replacement)
        new_session.confirm_relay(e)
        new_session.confirm_relay(c)
        print('4) Manually planned replacement route A -> E -> C -> D')
        print('   New tunnel_id differs:', replacement.tunnel_id != old_route.tunnel_id)
        print('   Replacement state:', new_session.state.value)
        report = {
            'experiment': 'stage5_tunnel_model_only',
            'implementation_scope': 'local_route_model_and_simulated_acknowledgements',
            'actual_network_relay': False,
            'actual_tls_relay': False,
            'end_to_end_encryption': False,
            'automatic_rebuild': False,
            'first': session.summary(),
            'replacement': new_session.summary(),
            'warnings': [
                'No real CREATE/CREATED exchange; confirmations are local method calls',
                'No RELAY payload or end-to-end cryptographic protection yet',
                'No automatic rerouting after failure yet',
            ]
        }
        results = Path('results')
        results.mkdir(exist_ok=True)
        output = results / ('tunnel_model_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.json')
        output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        print('SUCCESS: validated route, tunnel_id, TTL/max_hops and state transitions.')
        print('Results saved to:', output.resolve())
        print('NOTE: This is NOT a real network tunnel; no TLS relay or E2E delivery yet.')


if __name__ == '__main__':
    main()
