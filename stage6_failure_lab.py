"""Stage 6.2 -- failure-injection acceptance tests on independent TLS DHT processes.

Each invocation starts a NEW set of processes. A seed failure and a replica
failure are deliberately run as separate experiments, never accumulated.
The orchestrator uses the complete directory only to select test targets and
send control commands over private pipes. DHT RPCs use peers' actual TLS ports.
"""
from __future__ import annotations

import json
import random
import statistics
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from stage6_process_lab import (ManagedPeer, bootstrap_pairs,
                                make_peer_configs, validate, _get_git_version)

FAILURES = ('seed', 'keeper')


def validate_failure(n: int, scheme: str, failure: str, timeout: float) -> None:
    validate(n, scheme, 30, timeout)
    if failure not in FAILURES:
        raise ValueError('failure must be seed or keeper')


def initial_seed_index(scheme: str) -> int:
    """The seed whose failure we explicitly test (same role per bootstrap graph)."""
    if scheme == 'star':
        return 0
    if scheme == 'ring':
        return 1  # N00 initially bootstraps through N01
    raise ValueError('unknown scheme')


def choose_reader(peers: list[ManagedPeer], keeper_ids: set[str], excluded: set[int],
                  *, random_seed: int) -> int:
    """Pick a running non-holder, so FIND_VALUE must travel over the network."""
    eligible = [i for i, peer in enumerate(peers)
                if i not in excluded and peer.p.poll() is None
                and peer.ready['node_id'] not in keeper_ids]
    if not eligible:
        raise RuntimeError('No live non-holder reader to test remote FIND_VALUE')
    return random.Random(random_seed).choice(eligible)


def choose_unknown_target(peers: list[ManagedPeer], reader: int, down: int) -> int:
    known = set(peers[reader].call('status')['known_node_ids'])
    eligible = [i for i,p in enumerate(peers) if i not in (reader, down)
                and p.p.poll() is None and p.ready['node_id'] not in known]
    if not eligible:
        raise RuntimeError('No unknown live target for FIND_NODE after seed shutdown')
    return eligible[0]


def run(n: int, scheme: str, failure: str, timeout: float, output: Path,
        *, random_seed: int = 2026) -> tuple[dict, Path]:
    validate_failure(n, scheme, failure, timeout)
    if type(random_seed) is not int:
        raise ValueError('random_seed must be int')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
    folder = output / f'stage6_failure_{failure}_{scheme}_{n}_{stamp}_{uuid.uuid4().hex[:6]}'
    folder.mkdir(parents=True, exist_ok=False)
    began = time.perf_counter()
    report: dict[str, Any] = {
        'experiment': 'stage6_independent_process_failure',
        'started_utc': datetime.now(timezone.utc).isoformat(),
        'N': n, 'k': 3, 'alpha': 3, 'R': 3, 'failure': failure,
        'scheme': scheme, 'timeout_seconds': timeout, 'random_seed': random_seed,
        'code_revision': _get_git_version(), 'independent_os_processes': True,
        'private_keys_exported': False, 'controller_is_not_a_p2p_directory': True,
        'isolated_failure': True, 'checks': {}, 'phases': {}, 'errors': [], 'success': False,
    }
    peers: list[ManagedPeer] = []
    try:
        with tempfile.TemporaryDirectory(prefix='p2p_stage6_failure_private_') as private_dir:
            cfgs = make_peer_configs(Path(private_dir), n, timeout)
            for info in cfgs:
                peer = ManagedPeer(info['config_path'],
                                   folder / f"{info['name']}_events.jsonl",
                                   folder / f"{info['name']}_stderr.log")
                peers.append(peer)
                if (peer.ready['node_id'], peer.ready['port']) != (info['node_id'], info['port']):
                    raise RuntimeError(f"Startup identity mismatch {info['name']}")
            report['phases']['processes'] = [
                {'name':p.ready['name'], 'pid':p.p.pid,
                 'port':p.ready['port'], 'node_id':p.ready['node_id']}
                for p in peers]
            report['checks']['unique_pids'] = len({p.p.pid for p in peers}) == n
            report['checks']['unique_ports'] = len({p.ready['port'] for p in peers}) == n
            report['checks']['unique_node_ids'] = len({p.ready['node_id'] for p in peers}) == n
            joins = []
            for i,si in bootstrap_pairs(n, scheme):
                seed = peers[si].ready
                t0 = time.perf_counter()
                r = peers[i].call('join', seeds=[{'host':'127.0.0.1',
                    'port':seed['port'], 'node_id':seed['node_id'],
                    'public_key':seed['public_key']}])
                joins.append({'origin':peers[i].ready['name'],
                              'seed':seed['name'], 'elapsed_ms':round((time.perf_counter()-t0)*1000,3),
                              'result':r})
            report['phases']['bootstrap'] = joins
            # Refresh by network lookup; no participant directory sent to workers.
            for _ in range(3):
                for i,p in enumerate(peers):
                    target = peers[(i+n//2)%n].ready['node_id']
                    p.call('lookup_node',target=target)
            # Select signed record publisher and let its separate process sign and STORE it.
            owner_index = n//2
            pub = peers[owner_index].call('publish_record', sequence_number=1)
            placement = pub['placement']
            report['phases']['replication'] = pub
            keeper_ids = [x['node_id'] for x in placement['selected']]
            ack_count = sum(bool(x['ack']) for x in placement['acknowledgements'])
            report['checks']['replicated_three'] = (len(keeper_ids)==3 and
                len(set(keeper_ids))==3 and ack_count==3 and placement['succeeded'])
            if not report['checks']['replicated_three']:
                raise RuntimeError('Cannot inject isolated failure without 3 confirmed replicas')
            id_to_idx = {p.ready['node_id']:i for i,p in enumerate(peers)}
            if failure == 'seed':
                victim_index = initial_seed_index(scheme)
            else:
                # Choose a confirmed replica holder so R=3 -> surviving R>=2.
                acknowledged = [x['node_id'] for x in placement['acknowledgements'] if x['ack']]
                victim_index = id_to_idx[acknowledged[0]]
            victim = peers[victim_index]
            holder_set = set(keeper_ids)
            reader_index = choose_reader(peers, holder_set,
                            {victim_index, owner_index}, random_seed=random_seed)
            reader = peers[reader_index]
            # Sanity baseline remote lookup before shutting anything down.
            before = reader.call('lookup_value', key=pub['key'])
            report['phases']['before_failure'] = {'reader':reader.ready['name'], 'result':before}
            report['checks']['baseline_remote_read'] = bool(before['found'] and before['rpc_count']>0)
            if not report['checks']['baseline_remote_read']:
                raise RuntimeError('Baseline remote FIND_VALUE failed before injection')
            # Prepare an unknown-to-reader target for the seed scenario, if possible.
            target_index = None
            if failure == 'seed':
                target_index = choose_unknown_target(peers, reader_index, victim_index)
            victim_pid = victim.p.pid
            victim.kill()  # actual OS process termination, not a local DHTNode.stop()
            report['phases']['failure_injection'] = {
                'victim_name':victim.ready['name'], 'victim_pid':victim_pid,
                'victim_node_id':victim.ready['node_id'],
                'holder':victim.ready['node_id'] in holder_set,
                'killed':victim.p.poll() is not None,
                'reader':reader.ready['name'],
                'live_holder_names': [peers[id_to_idx[h]].ready['name'] for h in keeper_ids
                                      if peers[id_to_idx[h]].p.poll() is None]
            }
            report['checks']['process_killed'] = victim.p.poll() is not None
            report['checks']['others_running'] = all(p.p.poll() is None
                                                     for i,p in enumerate(peers) if i!=victim_index)
            after = reader.call('lookup_value', key=pub['key'])
            report['phases']['after_failure_value'] = after
            report['checks']['remote_value_survives'] = (after['found'] and after['rpc_count']>0
                                                       and after['record_sequence']==1)
            if failure == 'seed':
                assert target_index is not None
                target = peers[target_index].ready
                looked = reader.call('lookup_node', target=target['node_id'])
                report['phases']['after_failure_node'] = {'target':target['name'],
                    'unknown_before':True,'result':looked}
                report['checks']['unknown_node_survives'] = looked['found'] and looked['rpc_count']>0
            else:
                report['checks']['two_live_replicas'] = sum(
                    peers[id_to_idx[h]].p.poll() is None for h in keeper_ids) >= 2
    except Exception as exc:
        report['errors'].append(f'{type(exc).__name__}: {exc}')
    finally:
        for p in reversed(peers):
            try:
                p.close()
            except Exception as exc:
                report['errors'].append(f'cleanup: {type(exc).__name__}: {exc}')
        report['success'] = bool(report['checks']) and all(report['checks'].values()) and not report['errors']
        report['elapsed_ms'] = round((time.perf_counter()-began)*1000,3)
        report['ended_utc'] = datetime.now(timezone.utc).isoformat()
        (folder/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
        (folder/'manifest.json').write_text(json.dumps({
            k:report.get(k) for k in ('experiment','started_utc','N','scheme','failure',
                'k','alpha','R','timeout_seconds','random_seed','code_revision','independent_os_processes')},
            ensure_ascii=False,indent=2),encoding='utf-8')
    return report,folder
