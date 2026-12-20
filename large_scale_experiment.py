"""Stage 5.6: measured 12–15 peer acceptance experiment, never a DHT node registry.

All peers retain only their bounded routing tables. Full membership is known
exclusively to the test orchestrator to choose targets and measure truth.
Private identities/CA keys are isolated in an OS temporary directory.
"""
from __future__ import annotations

import csv
import subprocess
import json
import random
import statistics
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from dht_records import make_node_record, record_key
from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf
from tunnel_network import TunnelNode
from tunnel_dht_recovery import DHTResilientTunnel
from bootstrap_topologies import contact_ids, snapshot


def validate_options(n: int, unknown_lookups: int, scheme: str, timeout: float) -> None:
    if type(n) is not int or not 12 <= n <= 15:
        raise ValueError('N must be 12..15 for the simplified acceptance run')
    if type(unknown_lookups) is not int or unknown_lookups < 30:
        raise ValueError('At least 30 initially unknown-target lookups are required')
    if scheme not in ('ring', 'star'):
        raise ValueError('Bootstrap scheme must be ring or star')
    if type(timeout) not in (int, float) or not 0.4 <= timeout <= 4:
        raise ValueError('RPC timeout must be between 0.4 and 4 seconds')


def bootstrap_pairs(n: int, scheme: str) -> list[tuple[int, int]]:
    """(child, single pinned seed). This is NOT a physical underlay graph."""
    if scheme == 'ring':
        return [(i, (i + 1) % n) for i in range(n)]
    if scheme == 'star':
        return [(i, 0) for i in range(1, n)]
    raise ValueError('Unsupported bootstrap graph')


def contact_total(nodes) -> int:
    return sum(node.routing.size() for node in nodes)


def bounded_fraction(nodes) -> float:
    return sum(node.routing.size() < len(nodes) - 1 for node in nodes) / len(nodes)


def probe_pair(nodes, origin: int, target: int, *, unknown_only: bool = False) -> dict:
    source, destination = nodes[origin], nodes[target]
    known_before = destination.identity.node_id in contact_ids(source)
    if unknown_only and known_before:
        raise ValueError('Target already known at the instant of lookup')
    row = source.lookup_node(destination.identity.node_id).as_dict()
    # The target cannot be the initial hop when it was absent from the table.
    intermediates = any(
        peer != destination.identity.node_id.hex()[:12]
        for round_peers in row['queried_by_round'] for peer in round_peers
    )
    return {'origin': source.name, 'destination': destination.name,
            'unknown_before': not known_before, 'intermediate_queried': intermediates,
            **row}


def convergence_rounds(nodes, *, max_rounds: int = 6) -> list[dict]:
    """Two consecutive >=95% successful rounds AND <=10% change in contacts.

    Each round uses the same orchestrator-selected offset targets; these are
    not injected into any participant routing table.
    """
    output = []
    prior = contact_total(nodes)
    streak = 0
    for iteration in range(1, max_rounds + 1):
        pairs = [(i, (i + len(nodes)//2) % len(nodes)) for i in range(len(nodes))]
        probes = [probe_pair(nodes, a, b) for a, b in pairs]
        current = contact_total(nodes)
        successful = sum(item['found'] for item in probes)
        success_rate = successful / len(probes)
        relative_change = abs(current - prior) / max(1, prior)
        qualifies = success_rate >= 0.95 and relative_change <= 0.10
        streak = streak + 1 if qualifies else 0
        output.append({'round': iteration, 'lookup_count': len(probes),
                       'successful': successful, 'success_rate': round(success_rate, 4),
                       'contacts_total': current, 'contact_change_ratio': round(relative_change, 4),
                       'qualifies': qualifies, 'consecutive_qualifying': streak,
                       'median_lookup_ms': round(statistics.median(x['elapsed_ms'] for x in probes), 3)})
        prior = current
        if streak >= 2:
            break
    return output


def unknown_lookup_suite(nodes, count: int, *, random_seed: int = 2026) -> tuple[list[dict], int]:
    """Select pairs deterministically; skip those no longer unknown BEFORE calling.

    Failed lookups are retained in the report and are never silently retried or
    swapped out for successful ones. Do not count already-known targets.
    """
    candidates = [(a, b) for a in range(len(nodes)) for b in range(len(nodes)) if a != b]
    random.Random(random_seed).shuffle(candidates)
    output = []
    for a, b in candidates:
        if len(output) >= count:
            break
        if nodes[b].identity.node_id in contact_ids(nodes[a]):
            continue
        output.append(probe_pair(nodes, a, b, unknown_only=True))
    return output, len(candidates)


def restore_services_before_seed_failure(nodes, prior_failures) -> list[str]:
    """Isolate the seed-only fault scenario from earlier keeper/relay outages.

    This restarts a stopped TCP service on the SAME in-memory node. It does not
    model a new process or recover DHT records from disk. The report explicitly
    records the restart and the surviving replica count.
    """
    recovered = []
    seen = set()
    for peer in prior_failures:
        if peer is None or id(peer) in seen:
            continue
        seen.add(id(peer))
        if peer._server is None:
            peer.start()
            recovered.append(peer.name)
    return recovered


def _node_path(node):
    return {'name': node.name, 'node_id': node.identity.node_id.hex(),
            'port': node.port, 'contacts': snapshot(node)}


def run_experiment(*, n: int = 15, unknown_lookups: int = 30,
                   scheme: str = 'ring', timeout: float = 0.8,
                   random_seed: int = 2026,
                   include_tunnel: bool = True,
                   identity_root: str | Path | None = None) -> dict:
    validate_options(n, unknown_lookups, scheme, timeout)
    names = [f'N{i:02d}' for i in range(n)]
    try:
        revision = subprocess.run(['git','-C',str(Path(__file__).resolve().parent),'rev-parse','--short','HEAD'],
                                  capture_output=True,text=True,timeout=3).stdout.strip() or None
    except (FileNotFoundError, subprocess.TimeoutExpired):
        revision = None
    report = {'experiment': 'stage5_6_large_scale_tls_acceptance',
              'created_utc': datetime.now(timezone.utc).isoformat(),
              'N': n, 'k': 3, 'alpha': 3, 'replicas': 3, 'scheme': scheme,
              'timeout_seconds': timeout, 'random_seed': random_seed, 'code_revision': revision,
              'bootstrap_graph_not_underlay': True, 'tls': 'TLSv1.3 mutual',
              'unknown_target_requested': unknown_lookups,
              'orchestrator_only_complete_directory': True,
              'success': False, 'failures': [], 'phases': {}, 'nodes': []}
    nodes: list[TunnelNode] = []
    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix='p2p_large_private_') as private:
        try:
            root = Path(private)
            ca, key = ensure_demo_ca(root / 'ca')
            for name in names:
                state = (Path(identity_root) if identity_root is not None else root) / name
                identity = load_or_create_identity(state)
                creds = issue_demo_leaf(identity, state / 'identity.pem', name,
                                        ca, key, root / 'certs' / f'{name}.pem')
                node = TunnelNode(identity, name, timeout=timeout, tls_credentials=creds)
                node.start()
                nodes.append(node)
            report['phases']['initial_counts'] = {node.name: node.routing.size() for node in nodes}
            pairs = bootstrap_pairs(n, scheme)
            joins = []
            for origin, target in pairs:
                left, seed = nodes[origin], nodes[target]
                t0 = time.perf_counter()
                stats = left.join([(seed.host, seed.port, seed.identity.node_id,
                                    seed.identity.public_key_bytes)])
                joins.append({'source': left.name, 'seed': seed.name,
                              'join_ms': round((time.perf_counter()-t0)*1000, 3), **stats})
            report['phases']['bootstrap'] = {'links': [(names[a], names[b]) for a,b in pairs],
                                             'joins': joins}
            report['phases']['routing_after_join'] = [_node_path(node) for node in nodes]
            rounds = convergence_rounds(nodes)
            converged = len(rounds) >= 2 and rounds[-1]['consecutive_qualifying'] >= 2
            report['phases']['convergence'] = {'rounds': rounds, 'converged': converged,
                                               'cold_convergence_ms': round((time.perf_counter()-start)*1000, 3) if converged else None}
            samples, candidate_count = unknown_lookup_suite(nodes, unknown_lookups, random_seed=random_seed)
            report['phases']['unknown_lookups'] = {'candidates_total': candidate_count,
                 'requested': unknown_lookups, 'collected': len(samples), 'items': samples,
                 'successful': sum(x['found'] for x in samples),
                 'multihop_successes': sum(x['found'] and x['iterations']>=2 and x['intermediate_queried'] for x in samples),
                 'median_ms': round(statistics.median(x['elapsed_ms'] for x in samples),3) if samples else None,
                 'mean_rpc': round(statistics.mean(x['rpc_count'] for x in samples),3) if samples else None,
                 'mean_iterations': round(statistics.mean(x['iterations'] for x in samples),3) if samples else None}
            report['phases']['routing_final'] = [_node_path(node) for node in nodes]
            fraction = bounded_fraction(nodes)
            report['phases']['nondegeneracy'] = {'fraction_not_full': round(fraction,4),
                'fraction_threshold_met': fraction>=0.8,
                'unknown_30_with_intermediate': len(samples)>=30 and all(x['found'] and x['iterations']>=2 and x['intermediate_queried'] for x in samples),
                'k_bucket_limit_respected': all(len(contents)<=3 for nd in nodes for contents in nd.routing.bucket_contents().values())}

            owner = nodes[-1]
            record = make_node_record(owner.identity, [{'host':owner.host,'port':owner.port}], 1, ttl=180)
            recordkey = record_key(owner.identity.node_id)
            placed = owner.store_replicated(record)
            keepers = [nd for nd in nodes if nd.record_store.get(recordkey) is not None]
            readers = [nd for nd in nodes if nd not in keepers]
            if not readers or len(keepers)<3:
                raise RuntimeError('Could not establish three verified DHT replicas')
            reader = readers[0]
            first_read = reader.lookup_value(recordkey)
            # Stop keeper that is neither relay B nor origin/destination used later.
            avoid = {nodes[0],nodes[1],nodes[2],nodes[3], owner}
            downkeeper = next((nd for nd in keepers if nd not in avoid), None)
            if downkeeper is None:
                downkeeper = next((nd for nd in keepers if nd not in {owner,nodes[0],nodes[1],nodes[2],nodes[3]}), None)
            if downkeeper is not None:
                downkeeper.stop()
                read_after = reader.lookup_value(recordkey)
            else:
                read_after = None
            report['phases']['replication'] = {
                'store': placed.as_dict(), 'keepers': [nd.name for nd in keepers],
                'reader': reader.name, 'before': first_read.as_dict(),
                'failed_keeper': downkeeper.name if downkeeper else None,
                'after': read_after.as_dict() if read_after else None,
                'remote_rpc_after_failure': read_after.rpc_count if read_after else 0,
            }
            if include_tunnel:
                source, failed_relay, rel2, destination = nodes[:4]
                route = [(nd.contact, nd.identity.public_key_bytes)
                         for nd in (source,failed_relay,rel2,destination)]
                manager = DHTResilientTunnel(source, route, ttl_seconds=90,max_hops=3)
                t0 = time.perf_counter()
                first_tunnel = manager.open()
                build_ms = (time.perf_counter()-t0)*1000
                t0 = time.perf_counter()
                sent_initial = manager.send('Большая сеть: сообщение до отказа')
                delivery_ms = (time.perf_counter()-t0)*1000
                # 30 measured deliveries through the SAME active route, with
                # end-to-end authenticated ACK; no plaintext is exported.
                deliveries_ms = []
                for index in range(30):
                    tick = time.perf_counter()
                    observed = manager.send(f'Контрольное сообщение {index + 1}')
                    deliveries_ms.append(round((time.perf_counter()-tick)*1000,3))
                    if not observed['ack_verified']:
                        raise RuntimeError(f'Active tunnel message {index + 1} not acknowledged')
                failed_relay.stop()
                t0 = time.perf_counter()
                sent_after = manager.send('Большая сеть: сообщение после отказа')
                recovery_ms = (time.perf_counter()-t0)*1000
                new_route = [next(nd.name for nd in nodes if nd.identity.node_id == peer[0].node_id)
                             for peer in manager.route]
                new_id = sent_after['tunnel_id']
                received = destination.received_messages(new_id) == ['Большая сеть: сообщение после отказа']
                forwarded = all(not nodes[names.index(x)].received_messages(new_id) for x in new_route[1:-1])
                manager.close()
                cleared = all(new_id not in nd.tunnel_reservations() for nd in nodes if nd._server is not None)
                report['phases']['tunnel'] = {'initial_route': [x.name for x in (source,failed_relay,rel2,destination)],
                    'replacement_route': new_route, 'new_tunnel_id': new_id != str(first_tunnel.route.tunnel_id),
                    'initial_ack': sent_initial['ack_verified'], 'recovery_ack': sent_after['ack_verified'],
                    'delivered_after_failure': received, 'relays_have_no_plaintext': forwarded,
                    'build_ms': round(build_ms,3), 'active_delivery_ms': round(delivery_ms,3),
                    'active_delivery_observations_ms': deliveries_ms,
                    'active_delivery_count':len(deliveries_ms),
                    'active_delivery_median_ms':round(statistics.median(deliveries_ms),3),
                    'recovery_delivery_ms':round(recovery_ms,3),
                    'discovery': manager.discovery_reports[-1] if manager.discovery_reports else None,
                    'replacement_closed': cleared}
            # Separate the seed failure from the earlier replica and relay tests.
            # Without this reset, a star test can lose all 3 replicas (keeper,
            # relay, and seed), while ring loses fewer distinct machines.
            # Restarting the same in-memory service retains its record store;
            # this is an isolated availability test, NOT a process-crash test.
            prior_failures = [downkeeper]
            if include_tunnel:
                prior_failures.append(nodes[1])  # failed tunnel relay
            restored = restore_services_before_seed_failure(nodes, prior_failures)
            keepers_before_seed = [nd.name for nd in keepers
                                   if nd._server is not None and nd.record_store.get(recordkey) is not None]
            live_before_seed = [nd.name for nd in nodes if nd._server is not None]
            seed_node = nodes[1] if scheme == 'ring' else nodes[0]
            if seed_node._server is None:
                raise RuntimeError('Seed must be running at start of isolated seed test')
            seed_node.stop()
            seed_down = seed_node._server is None
            surviving = [nd for nd in nodes if nd._server is not None]
            keepers_after_seed = [nd.name for nd in keepers
                                  if nd._server is not None and nd.record_store.get(recordkey) is not None]
            # Ring: N00 should be able to search after its seed N01 goes away.
            # Star: N04 is a leaf originally bootstrapped via the seed N00.
            lookup_source = nodes[0] if scheme == 'ring' else nodes[4]
            if lookup_source._server is None:
                lookup_source = surviving[0]
            lookup_target = next(nd for nd in surviving if nd is not lookup_source)
            lookup_after_seed = lookup_source.lookup_node(lookup_target.identity.node_id)
            read_source = next((nd for nd in surviving if nd not in keepers), None)
            value_after_seed = read_source.lookup_value(recordkey) if read_source else None
            report['phases']['seed_failure'] = {
                'scenario': 'seed_only_after_service_recovery',
                'in_memory_restart_not_process_crash': True,
                'restored_prior_services': restored,
                'live_nodes_before_seed': live_before_seed,
                'live_replica_holders_before_seed': keepers_before_seed,
                'live_replica_holders_after_seed': keepers_after_seed,
                'seed': seed_node.name, 'seed_stopped': seed_down,
                'lookup_source': lookup_source.name, 'lookup_target': lookup_target.name,
                'value_reader': read_source.name if read_source else None,
                'find_node': lookup_after_seed.as_dict(),
                'find_value': value_after_seed.as_dict() if value_after_seed else None}
            report['nodes'] = [_node_path(nd) for nd in nodes]
            checks = {
                'converged': converged,
                'less_than_n_minus_one_at_least_80_percent':fraction>=0.8,
                'thirty_unknown_multihop_lookups':len(samples)>=unknown_lookups and
                      all(x['found'] and x['iterations']>=2 and x['intermediate_queried'] for x in samples),
                'bucket_capacity_respected':report['phases']['nondegeneracy']['k_bucket_limit_respected'],
                'three_replicas_store':placed.succeeded and len(keepers)==3,
                'remote_find_value_before_failure':first_read.found and first_read.rpc_count>0,
                'remote_find_value_after_keeper_failure': bool(read_after and read_after.found and read_after.rpc_count>0),
                'isolated_seed_only_one_node_down': len(live_before_seed)==n and len(surviving)==n-1,
                'two_or_more_replicas_live_after_seed': len(keepers_after_seed)>=2,
                'seed_failure_fnd_node':seed_down and lookup_after_seed.found,
                'seed_failure_fnd_value':seed_down and bool(value_after_seed and value_after_seed.found and value_after_seed.rpc_count>0),
            }
            if include_tunnel:
                tun = report['phases']['tunnel']
                checks.update({'tunnel_message_before':tun['initial_ack'],
                               'tunnel_rerouted_to_new_id':tun['new_tunnel_id'],
                               'tunnel_after_delivery':tun['recovery_ack'] and tun['delivered_after_failure'],
                               'relays_no_plaintext':tun['relays_have_no_plaintext'],
                               'tunnel_destroy_clears':tun['replacement_closed'],
                               'thirty_active_deliveries': tun['active_delivery_count'] >= 30})
            report['checks'] = checks
            report['success'] = all(checks.values())
            report['failures'] = [key for key, value in checks.items() if not value]
        except Exception as exc:
            report['failures'].append(f'{type(exc).__name__}: {exc}')
            report['success'] = False
        finally:
            for nd in nodes:
                try: nd.stop()
                except Exception: pass
            report['duration_ms'] = round((time.perf_counter()-start)*1000,3)
    return report


def save_report(report: dict, folder: str | Path) -> Path:
    base = Path(folder)
    base.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    destination = base / f'large_scale_{report["scheme"]}_{report["N"]}_{timestamp}'
    destination.mkdir(exist_ok=False)
    (destination/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    rows = report.get('phases',{}).get('unknown_lookups',{}).get('items',[])
    with (destination/'unknown_lookups.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields = ['origin','destination','unknown_before','found','intermediate_queried',
                  'iterations','rpc_count','elapsed_ms','errors']
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore')
        writer.writeheader()
        for row in rows:
            item = {k:row.get(k) for k in fields}
            item['errors'] = '|'.join(item['errors'] or [])
            writer.writerow(item)
    with (destination/'routing_tables.csv').open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['name', 'node_id', 'contact_count', 'bucket_index', 'bucket_count'])
        for entry in report.get('phases',{}).get('routing_final',[]):
            occupancy = entry['contacts']['bucket_occupancy']
            for idx, count in occupancy.items():
                writer.writerow([entry['name'], entry['node_id'],
                                 entry['contacts']['contact_count'], idx, count])
    observations = report.get('phases',{}).get('tunnel',{}).get('active_delivery_observations_ms',[])
    with (destination/'message_delivery.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.writer(f)
        writer.writerow(['observation','elapsed_ms','ack_verified'])
        for index, ms in enumerate(observations,1):
            writer.writerow([index,ms,True])
    with (destination/'summary.csv').open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['metric','value'])
        d = report.get('phases',{})
        values = {
            'success': report['success'],
            'nodes': report['N'], 'scheme': report['scheme'],
            'duration_ms':report.get('duration_ms'),
            'converged': d.get('convergence',{}).get('converged'),
            'cold_convergence_ms':d.get('convergence',{}).get('cold_convergence_ms'),
            'unknown_lookups':d.get('unknown_lookups',{}).get('collected'),
            'unknown_success':d.get('unknown_lookups',{}).get('successful'),
            'unknown_multihop':d.get('unknown_lookups',{}).get('multihop_successes'),
            'median_lookup_ms':d.get('unknown_lookups',{}).get('median_ms'),
            'mean_lookup_rpc':d.get('unknown_lookups',{}).get('mean_rpc'),
            'mean_lookup_iterations':d.get('unknown_lookups',{}).get('mean_iterations'),
            'fraction_not_full':d.get('nondegeneracy',{}).get('fraction_not_full'),
            'store_acks':d.get('replication',{}).get('store',{}).get('ack_count'),
            'tunnel_build_ms':d.get('tunnel',{}).get('build_ms'),
            'tunnel_delivery_ms':d.get('tunnel',{}).get('active_delivery_ms'),
            'active_delivery_count':d.get('tunnel',{}).get('active_delivery_count'),
            'active_delivery_median_ms':d.get('tunnel',{}).get('active_delivery_median_ms'),
            'tunnel_recovery_delivery_ms':d.get('tunnel',{}).get('recovery_delivery_ms'),
        }
        for metric,value in values.items():
            if value is not None:
                writer.writerow([metric,value])
    return destination
