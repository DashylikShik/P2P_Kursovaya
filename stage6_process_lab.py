"""Stage 6.1: independent-process, reproducible mTLS Kademlia acceptance lab.

Only the experiment controller has the complete experiment participant directory.
DHT peers receive ONLY their own credentials and pinned bootstrap contacts.
They use normal TLS-protected PING/FIND_NODE; no directory lookup fallback.
"""
from __future__ import annotations

import csv
import json
import os
import queue
import random
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from identity import load_or_create_identity
from tls_channel import ensure_demo_ca, issue_demo_leaf


SCHEMES = ('star', 'ring')


def validate(n: int, scheme: str, lookups: int, timeout: float) -> None:
    if type(n) is not int or n not in (12, 13, 14, 15):
        raise ValueError('N must be between 12 and 15')
    if scheme not in SCHEMES:
        raise ValueError('scheme must be star or ring')
    if type(lookups) is not int or lookups < 30:
        raise ValueError('lookups must be at least 30')
    if type(timeout) not in (int, float) or not 0.4 <= timeout <= 5.0:
        raise ValueError('timeout must be between 0.4 and 5 seconds')


def bootstrap_pairs(n: int, scheme: str) -> list[tuple[int, int]]:
    if scheme == 'star':
        return [(i, 0) for i in range(1, n)]
    if scheme == 'ring':
        return [(i, (i + 1) % n) for i in range(n)]
    raise ValueError('unknown scheme')


def reserve_ephemeral_port(occupied: set[int] | None = None) -> int:
    occupied = occupied or set()
    for _ in range(30):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        if port not in occupied:
            return port
    raise RuntimeError('No unique loopback port found')


class ManagedPeer:
    def __init__(self, cfg_path: Path, events: Path, stderr_path: Path, *, boot_timeout: float = 20):
        self.events = events.open('w', encoding='utf-8', newline='\n')
        self.stderr_file = stderr_path.open('w', encoding='utf-8', newline='\n')
        self.p = subprocess.Popen([sys.executable, '-u', '-m', 'scripts.stage6_node_worker',
                                   '--config', str(cfg_path)],
                                  cwd=str(Path(__file__).resolve().parent),
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=self.stderr_file,
                                  encoding='utf-8', errors='replace', bufsize=1)
        self.queue: queue.Queue[dict] = queue.Queue()
        self._lock = threading.Lock()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        try:
            hello = self.queue.get(timeout=boot_timeout)
            if not hello.get('ready'):
                raise RuntimeError(f'Peer boot failed: {hello}')
        except Exception:
            self.kill()
            raise
        self.ready = hello
        self._record('ready', {}, hello)

    def _read(self) -> None:
        for raw in self.p.stdout:
            try:
                self.queue.put(json.loads(raw))
            except json.JSONDecodeError:
                self.queue.put({'ok': False, 'error': f'Invalid worker response: {raw[:100]}'})

    def _record(self, operation: str, args: dict, response: dict) -> None:
        self.events.write(json.dumps({'at_utc': datetime.now(timezone.utc).isoformat(),
                                      'operation': operation, 'arguments': args,
                                      'response': response}, ensure_ascii=False) + '\n')
        self.events.flush()

    def call(self, cmd: str, *, wait: float = 45.0, **kwargs: Any) -> dict:
        with self._lock:
            if self.p.poll() is not None:
                raise RuntimeError(f'Peer PID {self.p.pid} exited with code {self.p.returncode}')
            request = {'command': cmd, **kwargs}
            assert self.p.stdin is not None
            self.p.stdin.write(json.dumps(request, ensure_ascii=False) + '\n')
            self.p.stdin.flush()
            try:
                reply = self.queue.get(timeout=wait)
            except queue.Empty as err:
                raise TimeoutError(f'Peer PID {self.p.pid} control response timeout at {cmd}') from err
            self._record(cmd, request, reply)
            if not reply.get('ok'):
                raise RuntimeError(f'{cmd} failed at PID {self.p.pid}: {reply.get("error_type")}: {reply.get("error")}')
            return reply['result']

    def kill(self) -> None:
        if self.p.poll() is None:
            self.p.kill()  # bounded teardown of independent child process
            try:
                self.p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        # A terminated process closes its stdout pipe; let the reader exit.
        self._reader.join(timeout=0.5)
        for handle in (self.p.stdin, self.events, self.stderr_file):
            try:
                if handle is not None and not handle.closed:
                    handle.close()
            except OSError:
                pass
        if not self._reader.is_alive() and self.p.stdout is not None:
            self.p.stdout.close()

    def close(self) -> None:
        if self.p.poll() is None:
            self._record('process_terminated_by_controller', {}, {'pid': self.p.pid})
        self.kill()


def make_peer_configs(private: Path, n: int, timeout: float) -> list[dict]:
    """Create separated identities and leaf certificates outside tracked source tree."""
    ca_path, ca_key = ensure_demo_ca(private / 'ca')
    occupied: set[int] = set()
    configs = []
    for i in range(n):
        name = f'N{i:02d}'
        state = private / 'peers' / name
        identity = load_or_create_identity(state)
        cert_path = private / 'certs' / f'{name}.pem'
        creds = issue_demo_leaf(identity, state / 'identity.pem', name,
                                ca_path, ca_key, cert_path)
        port = reserve_ephemeral_port(occupied)
        occupied.add(port)
        cfg = {'name': name, 'port': port, 'k': 3, 'alpha': 3, 'timeout': timeout,
               'state_dir': str(state), 'cert_path': str(creds.cert_path),
               'key_path': str(creds.key_path), 'ca_path': str(creds.ca_path)}
        cfg_path = private / 'configs' / f'{name}.json'
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding='utf-8')
        configs.append({'config_path': cfg_path, 'name': name, 'port': port,
                        'node_id': identity.node_id.hex(),
                        'public_key': identity.public_key_bytes.hex()})
    return configs


def _get_git_version() -> str | None:
    try:
        result = subprocess.run(['git', 'rev-parse', '--short', 'HEAD'],
                                cwd=Path(__file__).resolve().parent, capture_output=True,
                                text=True, timeout=3)
        return result.stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _save_csv(path: Path, records: list[dict], columns: list[str]) -> None:
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction='ignore')
        writer.writeheader()
        for row in records:
            writer.writerow({c: json.dumps(row[c], ensure_ascii=False) if isinstance(row.get(c), (list, dict)) else row.get(c) for c in columns})


def run(n: int, scheme: str, lookups: int, timeout: float, output: Path,
        *, random_seed: int = 2026) -> tuple[dict, Path]:
    validate(n, scheme, lookups, timeout)
    if type(random_seed) is not int:
        raise ValueError('random_seed must be an integer')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
    folder = output / f'stage6_process_{scheme}_{n}_{stamp}_{uuid.uuid4().hex[:6]}'
    folder.mkdir(parents=True, exist_ok=False)
    start = time.perf_counter()
    report: dict = {'experiment': 'stage6_independent_process_dht',
                    'started_utc': datetime.now(timezone.utc).isoformat(),
                    'N': n, 'k': 3, 'alpha': 3, 'R': 3, 'scheme': scheme,
                    'timeout_seconds': timeout, 'random_seed': random_seed,
                    'lookups_requested': lookups, 'code_revision': _get_git_version(),
                    'independent_os_processes': True,
                    'controller_is_not_a_p2p_directory': True,
                    'secret_keys_exported': False, 'success': False,
                    'checks': {}, 'errors': [], 'phases': {}}
    peers: list[ManagedPeer] = []
    try:
        # Private keys and CA signing key intentionally are never placed in the repository.
        with tempfile.TemporaryDirectory(prefix='p2p_stage6_private_') as private_dir:
            private = Path(private_dir)
            configs = make_peer_configs(private, n, timeout)
            for info in configs:
                peer = ManagedPeer(info['config_path'],
                                   folder / f"{info['name']}_events.jsonl",
                                   folder / f"{info['name']}_stderr.log")
                peers.append(peer)
                if (peer.ready['node_id'], peer.ready['port']) != (info['node_id'], info['port']):
                    raise RuntimeError(f"Startup identity mismatch for {info['name']}")
            report['phases']['processes'] = [
                {'name': p.ready['name'], 'pid': p.ready['pid'],
                 'port': p.ready['port'], 'node_id': p.ready['node_id'],
                 'tls': p.ready['tls']} for p in peers]
            report['checks']['unique_pids'] = len({p.p.pid for p in peers}) == n
            report['checks']['unique_ports'] = len({p.ready['port'] for p in peers}) == n
            report['checks']['unique_node_ids'] = len({p.ready['node_id'] for p in peers}) == n
            joins: list[dict] = []
            for i, seed_index in bootstrap_pairs(n, scheme):
                seed = peers[seed_index].ready
                t0 = time.perf_counter()
                result = peers[i].call('join', seeds=[{'host': '127.0.0.1',
                                 'port': seed['port'], 'node_id': seed['node_id'],
                                 'public_key': seed['public_key']}])
                joins.append({'origin': f'N{i:02d}', 'seed': seed['name'],
                              'elapsed_ms': round((time.perf_counter()-t0)*1000, 3), **result})
            report['phases']['bootstrap'] = joins
            # Convergence probes use only normal, authenticated network lookups.
            rounds: list[dict] = []
            prior_total = 0
            streak = 0
            for round_number in range(1, 7):
                successes = 0
                for i, peer in enumerate(peers):
                    target = peers[(i+n//2)%n].ready['node_id']
                    row = peer.call('lookup_node', target=target)
                    successes += bool(row['found'])
                snapshots = [p.call('status') for p in peers]
                total = sum(s['contact_count'] for s in snapshots)
                changed = abs(total-prior_total) / max(prior_total, 1)
                qualifies = successes / n >= .95 and changed <= .10
                streak = (streak+1) if qualifies else 0
                rounds.append({'round': round_number, 'successful': successes,
                               'contacts_total': total, 'contact_change_ratio': round(changed, 4),
                               'qualifies': qualifies})
                prior_total = total
                if streak >= 2:
                    break
            report['phases']['convergence'] = rounds
            report['checks']['converged'] = streak >= 2
            report['convergence_elapsed_ms'] = (
                round((time.perf_counter()-start)*1000,3) if streak >= 2 else None)
            snapshots = [p.call('status') for p in peers]
            report['phases']['routing'] = [
                {'name': s['name'], 'pid': s['pid'], 'port': s['port'],
                 'contact_count': s['contact_count'], 'buckets': s['buckets']}
                for s in snapshots]
            bounded = sum(s['contact_count'] < n-1 for s in snapshots) / n
            report['checks']['at_least_80pct_nonfull'] = bounded >= 0.8
            report['fraction_nonfull'] = round(bounded, 4)
            candidates = [(a, b) for a in range(n) for b in range(n) if a != b]
            random.Random(random_seed).shuffle(candidates)
            outcomes: list[dict] = []
            for origin, target in candidates:
                if len(outcomes) >= lookups:
                    break
                snapshot = peers[origin].call('status')
                tid = peers[target].ready['node_id']
                if tid in snapshot['known_node_ids']:
                    continue
                looked = peers[origin].call('lookup_node', target=tid)
                queried = [p for rd in looked.get('queried_by_round', []) for p in rd]
                intermediate = any(p != tid[:12] for p in queried)
                outcomes.append({'origin': snapshot['name'], 'destination': peers[target].ready['name'],
                                 'unknown_before': True, 'intermediate_queried': intermediate,
                                 **looked})
            report['phases']['lookups'] = outcomes
            good = sum(bool(x['found']) and x['intermediate_queried'] and x['iterations']>=2 for x in outcomes)
            report['checks']['30_unknown_multihop'] = len(outcomes) >= lookups and good == len(outcomes)
            report['lookups_collected'] = len(outcomes)
            report['lookups_successful_multihop'] = good
            report['mean_rpc'] = round(statistics.mean(o['rpc_count'] for o in outcomes), 3) if outcomes else None
            report['mean_lookup_ms'] = round(statistics.mean(o['elapsed_ms'] for o in outcomes), 3) if outcomes else None
            report['checks']['all_processes_alive'] = all(p.p.poll() is None for p in peers)
    except Exception as exc:
        report['errors'].append(f'{type(exc).__name__}: {exc}')
    finally:
        for peer in reversed(peers):
            try:
                peer.close()
            except Exception as exc:
                report['errors'].append(f'cleanup: {type(exc).__name__}: {exc}')
        report['elapsed_ms'] = round((time.perf_counter()-start)*1000, 3)
        report['ended_utc'] = datetime.now(timezone.utc).isoformat()
        report['success'] = bool(report['checks']) and all(report['checks'].values()) and not report['errors']
        (folder / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        _save_csv(folder / 'lookups.csv', report['phases'].get('lookups', []),
                  ['origin','destination','unknown_before','found','intermediate_queried',
                   'rpc_count','iterations','elapsed_ms','errors','queried_by_round'])
        _save_csv(folder / 'routing.csv', report['phases'].get('routing', []),
                  ['name','pid','port','contact_count','buckets'])
        (folder / 'manifest.json').write_text(json.dumps({
            k: report.get(k) for k in ('experiment','started_utc','N','k','alpha','R','scheme',
            'timeout_seconds','random_seed','lookups_requested','code_revision','independent_os_processes')},
            ensure_ascii=False, indent=2), encoding='utf-8')
    return report, folder
