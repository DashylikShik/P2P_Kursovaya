"""Stage 6.3: kill a real relay process, recover a 2-relay E2E tunnel using DHT.

Controller has a complete setup directory but workers do not. It passes ONLY the
initial relay contacts and destination NodeID to source N00. New relay is independently discovered by
N00 over authenticated DHT RPC, with no global registry or prearranged backup.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from stage6_process_lab import ManagedPeer, bootstrap_pairs, make_peer_configs, validate, _get_git_version


def route_participants(peers: list[ManagedPeer], indices: tuple[int,...]=(0,1,2,3)) -> list[dict]:
    if len(set(indices)) != 4 or len(indices) != 4:
        raise ValueError('Four different source/relay/relay/destination indices are required')
    if any(type(x) is not int or x < 0 or x >= len(peers) for x in indices):
        raise ValueError('Out-of-range route index')
    return [{'host':'127.0.0.1', 'port':peers[i].ready['port'],
             'node_id':peers[i].ready['node_id'],
             'public_key':peers[i].ready['public_key']} for i in indices]


def route_names(node_ids: list[str], by_id: dict[str, ManagedPeer]) -> list[str]:
    return [by_id[nid].ready['name'] if nid in by_id else 'UNKNOWN' for nid in node_ids]


def validate_replacement(initial: list[str], recovered: list[str], failed_id: str) -> bool:
    return (len(initial)==len(recovered)==4 and
            len(set(recovered))==4 and
            recovered[0]==initial[0] and recovered[2:]==initial[2:] and
            recovered[1]!=initial[1] and failed_id not in recovered)


def run(n: int, scheme: str, timeout: float, output: Path, *, random_seed: int=2026) -> tuple[dict,Path]:
    validate(n,scheme,30,timeout)
    if type(random_seed) is not int:
        raise ValueError('random_seed must be int')
    stamp=datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
    folder=output/f'stage6_relay_{scheme}_{n}_{stamp}_{uuid.uuid4().hex[:6]}'
    folder.mkdir(parents=True,exist_ok=False)
    began=time.perf_counter()
    report:dict[str,Any]={
        'experiment':'stage6_independent_process_relay_recovery',
        'started_utc':datetime.now(timezone.utc).isoformat(),
        'N':n,'scheme':scheme,'k':3,'alpha':3,'R':3,'timeout_seconds':timeout,
        'random_seed':random_seed,'code_revision':_get_git_version(),
        'independent_os_processes':True,'tls':'TLSv1.3 mutual',
        'e2e_encryption':'X25519/HKDF/AES-GCM',
        'replacement_discovered_by_worker_dht':True,
        'secret_keys_exported':False,'success':False,'checks':{},'errors':[],'phases':{}
    }
    peers:list[ManagedPeer]=[]
    active_stage='startup'
    try:
        with tempfile.TemporaryDirectory(prefix='p2p_stage6_relay_private_') as private_dir:
            configs=make_peer_configs(Path(private_dir),n,timeout)
            for info in configs:
                peer=ManagedPeer(info['config_path'],folder/f"{info['name']}_events.jsonl",
                                 folder/f"{info['name']}_stderr.log")
                peers.append(peer)
                if (peer.ready['node_id'],peer.ready['port']) != (info['node_id'],info['port']):
                    raise RuntimeError(f"Startup identity mismatch {info['name']}")
            report['phases']['processes']=[{'name':p.ready['name'], 'pid':p.p.pid,
                'port':p.ready['port'],'node_id':p.ready['node_id']}
                for p in peers]
            report['checks']['unique_pids']=(len({p.p.pid for p in peers})==n)
            report['checks']['unique_ports']=(len({p.ready['port'] for p in peers})==n)
            report['checks']['unique_node_ids']=(len({p.ready['node_id'] for p in peers})==n)
            by_id={p.ready['node_id']:p for p in peers}
            active_stage='bootstrap'
            joins=[]
            for i,si in bootstrap_pairs(n,scheme):
                seed=peers[si].ready
                joined=peers[i].call('join',seeds=[{'host':'127.0.0.1','port':seed['port'],
                    'node_id':seed['node_id'],'public_key':seed['public_key']}])
                joins.append({'source':peers[i].ready['name'],'seed':seed['name'],'result':joined})
            report['phases']['bootstrap']=joins
            # Source N00 must have authenticated routing table knowledge of other
            # candidate peers before the failure; do not send a global directory.
            active_stage='refresh'
            for _ in range(3):
                for i,p in enumerate(peers):
                    p.call('lookup_node',target=peers[(i+n//2)%n].ready['node_id'])
            source,failed_relay,second_relay,dest=peers[:4]
            route=route_participants(peers)
            report['phases']['initial_route_names']=[p.ready['name'] for p in peers[:4]]
            active_stage='open_tunnel'
            publication=dest.call('publish_record',wait=65)
            report['phases']['destination_publication']=publication
            if publication['placement']['ack_count'] < 2:
                raise RuntimeError('Destination publication failed')
            opened=source.call('tunnel_open',route=route[:3],destination_id=dest.ready['node_id'],wait=65)
            old_tid=opened['tunnel_id']
            report['phases']['initial_tunnel']=opened
            report['checks']['initial_active']=(opened['state']=='ACTIVE'
                   and opened['route']==[p['node_id'] for p in route])
            active_stage='initial_delivery'
            first='stage6-before-relay-failure'
            sent1=source.call('tunnel_send',message=first,wait=65)
            received1=dest.call('tunnel_messages',tunnel_id=old_tid)
            relay1=second_relay.call('tunnel_messages',tunnel_id=old_tid)
            report['phases']['initial_delivery']={'sender':sent1,'destination':received1,
                                                    'intermediate':relay1}
            report['checks']['initial_ack']=(sent1['ack_verified'] and sent1['delivered']
                                            and sent1['recovery_count']==0)
            report['checks']['initial_e2e_delivery']=(received1['sha256']==[hashlib.sha256(first.encode()).hexdigest()])
            report['checks']['relay_has_no_plaintext']=(relay1['count']==0)
            active_stage='active_messages'
            samples=report['phases']['active_messages']=[]
            expected=list(received1['sha256'])
            for index in range(30):
                payload=f'active-message-{index:03d}'
                start=time.perf_counter_ns()
                result=source.call('tunnel_send',message=payload,wait=65)
                elapsed=(time.perf_counter_ns()-start)/1e6
                samples.append({'index':index,'elapsed_ms':elapsed,'message_id':result['message_id'],
                    'ack':result['ack_verified'],'delivered':result['delivered'],'tunnel_id':result['tunnel_id']})
                expected.append(hashlib.sha256(payload.encode()).hexdigest())
            verified=dest.call('tunnel_messages',tunnel_id=old_tid)
            report['phases']['verified_hashes']=verified
            report['checks']['active_messages']=(verified['sha256']==expected and
                len({s['message_id'] for s in samples})==30 and
                all(s['ack'] and s['delivered'] and s['tunnel_id']==old_tid for s in samples))
            active_stage='kill_relay'
            victim_pid=failed_relay.p.pid
            failed_relay.kill()  # Kill the actual Windows OS child process
            report['phases']['failed_relay']={'name':failed_relay.ready['name'],
                'pid':victim_pid,'node_id':failed_relay.ready['node_id'],
                'terminated':failed_relay.p.poll() is not None}
            report['checks']['relay_process_killed']=(failed_relay.p.poll() is not None)
            report['checks']['other_processes_alive']=all(p.p.poll() is None
                                                for i,p in enumerate(peers) if i!=1)
            active_stage='recovery_delivery'
            second='stage6-after-relay-failure'
            started_send=time.perf_counter()
            sent2=source.call('tunnel_send',message=second,wait=90)
            elapsed_ms=round((time.perf_counter()-started_send)*1000,3)
            new_tid=sent2['tunnel_id']
            received2=dest.call('tunnel_messages',tunnel_id=new_tid)
            middle2=second_relay.call('tunnel_messages',tunnel_id=new_tid)
            next_names=route_names(sent2['route'],by_id)
            replacement=by_id.get(sent2['route'][1])
            replacement_msgs=(replacement.call('tunnel_messages',tunnel_id=new_tid)
                             if replacement is not None else {'count':-1})
            report['phases']['recovery']={'source_result':sent2,
                'route_names':next_names,'old_tunnel_id':old_tid,
                'new_tunnel_id':new_tid,'elapsed_ms':elapsed_ms,
                'destination':received2,'original_second_relay':middle2,
                'replacement_relay':replacement_msgs}
            report['checks']['new_route_discovered']=(validate_replacement(opened['route'],
                sent2['route'],failed_relay.ready['node_id']) and sent2['recovery_count']==1)
            report['checks']['fresh_tunnel_id']=(new_tid!=old_tid)
            report['checks']['e2e_ack_after_recovery']=(sent2['ack_verified'] and sent2['delivered'])
            report['checks']['destination_received_after_recovery']=(received2['sha256']==[
                hashlib.sha256(second.encode()).hexdigest()])
            report['checks']['relays_do_not_see_plaintext']=(middle2['count']==0
                                                            and replacement_msgs['count']==0)
            report['checks']['dht_discovery_performed']=bool(sent2['discovery_reports']
                               and sent2['discovery_reports'][0].get('find_node_rpc',0)>0)
            active_stage='close_tunnel'
            closed=source.call('tunnel_close',wait=50)
            report['phases']['close_tunnel']=closed
            report['checks']['closed_after_recovery']=bool(closed['closed'])
    except Exception as exc:
        report['errors'].append(f'{type(exc).__name__}: {exc}')
        report['failure_stage']=active_stage
        if active_stage == 'recovery_delivery':
            try:
                report['phases']['recovery_diagnostics'] = source.call('tunnel_status', wait=5)
            except Exception as diagnostic_error:
                report['diagnostic_error'] = str(diagnostic_error)
        # preserve original cause of DeliveryUncertain; no unsafe retry
        cause=exc.__cause__
        while cause is not None:
            report['errors'].append('caused_by '+type(cause).__name__+': '+str(cause))
            cause=cause.__cause__
    finally:
        for peer in reversed(peers):
            try:
                peer.close()
            except Exception as exc:
                report['errors'].append(f'cleanup: {type(exc).__name__}: {exc}')
        report['success']=bool(report['checks']) and all(report['checks'].values()) and not report['errors']
        report['elapsed_ms']=round((time.perf_counter()-began)*1000,3)
        report['ended_utc']=datetime.now(timezone.utc).isoformat()
        (folder/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
        (folder/'manifest.json').write_text(json.dumps({
          k:report.get(k) for k in ('experiment','started_utc','N','scheme','k','alpha','R',
                                    'timeout_seconds','random_seed','code_revision','independent_os_processes')},
           ensure_ascii=False,indent=2),encoding='utf-8')
    return report,folder
