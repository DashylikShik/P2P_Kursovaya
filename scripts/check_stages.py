"""Collect a new reproducible set of console logs without overwriting older runs."""
import os, sys, subprocess, datetime
from pathlib import Path

COMMANDS = [
    'routing_demo', 'dht_demo', 'dht_maintenance_demo', 'bootstrap_compare --scheme both --runs 1',
    'records_demo','network_records_demo','replication_demo','republish_demo',
    'tls_nodes demo','secure_dht_demo','replay_demo',
    'tunnel_model_demo','tunnel_network_demo','tunnel_relay_demo','tunnel_recovery_demo',
    'tunnel_dht_recovery_demo',
    'stage6_process_demo --config configs/stage6_star.json',
    'stage6_process_demo --config configs/stage6_ring.json',
    'stage6_series_demo --schemes star ring --scenarios cold keeper relay seed --runs 1 --nodes 15 --timeout 1.5 --lookups 30'
]
if __name__ == '__main__':
    folder=Path('results') / datetime.datetime.now().strftime('console_%Y%m%d_%H%M%S_%f')
    folder.mkdir(parents=True)
    failures=[]
    for cmd in COMMANDS:
        print(cmd, flush=True)
        with (folder/(cmd.replace(' ','_').replace('/','_')+'.log')).open('w',encoding='utf8') as f:
            print('python -m scripts.'+cmd,file=f,flush=True)
            proc=subprocess.run([sys.executable,'-m',*('scripts.'+cmd).split()],
                env=dict(os.environ,PYTHONUTF8='1'),stdout=f,stderr=subprocess.STDOUT)
            print('exit_code =',proc.returncode,file=f)
            if proc.returncode:
                failures.append(cmd)
    print(folder, 'Failed commands:',failures)
    sys.exit(bool(failures))
