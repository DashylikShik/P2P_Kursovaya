"""CMD: py -m checks.run [--full]. Use a new result directory for each invocation."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from stage6_process_lab import _get_git_version

ROOT = Path(__file__).resolve().parents[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--full', action='store_true', help='5 repetitions on each bootstrap graph')
    ap.add_argument('--local-only', action='store_true',help='small examples and tests, no series')
    args=ap.parse_args()
    if args.full and args.local_only:
        ap.error('choose one mode')
    base=ROOT/'results'/datetime.now(timezone.utc).strftime('check_%Y%m%d_%H%M%S_%f')
    base.mkdir(parents=True)
    # stage1_check starts node.py by relative name. Keep a snapshot of the
    # actual entry point next to the per-run logs in this new directory.
    shutil.copyfile(ROOT/'node.py',base/'node.py')
    commands_config=base/'configs'
    shutil.copytree(ROOT/'configs',commands_config)
    print(base,flush=True)
    manifest={'started_utc':datetime.now(timezone.utc).isoformat(),
              'python':platform.python_version(),'os':platform.system(),
              'code_revision':_get_git_version(),'commands':[], 'completed':False}
    commands=['scripts.stage1_check','checks.candidate','scripts.routing_demo',
              'scripts.identity_demo --name A','scripts.identity_demo --name A',
              'scripts.dht_demo','scripts.dht_maintenance_demo',
              'scripts.bootstrap_compare --scheme both --runs 1',
              'scripts.records_demo','scripts.network_records_demo','scripts.replication_demo',
              'scripts.republish_demo','scripts.tls_nodes demo','scripts.secure_dht_demo',
              'scripts.replay_demo','scripts.tunnel_relay_demo','scripts.tunnel_dht_recovery_demo']
    if not args.local_only:
        repetitions=5 if args.full else 1
        commands.extend(['scripts.stage6_series_demo --schemes star ring --scenarios cold keeper relay '
                         f'--runs {repetitions} --nodes 15 --timeout 1.5 --lookups 30',
                         'scripts.stage6_series_demo --schemes star ring --scenarios seed '
                         '--runs 1 --nodes 15 --timeout 1.5 --lookups 30'])
    def save():
        (base/'manifest.json').write_text(json.dumps(manifest,indent=2,ensure_ascii=False),encoding='utf8')
    with tempfile.TemporaryDirectory(prefix='coursework-identity-') as private:
        env=dict(os.environ, PYTHONPATH=str(ROOT), PYTHONUTF8='1',LOCALAPPDATA=private)
        for index,cmd in enumerate(commands,1):
            filename=f'{index:02d}_'+cmd.split()[0]+'.log'
            print(cmd,flush=True)
            with (base/filename).open('w',encoding='utf8') as log:
                result=subprocess.run([sys.executable,'-m',*cmd.split()],cwd=base,
                           env=env,stdout=log,stderr=subprocess.STDOUT)
            manifest['commands'].append(dict(module_and_args=cmd,exit_code=result.returncode,log=filename))
            save()
    manifest['completed']=True
    manifest['success']=all(row['exit_code']==0 for row in manifest['commands'])
    save()
    print('PASS:',manifest['success'],base)
    if not manifest['success']:
        raise SystemExit(1)

if __name__=='__main__':
    main()
