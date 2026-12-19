"""Generate the offline experiment viewer and descriptive statistics."""
import csv
import json
import math
import statistics as st
from collections import defaultdict
from pathlib import Path

from checks.audit import audit

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'analysis78'
BEFORE = ROOT / 'evidence/windows_stage6/stage6_series_20261216_193539_510849'
AFTER = ROOT / 'evidence/windows_stage6_fixed/stage6_series_20261216_195709_796827'


def read(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def describe(values):
    if not values or not all(math.isfinite(x) and x >= 0 for x in values):
        raise ValueError('Missing or invalid sample')
    v = sorted(values)
    n = len(v)
    return [n, v[0], v[-1], round(st.median(v), 3), round(st.mean(v), 3),
            v[math.ceil(.95*n)-1] if n >= 20 else '']


def extract(series):
    result = []
    seen = set()
    for i, row in enumerate(read(series/'runs.csv'), 1):
        name = row['report_path'].replace(chr(92), '/').split('/')[-2]
        path = series/'raw_runs'/name/'report.json'
        if name in seen or name in ('.','..'):
            raise ValueError(name)
        seen.add(name)
        d = json.loads(path.read_bytes())
        if (str(d['success']) != row['success'] or d['scheme'] != row['scheme']
                or d['random_seed'] != int(row['random_seed'])):
            raise ValueError(f'CSV mismatch {path}')
        phases = d['phases']
        bad = [k for k, v in d['checks'].items() if not v]
        if d['success'] and (bad or d['errors']):
            raise ValueError(path)
        result.append(dict(number=i, scheme=row['scheme'], scenario=row['scenario'],
            seed=d['random_seed'], ok=d['success'], reason=', '.join(bad) or d.get('failure_stage',''),
            stage=d.get('failure_stage',''), ms=d['elapsed_ms'],
            path='../'+path.relative_to(ROOT).as_posix(),
            initial=phases.get('initial_route_names',[]),
            replacement=phases.get('recovery',{}).get('route_names',[]),
            checks=d['checks']))
    return result


def summarize(series, runs):
    groups = defaultdict(list)
    for r in read(series/'runs.csv'):
        if r['scenario']=='cold':
            groups['convergence_ms',r['scheme']].append(float(r['convergence_elapsed_ms']))
    for r in read(series/'lookups.csv'):
        if any(r[k]!='True' for k in ('found','unknown_before','intermediate_queried')):
            raise ValueError('Lookup without verified intermediary')
        for k in ['elapsed_ms','rpc_count','iterations']:
            groups[k,r['scheme']].append(float(r[k]))
    for run in runs:
        if run['scenario']!='relay':
            continue
        folder=(OUT/run['path']).parent
        phases=json.loads((folder/'report.json').read_bytes())['phases']
        events=[json.loads(line) for line in (folder/'N00_events.jsonl').read_bytes().splitlines()]
        opened,=[e['response'] for e in events if e['operation']=='tunnel_open']
        sends=[e['response'] for e in events if e['operation']=='tunnel_send']
        samples=phases['active_messages']
        if len(samples)!=30 or len(sends)!=32 or not sends[0]['result']['ack_verified']:
            raise ValueError(folder)
        scheme=run['scheme']
        groups['open_ms',scheme].append(opened['elapsed_ms'])
        groups['first_ms',scheme].append(sends[0]['elapsed_ms'])
        for a,b in zip(samples,sends[1:31]):
            if not (a['ack'] and a['delivered'] and b['result']['ack_verified']
                    and a['message_id']==b['result']['message_id']):
                raise ValueError('ACK mismatch')
            groups['active_ms',scheme].append(b['elapsed_ms'])
        groups['recovery_ms',scheme].append(phases['recovery']['elapsed_ms'])
    return [[k,s,*describe(v)] for (k,s),v in sorted(groups.items())]


def main():
    OUT.mkdir(exist_ok=True)
    audit(AFTER)
    history, current = extract(BEFORE), extract(AFTER)
    data = summarize(AFTER,current)
    with (OUT/'statistics.csv').open('w',encoding='utf-8-sig',newline='') as f:
        csv.writer(f).writerows([['metric','scheme','n','min','max','median','mean','p95'],*data])
    template=(ROOT/'checks/viewer.html').read_text(encoding='utf-8')
    payload=json.dumps([history,current],ensure_ascii=False).replace('<',r'\u003c')
    html=template.replace('/*DATA*/',payload)
    (OUT/'index.html').write_text(html,encoding='utf-8')
    for runs in [history,current]:
        print('runs',len(runs),'failed',[r['number'] for r in runs if not r['ok']])


if __name__=='__main__':
    main()
