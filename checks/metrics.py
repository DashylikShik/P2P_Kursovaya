"""Reconstruct tunnel measurements from each relay trial and the worker log."""
import argparse
import csv
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def write(path,rows):
    if not rows:
        raise ValueError(f'No observations for {path}')
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def collect(series):
    observations=[]
    groups=defaultdict(list)
    with (series/'runs.csv').open(encoding='utf-8-sig',newline='') as f:
        runs=list(csv.DictReader(f))
    for run in runs:
        if run['scenario']!='relay' or run['success']!='True':
            continue
        folder=series/'raw_runs'/run['report_path'].replace(chr(92),'/').split('/')[-2]
        report=read_json(folder/'report.json')
        if not report['success'] or not report['checks']['active_messages']:
            raise ValueError(folder)
        with (folder/'N00_events.jsonl').open(encoding='utf8') as f:
            events=[json.loads(line) for line in f]
        opened,=[e for e in events if e['operation']=='tunnel_open']
        sends=[e for e in events if e['operation']=='tunnel_send']
        active=report['phases']['active_messages']
        if len(sends)!=32 or len(active)!=30:
            raise ValueError(f'Unexpected sample count in {folder}')
        def add(metric,index,value):
            groups[run['scheme'],metric].append(value)
            observations.append(dict(scheme=run['scheme'],repetition=run['repetition'],
                metric=metric,index=index,ms=value,source=folder.name))
        add('open_including_lookup',0,opened['response']['elapsed_ms'])
        add('first_send',0,sends[0]['response']['elapsed_ms'])
        for i,(sample,event) in enumerate(zip(active,sends[1:31]),1):
            result=event['response']['result']
            if not result['ack_verified'] or sample['message_id']!=result['message_id']:
                raise ValueError('ACK or message_id mismatch')
            add('active_send',i,event['response']['elapsed_ms'])
        add('recovery_with_delivery',0,report['phases']['recovery']['elapsed_ms'])
    summary=[]
    for (scheme,metric),values in sorted(groups.items()):
        n=len(values)
        summary.append(dict(scheme=scheme,metric=metric,n=n,min_ms=min(values),max_ms=max(values),
                            median_ms=round(statistics.median(values),3),
                            mean_ms=round(statistics.mean(values),3),
                            p95_ms=sorted(values)[math.ceil(.95*n)-1] if n>=20 else ''))
    write(series/'tunnel_samples.csv',observations)
    write(series/'tunnel_summary.csv',summary)
    for row in summary:
        print(row['scheme'],row['metric'],'n =',row['n'],'mean ms =',row['mean_ms'])


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('series',type=Path)
    collect(ap.parse_args().series)
