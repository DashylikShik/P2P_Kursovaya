"""Verify saved results, including the link between CSV rows and process reports."""
import csv
import json
from pathlib import Path
from stage6_process_lab import _get_git_version
from stage6_series_lab import aggregate, lookup_rows, row_from_report


def require(condition, label):
    if not condition:
        raise ValueError(str(label))


def rows(file):
    with file.open(encoding='utf-8-sig',newline='') as f:
        return list(csv.DictReader(f))


def compare(expected, actual, label):
    require(len(expected)==len(actual),label)
    for i,(a,b) in enumerate(zip(expected,actual)):
        for key,v in a.items():
            if key!='report_path':
                require(b[key]==('' if v is None else str(v)),(label,i,key,v,b[key]))


def audit(folder):
    load=lambda path:json.loads(path.read_text(encoding='utf8'))
    plan=load(folder/'plan.json')['planned_runs']
    runs=rows(folder/'runs.csv')
    require(len(plan)==len(runs),folder)
    seen=set()
    expected=[]
    lookups=[]
    revision=_get_git_version()
    for meta,row in zip(plan,runs):
        name=row['report_path'].replace(chr(92),'/').split('/')[-2]
        raw=folder/'raw_runs'/name
        report=load(raw/'report.json')
        require(name not in seen and report['scheme']==meta['scheme'],name)
        seen.add(name)
        require(report['random_seed']==meta['random_seed'] and report['code_revision']==revision,name)
        require(len(list(raw.glob('N*_events.jsonl')))==report['N'],raw)
        expected.append(row_from_report(meta,report,raw,''))
        lookups.extend(lookup_rows(meta,report))
    compare(expected,runs,'runs')
    compare(lookups,rows(folder/'lookups.csv'),'lookups')
    compare(aggregate(expected,lookups),rows(folder/'aggregate.csv'),'aggregate')
    summary=load(folder/'summary.json')
    require(summary['finished'] and summary['successful']==sum(x['success'] for x in expected),folder)
    print(folder.name, 'verified runs:',len(runs),'lookups:',len(lookups),'PASS:',summary['successful'])

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('folder', nargs='?', type=Path)
    args = parser.parse_args()
    folders = [args.folder] if args.folder else sorted(Path('evidence/windows_stage6_fixed').glob('stage6_series_*'))
    require(folders, 'No fixed series found')
    for folder in folders:
        audit(folder)
