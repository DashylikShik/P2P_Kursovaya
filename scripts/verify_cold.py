"""Recompute the archived cold-start measurements from individual queries."""
import csv, statistics, math
from pathlib import Path

def read(name):
    with (Path('evidence/windows_cold')/name).open(encoding='utf-8-sig',newline='') as f:
        return list(csv.DictReader(f))

def main():
    rows = read('lookups.csv')
    summary = read('aggregate.csv')
    if len(rows)!=300:
        raise ValueError('Expected 300 rows')
    for scheme in ('star','ring'):
        group=[r for r in rows if r['scheme']==scheme]
        for i in range(1,6):
            if sum(int(r['repetition'])==i for r in group)!=30:
                raise ValueError('Expected 30 lookups per repetition')
        ok=sum(all(r[k]=='True' for k in ('found','unknown_before','intermediate_queried')) for r in group)
        print(scheme,ok,'/',len(group))
        if ok!=150:
            raise ValueError('Unexpected lookup result')
        for field,measure in [('elapsed_ms','lookup_elapsed_ms'),('rpc_count','lookup_rpc_count')]:
            values=sorted(float(r[field]) for r in group)
            ref,=[r for r in summary if r['scheme']==scheme and r['measure']==measure]
            for key,v in [('mean',statistics.mean(values)),('median',statistics.median(values)),('p95',values[math.ceil(.95*len(values))-1])]:
                print(field,key,round(v,3))
                if not math.isclose(float(ref[key]),v,abs_tol=.000501):
                    raise ValueError('Mismatch: '+str(ref))
if __name__=='__main__':
    main()
