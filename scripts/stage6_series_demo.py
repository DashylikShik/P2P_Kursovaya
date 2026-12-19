"""Stage 6.4: repeat independent-process experiments and preserve every raw outcome."""
from __future__ import annotations
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from stage6_series_lab import SCENARIOS, SCHEMES, plan, run_one, row_from_report, lookup_rows, save_series


def main():
    parser=argparse.ArgumentParser(description='Stage 6.4 independent process experiment series')
    parser.add_argument('--schemes',nargs='+',choices=SCHEMES,default=['star','ring'])
    parser.add_argument('--scenarios',nargs='+',choices=SCENARIOS,default=['cold','keeper','relay'])
    parser.add_argument('--runs',type=int,default=5)
    parser.add_argument('--nodes',type=int,choices=[12,13,14,15],default=15)
    parser.add_argument('--timeout',type=float,default=1.5)
    parser.add_argument('--lookups',type=int,default=30)
    parser.add_argument('--base-seed',type=int,default=2026)
    parser.add_argument('--output',type=Path,default=Path('results'))
    args=parser.parse_args()
    if not .4<=args.timeout<=5:
        parser.error('timeout must be in [0.4,5.0] seconds')
    if args.lookups<30:
        parser.error('lookups must be >= 30')
    items=plan(args.schemes,args.scenarios,args.runs,args.base_seed)
    batch_stamp=datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
    batch=args.output/f'stage6_series_{batch_stamp}'
    batch.mkdir(parents=True,exist_ok=False)
    raw_dir=batch/'raw_runs'
    raw_dir.mkdir()
    (batch/'plan.json').write_text(json.dumps({
        'created_utc':datetime.now(timezone.utc).isoformat(),
        'nodes':args.nodes,'k':3,'alpha':3,'replication_factor':3,
        'timeout_seconds':args.timeout,'lookups':args.lookups,
        'scenarios':args.scenarios,'schemes':args.schemes,
        'planned_runs':items,'isolated_process_network_each_run':True,
        'no_replacement_of_failed_attempts':True,
        'note':'Seed sequence pairs Star/Ring on repetition number; keys, nodes and processes are rebuilt for each invocation.'},
        ensure_ascii=False,indent=2),encoding='utf-8')
    rows=[]; lookups=[]
    print(f'Stage 6.4: {len(items)} planned independent process runs. Directory: {batch.resolve()}',flush=True)
    try:
        for idx,item in enumerate(items,1):
            print(f'[{idx}/{len(items)}] {item["scenario"]} / {item["scheme"]} / repetition {item["repetition"]}',flush=True)
            report=None; folder=None; error=''
            try:
                report,folder=run_one(item,args.nodes,args.timeout,raw_dir,args.lookups)
            except Exception as exc:
                error=f'{type(exc).__name__}: {exc}'
                print('  Driver error:',error,flush=True)
            row=row_from_report(item,report,folder,error)
            rows.append(row)
            if report is not None:
                lookups.extend(lookup_rows(item,report))
            save_series(batch,items,rows,lookups)
            print('  PASS:',row['success'],'| report:',row['report_path'],flush=True)
    except KeyboardInterrupt:
        save_series(batch,items,rows,lookups,finished=False)
        print('Interrupted. Completed reports preserved in:',batch.resolve(),flush=True)
        raise SystemExit(130)
    save_series(batch,items,rows,lookups,finished=True)
    print(f'COMPLETE: {sum(r["success"] for r in rows)}/{len(rows)} PASS',flush=True)
    print('Summary:',(batch/'aggregate.csv').resolve(),flush=True)
    print('Results directory:',batch.resolve(),flush=True)
    # Exit with nonzero when any required run failed, without removing artifacts.
    if any(not r['success'] for r in rows):
        raise SystemExit(1)

if __name__=='__main__':
    main()
