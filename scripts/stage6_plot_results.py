"""Optional charts from completed stage6_series_* raw aggregate.csv (not invented data)."""
from __future__ import annotations
import argparse
import csv
from pathlib import Path


def main():
    p=argparse.ArgumentParser(description='Draw charts using actual stage6 series CSV')
    p.add_argument('series_dir',type=Path)
    args=p.parse_args()
    import matplotlib.pyplot as plt
    file=args.series_dir/'aggregate.csv'
    if not file.exists():
        p.error(f'Not found: {file}')
    with file.open(encoding='utf-8-sig',newline='') as f:
        rows=list(csv.DictReader(f))
    for measure,filename,label in [
        ('experiment_elapsed_ms','experiment_duration.png','Время полного прогона, мс'),
        ('lookup_elapsed_ms','lookup_latency.png','Длительность DHT-поиска, мс'),
        ('relay_recovery_and_delivery_ms','relay_recovery.png','Восстановление и доставка, мс')]:
        data=[r for r in rows if r['measure']==measure and r['mean']]
        if not data:
            continue
        fig,ax=plt.subplots(figsize=(8,4.2))
        names=[f"{r['scheme']} / {r['scenario']} (n={r['observations']})" for r in data]
        ax.bar(names,[float(r['mean']) for r in data])
        ax.set_ylabel(label)
        ax.set_title('Среднее по имеющимся измерениям; неудачные прогоны учтены в доле PASS')
        ax.tick_params(axis='x',labelrotation=25)
        fig.tight_layout()
        dest=args.series_dir/filename
        fig.savefig(dest,dpi=150)
        plt.close(fig)
        print('Saved:',dest)

if __name__=='__main__':
    main()
